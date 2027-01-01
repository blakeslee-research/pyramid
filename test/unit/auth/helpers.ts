// Shared harness for the auth suites. Requests go through the real auth front (edge guard → token guard → OAuth
// provider → page handlers) exactly as app.ts composes it (front.fetch, then withBaseHeaders), with:
//  - the REAL KV binding of the workerd test environment (real token issuance by the provider),
//  - FakeState + FakeClock as the Durable Object (deps.state; the real DO is another workstream's),
//  - a recording MCP api handler double (no MCP code is imported),
//  - SoftAuthenticator for every WebAuthn ceremony.
// app.ts itself is not imported: it pulls in every service module, so a sibling's half-written file would break
// these suites. KV is isolated per test FILE but shared by the tests of one file (verified), so a test must not
// assume an empty KV: select grants by id, or wipe first.
import { env as workerEnv } from 'cloudflare:workers';
import { createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import type { PublicKeyCredentialRequestOptionsJSON } from '@simplewebauthn/server';
import { createAuthFront } from '../../../src/auth/front';
import { STEPUP_ACTIONS } from '../../../src/auth/owner';
import type { RequestScope } from '../../../src/core/context';
import { b64urlEncode, randomToken } from '../../../src/core/crypto';
import type { Env, ExportedHandlerWithFetch } from '../../../src/core/env';
import { withBaseHeaders } from '../../../src/core/http';
import { FakeClock, FakeState } from '../../fakes/fake-state';
import { SoftAuthenticator } from '../../fakes/soft-authenticator';
import { createTestDeps, type TestDeps } from '../../fakes/test-deps';

export const ORIGIN = 'https://bridge.test';
export const RESOURCE = 'https://bridge.test/mcp';
export const CLAUDE_CALLBACK = 'https://claude.ai/api/mcp/auth_callback';
export const CLAUDE_COM_CALLBACK = 'https://claude.com/api/mcp/auth_callback';
export const CIMD_CLIENT_ID = 'https://claude.ai/oauth/mcp-oauth-client-metadata';
export const ANTHROPIC_IP = '160.79.104.10';
export const OWNER_IP = '198.51.100.7';
export const STRANGER_IP = '203.0.113.9';
/** A strong token (config.ts setupTokenStrength): the old sequential test token now counts as weak, i.e. as none. */
export const SETUP_TOKEN = 'Kx7q-Rm2p-W9vz-Ld4n-Hb8s-Tj3y-Fc6g-Qe5w';

export interface McpCall { method: string; url: string; props: unknown; auth: Record<string, unknown> | undefined }

export interface Harness extends TestDeps {
  clock: FakeClock;
  mcpCalls: McpCall[];
  mcpApi: ExportedHandlerWithFetch<Env>;
  /** Every response seen (headers + body text), for canary checks. */
  seen: string[];
  /** One request through the front with a fresh RequestScope; the client IP defaults to an Anthropic address. */
  send(req: Request, opts?: { ip?: string | null; cid?: string }): Promise<Response>;
  /** The scope of the last request (to inspect scope.control). */
  lastScope: RequestScope | null;
}

export interface HarnessOptions { env?: Partial<Env>; clock?: FakeClock; state?: FakeState; kv?: KVNamespace; fetch?: typeof fetch }

export function harness(o: HarnessOptions = {}): Harness {
  const clock = o.clock ?? new FakeClock(Date.now());
  const state = o.state ?? new FakeState({ now: clock.now });
  const t = createTestDeps({
    env: { OAUTH_KV: o.kv ?? workerEnv.OAUTH_KV, SETUP_TOKEN, ...o.env },
    state,
    now: clock.now,
    ...(o.fetch !== undefined ? { fetch: o.fetch } : {}),
  });
  const mcpCalls: McpCall[] = [];
  const mcpApi: ExportedHandlerWithFetch<Env> = {
    fetch: async (req, _env, ctx) => {
      const c = ctx as unknown as { props?: unknown; auth?: Record<string, unknown> };
      mcpCalls.push({ method: req.method, url: req.url, props: c.props, auth: c.auth === undefined ? undefined : { ...c.auth } });
      return Response.json({ ok: true });
    },
  };
  const seen: string[] = [];
  let n = 0;
  const h: Harness = {
    ...t,
    clock,
    mcpCalls,
    mcpApi,
    seen,
    lastScope: null,
    send: async (req, opts = {}) => {
      const scope: RequestScope = {
        correlationId: opts.cid ?? `cid-${String(++n).padStart(8, '0')}`,
        startedAt: clock.now(),
        clientIp: opts.ip === undefined ? ANTHROPIC_IP : opts.ip,
      };
      h.lastScope = scope;
      const ctx = createExecutionContext();
      const res = withBaseHeaders(await createAuthFront(t.deps, mcpApi, scope).fetch(req, t.env, ctx));
      await waitOnExecutionContext(ctx);
      seen.push(`${res.status} ${JSON.stringify([...res.headers])}\n${await res.clone().text()}`);
      return res;
    },
  };
  return h;
}

/** HTML entity decoding for the values htmlEscape produces. */
export function unescapeHtml(s: string): string {
  const map: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', '#39': "'", '#x2F': '/', '#96': '`' };
  return s.replace(/&(amp|lt|gt|quot|#39|#x2F|#96);/g, (m, e: string) => map[e] ?? m);
}

/** The site icon's links (src/auth/pages/layout.ts): the only resources a page may name, all on our own origin (src/auth/favicon.ts). */
export const SITE_ICON_LINKS = `<link rel="icon" href="/favicon.ico" sizes="48x48">
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<link rel="icon" type="image/png" sizes="192x192" href="/icon-192.png">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
`;

/**
 * `html` without the site icon's links, so a page test can go on asserting that NO <link>, image or frame is in it. The four
 * links must be there exactly as above, once, in the head; any other or altered link stays in the result and fails that assertion.
 */
export function withoutSiteIcon(html: string): string {
  const at = html.indexOf(SITE_ICON_LINKS);
  if (at < 0 || at > html.indexOf('</head>')) throw new Error('the site icon links are not in the page head');
  return html.slice(0, at) + html.slice(at + SITE_ICON_LINKS.length);
}

/** A browser: a cookie jar (honouring Max-Age=0), a fixed client IP, and same-origin request helpers. */
export class Browser {
  readonly cookies = new Map<string, string>();
  /** The authenticator last enrolled or signed in with here; confirms the actions that need a passkey. */
  auth: SoftAuthenticator | null = null;
  constructor(readonly h: Harness, readonly ip: string | null = OWNER_IP) {}

  absorb(res: Response): void {
    for (const sc of res.headers.getSetCookie()) {
      const [pair = '', ...attrs] = sc.split(';');
      const eq = pair.indexOf('=');
      const name = pair.slice(0, eq).trim();
      const value = pair.slice(eq + 1).trim();
      if (attrs.some((a) => a.trim().toLowerCase() === 'max-age=0') || value === '') this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
  }

  cookieHeader(): string {
    return [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; ');
  }

  private headers(extra: Record<string, string> = {}): Headers {
    const h = new Headers(extra);
    if (this.cookies.size > 0 && !h.has('Cookie')) h.set('Cookie', this.cookieHeader());
    return h;
  }

  async get(pathOrUrl: string, extra: Record<string, string> = {}): Promise<Response> {
    const url = pathOrUrl.startsWith('http') ? pathOrUrl : ORIGIN + pathOrUrl;
    const res = await this.h.send(new Request(url, { headers: this.headers(extra) }), { ip: this.ip });
    this.absorb(res);
    return res;
  }

  async postJson(path: string, body: unknown, o: { origin?: string | null; contentType?: string; raw?: string } = {}): Promise<Response> {
    const extra: Record<string, string> = { 'Content-Type': o.contentType ?? 'application/json' };
    if (o.origin !== null) extra.Origin = o.origin ?? ORIGIN;
    const res = await this.h.send(new Request(ORIGIN + path, {
      method: 'POST', headers: this.headers(extra), body: o.raw ?? JSON.stringify(body),
    }), { ip: this.ip });
    this.absorb(res);
    return res;
  }

  async postForm(path: string, fields: Record<string, string>, o: { origin?: string | null; contentType?: string } = {}): Promise<Response> {
    const extra: Record<string, string> = { 'Content-Type': o.contentType ?? 'application/x-www-form-urlencoded' };
    if (o.origin !== null) extra.Origin = o.origin ?? ORIGIN;
    const res = await this.h.send(new Request(ORIGIN + path, {
      method: 'POST', headers: this.headers(extra), body: new URLSearchParams(fields).toString(),
    }), { ip: this.ip });
    this.absorb(res);
    return res;
  }
}

export function newAuthenticator(): SoftAuthenticator {
  return new SoftAuthenticator({ origin: ORIGIN });
}

// ----- setup, login, owner page -----

export async function setupOptions(browser: Browser, token = SETUP_TOKEN): Promise<Response> {
  return browser.postJson('/setup/options', { setupToken: token });
}

/** Runs /setup/options + /setup/verify with the authenticator; returns the verify response (session cookie absorbed). */
export async function enrollOwner(browser: Browser, auth: SoftAuthenticator, o: { token?: string; name?: string } = {}): Promise<Response> {
  const token = o.token ?? SETUP_TOKEN;
  const opts = await setupOptions(browser, token);
  if (opts.status !== 200) throw new Error(`setup/options ${opts.status}`);
  const { options } = (await opts.json()) as { options: Parameters<SoftAuthenticator['register']>[0] };
  const reg = await auth.register(options);
  browser.auth = auth;
  return browser.postJson('/setup/verify', { setupToken: token, name: o.name ?? 'Laptop', response: reg });
}

export async function loginOptions(browser: Browser): Promise<Response> {
  return browser.postJson('/owner/login/options', {});
}

export async function login(browser: Browser, auth: SoftAuthenticator, assertOpts: Parameters<SoftAuthenticator['assert']>[1] = {}): Promise<Response> {
  const o = await loginOptions(browser);
  if (o.status !== 200) throw new Error(`login/options ${o.status}`);
  const { options } = (await o.json()) as { options: PublicKeyCredentialRequestOptionsJSON };
  const a = await auth.assert(options, assertOpts);
  browser.auth = auth;
  return browser.postJson('/owner/login/verify', { response: a });
}

export async function ownerHtml(browser: Browser, path = '/owner'): Promise<string> {
  const res = await browser.get(path);
  if (res.status !== 200) throw new Error(`GET ${path} ${res.status}`);
  return res.text();
}

export function csrfFrom(html: string): string {
  const m = /name="csrf" value="([^"]+)"/.exec(html);
  if (m === null || m[1] === undefined) throw new Error('no csrf token in page');
  return unescapeHtml(m[1]);
}

/** The single-use action token every form of one rendered owner page carries. */
export function actionTokenFrom(html: string): string {
  const m = /name="at" value="([^"]+)"/.exec(html);
  if (m === null || m[1] === undefined) throw new Error('no action token in page');
  return unescapeHtml(m[1]);
}

/** The `stepup` field for a passkey-confirmed action form, answered by `auth`; '' when the server gives no options. */
export async function actionStepUp(browser: Browser, form: Record<string, string>, auth: SoftAuthenticator): Promise<string> {
  const { csrf, at, action, credentialId } = form;
  const res = await browser.postJson('/owner/action/options', { csrf, at, action, ...(credentialId !== undefined ? { credentialId } : {}) });
  if (res.status !== 200) return '';
  const { options } = (await res.json()) as { options: PublicKeyCredentialRequestOptionsJSON };
  // A passkey without a signature counter stays at 0 (many real ones are), so a test may still send one assertion twice later.
  const counterless = (browser.h.state as FakeState | undefined)?.credentials?.every((c) => c.counter === 0) === true;
  return JSON.stringify({ challenge: options.challenge, assertion: await auth.assert(options, counterless ? { counter: 0 } : {}) });
}

/**
 * Loads the owner page and submits one of its forms, as a browser does (CSRF and the page's action token). An action that needs
 * a passkey is confirmed with `auth`, by default the authenticator this browser last enrolled or signed in with.
 */
export async function ownerAction(browser: Browser, action: string, fields: Record<string, string> = {},
  auth: SoftAuthenticator | null = browser.auth): Promise<Response> {
  const html = await ownerHtml(browser);
  const form: Record<string, string> = { csrf: csrfFrom(html), at: actionTokenFrom(html), action, ...fields };
  if ((STEPUP_ACTIONS as readonly string[]).includes(action) && auth !== null) form.stepup = await actionStepUp(browser, form, auth);
  return browser.postForm('/owner/action', form);
}

export interface ClientCreds { clientId: string; clientSecret: string }

export async function createOAuthClient(browser: Browser): Promise<ClientCreds> {
  const res = await ownerAction(browser, 'client-rotate');
  const html = await res.text();
  const id = /<code id="client-id">([^<]+)<\/code>/.exec(html)?.[1];
  const secret = /<code id="client-secret">([^<]+)<\/code>/.exec(html)?.[1];
  if (res.status !== 200 || id === undefined || secret === undefined) throw new Error(`client-rotate ${res.status}`);
  return { clientId: unescapeHtml(id), clientSecret: unescapeHtml(secret) };
}

export interface Owner { browser: Browser; auth: SoftAuthenticator; client: ClientCreds }

/** Enrolled owner with a session, an OAuth client (own mode) and an armed connection. */
export async function connectedOwner(h: Harness, o: { arm?: boolean; createClient?: boolean } = {}): Promise<Owner> {
  const browser = new Browser(h);
  const auth = newAuthenticator();
  const v = await enrollOwner(browser, auth);
  if (v.status !== 200) throw new Error(`setup/verify ${v.status}`);
  const client = o.createClient === false ? { clientId: '', clientSecret: '' } : await createOAuthClient(browser);
  if (o.arm !== false) {
    const armed = await ownerAction(browser, 'connect-arm');
    if (armed.status !== 303) throw new Error(`connect-arm ${armed.status}`);
  }
  return { browser, auth, client };
}

// ----- authorization -----

export async function pkce(): Promise<{ verifier: string; challenge: string }> {
  const verifier = randomToken(32);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)));
  return { verifier, challenge: b64urlEncode(digest) };
}

export interface AuthorizeParams {
  clientId: string;
  challenge?: string | null;
  method?: string | null;
  redirectUri?: string | null;
  state?: string;
  resource?: string | null;
  scope?: string | null;
  extra?: [string, string][];
}

export function authorizeUrl(p: AuthorizeParams): string {
  const u = new URL(`${ORIGIN}/authorize`);
  u.searchParams.set('response_type', 'code');
  u.searchParams.set('client_id', p.clientId);
  if (p.redirectUri !== null) u.searchParams.set('redirect_uri', p.redirectUri ?? CLAUDE_CALLBACK);
  if (p.challenge !== null) u.searchParams.set('code_challenge', p.challenge ?? 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
  if (p.method !== null) u.searchParams.set('code_challenge_method', p.method ?? 'S256');
  if (p.resource !== null) u.searchParams.set('resource', p.resource ?? RESOURCE);
  if (p.scope !== null) u.searchParams.set('scope', p.scope ?? 'mcp');
  u.searchParams.set('state', p.state ?? 'state-123');
  for (const [k, v] of p.extra ?? []) u.searchParams.append(k, v);
  return u.toString();
}

export interface ConsentPage { status: number; html: string; handle: string; options: PublicKeyCredentialRequestOptionsJSON; res: Response }

export async function openConsent(browser: Browser, url: string): Promise<ConsentPage> {
  const res = await browser.get(url);
  const html = await res.text();
  const handle = /data-handle="([^"]*)"/.exec(html)?.[1];
  const options = /data-options="([^"]*)"/.exec(html)?.[1];
  return {
    status: res.status,
    html,
    res,
    handle: handle === undefined ? '' : unescapeHtml(handle),
    options: options === undefined ? ({ challenge: '' } as PublicKeyCredentialRequestOptionsJSON) : JSON.parse(unescapeHtml(options)) as PublicKeyCredentialRequestOptionsJSON,
  };
}

export async function decide(browser: Browser, handle: string, decision: string, assertion?: unknown, o: { origin?: string | null; contentType?: string } = {}): Promise<Response> {
  return browser.postJson('/authorize/decision', { handle, decision, ...(assertion !== undefined ? { assertion } : {}) }, o);
}

export interface Approved { code: string; verifier: string; redirectTo: string }

/** GET /authorize → passkey assertion → approve; returns the authorization code. */
export async function approveFlow(owner: Owner, p: Partial<AuthorizeParams> = {}): Promise<Approved> {
  const { verifier, challenge } = await pkce();
  const page = await openConsent(owner.browser, authorizeUrl({ clientId: owner.client.clientId, challenge, ...p }));
  if (page.status !== 200) throw new Error(`authorize ${page.status}`);
  const assertion = await owner.auth.assert(page.options);
  const res = await decide(owner.browser, page.handle, 'approve', assertion);
  const body = (await res.json()) as { redirectTo?: string; error?: string };
  if (res.status !== 200 || body.redirectTo === undefined) throw new Error(`decision ${res.status} ${body.error ?? ''}`);
  const code = new URL(body.redirectTo).searchParams.get('code');
  if (code === null) throw new Error('no code');
  return { code, verifier, redirectTo: body.redirectTo };
}

// ----- token endpoint and MCP -----

export function basicAuth(id: string, secret: string): string {
  return `Basic ${btoa(`${encodeURIComponent(id)}:${encodeURIComponent(secret)}`)}`;
}

export async function tokenRequest(
  h: Harness, form: Record<string, string>, o: { basic?: ClientCreds; ip?: string | null; contentType?: string; headers?: Record<string, string> } = {},
): Promise<Response> {
  const headers: Record<string, string> = { 'Content-Type': o.contentType ?? 'application/x-www-form-urlencoded', ...o.headers };
  if (o.basic !== undefined) headers.Authorization = basicAuth(o.basic.clientId, o.basic.clientSecret);
  return h.send(new Request(`${ORIGIN}/token`, { method: 'POST', headers, body: new URLSearchParams(form).toString() }), { ip: o.ip === undefined ? ANTHROPIC_IP : o.ip });
}

export async function exchangeCode(h: Harness, client: ClientCreds, a: Pick<Approved, 'code' | 'verifier'>, extra: Record<string, string> = {}): Promise<Response> {
  return tokenRequest(h, {
    grant_type: 'authorization_code', code: a.code, code_verifier: a.verifier, redirect_uri: CLAUDE_CALLBACK, resource: RESOURCE, ...extra,
  }, { basic: client });
}

export interface Tokens { access_token: string; refresh_token: string; expires_in: number; scope: string; resource: string; token_type: string }

export async function refreshTokens(h: Harness, client: ClientCreds, refreshToken: string): Promise<Response> {
  return tokenRequest(h, { grant_type: 'refresh_token', refresh_token: refreshToken }, { basic: client });
}

export async function callMcp(h: Harness, accessToken: string | null, o: { method?: string; ip?: string } = {}): Promise<Response> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' };
  if (accessToken !== null) headers.Authorization = `Bearer ${accessToken}`;
  const method = o.method ?? 'POST';
  return h.send(new Request(`${ORIGIN}/mcp`, {
    method, headers, ...(method === 'POST' ? { body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }) } : {}),
  }), { ip: o.ip ?? ANTHROPIC_IP });
}

/** Full own-mode flow: owner, client, arming, consent, code exchange. */
export async function issueTokens(h: Harness): Promise<{ owner: Owner; tokens: Tokens }> {
  const owner = await connectedOwner(h);
  const approved = await approveFlow(owner);
  const res = await exchangeCode(h, owner.client, approved);
  if (res.status !== 200) throw new Error(`token ${res.status} ${await res.text()}`);
  return { owner, tokens: (await res.json()) as Tokens };
}

/** The grant id inside a provider token or code (`owner:<grantId>:<secret>`). */
export function grantIdOf(tokenOrCode: string): string {
  return tokenOrCode.split(':')[1] ?? '';
}

// ----- S2: the settings change flow (POST /owner/settings/plan → confirm page → POST /owner/settings/apply) -----

/** A strong LINKED_TOKEN_KEY for suites that store panel secrets (the SETUP_TOKEN strength rule). */
export const PANEL_TOKEN_KEY = 'pk-9Xq2-Lm7R-v4Tz-8Wc3-Hn6B-d1Fg-5Js0-Ke';

/** A confirm page as the browser sees it: the hidden fields of its form, the passkey options (widening only), the direction. */
export interface PlanPage {
  res: Response;
  html: string;
  /** The confirm form's hidden fields (csrf, at, hash, base, the edit's fields, and an empty stepup when it widens). */
  fields: Record<string, string>;
  stepUp: PublicKeyCredentialRequestOptionsJSON | null;
  direction: 'narrow' | 'widen' | null;
}

/** Reads a confirm page (the answer of the plan step, or a re-plan from the apply step). */
export async function readPlanPage(res: Response): Promise<PlanPage> {
  const html = await res.text();
  const form = /<form method="post" action="\/owner\/settings\/apply" id="confirm-change"([^>]*)>([\s\S]*?)<\/form>/.exec(html);
  const fields: Record<string, string> = {};
  for (const m of (form?.[2] ?? '').matchAll(/<input type="hidden" name="([^"]*)" value="([^"]*)">/g)) fields[unescapeHtml(m[1] ?? '')] = unescapeHtml(m[2] ?? '');
  const attr = /data-stepup="([^"]*)"/.exec(form?.[1] ?? '')?.[1];
  const stepUp = attr === undefined ? null : JSON.parse(unescapeHtml(attr)) as PublicKeyCredentialRequestOptionsJSON;
  const d = /data-direction="(narrow|widen)"/.exec(html)?.[1];
  return { res, html, fields, stepUp, direction: d === 'narrow' || d === 'widen' ? d : null };
}

/** Loads `page` (for its tokens) and posts a settings form to the plan step, as a browser does. */
export async function planChange(browser: Browser, page: string, fields: Record<string, string>): Promise<PlanPage> {
  const html = await ownerHtml(browser, page);
  return readPlanPage(await browser.postForm('/owner/settings/plan', { csrf: csrfFrom(html), at: actionTokenFrom(html), ...fields }));
}

/**
 * Confirms a plan as the confirm page's form does: its hidden fields, plus the secret when asked again, plus a step-up
 * answer (from `auth` over the page's own options, or the raw `stepup` JSON given).
 */
export async function confirmChange(browser: Browser, p: PlanPage, o: {
  auth?: SoftAuthenticator; secret?: string; stepup?: string; assertOpts?: Parameters<SoftAuthenticator['assert']>[1]; origin?: string | null;
  drop?: string[];
} = {}): Promise<Response> {
  const fields: Record<string, string> = { ...p.fields };
  if (o.secret !== undefined) fields.secret = o.secret;
  if (o.stepup !== undefined) fields.stepup = o.stepup;
  else if (p.stepUp !== null && o.auth !== undefined) {
    const assertion = await o.auth.assert(p.stepUp, o.assertOpts ?? {});
    fields.stepup = JSON.stringify({ challenge: p.stepUp.challenge, assertion });
  }
  for (const k of o.drop ?? []) delete fields[k];
  return browser.postForm('/owner/settings/apply', fields, o.origin === undefined ? {} : { origin: o.origin });
}

/** A step-up answer (the form's `stepup` JSON) over arbitrary request options, e.g. another change's or a sign-in's. */
export async function stepUpAnswer(auth: SoftAuthenticator, options: PublicKeyCredentialRequestOptionsJSON,
  assertOpts: Parameters<SoftAuthenticator['assert']>[1] = {}): Promise<string> {
  return JSON.stringify({ challenge: options.challenge, assertion: await auth.assert(options, assertOpts) });
}

/** The hidden fields of the first form posting to `action` in `html` (e.g. the clean-up form). */
export function formFieldsFor(html: string, action: string): Record<string, string> {
  const esc = action.replace(/[/.*+?^${}()|[\]\\]/g, '\\$&');
  const form = new RegExp(`<form [^>]*action="${esc}"[^>]*>([\\s\\S]*?)</form>`).exec(html);
  const fields: Record<string, string> = {};
  for (const m of (form?.[1] ?? '').matchAll(/<input type="hidden" name="([^"]*)" value="([^"]*)">/g)) fields[unescapeHtml(m[1] ?? '')] = unescapeHtml(m[2] ?? '');
  return fields;
}
