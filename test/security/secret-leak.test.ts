// Secrets never appear (Run 2, S2; plan 5.4 and the security rule "no secret ever shows"). The owner signs in Google and
// Microsoft mail accounts from the panel; client secrets and refresh tokens are stored sealed. Whatever the flow, none of
// these may appear anywhere a person, a log or a client can read, nor in the settings document and its history, nor in the
// Durable Object except as a SEALED row:
//   - an app's client secret (typed on the panel),
//   - a refresh token (the stored one and every rotation), an access token (every one issued), an authorization code,
//   - a PKCE verifier (derived, never stored) and an id_token (whole, and its payload),
//   - the sealing key, and the providers' own error text.
// Each plant is searched in its raw form and in its base64 (padded and unpadded), base64url and percent-encoded forms.
//
// What is run, flow by flow, through the REAL auth front, owner router, sign-in routes, settings store, step-up, egress,
// token vault, MCP handler, tool layer, connectors and send recipes, over a FakeState Durable Object and the scripted
// providers (the kit's Graph and Gmail servers behind W2's ScriptedProviders; no real provider, account or address):
//   panel      app save (confirmed twice, passkey), account add, allowlist change (every plan page, confirm page, redirect)
//   sign-in    refusals (the provider's error word, a refused exchange, consent_required, no_refresh_token, scope_missing,
//              scope_unknown, identity_unreadable, a forged state, a replayed code), then success for both providers
//   reads      accounts_list, account_info, mail_list_folders through the tool layer; the vault's refresh and ROTATION
//              (the access token revoked, the newest refresh token sealed back), a refused refresh (relink required)
//   sends      a draft, a send that becomes a draft (recipient not allowed), an allowlisted send at each provider
//   errors     every write status the vault maps (and a network failure) at each provider, the provider's body, header
//              and exception text planted so that a leak of any of them shows
//   pages      every owner page, the change log and one history diff, the account editor
//   removal    the account's removal and its clean-up (a Google revoke), the panel's pages after it
// Captured: every response (status, headers, redirects, bodies), every log line and record, every tool result, every error
// thrown to a direct vault call, the egress call list, and the Durable Object's rows and call arguments.
//
// NOT covered here (and where it is): the browser itself (test/browser/owner-flows.mjs), a real provider, the sealed values'
// cryptography (test/unit/gateway/oauth/seal.test.ts, test/unit/core/secrets.test.ts).
import { beforeAll, describe, expect, it } from 'vitest';
import { GMAIL_MAIL_SEED, GRAPH_MAIL_SEED } from '../../src/categories/mail/conformance';
import { withSettings } from '../../src/core/config';
import { createRequestScope } from '../../src/core/context';
import { openRestMailVault } from '../../src/gateway/call-context';
import { forgetAccessTokens } from '../../src/gateway/oauth/access';
import { createMcpApiHandler } from '../../src/mcp/handler';
import { loadSettings, resetSettingsCache } from '../../src/settings/store';
import { FakeClock, FakeState } from '../fakes/fake-state';
import { scriptedGmailServer, scriptedGraphServer } from '../kit/fake-http';
import {
  Browser, CIMD_CLIENT_ID, actionTokenFrom, confirmChange, csrfFrom, enrollOwner, harness, login, newAuthenticator, ORIGIN, ownerHtml, planChange,
  unescapeHtml, type Harness, type PlanPage,
} from '../unit/auth/helpers';
import {
  G_ADDRESS, G_CLIENT, G_SECRET, GSCOPE, GRAPH, LINK_KEY, MS_ADDRESS, MS_CLIENT, MS_READ_SCOPES, MS_SECRET, MS_SEND_SCOPES, fakeJwt, json, ScriptedProviders,
  stateNamespace,
} from '../unit/gateway/oauth/helpers';

// ---------------------------------------------------------------------------------------------------------------------
// The plants, their encodings and the scanner

/** Text the providers' fakes put in their error answers: it must never reach a person, a log or a client (provider text is not relayed). */
const PROVIDER_TEXT = ['AADSTS70008', 'secret-looking upstream text', 'LEAKPLANT-provider-text', 'LEAKPLANT-provider-body', 'LEAKPLANT-provider-header', 'LEAKPLANT-network-text'];

interface Plant { name: string; value: string }

/** The raw value and its base64 (padded, unpadded), base64url and percent-encoded forms. */
export function forms(v: string): string[] {
  const std = btoa(v);
  const url = std.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  return [...new Set([v, std, std.replace(/=+$/, ''), url, encodeURIComponent(v)])];
}

/** Every place one of `plants` (in any of its forms) appears in `sources` ([name, text]), as `source: plant (form)` lines:
 *  one line per plant and source, naming the first of its forms (in `forms` order) found there (the unpadded base64 form is
 *  a substring of the padded one, so a padded occurrence would otherwise be reported twice). */
export function leaksIn(plants: readonly Plant[], sources: readonly (readonly [string, string])[]): string[] {
  const out: string[] = [];
  for (const [source, text] of sources) {
    for (const p of plants) {
      const f = forms(p.value).find((x) => text.includes(x));
      if (f !== undefined) out.push(`${source}: ${p.name} appears${f === p.value ? '' : ` as ${f}`}`);
    }
  }
  return out;
}

const pad = (n: number, w: number): string => String(n).padStart(w, '0');

// ---------------------------------------------------------------------------------------------------------------------
// The world

interface World {
  h: Harness;
  b: Browser;
  auth: ReturnType<typeof newAuthenticator>;
  state: FakeState;
  providers: ScriptedProviders;
  /** The mode of the scripted write routes: 'ok', an HTTP status, or 'throw' (a network failure). */
  mode: { graph: 'ok' | number | 'throw'; gmail: 'ok' | number | 'throw' };
  /** The MCP tool results and the errors thrown to direct vault calls, as text. */
  tools: string[];
  errors: string[];
  /** Every id_token string the scripts issued (they change when a flow edits the claims). */
  idTokens: Set<string>;
  msApp: string;
  gApp: string;
  msAccount: string;
  gAccount: string;
}

let w!: World;
let rpcId = 0;
let draftN = 0;

const GRAPH_HOST = 'graph.microsoft.com';
const GMAIL_HOST = 'gmail.googleapis.com';
const MODERN = '2026-07-28';

function recordIdTokens(): void {
  for (const c of [w.providers.ms.idClaims, w.providers.g.idClaims]) if (c !== null) w.idTokens.add(fakeJwt(c));
}

/** The plants as they stand NOW (tokens issued and rotated so far, every code, every verifier the exchanges received). */
function plants(): Plant[] {
  const p: Plant[] = [
    { name: 'Microsoft app client secret', value: MS_SECRET }, { name: 'Google app client secret', value: G_SECRET },
    { name: 'the sealing key', value: LINK_KEY },
    { name: 'Microsoft authorization code', value: w.providers.ms.code }, { name: 'Google authorization code', value: w.providers.g.code },
    { name: 'Google refresh token', value: 'g-refresh-0001' }, { name: 'Google refresh token (current)', value: w.providers.g.refresh },
    { name: 'Microsoft refresh token (current)', value: w.providers.ms.refresh },
  ];
  for (let i = 1; i <= w.providers.ms.refreshes + 1; i++) p.push({ name: `Microsoft refresh token ${i}`, value: `ms-refresh-${pad(i, 4)}` });
  for (let i = 1; i <= w.providers.ms.counter; i++) p.push({ name: `Microsoft access token ${i}`, value: `ms-access-${pad(i, 6)}` });
  for (let i = 1; i <= w.providers.g.counter; i++) p.push({ name: `Google access token ${i}`, value: `g-access-${pad(i, 6)}` });
  for (const t of w.idTokens) {
    p.push({ name: 'an id_token', value: t });
    const payload = t.split('.')[1];
    if (payload !== undefined) p.push({ name: 'an id_token payload', value: payload });
  }
  const seen = new Set<string>();
  for (const r of w.providers.tokenRequests()) {
    const v = new URLSearchParams(r.body).get('code_verifier');
    if (v !== null && !seen.has(v)) { seen.add(v); p.push({ name: 'a PKCE verifier', value: v }); }
  }
  for (const t of PROVIDER_TEXT) p.push({ name: `provider text "${t}"`, value: t });
  return p;
}

/** The Durable Object's rows and every call's arguments, as one text (the fake's own tables; sealed values are in it too). */
function rowsOf(state: FakeState): string {
  const entries = <T>(m: ReadonlyMap<string, T>): [string, T][] => [...m.entries()];
  return JSON.stringify({
    revs: state.settingsRevs, secrets: entries(state.sealedSecrets), links: entries(state.links), cache: entries(state.cache), idem: entries(state.idem),
    quotas: entries(state.quotas), circuits: entries(state.circuits), claims: entries(state.claims), audit: state.audit, calls: state.calls,
  });
}

/**
 * The one place an authorization code may appear (plan 3.4, src/auth/link-account.ts): the callback's Finish form hands
 * the code back, in its hidden `code` field, to the very browser the provider redirected with that code in its URL (the
 * session cookie is SameSite=Strict, so the exchange happens on the same-origin POST /owner/link/finish). Exactly that
 * field holding exactly a code the scripts issued is cut out of the responses before the scan, and counted; a code
 * anywhere else (another field, a header, a refusal page, a log) is still a leak.
 */
let finishFieldsCut = 0;
function responsesText(): string {
  let text = w.h.seen.join('\n');
  finishFieldsCut = 0;
  for (const code of [w.providers.ms.code, w.providers.g.code]) {
    const field = `<input type="hidden" name="code" value="${code}">`;
    finishFieldsCut += text.split(field).length - 1;
    text = text.split(field).join('<input type="hidden" name="code" value="(the code, handed back)">');
  }
  return text;
}

function sourcesOf(): (readonly [string, string])[] {
  return [
    ['responses (status, headers, redirects, bodies)', responsesText()], ['log lines', w.h.logs.join('\n')], ['log records', JSON.stringify(w.h.records())],
    ['tool results', w.tools.join('\n')], ['errors thrown to the vault caller', w.errors.join('\n')], ['egress calls', JSON.stringify(w.h.egressCalls)],
    ['Durable Object rows and call arguments', rowsOf(w.state)],
  ];
}

/** Fails, naming every leak, when any plant appears in anything captured so far (cumulative: the first failing flow is the one that leaked). */
function expectClean(flow: string): void {
  recordIdTokens();
  expect(leaksIn(plants(), sourcesOf()), `${flow}: a secret appeared`).toEqual([]);
}

async function callTool(name: string, args: Record<string, unknown> = {}): Promise<string> {
  const request = new Request(`${ORIGIN}/mcp`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', 'MCP-Protocol-Version': MODERN, 'Mcp-Method': 'tools/call', 'Mcp-Name': name,
    },
    body: JSON.stringify({
      jsonrpc: '2.0', id: ++rpcId, method: 'tools/call',
      params: {
        name, arguments: args,
        _meta: { 'io.modelcontextprotocol/protocolVersion': MODERN, 'io.modelcontextprotocol/clientCapabilities': {}, 'io.modelcontextprotocol/clientInfo': { name: 'leak-test', version: '1' } },
      },
    }),
  });
  const ctx = {
    props: { v: 1, grantedAt: 1 },
    auth: { token: 'tok-leak', audience: `${ORIGIN}/mcp`, expiresAt: Math.floor(Date.now() / 1000) + 900, scope: ['mcp'], userId: 'owner', clientId: CIMD_CLIENT_ID },
  };
  const handler = createMcpApiHandler(w.h.deps, createRequestScope(request));
  const res = await handler.fetch(request as Parameters<typeof handler.fetch>[0], w.h.env, ctx as never);
  const text = await res.text();
  w.tools.push(`${res.status} ${JSON.stringify([...res.headers])}\n${text}`);
  return text;
}

/** The vault of `account` for one read call, opened over the request's settings overlay (the way the mail entry does). */
async function directRead(account: string, path: string): Promise<void> {
  resetSettingsCache();
  const snap = await loadSettings(w.h.deps, 'leak-direct');
  const deps = { ...w.h.deps, cfg: withSettings(w.h.deps.cfg, snap) };
  try {
    const vault = await openRestMailVault(deps, w.h.sctx, 'mail_list_folders', account);
    await vault.get(path);
  } catch (e) {
    w.errors.push(describeError(e));
  }
}

function describeError(e: unknown): string {
  const o = e as { code?: unknown; message?: unknown; detail?: unknown; cause?: unknown };
  return JSON.stringify({ code: o.code, message: o.message, detail: o.detail, string: String(e), cause: o.cause === undefined ? undefined : String(o.cause) });
}

// ----- panel helpers -----

async function applyEdit(page: string, fields: Record<string, string>, secret?: string): Promise<{ plan: PlanPage; res: Response }> {
  const plan = await planChange(w.b, page, fields);
  expect(plan.res.status, plan.html.slice(0, 300)).toBe(200);
  const res = await confirmChange(w.b, plan, { ...(plan.direction === 'widen' ? { auth: w.auth } : {}), ...(secret !== undefined ? { secret } : {}) });
  expect(res.status, (await res.clone().text()).slice(0, 300)).toBe(303);
  return { plan, res };
}

// ----- sign-in helpers (the sign-in routes of src/auth/link-account.ts) -----

interface Started { location: URL; state: string; challenge: string }

async function start(account: string, mode = 'full'): Promise<Started> {
  const res = await w.b.get(`/owner/link/start?account=${account}&mode=${mode}`);
  expect(res.status).toBe(303);
  const location = new URL(res.headers.get('Location')!);
  const challenge = location.searchParams.get('code_challenge')!;
  (location.hostname === 'login.microsoftonline.com' ? w.providers.ms : w.providers.g).challenge = challenge;
  return { location, state: location.searchParams.get('state')!, challenge };
}

const codeOf = (s: Started): string => (s.location.hostname === 'login.microsoftonline.com' ? w.providers.ms.code : w.providers.g.code);

/** start → callback (no session) → finish; returns the finish response. */
async function signIn(account: string, mode = 'full'): Promise<Response> {
  const s = await start(account, mode);
  const cb = await new Browser(w.h).get(`/owner/link/callback?code=${encodeURIComponent(codeOf(s))}&state=${encodeURIComponent(s.state)}`);
  expect(cb.status).toBe(200);
  return w.b.postForm('/owner/link/finish', { code: codeOf(s), state: s.state });
}

/** Runs `f` and then restores both scripts (a refusal flow edits them). */
async function withScript(f: () => Promise<void>): Promise<void> {
  const ms = { ...w.providers.ms };
  const g = { ...w.providers.g };
  const me = w.providers.me;
  try {
    await f();
  } finally {
    recordIdTokens();
    w.providers.me = me;
    Object.assign(w.providers.ms, ms, { exchanges: w.providers.ms.exchanges, counter: w.providers.ms.counter, refreshes: w.providers.ms.refreshes, issued: w.providers.ms.issued });
    Object.assign(w.providers.g, g, { exchanges: w.providers.g.exchanges, counter: w.providers.g.counter, refreshes: w.providers.g.refreshes, issued: w.providers.g.issued });
    w.providers.ms.refuse = null;
    w.providers.g.refuse = null;
  }
}

// ---------------------------------------------------------------------------------------------------------------------

beforeAll(async () => {
  const clock = new FakeClock(Date.now());
  const state = new FakeState({ now: clock.now });
  const providers = new ScriptedProviders();
  const mode: World['mode'] = { graph: 'ok', gmail: 'ok' };
  const graphServer = scriptedGraphServer(GRAPH_MAIL_SEED);
  const gmailServer = scriptedGmailServer(GMAIL_MAIL_SEED);
  // Reads: the kit's scripted servers (the mail seeds).
  for (const [host, server] of [[GRAPH_HOST, graphServer], [GMAIL_HOST, gmailServer]] as const) {
    providers.route(host, /^\//, async (r) => {
      const res = await server.request(r.url.pathname + r.url.search, { maxBytes: 64 * 1024 * 1024, timeoutMs: 20_000 });
      return new Response(res.bytes, { status: res.status, headers: res.headers });
    });
  }
  // Writes: scripted per provider; an error answer carries planted body and header text, a 'throw' a planted exception text.
  const failing = (status: number): Response => json(status, { error: { code: 'ErrorLeak', message: `LEAKPLANT-provider-body ${status}` } }, {
    'x-leak': 'LEAKPLANT-provider-header', ...(status === 429 ? { 'Retry-After': '120' } : {}),
  });
  const write = (m: 'graph' | 'gmail', ok: () => Response) => (): Response => {
    const v = mode[m];
    if (v === 'throw') throw new Error('LEAKPLANT-network-text');
    return v === 'ok' ? ok() : failing(v);
  };
  providers.route(GRAPH_HOST, /^\/v1\.0\/me\/messages$/, write('graph', () => json(201, { id: 'AAMkLeakDraft0001', isDraft: true })), 'POST');
  providers.route(GRAPH_HOST, /^\/v1\.0\/me\/messages\/[^/]+\/send$/, write('graph', () => new Response(null, { status: 202 })), 'POST');
  providers.route(GRAPH_HOST, /^\/v1\.0\/me\/messages\/[^/]+\/move$/, write('graph', () => json(201, { id: 'AAMkLeakMoved0001' })), 'POST');
  providers.route(GRAPH_HOST, /^\/v1\.0\/me\/messages\/[^/]+$/, write('graph', () => json(200, { id: 'AAMkLeakFlag0001' })), 'PATCH');
  providers.route(GMAIL_HOST, /^\/gmail\/v1\/users\/me\/messages\/send$/, write('gmail', () => json(200, { id: '18c2f0a1b2c3d4aa', threadId: '18c2f0a1b2c3d4aa', labelIds: ['SENT'] })), 'POST');
  providers.route(GMAIL_HOST, /^\/gmail\/v1\/users\/me\/drafts$/, write('gmail', () => json(200, { id: 'r1000', message: { id: '18c2f0a1b2c3d4ab', threadId: '18c2f0a1b2c3d4ab' } })), 'POST');
  providers.route(GMAIL_HOST, /^\/gmail\/v1\/users\/me\/messages\/[0-9a-f]+\/modify$/, write('gmail', () => json(200, { id: '18c2f0a1b2c3d4ac', labelIds: ['INBOX'] })), 'POST');

  const h = harness({ env: { LINKED_TOKEN_KEY: LINK_KEY, STATE: stateNamespace(state), OAUTH_CLIENT_MODE: 'cimd' }, state, clock, fetch: providers.fetch });
  const auth = newAuthenticator();
  expect((await enrollOwner(new Browser(h), auth)).status).toBe(200);
  const b = new Browser(h);
  expect((await login(b, auth)).status).toBe(200);
  w = { h, b, auth, state, providers, mode, tools: [], errors: [], idTokens: new Set(), msApp: '', gApp: '', msAccount: '', gAccount: '' };
  recordIdTokens();
});

describe('no secret appears in any flow', () => {
  it('panel: saving the two provider apps (the secret typed, confirmed again, sealed) and adding the accounts', async () => {
    const ms = await applyEdit('/owner/apps', { edit: 'app-put', app: '', provider: 'microsoft', label: 'Microsoft', clientId: MS_CLIENT, authority: 'common', tenant: '', secret: MS_SECRET }, MS_SECRET);
    w.msApp = ms.plan.fields.app!;
    const g = await applyEdit('/owner/apps', { edit: 'app-put', app: '', provider: 'google', label: 'Google', clientId: G_CLIENT, authority: 'google', tenant: '', secret: G_SECRET }, G_SECRET);
    w.gApp = g.plan.fields.app!;
    expect(w.msApp).not.toBe('');
    expect(w.gApp).not.toBe('');
    // The plan pages never carry the secret back (only secretSet), the stored secrets are sealed rows.
    expect(ms.plan.fields.secretSet).toBe('1');
    expect('secret' in ms.plan.fields).toBe(false);
    expect(w.state.sealedSecrets.size).toBe(2);
    for (const row of w.state.sealedSecrets.values()) expect(row.sealed).toMatch(/^s1\./);
    const a1 = await applyEdit('/owner/account?new=1', { edit: 'account-add', label: 'Work ms', app: w.msApp, loginHint: MS_ADDRESS, enabled: '1', read: '1', write: '1', send: '1' });
    w.msAccount = a1.plan.fields.account!;
    const a2 = await applyEdit('/owner/account?new=1', { edit: 'account-add', label: 'Work g', app: w.gApp, loginHint: G_ADDRESS, enabled: '1', read: '1', write: '1', send: '1' });
    w.gAccount = a2.plan.fields.account!;
    expect([w.msAccount, w.gAccount]).toEqual(['work-ms', 'work-g']);
    // The allowlist (a widening change, the passkey): the recipient the allowlisted sends below go to.
    await applyEdit('/owner/policy', { edit: 'allow-add', scope: 'global', addresses: 'friend@example.org' });
    expect(w.state.callCount('secretPut')).toBe(2);
    expect(w.h.logs.some((l) => l.includes('owner_settings'))).toBe(true);
    expectClean('panel: apps, accounts, allowlist');
  });

  it('sign-in refusals: the provider\'s error word and text, a refused exchange, consent, no refresh token, scopes, identity, a forged state, a replayed code', async () => {
    const linkPuts = (): number => w.state.callCount('linkPut');
    const refused = async (account: string, edit: () => void, mode = 'full'): Promise<void> => withScript(async () => {
      edit();
      const res = await signIn(account, mode);
      expect(res.status, `${account}: ${edit.toString().slice(0, 60)}`).toBeGreaterThanOrEqual(400);
    });
    // The provider's own error word and description on the callback (no session), and the finish with it.
    const s0 = await start(w.msAccount);
    const cb = await new Browser(w.h).get(`/owner/link/callback?error=access_denied&error_description=LEAKPLANT-provider-text&state=${encodeURIComponent(s0.state)}`);
    expect(cb.status).toBeLessThan(500);
    expect((await w.b.postForm('/owner/link/finish', { error: 'access_denied', state: s0.state })).status).toBeGreaterThanOrEqual(400);
    const s1 = await new Browser(w.h).get(`/owner/link/callback?error=admin_policy_enforced&error_description=LEAKPLANT-provider-text&state=${encodeURIComponent(s0.state)}`);
    expect(s1.status).toBeLessThan(500);
    await refused(w.msAccount, () => { w.providers.ms.refuse = 'invalid_grant'; });
    await refused(w.msAccount, () => { w.providers.ms.refuse = 'consent_required'; });
    await refused(w.gAccount, () => { w.providers.g.issueRefresh = false; });
    await refused(w.gAccount, () => { w.providers.g.codeScope = `openid ${GSCOPE}gmail.readonly`; });
    await refused(w.msAccount, () => { w.providers.ms.codeScope = MS_READ_SCOPES.join(' '); });
    await refused(w.gAccount, () => { w.providers.g.codeScope = `openid ${GSCOPE}gmail.modify https://mail.google.com/`; });
    await refused(w.msAccount, () => { w.providers.ms.codeScope = `${MS_SEND_SCOPES.join(' ')} ${GRAPH}Files.ReadWrite.All`; });
    await refused(w.gAccount, () => { w.providers.g.idClaims = null; });
    await refused(w.msAccount, () => { w.providers.me = { id: '99999999-7777-8888-9999-000000000000', mail: MS_ADDRESS }; });
    // A forged state (a flipped MAC character) and a state replayed after a success are refused without the provider being asked.
    const s2 = await start(w.gAccount);
    const parts = s2.state.split('.');
    const forged = `${parts[0]}.${parts[1]}.${parts[2]!.slice(0, -1)}${parts[2]!.endsWith('A') ? 'B' : 'A'}`;
    expect((await w.b.postForm('/owner/link/finish', { code: codeOf(s2), state: forged })).status).toBeGreaterThanOrEqual(400);
    expect(linkPuts()).toBe(0);
    expectClean('sign-in refusals');
  });

  it('sign-in success for Microsoft and Google (the code, the verifier and the id_token exchanged; the refresh token sealed)', async () => {
    for (const account of [w.msAccount, w.gAccount]) {
      const res = await signIn(account);
      expect(res.status, account).toBe(303);
      const page = await w.b.get(res.headers.get('Location')!);
      expect(page.status).toBe(200);
    }
    expect(w.state.callCount('linkPut')).toBe(2);
    for (const l of w.state.links.values()) expect(l.sealed).toMatch(/^s1\./);
    // The verifiers and codes really went to the token endpoints (the plants exist), and nowhere else.
    expect(w.providers.tokenRequests().length).toBeGreaterThanOrEqual(2);
    expect(plants().some((p) => p.name === 'a PKCE verifier')).toBe(true);
    expectClean('sign-in success');
    // Not vacuous: the Finish forms of the callbacks were seen and cut (at least the two successful sign-ins').
    expect(finishFieldsCut).toBeGreaterThanOrEqual(2);
    // A state that was already used is refused when finished again (single use), whatever code comes with it.
    const used = await start(w.gAccount);
    const code = codeOf(used);
    expect((await w.b.postForm('/owner/link/finish', { code, state: used.state })).status).toBe(303);
    const replay = await w.b.postForm('/owner/link/finish', { code, state: used.state });
    expect(replay.status).toBeGreaterThanOrEqual(400);
    expectClean('sign-in: replayed state');
    // Re-sign-in as another identity than the stored pin is refused and changes nothing.
    await withScript(async () => {
      w.providers.g.idClaims = { ...w.providers.g.idClaims!, sub: '999999999999999999999' };
      const res = await signIn(w.gAccount);
      expect(res.status).toBeGreaterThanOrEqual(400);
    });
    expectClean('sign-in: identity mismatch');
  });

  it('reads through the tool layer: accounts_list, account_info, mail_list_folders at both providers', async () => {
    const accounts = await callTool('accounts_list');
    expect(accounts).toContain(w.msAccount);
    await callTool('account_info');
    const before = w.providers.apiRequests(GRAPH_HOST).length + w.providers.apiRequests(GMAIL_HOST).length;
    await callTool('mail_list_folders', { accounts: [w.msAccount] });
    await callTool('mail_list_folders', { accounts: [w.gAccount] });
    expect(w.providers.apiRequests(GRAPH_HOST).length + w.providers.apiRequests(GMAIL_HOST).length, 'the tool calls reached the providers').toBeGreaterThan(before);
    expectClean('reads');
  });

  it('refresh and rotation: the access token revoked, the refresh token rotated and sealed back; then a refused refresh (relink required)', async () => {
    const rotated = w.state.callCount('linkRotate');
    w.providers.revokeAccess('ms');
    w.providers.revokeAccess('g');
    forgetAccessTokens();
    await callTool('mail_list_folders', { accounts: [w.msAccount] });
    await directRead(w.gAccount, '/gmail/v1/users/me/labels');
    expect(w.state.callCount('linkRotate'), 'Microsoft rotated its refresh token and the new one was stored').toBeGreaterThan(rotated);
    expect(w.providers.ms.refreshes).toBeGreaterThanOrEqual(1);
    expectClean('refresh and rotation');
    // A refused refresh: the provider's text is never relayed, the account needs signing in again.
    w.providers.ms.refuse = 'invalid_grant';
    w.providers.g.refuse = 'invalid_grant';
    w.providers.revokeAccess('ms');
    w.providers.revokeAccess('g');
    forgetAccessTokens();
    await callTool('mail_list_folders', { accounts: [w.msAccount] });
    await directRead(w.gAccount, '/gmail/v1/users/me/labels');
    await callTool('accounts_list');
    await callTool('account_info');
    expect(w.errors.length).toBeGreaterThan(0);
    w.providers.ms.refuse = null;
    w.providers.g.refuse = null;
    forgetAccessTokens();
    expectClean('refused refresh');
  });

  it('sends: a draft, a send that becomes a draft, an allowlisted send at each provider', async () => {
    const key = (): string => `leak-send-${pad(++draftN, 4)}`;
    const posts = (host: string): number => w.providers.apiRequests(host).filter((r) => r.method === 'POST').length;
    const gBefore = posts(GRAPH_HOST);
    const mBefore = posts(GMAIL_HOST);
    for (const account of [w.msAccount, w.gAccount]) {
      await callTool('mail_draft', { account, to: ['friend@example.org'], subject: 'Leak test draft', body: 'A draft body.', idempotencyKey: key() });
      await callTool('mail_send', { account, to: ['stranger@example.net'], subject: 'Leak test (becomes a draft)', body: 'Not allowlisted.', idempotencyKey: key() });
      await callTool('mail_send', { account, to: ['friend@example.org'], subject: 'Leak test send', body: 'Allowlisted.', idempotencyKey: key() });
    }
    expect(posts(GRAPH_HOST), 'Graph write requests were made').toBeGreaterThan(gBefore);
    expect(posts(GMAIL_HOST), 'Gmail write requests were made').toBeGreaterThan(mBefore);
    expectClean('sends');
  });

  it('every write status the vault maps, and a network failure, at each provider (the provider\'s body, header and exception text are planted)', async () => {
    const statuses: (number | 'throw')[] = [400, 403, 404, 409, 412, 413, 429, 500, 502, 503, 504, 'throw', 401];   // 401 last: it makes the vault refresh and resend, then fail the call
    const posts = (host: string): number => w.providers.apiRequests(host).filter((r) => r.method === 'POST').length;
    for (const [account, provider, host] of [[w.msAccount, 'graph', GRAPH_HOST], [w.gAccount, 'gmail', GMAIL_HOST]] as const) {
      for (const status of statuses) {
        w.mode[provider] = status;
        const before = posts(host);
        await callTool('mail_draft', { account, to: ['friend@example.org'], subject: `Leak ${String(status)}`, body: 'Body.', idempotencyKey: `leak-err-${pad(++draftN, 4)}` });
        expect(posts(host), `${provider} ${String(status)}: the write reached the provider`).toBeGreaterThan(before);
        expectClean(`write error ${provider} ${String(status)}`);
      }
      w.mode[provider] = 'ok';
    }
    forgetAccessTokens();
  });

  it('every owner page, the change log and a history diff, the account editor', async () => {
    for (const path of ['/owner', '/owner/accounts', '/owner/apps', '/owner/policy', '/owner/changes', '/owner/activity', '/owner/security',
      `/owner/account?id=${w.msAccount}`, `/owner/account?id=${w.gAccount}`, '/owner/account?new=1',
      // S3: the Tools page and the two editors
      '/owner/tools', '/owner/tool?base=mail_send', '/owner/preset?new=1&base=mail_send']) {
      const res = await w.b.get(path);
      expect(res.status, path).toBe(200);
    }
    const head = (await w.state.settingsGet(-1)).rev;
    expect(head).toBeGreaterThanOrEqual(5);
    for (const rev of [1, 2, head]) expect((await w.b.get(`/owner/changes?rev=${rev}`)).status, `change ${rev}`).toBe(200);
    // The settings document and its history never contain a secret.
    const forbiddenKeys = new Set(['secret', 'clientSecret', 'client_secret', 'refreshToken', 'refresh_token', 'accessToken', 'access_token', 'token', 'password', 'code', 'verifier', 'idToken', 'id_token']);
    const keysOf = (v: unknown, out: string[] = []): string[] => {
      if (Array.isArray(v)) v.forEach((x) => keysOf(x, out));
      else if (v !== null && typeof v === 'object') for (const [k, x] of Object.entries(v)) { out.push(k); keysOf(x, out); }
      return out;
    };
    expect(w.state.settingsRevs.length).toBe(head);
    for (const r of w.state.settingsRevs) {
      expect(keysOf(JSON.parse(r.doc)).filter((k) => forbiddenKeys.has(k)), `revision ${r.rev}`).toEqual([]);
      expect(leaksIn(plants(), [[`settings revision ${r.rev}`, `${r.doc}\n${r.summary}`]]), `revision ${r.rev}`).toEqual([]);
    }
    const history = await w.state.settingsHistory(200, null);
    expect(leaksIn(plants(), [['settings history', JSON.stringify(history)]])).toEqual([]);
    // Only sealed rows hold secrets, and only sealed.
    for (const [name, row] of w.state.sealedSecrets) expect(row.sealed, name).toMatch(/^s1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
    for (const [name, row] of w.state.links) expect(row.sealed, name).toMatch(/^s1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
    // The settings log line: paths only, never a value.
    const lines = w.h.logs.filter((l) => l.includes('owner_settings'));
    expect(lines.length).toBeGreaterThanOrEqual(head);
    expect(lines.filter((l) => l.includes(MS_CLIENT) || l.includes(G_CLIENT) || l.includes('friend@example.org') || l.includes(MS_ADDRESS))).toEqual([]);
    expectClean('pages, change log, history');
  });

  it('removing an account and its clean-up (a Google revoke), then the pages again', async () => {
    // Removing is a restricting change (no passkey); its answer is the clean-up page, not a redirect.
    const plan = await planChange(w.b, `/owner/account?id=${w.gAccount}`, { edit: 'account-remove', account: w.gAccount });
    expect(plan.res.status, plan.html.slice(0, 300)).toBe(200);
    expect(plan.direction).toBe('narrow');
    const removed = await confirmChange(w.b, plan);
    expect(removed.status, (await removed.clone().text()).slice(0, 300)).toBe(200);
    expect(await removed.text()).toContain(w.gAccount);
    const accounts = await ownerHtml(w.b, '/owner/accounts');
    const res = await w.b.postForm('/owner/account/remove-cleanup', { csrf: csrfFrom(accounts), at: actionTokenFrom(accounts), account: w.gAccount, app: w.gApp });
    expect(res.status).toBe(200);
    expect(unescapeHtml(await res.text())).not.toBe('');
    expect(w.state.callCount('accountPurge')).toBe(1);
    expect(w.providers.g.revoked.length, 'the Google sign-in was revoked at the provider').toBeGreaterThanOrEqual(1);
    for (const path of ['/owner', '/owner/accounts', '/owner/apps', '/owner/changes']) expect((await w.b.get(path)).status, path).toBe(200);
    expectClean('removal and clean-up');
  });

  it('everything captured over all flows is clean, and the evidence exists (the flows really ran)', () => {
    expectClean('all flows');
    expect(w.h.seen.length).toBeGreaterThan(50);
    expect(w.h.logs.length).toBeGreaterThan(20);
    expect(w.tools.length).toBeGreaterThan(25);
    expect(w.errors.length).toBeGreaterThan(0);
    expect(w.state.callCount('settingsApply')).toBeGreaterThanOrEqual(6);
    expect(w.state.callCount('secretPut')).toBe(2);
    expect(w.state.callCount('linkRotate')).toBeGreaterThan(0);
    expect(w.providers.tokenRequests().length).toBeGreaterThan(5);
    expect(w.providers.requests.length).toBeGreaterThan(30);
  });
});

describe('the scanner itself has teeth', () => {
  const P: Plant[] = [{ name: 'a secret', value: 'LEAKPLANT-secret-xyz' }];
  it('finds a plant raw, in base64 (padded and not), base64url and percent-encoded forms, in any source, and nothing in clean text', () => {
    for (const f of forms('LEAKPLANT-secret-xyz')) expect(leaksIn(P, [['page', `<p>${f}</p>`]]), f).toHaveLength(1);
    expect(forms('LEAKPLANT-secret-xyz').length).toBeGreaterThanOrEqual(3);
    expect(leaksIn(P, [['a', 'nothing here'], ['b', '{"secretRef":"app:ms:0123456789ab"}']])).toEqual([]);
    expect(leaksIn(P, [['a', 'x'], ['b', 'LEAKPLANT-secret-xyz'], ['c', btoa('LEAKPLANT-secret-xyz')]])).toEqual([
      'b: a secret appears', `c: a secret appears as ${btoa('LEAKPLANT-secret-xyz')}`,
    ]);
    // base64url differs from base64 when the bytes need + or /.
    const odd = 'ÿþ??>>';
    expect(forms(odd).some((f) => /[-_]/.test(f) && !/[+/]/.test(f))).toBe(true);
  });
});
