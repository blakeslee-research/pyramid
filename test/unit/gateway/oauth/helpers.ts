// Test helpers for the S2 OAuth, vault, egress and sign-in tests (W2). Wave-2 fakes (test/fakes/fake-linked.ts, the
// end-to-end provider servers) should reuse these shapes:
//   - ScriptedProviders: a fake of Microsoft's and Google's token, revoke and identity endpoints and of the two mail APIs,
//     plugged in as egress `impl.fetch`, so the REAL linkedFetch (host pin, method-and-path table, abilities, credential
//     attachment) runs on every request. Answers are scripted per provider: the scope string, rotation, refusals, the
//     id_token claims (fakeJwt: unsigned, as the code exchange delivers it), the /me and profile answers, PKCE checking
//     against the challenge of the start redirect, and API routes per method;
//   - stateNamespace: a DO namespace over a FakeState, so getState(env) (the secrets broker's secretGet) reaches it;
//   - linkedDeps: createTestDeps wired to both (LINKED_TOKEN_KEY strong, env.STATE = the namespace);
//   - seedAppSecret / seedLink: a sealed client secret under its ref, and a link3 row;
//   - seedSettings: a stored settings document with apps and accounts (through settingsApply, as the panel does).
// No real provider, account, token or address: every value is a fixture.
import type { Env } from '../../../../src/core/env';
import { b64urlEncode } from '../../../../src/core/crypto';
import { appSecretAad, sealPanelSecret, secretRefOf } from '../../../../src/core/secrets';
import type { OAuthApp } from '../../../../src/gateway/oauth/providers';
import { linkBindingFor, sealLink } from '../../../../src/gateway/oauth/seal';
import type { PanelAccount, PanelDoc } from '../../../../src/settings/doc';
import { resetSettingsCache } from '../../../../src/settings/store';
import { FakeState } from '../../../fakes/fake-state';
import { createTestDeps, type TestDeps } from '../../../fakes/test-deps';

export const LINK_KEY = 'linked-key-7f3a9c2e5b81d4f6a0e7c3b9d2f5a8e1c4';
export const MS_CLIENT = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
export const G_CLIENT = '123456789-abcdef0123.apps.googleusercontent.com';
/** Canary client secrets: they must never appear in a log line, an error, a page or a stored row. */
export const MS_SECRET = 'ms-client-secret-canary-Zq81';
export const G_SECRET = 'g-client-secret-canary-Xw42';
export const MS_TENANT = '11111111-2222-3333-4444-555555555555';
export const MS_OID = '66666666-7777-8888-9999-000000000000';
export const MS_PERSONAL = '9188040d-6c67-4c5b-b112-36a304b66dad';
export const G_SUB = '109876543210987654321';
export const MS_ADDRESS = 'owner@work.example';
export const G_ADDRESS = 'owner@corp.example';

export const MS_APP: OAuthApp = Object.freeze({ id: 'ms', provider: 'microsoft', clientId: MS_CLIENT, authority: 'common' });
export const G_APP: OAuthApp = Object.freeze({ id: 'google', provider: 'google', clientId: G_CLIENT, authority: 'google' });

export const GRAPH = 'https://graph.microsoft.com/';
export const GSCOPE = 'https://www.googleapis.com/auth/';
export const MS_READ_SCOPES = [`${GRAPH}Mail.Read`, `${GRAPH}User.Read`, 'openid', 'profile', 'offline_access'];
export const MS_WRITE_SCOPES = [`${GRAPH}Mail.ReadWrite`, `${GRAPH}User.Read`, 'openid', 'profile', 'offline_access'];
export const MS_SEND_SCOPES = [...MS_WRITE_SCOPES, `${GRAPH}Mail.Send`];
export const G_READ_SCOPES = ['openid', `${GSCOPE}gmail.readonly`];
export const G_WRITE_SCOPES = ['openid', `${GSCOPE}gmail.modify`];

/** A DO namespace whose every stub is `state` (getState(env) → state). */
export function stateNamespace(state: FakeState): Env['STATE'] {
  return { idFromName: () => ({}), get: () => state } as unknown as Env['STATE'];
}

/** An unsigned JWT with `claims` (as a token endpoint returns it over TLS). */
export function fakeJwt(claims: Record<string, unknown>): string {
  return `${b64urlEncode('{"alg":"RS256","typ":"JWT"}')}.${b64urlEncode(JSON.stringify(claims))}.${b64urlEncode('not-a-signature')}`;
}

export function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...headers } });
}

export interface Recorded { method: string; url: URL; headers: Headers; body: string; bytes: Uint8Array }
export type Route = (r: Recorded) => Response | Promise<Response>;

export interface ProviderScript {
  refresh: string;
  /** Rotate the refresh token on every refresh (Microsoft). */
  rotate: boolean;
  /** The `scope` the code exchange reports (null: omitted). */
  codeScope: string | null;
  /** The `scope` a refresh reports (null: omitted). */
  refreshScope: string | null;
  /** Return a refresh token on the code exchange. */
  issueRefresh: boolean;
  /** The id_token claims of the code exchange (null: no id_token). */
  idClaims: Record<string, unknown> | null;
  /** The token endpoint answers this OAuth error (400) instead. */
  refuse: string | null;
  /** The code the token endpoint accepts. */
  code: string;
  /** The PKCE challenge the code was issued for (null: not checked). */
  challenge: string | null;
  refreshes: number;
  exchanges: number;
  issued: Set<string>;
  counter: number;
  revoked: string[];
}

function script(p: 'ms' | 'g'): ProviderScript {
  return p === 'ms'
    ? {
      refresh: 'ms-refresh-0001', rotate: true, codeScope: MS_SEND_SCOPES.join(' '), refreshScope: MS_SEND_SCOPES.join(' '), issueRefresh: true,
      idClaims: { aud: MS_CLIENT, tid: MS_TENANT, oid: MS_OID, preferred_username: MS_ADDRESS, iss: `https://login.microsoftonline.com/${MS_TENANT}/v2.0` },
      refuse: null, code: 'good-code-ms-0001', challenge: null, refreshes: 0, exchanges: 0, issued: new Set(), counter: 0, revoked: [],
    }
    : {
      refresh: 'g-refresh-0001', rotate: false, codeScope: G_WRITE_SCOPES.join(' '), refreshScope: G_WRITE_SCOPES.join(' '), issueRefresh: true,
      idClaims: { aud: G_CLIENT, iss: 'https://accounts.google.com', sub: G_SUB, email: G_ADDRESS },
      refuse: null, code: 'good-code-g-0001', challenge: null, refreshes: 0, exchanges: 0, issued: new Set(), counter: 0, revoked: [],
    };
}

async function s256(v: string): Promise<string> {
  return b64urlEncode(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(v))));
}

export class ScriptedProviders {
  readonly requests: Recorded[] = [];
  readonly ms: ProviderScript = script('ms');
  readonly g: ProviderScript = script('g');
  /** What Graph /me reports (id defaults to the scripted oid). */
  me: Record<string, unknown> = { id: MS_OID, mail: MS_ADDRESS, userPrincipalName: MS_ADDRESS };
  /** What the Gmail profile reports. */
  profile: Record<string, unknown> = { emailAddress: G_ADDRESS, messagesTotal: 1, threadsTotal: 1, historyId: '1' };
  /** The Microsoft authority path the token endpoint answers on. */
  msAuthority = 'common';
  readonly routes: { method: string; host: string; path: RegExp; fn: Route }[] = [];

  route(host: 'graph.microsoft.com' | 'gmail.googleapis.com', path: RegExp, fn: Route, method = 'GET'): this {
    this.routes.unshift({ method, host, path, fn });
    return this;
  }

  /** Revokes every issued access token of `p` (the next API call answers 401). */
  revokeAccess(p: 'ms' | 'g'): void {
    this[p].issued.clear();
  }

  apiRequests(host: string): Recorded[] {
    return this.requests.filter((r) => r.url.hostname === host);
  }

  tokenRequests(): Recorded[] {
    return this.requests.filter((r) => r.url.hostname === 'login.microsoftonline.com' || (r.url.hostname === 'oauth2.googleapis.com' && r.url.pathname === '/token'));
  }

  private issue(p: 'ms' | 'g'): string {
    const t = this[p];
    t.counter++;
    const token = `${p}-access-${String(t.counter).padStart(6, '0')}`;
    t.issued.add(token);
    return token;
  }

  private async token(p: 'ms' | 'g', form: URLSearchParams): Promise<Response> {
    const t = this[p];
    const [client, secret] = p === 'ms' ? [MS_CLIENT, MS_SECRET] : [G_CLIENT, G_SECRET];
    if (form.get('client_id') !== client || form.get('client_secret') !== secret) return json(401, { error: 'invalid_client' });
    if (t.refuse !== null) return json(400, { error: t.refuse, error_description: 'AADSTS70008: secret-looking upstream text' });
    const grant = form.get('grant_type');
    if (grant === 'authorization_code') {
      t.exchanges++;
      const verifier = form.get('code_verifier') ?? '';
      if (form.get('code') !== t.code || verifier.length < 43) return json(400, { error: 'invalid_grant' });
      if (t.challenge !== null && (await s256(verifier)) !== t.challenge) return json(400, { error: 'invalid_grant' });
      const body: Record<string, unknown> = { access_token: this.issue(p), expires_in: 3599, token_type: 'Bearer' };
      if (t.codeScope !== null) body.scope = t.codeScope;
      if (t.issueRefresh) body.refresh_token = t.refresh;
      if (t.idClaims !== null) body.id_token = fakeJwt(t.idClaims);
      return json(200, body);
    }
    if (grant === 'refresh_token') {
      if (form.get('refresh_token') !== t.refresh) return json(400, { error: 'invalid_grant' });
      t.refreshes++;
      const body: Record<string, unknown> = { access_token: this.issue(p), expires_in: 3599, token_type: 'Bearer' };
      if (t.refreshScope !== null) body.scope = t.refreshScope;
      if (t.rotate) {
        t.refresh = `${p}-refresh-${String(t.refreshes + 1).padStart(4, '0')}`;
        body.refresh_token = t.refresh;
      }
      return json(200, body);
    }
    return json(400, { error: 'unsupported_grant_type' });
  }

  readonly fetch: typeof fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    const method = init?.method ?? 'GET';
    const headers = new Headers(init?.headers);
    const raw = init?.body;
    const bytes = typeof raw === 'string' ? new TextEncoder().encode(raw) : raw instanceof Uint8Array ? raw : new Uint8Array(0);
    const body = new TextDecoder().decode(bytes);
    const r: Recorded = { method, url, headers, body, bytes };
    this.requests.push(r);
    if (url.hostname === 'login.microsoftonline.com' && method === 'POST' && url.pathname === `/${this.msAuthority}/oauth2/v2.0/token`) {
      return this.token('ms', new URLSearchParams(body));
    }
    if (url.hostname === 'oauth2.googleapis.com' && method === 'POST' && url.pathname === '/token') return this.token('g', new URLSearchParams(body));
    if (url.hostname === 'oauth2.googleapis.com' && method === 'POST' && url.pathname === '/revoke') {
      const token = new URLSearchParams(body).get('token') ?? '';
      this.g.revoked.push(token);
      return token === this.g.refresh ? json(200, {}) : json(400, { error: 'invalid_token' });
    }
    const p: 'ms' | 'g' | null = url.hostname === 'graph.microsoft.com' ? 'ms' : url.hostname === 'gmail.googleapis.com' ? 'g' : null;
    if (p === null) throw new Error(`scripted-providers: unexpected fetch to ${url.href}`);
    const bearer = /^Bearer (.+)$/.exec(headers.get('Authorization') ?? '')?.[1];
    if (bearer === undefined || !this[p].issued.has(bearer)) return json(401, { error: { code: 'InvalidAuthenticationToken' } });
    if (p === 'ms' && method === 'GET' && url.pathname === '/v1.0/me') return json(200, this.me);
    if (p === 'g' && method === 'GET' && url.pathname === '/gmail/v1/users/me/profile') return json(200, this.profile);
    const rt = this.routes.find((x) => x.method === method && x.host === url.hostname && x.path.test(url.pathname));
    return rt === undefined ? json(404, { error: { code: 'ErrorItemNotFound' } }) : rt.fn(r);
  };
}

export interface LinkedTestDeps extends TestDeps { providers: ScriptedProviders }

/** createTestDeps with a strong LINKED_TOKEN_KEY, env.STATE reaching the FakeState, and the scripted providers. */
export function linkedDeps(o: { env?: Partial<Env>; now?: () => number; budgetMs?: number; providers?: ScriptedProviders } = {}): LinkedTestDeps {
  const now = o.now ?? (() => Date.now());
  const state = new FakeState({ now });
  const providers = o.providers ?? new ScriptedProviders();
  const t = createTestDeps({
    env: { LINKED_TOKEN_KEY: LINK_KEY, STATE: stateNamespace(state), PUBLIC_HOSTNAME: 'bridge.test', ...o.env },
    state, fetch: providers.fetch, now, ...(o.budgetMs !== undefined ? { budgetMs: o.budgetMs } : {}),
  });
  return { ...t, providers };
}

/** Stores `secret` sealed as the client secret of `app` (what the panel's apply does). */
export async function seedAppSecret(env: Env, state: FakeState, app: OAuthApp, secret: string = app.provider === 'microsoft' ? MS_SECRET : G_SECRET): Promise<string> {
  const name = await secretRefOf(app);
  await state.secretPut(name, await sealPanelSecret(env, secret, appSecretAad(app)));
  return name;
}

/** A link3 row for `account` signed in with `app`. */
export async function seedLink(env: Env, state: FakeState, account: string, app: OAuthApp,
  o: { pin?: string; refreshToken?: string; scopes?: string[]; address?: string } = {}): Promise<void> {
  const pin = o.pin ?? (app.provider === 'microsoft' ? `ms:${MS_TENANT}:${MS_OID}` : `g:${G_SUB}`);
  const refreshToken = o.refreshToken ?? (app.provider === 'microsoft' ? 'ms-refresh-0001' : 'g-refresh-0001');
  const sealed = await sealLink(env, await linkBindingFor(account, app), { pin, refreshToken });
  const scopes = o.scopes ?? (app.provider === 'microsoft' ? MS_SEND_SCOPES : G_WRITE_SCOPES);
  await state.linkPut(account, app.provider, o.address ?? (app.provider === 'microsoft' ? MS_ADDRESS : G_ADDRESS), sealed, scopes);
}

/** A panel account with everything on (the panel's default) and `over` applied. */
export function panelAccount(id: string, app: string, over: Partial<PanelAccount> = {}): PanelAccount {
  return { id, label: id, app, enabled: true, ops: { read: true, write: true, send: true }, readOnly: false, draftOnly: false, ...over };
}

/** Stores a settings document with `apps` and `accounts` (rev 1), as the panel's apply would. */
export async function seedSettings(state: FakeState, apps: readonly OAuthApp[], accounts: readonly PanelAccount[]): Promise<void> {
  const items: Record<string, unknown> = {};
  for (const a of apps) {
    items[a.id] = { provider: a.provider, label: a.id, clientId: a.clientId, authority: a.authority, secretRef: await secretRefOf(a) };
  }
  const doc: PanelDoc = {
    v: 1,
    sections: {
      apps: { minReader: 1, items: items as NonNullable<PanelDoc['sections']['apps']>['items'] },
      accounts: { minReader: 1, items: [...accounts] },
    },
  };
  const head = await state.settingsGet(-1);
  await state.settingsApply(head.rev, JSON.stringify(doc), 'seed', null);
  // The store caches the parsed head per isolate, keyed by revision only; a fresh FakeState is at revision 1 again, so the
  // cache would hand back the previous test's document (one Durable Object in production: never two stores).
  resetSettingsCache();
}
