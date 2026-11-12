// FakeLinked: a fake of the two work-mail providers' HTTP endpoints (DESIGN §14), plugged in as egress `impl.fetch` so
// the REAL linkedFetch (host pin, method rules, path rules, credential attachment) runs on every request.
//   - token endpoints: login.microsoftonline.com/<tenant>/oauth2/v2.0/token and oauth2.googleapis.com/token
//     (authorization_code with code 'good-code', refresh_token with the current refresh token; Microsoft rotates);
//   - APIs: graph.microsoft.com and gmail.googleapis.com answer only a currently issued access token (else 401) and
//     then whatever route a test registered (else 404).
import type { LinkedProvider } from '../../src/core/config';
import type { Env } from '../../src/core/env';
import type { BridgeStateApi } from '../../src/core/state';
import { LINK_PROVIDER_OF } from '../../src/gateway/oauth/providers';
import { sealToken } from '../../src/gateway/oauth/seal';

export const M365_ADDRESS = 'owner@work.example';
export const GMAIL_ADDRESS = 'owner@corp.example';
export const M365_TENANT = '11111111-2222-3333-4444-555555555555';
export const M365_CLIENT = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
export const GMAIL_CLIENT = '123456789-abcdef0123.apps.googleusercontent.com';
/** Canary secrets: they must never appear in any log line, tool result or page. */
export const M365_SECRET = 'm365-client-secret-canary-Zq81';
export const GMAIL_SECRET = 'gmail-client-secret-canary-Xw42';
export const LINK_KEY = 'linked-key-7f3a9c2e5b81d4f6a0e7c3b9d2f5a8e1c4';

/** Both work accounts configured and switched on. */
export const LINKED_ENV: Readonly<Partial<Env>> = Object.freeze({
  CAP_M365_MAIL_READ: 'true', M365_MAIL_ADDRESS: M365_ADDRESS, M365_TENANT_ID: M365_TENANT, M365_CLIENT_ID: M365_CLIENT,
  M365_CLIENT_SECRET: M365_SECRET,
  CAP_GMAIL_MAIL_READ: 'true', GMAIL_ADDRESS: GMAIL_ADDRESS, GMAIL_CLIENT_ID: GMAIL_CLIENT, GMAIL_CLIENT_SECRET: GMAIL_SECRET,
  LINKED_TOKEN_KEY: LINK_KEY,
});

export interface Recorded { method: string; url: URL; headers: Headers; body: string }
export type Route = (r: Recorded) => Response | Promise<Response>;

export function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...headers } });
}

interface TokenState { refresh: string; issued: Set<string>; counter: number; rotate: boolean; scope: string; refreshes: number; refuse: boolean }

export class FakeLinked {
  readonly requests: Recorded[] = [];
  readonly routes: { method: string; host: string; path: RegExp; fn: Route }[] = [];
  readonly tokens: Record<LinkedProvider, TokenState> = {
    m365: { refresh: 'm365-refresh-0001', issued: new Set(), counter: 0, rotate: true, scope: 'https://graph.microsoft.com/Mail.Read https://graph.microsoft.com/User.Read', refreshes: 0, refuse: false },
    gmail: { refresh: 'gmail-refresh-0001', issued: new Set(), counter: 0, rotate: false, scope: 'https://www.googleapis.com/auth/gmail.readonly', refreshes: 0, refuse: false },
  };
  /** The address the identity endpoints report. */
  identity: Record<LinkedProvider, string> = { m365: M365_ADDRESS, gmail: GMAIL_ADDRESS };

  route(host: 'graph.microsoft.com' | 'gmail.googleapis.com', path: RegExp, fn: Route, method = 'GET'): this {
    this.routes.unshift({ method, host, path, fn });
    return this;
  }

  /** Revokes every issued access token (the next API call answers 401). */
  revokeAccess(p: LinkedProvider): void {
    this.tokens[p].issued.clear();
  }

  apiRequests(host: string): Recorded[] {
    return this.requests.filter((r) => r.url.hostname === host);
  }

  private issue(p: LinkedProvider): string {
    const t = this.tokens[p];
    t.counter++;
    const token = `${p}-access-${String(t.counter).padStart(6, '0')}`;
    t.issued.add(token);
    return token;
  }

  private tokenEndpoint(p: LinkedProvider, form: URLSearchParams): Response {
    const t = this.tokens[p];
    const expectedClient = p === 'm365' ? [M365_CLIENT, M365_SECRET] : [GMAIL_CLIENT, GMAIL_SECRET];
    if (form.get('client_id') !== expectedClient[0] || form.get('client_secret') !== expectedClient[1]) return json(401, { error: 'invalid_client' });
    if (t.refuse) return json(400, { error: 'invalid_grant', error_description: 'AADSTS70008: secret-looking upstream text' });
    const grant = form.get('grant_type');
    if (grant === 'authorization_code') {
      if (form.get('code') !== 'good-code' || (form.get('code_verifier') ?? '').length < 43) return json(400, { error: 'invalid_grant' });
      return json(200, { access_token: this.issue(p), expires_in: 3599, refresh_token: t.refresh, scope: t.scope, token_type: 'Bearer' });
    }
    if (grant === 'refresh_token') {
      if (form.get('refresh_token') !== t.refresh) return json(400, { error: 'invalid_grant' });
      t.refreshes++;
      const body: Record<string, unknown> = { access_token: this.issue(p), expires_in: 3599, scope: t.scope, token_type: 'Bearer' };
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
    const body = typeof init?.body === 'string' ? init.body : '';
    const r: Recorded = { method, url, headers, body };
    this.requests.push(r);
    if (url.hostname === 'login.microsoftonline.com' && method === 'POST' && url.pathname === `/${M365_TENANT}/oauth2/v2.0/token`) {
      return this.tokenEndpoint('m365', new URLSearchParams(body));
    }
    if (url.hostname === 'oauth2.googleapis.com' && method === 'POST' && url.pathname === '/token') {
      return this.tokenEndpoint('gmail', new URLSearchParams(body));
    }
    const p: LinkedProvider | null = url.hostname === 'graph.microsoft.com' ? 'm365' : url.hostname === 'gmail.googleapis.com' ? 'gmail' : null;
    if (p === null) throw new Error(`fake-linked: unexpected fetch to ${url.href}`);
    const bearer = /^Bearer (.+)$/.exec(headers.get('Authorization') ?? '')?.[1];
    if (bearer === undefined || !this.tokens[p].issued.has(bearer)) return json(401, { error: { code: 'InvalidAuthenticationToken' } });
    if (p === 'm365' && url.pathname === '/v1.0/me') return json(200, { mail: this.identity.m365, userPrincipalName: this.identity.m365 });
    if (p === 'gmail' && url.pathname === '/gmail/v1/users/me/profile') return json(200, { emailAddress: this.identity.gmail });
    const rt = this.routes.find((x) => x.method === method && x.host === url.hostname && x.path.test(url.pathname));
    return rt === undefined ? json(404, { error: { code: 'ErrorItemNotFound' } }) : rt.fn(r);
  };
}

/**
 * Links `p` directly in the per-account `links` table (account id `p`, its provider, the configured address), with the
 * fake's current refresh token sealed for that binding and the scopes the fake grants. Linking itself is switched off
 * in the interim (src/auth/link-account.ts); tests seed links here.
 */
export async function linkDirect(env: Env, state: BridgeStateApi, fake: FakeLinked, p: LinkedProvider): Promise<void> {
  const address = p === 'm365' ? M365_ADDRESS : GMAIL_ADDRESS;
  const provider = LINK_PROVIDER_OF[p];
  const sealed = await sealToken(env, { account: p, provider, address }, fake.tokens[p].refresh);
  await state.linkPut(p, provider, address, sealed, fake.tokens[p].scope.trim().split(/\s+/));
}

/** RFC 822 bytes of a small message, as both providers deliver raw. */
export function rawMessage(o: { subject?: string; from?: string; body?: string; html?: string; attachment?: { name: string; type: string; text: string } } = {}): string {
  const head = [
    `From: ${o.from ?? 'Boss <boss@work.example>'}`, 'To: owner@work.example', `Subject: ${o.subject ?? 'Quarterly numbers'}`,
    'Date: Tue, 10 Nov 2026 09:30:00 +0000', 'Message-ID: <q4@work.example>', 'MIME-Version: 1.0',
  ];
  if (o.attachment === undefined) {
    const type = o.html !== undefined ? 'text/html' : 'text/plain';
    return [...head, `Content-Type: ${type}; charset=utf-8`, '', o.html ?? o.body ?? 'Please review the attached numbers.', ''].join('\r\n');
  }
  return [
    ...head, 'Content-Type: multipart/mixed; boundary="b1"', '', '--b1', 'Content-Type: text/plain; charset=utf-8', '',
    o.body ?? 'See attachment.', '--b1', `Content-Type: ${o.attachment.type}; name="${o.attachment.name}"`,
    `Content-Disposition: attachment; filename="${o.attachment.name}"`, '', o.attachment.text, '--b1--', '',
  ].join('\r\n');
}

/** Gmail's base64url (unpadded here; Gmail sometimes pads, and both are accepted). */
export function gmailB64(s: string): string {
  const bytes = new TextEncoder().encode(s);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_');
}
