// egress.linkedFetch (DESIGN §14.2): the only way to reach Microsoft or Google. Read-only by construction: GET only to
// the two mail APIs, POST only to the two token endpoints, hard-coded hosts, paths pinned to the user's own mailbox,
// client credentials attached by egress itself, redirects never followed, bodies bounded.
import { describe, expect, it } from 'vitest';
import { createEgress, LINKED_HOSTS, type LinkedHttpRequest } from '../../../src/core/egress';
import { BridgeError } from '../../../src/core/errors';
import { GMAIL_CLIENT, GMAIL_SECRET, LINKED_ENV, M365_CLIENT, M365_SECRET, M365_TENANT } from '../../fakes/fake-linked';
import { testConfig, testEnv } from '../../fakes/test-deps';

interface Seen { url: string; init: RequestInit }

function setup(respond: () => Response = () => new Response('{}', { status: 200 }), envOver = {}) {
  const seen: Seen[] = [];
  const env = testEnv({ ...LINKED_ENV, ...envOver });
  const cfg = testConfig({ ...LINKED_ENV, ...envOver });
  const egress = createEgress(env, cfg, {
    fetch: async (input, init) => { seen.push({ url: String(input), init: init ?? {} }); return respond(); },
  });
  return { egress, seen };
}

const API = (over: Partial<LinkedHttpRequest> = {}): LinkedHttpRequest => ({
  target: 'graph', path: '/v1.0/me/messages', bearer: 'access-token-0123456789', timeoutMs: 5000, maxResponseBytes: 1024, ...over,
});
const TOKEN = (over: Partial<LinkedHttpRequest> = {}): LinkedHttpRequest => ({
  target: 'm365-token', path: `/${M365_TENANT}/oauth2/v2.0/token`, form: { grant_type: 'refresh_token', refresh_token: 'rt-0123456789' },
  timeoutMs: 5000, maxResponseBytes: 1024, ...over,
});

async function code(p: Promise<unknown>): Promise<string> {
  try {
    await p;
    return 'ok';
  } catch (e) {
    return e instanceof BridgeError ? `${e.code}${e.detail.reason !== undefined ? `:${e.detail.reason}` : ''}` : `raw:${String(e)}`;
  }
}

describe('linkedFetch: targets and hosts', () => {
  it('pins the four hosts', () => {
    expect(LINKED_HOSTS).toEqual({
      graph: 'graph.microsoft.com', gmail: 'gmail.googleapis.com', 'm365-token': 'login.microsoftonline.com', 'google-token': 'oauth2.googleapis.com',
    });
    expect(Object.isFrozen(LINKED_HOSTS)).toBe(true);
  });

  it('GETs Graph with the bearer token, immutable ids and no body', async () => {
    const { egress, seen } = setup();
    const r = await egress.linkedFetch(API({ path: '/v1.0/me/mailFolders/inbox/messages?$top=5' }));
    expect(r.status).toBe(200);
    expect(seen).toHaveLength(1);
    expect(seen[0]!.url).toBe('https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messages?$top=5');
    expect(seen[0]!.init.method).toBe('GET');
    expect(seen[0]!.init.body).toBeUndefined();
    expect(seen[0]!.init.redirect).toBe('manual');
    const h = new Headers(seen[0]!.init.headers);
    expect(h.get('Authorization')).toBe('Bearer access-token-0123456789');
    expect(h.get('Prefer')).toBe('IdType="ImmutableId"');
  });

  it('GETs Gmail under users/me only', async () => {
    const { egress, seen } = setup();
    await egress.linkedFetch(API({ target: 'gmail', path: '/gmail/v1/users/me/messages?maxResults=5' }));
    expect(seen[0]!.url).toBe('https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=5');
    expect(new Headers(seen[0]!.init.headers).get('Prefer')).toBeNull();
  });

  it('refuses unknown targets and any path outside the signed-in user\'s own mailbox', async () => {
    const { egress, seen } = setup();
    const bad: LinkedHttpRequest[] = [
      API({ target: 'evil' as never }),
      API({ target: '__proto__' as never }),
      API({ path: '/v1.0/users/ceo@work.example/messages' }),
      API({ path: '/beta/me/messages' }),
      API({ path: '/v1.0/meeting' }),
      API({ path: '/v1.0/me/../users/x' }),
      API({ path: '/v1.0/me/%2e%2e/users/x' }),
      API({ path: '/v1.0/me//messages' }),
      API({ path: '/v1.0/me/messages#frag' }),
      API({ path: '/v1.0/me/messages with space' }),
      API({ path: 'https://evil.tld/v1.0/me' }),
      API({ path: '//evil.tld/v1.0/me' }),
      API({ path: '/v1.0/me\\messages' }),
      API({ target: 'gmail', path: '/gmail/v1/users/someone@x.com/messages' }),
      API({ target: 'gmail', path: '/upload/gmail/v1/users/me/messages' }),
      API({ target: 'gmail', path: '/v1.0/me/messages' }),
    ];
    for (const r of bad) expect(await code(egress.linkedFetch(r)), `${r.target} ${r.path}`).toBe('internal');
    expect(seen).toHaveLength(0);
  });

  it('API targets: never a form (so never a POST), always a well-formed bearer token', async () => {
    const { egress, seen } = setup();
    expect(await code(egress.linkedFetch(API({ form: { grant_type: 'refresh_token' } })))).toBe('internal');
    expect(await code(egress.linkedFetch(API({ bearer: undefined })))).toBe('internal');
    expect(await code(egress.linkedFetch(API({ bearer: 'short' })))).toBe('internal');
    expect(await code(egress.linkedFetch(API({ bearer: 'token with space 0123' })))).toBe('internal');
    expect(await code(egress.linkedFetch(API({ bearer: 'tok\r\nX-Injected: 1' })))).toBe('internal');
    expect(seen).toHaveLength(0);
  });
});

describe('linkedFetch: token endpoints', () => {
  it('POSTs the grant form with the client credentials egress adds itself', async () => {
    const { egress, seen } = setup();
    await egress.linkedFetch(TOKEN());
    expect(seen[0]!.url).toBe(`https://login.microsoftonline.com/${M365_TENANT}/oauth2/v2.0/token`);
    expect(seen[0]!.init.method).toBe('POST');
    expect(new Headers(seen[0]!.init.headers).get('Content-Type')).toBe('application/x-www-form-urlencoded');
    expect(new Headers(seen[0]!.init.headers).get('Authorization')).toBeNull();
    const form = new URLSearchParams(String(seen[0]!.init.body));
    expect(Object.fromEntries(form)).toEqual({ grant_type: 'refresh_token', refresh_token: 'rt-0123456789', client_id: M365_CLIENT, client_secret: M365_SECRET });
  });

  it('Google: /token with the Google client', async () => {
    const { egress, seen } = setup();
    await egress.linkedFetch(TOKEN({ target: 'google-token', path: '/token' }));
    expect(seen[0]!.url).toBe('https://oauth2.googleapis.com/token');
    const form = new URLSearchParams(String(seen[0]!.init.body));
    expect(form.get('client_id')).toBe(GMAIL_CLIENT);
    expect(form.get('client_secret')).toBe(GMAIL_SECRET);
  });

  it('refuses another tenant path, unknown or credential form keys, other grant types and a bearer', async () => {
    const { egress, seen } = setup();
    const bad: LinkedHttpRequest[] = [
      TOKEN({ path: '/common/oauth2/v2.0/token' }),
      TOKEN({ path: '/99999999-2222-3333-4444-555555555555/oauth2/v2.0/token' }),
      TOKEN({ target: 'google-token', path: '/revoke' }),
      TOKEN({ form: { grant_type: 'client_credentials' } }),
      TOKEN({ form: { grant_type: 'password', username: 'x', password: 'y' } }),
      TOKEN({ form: { grant_type: 'refresh_token', client_secret: 'attacker' } }),
      TOKEN({ form: { grant_type: 'refresh_token', client_id: 'other' } }),
      TOKEN({ form: { grant_type: 'refresh_token', refresh_token: '' } }),
      TOKEN({ form: undefined }),
      TOKEN({ bearer: 'access-token-0123456789' }),
    ];
    for (const r of bad) expect(await code(egress.linkedFetch(r)), JSON.stringify(r.form) + r.path).toBe('internal');
    expect(seen).toHaveLength(0);
  });

  it('a provider that is not configured, or has no client secret, is disabled', async () => {
    const a = setup(undefined, { M365_CLIENT_SECRET: undefined });
    expect(await code(a.egress.linkedFetch(TOKEN()))).toBe('disabled');
    const b = setup(undefined, { GMAIL_ADDRESS: undefined, GMAIL_CLIENT_ID: undefined, CAP_GMAIL_MAIL_READ: 'false' });
    expect(await code(b.egress.linkedFetch(TOKEN({ target: 'google-token', path: '/token' })))).toBe('disabled');
    expect(a.seen.length + b.seen.length).toBe(0);
  });
});

describe('linkedFetch: responses', () => {
  it('never follows a redirect', async () => {
    const { egress, seen } = setup(() => new Response(null, { status: 302, headers: { Location: 'https://evil.tld/' } }));
    expect(await code(egress.linkedFetch(API()))).toBe('upstream_unavailable:redirect_rejected');
    expect(seen).toHaveLength(1);
  });

  it('returns non-2xx answers to the caller as they are (the caller maps them)', async () => {
    const { egress } = setup(() => new Response('{"error":"x"}', { status: 401 }));
    const r = await egress.linkedFetch(API());
    expect(r.status).toBe(401);
    expect(new TextDecoder().decode(r.bytes)).toBe('{"error":"x"}');
  });

  it('bounds the body (declared and streamed)', async () => {
    const declared = setup(() => new Response('x'.repeat(10), { status: 200, headers: { 'Content-Length': '5000' } }));
    expect(await code(declared.egress.linkedFetch(API()))).toBe('too_large:graph_response');
    const streamed = setup(() => new Response(new ReadableStream({
      start(c) { c.enqueue(new Uint8Array(800)); c.enqueue(new Uint8Array(800)); c.close(); },
    }), { status: 200 }));
    expect(await code(streamed.egress.linkedFetch(API()))).toBe('too_large:graph_response');
  });

  it('a network failure is upstream_unavailable, never the raw error', async () => {
    const env = testEnv({ ...LINKED_ENV });
    const egress = createEgress(env, testConfig({ ...LINKED_ENV }), { fetch: async () => { throw new TypeError('connect ECONNREFUSED secret-host'); } });
    expect(await code(egress.linkedFetch(API()))).toBe('upstream_unavailable:network');
  });

  it('validates the timeout and size bounds', async () => {
    const { egress } = setup();
    expect(await code(egress.linkedFetch(API({ timeoutMs: 0 })))).toBe('internal');
    expect(await code(egress.linkedFetch(API({ maxResponseBytes: Number.NaN })))).toBe('internal');
  });
});
