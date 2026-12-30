// egress.linkedFetch (DESIGN §14.2; S2 plan §3.8, §3.9): the only way to reach Microsoft or Google. Hard-coded hosts;
// the method-and-path table with a class per row, whose write and send rows need the per-call abilities; bodies of a
// fixed form and content type; the token targets' form rules, provider/target match and app token path, checked BEFORE
// the app's client secret is read and attached; Google's revoke with the token only; redirects never followed.
import { describe, expect, it } from 'vitest';
import { createEgress, LINKED_HOSTS, LINKED_RULES, LINKED_TARGET_LABELS, type LinkedHttpRequest } from '../../../src/core/egress';
import { BridgeError } from '../../../src/core/errors';
import { FakeState } from '../../fakes/fake-state';
import { testConfig, testEnv } from '../../fakes/test-deps';
import { G_APP, G_CLIENT, G_SECRET, LINK_KEY, MS_APP, MS_CLIENT, MS_SECRET, seedAppSecret, stateNamespace } from '../gateway/oauth/helpers';

interface Seen { url: string; init: RequestInit }

const NONE = { write: false, send: false };
const WRITE = { write: true, send: false };
const SEND = { write: false, send: true };
const ALL = { write: true, send: true };

async function setup(respond: () => Response = () => new Response('{}', { status: 200 }), o: { secrets?: boolean; key?: string } = {}) {
  const seen: Seen[] = [];
  const state = new FakeState();
  const env = testEnv({ LINKED_TOKEN_KEY: o.key ?? LINK_KEY, STATE: stateNamespace(state) });
  if (o.secrets !== false) {
    // Sealed under the strong key, whatever key the egress then runs with.
    const sealing = testEnv({ LINKED_TOKEN_KEY: LINK_KEY, STATE: stateNamespace(state) });
    await seedAppSecret(sealing, state, MS_APP);
    await seedAppSecret(sealing, state, G_APP);
  }
  const egress = createEgress(env, testConfig({ LINKED_TOKEN_KEY: o.key ?? LINK_KEY }), {
    fetch: async (input, init) => { seen.push({ url: String(input), init: init ?? {} }); return respond(); },
  });
  return { egress, seen, state };
}

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const MSG = 'AAMkAGI2TG93AAA%3D';
const API = (over: Partial<LinkedHttpRequest> = {}): LinkedHttpRequest => ({
  target: 'graph', path: '/v1.0/me/messages', bearer: 'access-token-0123456789', timeoutMs: 5000, maxResponseBytes: 1024, ...over,
});
const appOf = (a: typeof MS_APP) => ({ id: a.id, provider: a.provider, clientId: a.clientId, authority: a.authority });
const TOKEN = (over: Partial<LinkedHttpRequest> = {}): LinkedHttpRequest => ({
  target: 'ms-token', path: '/common/oauth2/v2.0/token', form: { grant_type: 'refresh_token', refresh_token: 'rt-0123456789' },
  app: appOf(MS_APP), timeoutMs: 5000, maxResponseBytes: 1024, ...over,
});

async function code(p: Promise<unknown>): Promise<string> {
  try {
    await p;
    return 'ok';
  } catch (e) {
    return e instanceof BridgeError ? `${e.code}${e.detail.reason !== undefined ? `:${e.detail.reason}` : ''}` : `raw:${String(e)}`;
  }
}

describe('targets and hosts', () => {
  it('pins the five targets to their hosts; the Microsoft token label stays m365-token', () => {
    expect(LINKED_HOSTS).toEqual({
      graph: 'graph.microsoft.com', gmail: 'gmail.googleapis.com', 'ms-token': 'login.microsoftonline.com', 'google-token': 'oauth2.googleapis.com',
      'google-revoke': 'oauth2.googleapis.com',
    });
    expect(Object.isFrozen(LINKED_HOSTS)).toBe(true);
    expect(LINKED_TARGET_LABELS['ms-token']).toBe('m365-token');
  });

  it('GETs Graph with the bearer token, immutable ids and no body (no abilities needed)', async () => {
    const { egress, seen } = await setup();
    const r = await egress.linkedFetch(API({ path: '/v1.0/me/mailFolders/inbox/messages?$top=5' }));
    expect(r.status).toBe(200);
    expect(seen[0]!.url).toBe('https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messages?$top=5');
    expect(seen[0]!.init.method).toBe('GET');
    expect(seen[0]!.init.body).toBeUndefined();
    expect(seen[0]!.init.redirect).toBe('manual');
    const h = new Headers(seen[0]!.init.headers);
    expect(h.get('Authorization')).toBe('Bearer access-token-0123456789');
    expect(h.get('Prefer')).toBe('IdType="ImmutableId"');
    expect(h.get('Content-Type')).toBeNull();
  });

  it('refuses unknown targets and any path outside the signed-in user\'s own mailbox', async () => {
    const { egress, seen } = await setup();
    const bad: LinkedHttpRequest[] = [
      API({ target: 'evil' as never }), API({ target: '__proto__' as never }), API({ target: 'm365-token' as never }),
      API({ path: '/v1.0/users/ceo@work.example/messages' }), API({ path: '/beta/me/messages' }), API({ path: '/v1.0/meeting' }),
      API({ path: '/v1.0/me/../users/x' }), API({ path: '/v1.0/me/%2e%2e/users/x' }), API({ path: '/v1.0/me//messages' }),
      API({ path: '/v1.0/me/messages#frag' }), API({ path: '/v1.0/me/messages with space' }), API({ path: 'https://evil.tld/v1.0/me' }),
      API({ path: '//evil.tld/v1.0/me' }), API({ path: '/v1.0/me\\messages' }),
      API({ target: 'gmail', path: '/gmail/v1/users/someone@x.com/messages' }), API({ target: 'gmail', path: '/upload/gmail/v1/users/me/messages' }),
      API({ target: 'gmail', path: '/v1.0/me/messages' }),
    ];
    for (const r of bad) expect(await code(egress.linkedFetch(r)), `${r.target} ${r.path}`).toBe('internal');
    expect(seen).toHaveLength(0);
  });

  it('API targets: never a form or an app, always a well-formed bearer token; a GET carries no body', async () => {
    const { egress, seen } = await setup();
    expect(await code(egress.linkedFetch(API({ form: { grant_type: 'refresh_token' } })))).toBe('internal');
    expect(await code(egress.linkedFetch(API({ app: appOf(MS_APP) })))).toBe('internal');
    expect(await code(egress.linkedFetch(API({ bearer: undefined })))).toBe('internal');
    expect(await code(egress.linkedFetch(API({ bearer: 'short' })))).toBe('internal');
    expect(await code(egress.linkedFetch(API({ bearer: 'tok\r\nX-Injected: 1' })))).toBe('internal');
    expect(await code(egress.linkedFetch(API({ body: enc('{}'), bodyType: 'json' })))).toBe('internal');
    expect(await code(egress.linkedFetch(API({ bodyType: 'empty' })))).toBe('internal');
    expect(seen).toHaveLength(0);
  });
});

describe('the method-and-path table and the per-call abilities', () => {
  type Row = { name: string; req: LinkedHttpRequest; need: 'write' | 'send'; contentType: string | null };
  const rows: Row[] = [
    { name: 'graph draft create', need: 'write', contentType: 'text/plain', req: API({ method: 'POST', path: '/v1.0/me/messages', body: enc('TUlNRQ=='), bodyType: 'mime-base64' }) },
    { name: 'graph move', need: 'write', contentType: 'application/json', req: API({ method: 'POST', path: `/v1.0/me/messages/${MSG}/move`, body: enc('{"destinationId":"archive"}'), bodyType: 'json' }) },
    { name: 'graph flags', need: 'write', contentType: 'application/json', req: API({ method: 'PATCH', path: `/v1.0/me/messages/${MSG}`, body: enc('{"isRead":true}'), bodyType: 'json' }) },
    { name: 'graph send', need: 'send', contentType: null, req: API({ method: 'POST', path: `/v1.0/me/messages/${MSG}/send`, body: new Uint8Array(0), bodyType: 'empty' }) },
    { name: 'gmail modify', need: 'write', contentType: 'application/json', req: API({ target: 'gmail', method: 'POST', path: '/gmail/v1/users/me/messages/18c2f0a1b2c3d4e5/modify', body: enc('{"addLabelIds":["STARRED"]}'), bodyType: 'json' }) },
    { name: 'gmail trash', need: 'write', contentType: null, req: API({ target: 'gmail', method: 'POST', path: '/gmail/v1/users/me/messages/18c2f0a1b2c3d4e5/trash', bodyType: 'empty' }) },
    { name: 'gmail draft create', need: 'write', contentType: 'application/json', req: API({ target: 'gmail', method: 'POST', path: '/gmail/v1/users/me/drafts', body: enc('{"message":{"raw":"eA"}}'), bodyType: 'json' }) },
    { name: 'gmail send', need: 'send', contentType: 'application/json', req: API({ target: 'gmail', method: 'POST', path: '/gmail/v1/users/me/messages/send', body: enc('{"raw":"eA"}'), bodyType: 'json' }) },
  ];

  it('the table has exactly the plan rows (two reads, six writes, two sends)', () => {
    expect(LINKED_RULES.map((r) => `${r.target} ${r.method} ${r.cls} ${r.bodyType}`)).toEqual([
      'graph GET read null', 'graph POST write mime-base64', 'graph POST write json', 'graph PATCH write json', 'graph POST send empty',
      'gmail GET read null', 'gmail POST write json', 'gmail POST write empty', 'gmail POST write json', 'gmail POST send json',
    ]);
  });

  for (const row of rows) {
    it(`${row.name}: refused without abilities.${row.need} (nothing sent), allowed with it`, async () => {
      const { egress, seen } = await setup();
      const without = row.need === 'write' ? [undefined, NONE, SEND] : [undefined, NONE, WRITE];
      for (const abilities of without) {
        expect(await code(egress.linkedFetch({ ...row.req, ...(abilities !== undefined ? { abilities } : {}) })), JSON.stringify(abilities)).toBe('internal:linked_ability');
      }
      expect(seen).toHaveLength(0);
      expect(await code(egress.linkedFetch({ ...row.req, abilities: row.need === 'write' ? WRITE : SEND }))).toBe('ok');
      expect(seen).toHaveLength(1);
      expect(seen[0]!.init.method).toBe(row.req.method);
      expect(new Headers(seen[0]!.init.headers).get('Content-Type')).toBe(row.contentType);
      const sent = seen[0]!.init.body as Uint8Array;
      expect(new TextDecoder().decode(sent)).toBe(new TextDecoder().decode(row.req.body ?? new Uint8Array(0)));
    });
  }

  it('a read call of a writable binding still cannot write (abilities none), and a GET needs no ability', async () => {
    const { egress, seen } = await setup();
    expect(await code(egress.linkedFetch({ ...rows[2]!.req, abilities: NONE }))).toBe('internal:linked_ability');
    expect(await code(egress.linkedFetch(API({ path: '/v1.0/me/messages', abilities: NONE })))).toBe('ok');
    expect(seen).toHaveLength(1);
  });

  it('no PUT, no DELETE, no /sendMail, no /upload/, no untrash, no query on a write, no other body form', async () => {
    const { egress, seen } = await setup();
    const bad: LinkedHttpRequest[] = [
      API({ method: 'PUT' as never, path: `/v1.0/me/messages/${MSG}`, body: enc('{}'), bodyType: 'json' }),
      API({ method: 'DELETE' as never, path: `/v1.0/me/messages/${MSG}` }),
      API({ method: 'POST', path: '/v1.0/me/sendMail', body: enc('TUlNRQ=='), bodyType: 'mime-base64' }),
      API({ method: 'POST', path: '/v1.0/me/messages?$method=DELETE', body: enc('TUlNRQ=='), bodyType: 'mime-base64' }),
      API({ method: 'PATCH', path: `/v1.0/me/messages/${MSG}?x=1`, body: enc('{}'), bodyType: 'json' }),
      API({ method: 'POST', path: `/v1.0/me/messages/${MSG}/forward`, body: enc('{}'), bodyType: 'json' }),
      API({ method: 'POST', path: `/v1.0/me/messages/${MSG}/move`, body: enc('{}'), bodyType: 'mime-base64' }),
      API({ method: 'POST', path: `/v1.0/me/messages/${MSG}/send`, body: enc('x'), bodyType: 'empty' }),
      API({ method: 'POST', path: '/v1.0/me/messages', body: enc('not base64!'), bodyType: 'mime-base64' }),
      API({ method: 'POST', path: '/v1.0/me/messages', body: new Uint8Array(0), bodyType: 'mime-base64' }),
      API({ method: 'POST', path: '/v1.0/me/messages/a%25b/move', body: enc('{}'), bodyType: 'json' }),
      API({ method: 'POST', path: '/v1.0/me/messages/a%5Cb/move', body: enc('{}'), bodyType: 'json' }),
      API({ target: 'gmail', method: 'POST', path: '/gmail/v1/users/me/messages/18c2f0a1b2c3d4e5/untrash', bodyType: 'empty' }),
      API({ target: 'gmail', method: 'POST', path: '/upload/gmail/v1/users/me/messages/send', body: enc('{}'), bodyType: 'json' }),
      API({ target: 'gmail', method: 'POST', path: '/gmail/v1/users/me/messages/NOTHEX/modify', body: enc('{}'), bodyType: 'json' }),
      API({ target: 'gmail', method: 'PATCH', path: '/gmail/v1/users/me/messages/18c2f0a1b2c3d4e5/modify', body: enc('{}'), bodyType: 'json' }),
      API({ target: 'gmail', method: 'POST', path: '/gmail/v1/users/me/drafts/send', body: enc('{}'), bodyType: 'json' }),
    ];
    for (const r of bad) expect(await code(egress.linkedFetch({ ...r, abilities: ALL })), `${r.method} ${r.path}`).toMatch(/^internal/);
    expect(seen).toHaveLength(0);
  });

  it('request bodies are capped (Graph MIME 4,000,000 bytes, JSON 6 MiB) before anything is sent', async () => {
    const { egress, seen } = await setup();
    const mime = new Uint8Array(4_000_004).fill(0x41);
    expect(await code(egress.linkedFetch(API({ method: 'POST', path: '/v1.0/me/messages', body: mime, bodyType: 'mime-base64', abilities: WRITE }))))
      .toBe('too_large:linked_request');
    const big = new Uint8Array(6 * 1024 * 1024 + 1).fill(0x20);
    expect(await code(egress.linkedFetch(API({ target: 'gmail', method: 'POST', path: '/gmail/v1/users/me/messages/send', body: big, bodyType: 'json', abilities: SEND }))))
      .toBe('too_large:linked_request');
    expect(seen).toHaveLength(0);
  });
});

describe('an encoded separator cannot climb out of an id (S2 fix pass B-1: the outer pin holds on its own)', () => {
  // An agent-chosen id `x/../../mailFolders/<id>`, percent-encoded by a connector into one path segment.
  const climbs = ['x%2F..%2F..%2FmailFolders%2FAQMkInbox', 'x%2f..%2f..%2fmailFolders%2fAQMkInbox', 'x%2F%2e%2e%2F%2E%2E%2FmailFolders',
    'x%5C..%5C..%5CmailFolders', 'x%2F.%2Fy', 'x%2F%2Fy', '..%2Fx', '%2F..'];

  it('Graph: refused on move, PATCH, send and GET (upper and lower case), nothing sent', async () => {
    const { egress, seen } = await setup();
    for (const id of climbs) {
      const cases: LinkedHttpRequest[] = [
        API({ method: 'POST', path: `/v1.0/me/messages/${id}/move`, body: enc('{"destinationId":"archive"}'), bodyType: 'json', abilities: ALL }),
        API({ method: 'PATCH', path: `/v1.0/me/messages/${id}`, body: enc('{"isRead":true}'), bodyType: 'json', abilities: ALL }),
        API({ method: 'POST', path: `/v1.0/me/messages/${id}/send`, bodyType: 'empty', abilities: ALL }),
        API({ path: `/v1.0/me/messages/${id}?$select=id` }),
        API({ path: `/v1.0/me/messages/${id}/attachments` }),
        API({ path: `/v1.0/me/mailFolders/${id}/messages?$top=5` }),
      ];
      for (const r of cases) expect(await code(egress.linkedFetch(r)), `${r.method ?? 'GET'} ${r.path}`).toBe('internal');
    }
    expect(seen).toHaveLength(0);
  });

  it('Gmail: refused on GET of a message, a thread and a label; the write rows take hex ids only, so they refuse it too', async () => {
    const { egress, seen } = await setup();
    for (const id of climbs) {
      const cases: LinkedHttpRequest[] = [
        API({ target: 'gmail', path: `/gmail/v1/users/me/messages/${id}?format=metadata` }),
        API({ target: 'gmail', path: `/gmail/v1/users/me/threads/${id}` }),
        API({ target: 'gmail', path: `/gmail/v1/users/me/labels/${id}` }),
        API({ target: 'gmail', path: `/gmail/v1/users/me/messages/${id}/attachments/a1` }),
        API({ target: 'gmail', method: 'POST', path: `/gmail/v1/users/me/messages/${id}/modify`, body: enc('{}'), bodyType: 'json', abilities: ALL }),
        API({ target: 'gmail', method: 'POST', path: `/gmail/v1/users/me/messages/${id}/trash`, bodyType: 'empty', abilities: ALL }),
      ];
      for (const r of cases) expect(await code(egress.linkedFetch(r)), `${r.method ?? 'GET'} ${r.path}`).toBe('internal');
    }
    expect(seen).toHaveLength(0);
  });

  it('a legitimate id that merely contains an encoded slash is still accepted, and sent exactly as given', async () => {
    const { egress, seen } = await setup();
    const id = encodeURIComponent('AAMkAGI2/THVSAAA+bc=');   // AAMkAGI2%2FTHVSAAA%2Bbc%3D
    const lower = id.replace('%2F', '%2f');
    const ok: LinkedHttpRequest[] = [
      API({ method: 'POST', path: `/v1.0/me/messages/${id}/move`, body: enc('{"destinationId":"archive"}'), bodyType: 'json', abilities: WRITE }),
      API({ method: 'PATCH', path: `/v1.0/me/messages/${lower}`, body: enc('{"isRead":true}'), bodyType: 'json', abilities: WRITE }),
      API({ method: 'POST', path: `/v1.0/me/messages/${id}/send`, bodyType: 'empty', abilities: SEND }),
      API({ path: `/v1.0/me/messages/${id}?$select=id,parentFolderId` }),
      // A dotted name inside a segment is not a dot segment.
      API({ path: `/v1.0/me/messages/a.b%2F..c%2F...?$select=id` }),
      API({ target: 'gmail', path: '/gmail/v1/users/me/labels/Label_1%2Fsub' }),
    ];
    for (const r of ok) expect(await code(egress.linkedFetch(r)), `${r.method ?? 'GET'} ${r.path}`).toBe('ok');
    expect(seen.map((s) => s.url)).toEqual(ok.map((r) => `https://${LINKED_HOSTS[r.target]}${r.path}`));
  });
});

describe('token targets', () => {
  it('Microsoft: POSTs the grant form to the app authority path with the app client credentials, read from the sealed store', async () => {
    const { egress, seen, state } = await setup();
    await egress.linkedFetch(TOKEN());
    expect(seen[0]!.url).toBe('https://login.microsoftonline.com/common/oauth2/v2.0/token');
    expect(seen[0]!.init.method).toBe('POST');
    expect(new Headers(seen[0]!.init.headers).get('Content-Type')).toBe('application/x-www-form-urlencoded');
    expect(new Headers(seen[0]!.init.headers).get('Authorization')).toBeNull();
    expect(Object.fromEntries(new URLSearchParams(String(seen[0]!.init.body)))).toEqual({
      grant_type: 'refresh_token', refresh_token: 'rt-0123456789', client_id: MS_CLIENT, client_secret: MS_SECRET,
    });
    expect(state.callCount('secretGet')).toBe(1);
  });

  it('Google: /token with the Google app', async () => {
    const { egress, seen } = await setup();
    await egress.linkedFetch(TOKEN({ target: 'google-token', path: '/token', app: appOf(G_APP) }));
    expect(seen[0]!.url).toBe('https://oauth2.googleapis.com/token');
    const form = new URLSearchParams(String(seen[0]!.init.body));
    expect(form.get('client_id')).toBe(G_CLIENT);
    expect(form.get('client_secret')).toBe(G_SECRET);
  });

  it('a GUID or domain authority is used as the path', async () => {
    const { egress, seen, state } = await setup();
    const tenantApp = { ...MS_APP, id: 'ms-work', authority: '11111111-2222-3333-4444-555555555555' };
    const env = testEnv({ LINKED_TOKEN_KEY: LINK_KEY, STATE: stateNamespace(state) });
    await seedAppSecret(env, state, tenantApp);
    await egress.linkedFetch(TOKEN({ path: `/${tenantApp.authority}/oauth2/v2.0/token`, app: appOf(tenantApp) }));
    expect(seen[0]!.url).toBe(`https://login.microsoftonline.com/${tenantApp.authority}/oauth2/v2.0/token`);
  });

  it('refuses before reading the secret: another path, a provider/target mismatch, unknown or credential form keys, other grants, a bearer, a body, abilities, a method', async () => {
    const { egress, seen, state } = await setup();
    const bad: LinkedHttpRequest[] = [
      TOKEN({ path: '/organizations/oauth2/v2.0/token' }),
      TOKEN({ path: '/common/oauth2/v2.0/authorize' }),
      TOKEN({ app: { ...appOf(MS_APP), authority: 'Not An Authority' }, path: '/Not An Authority/oauth2/v2.0/token' }),
      TOKEN({ app: appOf(G_APP) }),
      TOKEN({ target: 'google-token', path: '/token' }),
      TOKEN({ target: 'google-token', path: '/revoke', app: appOf(G_APP) }),
      TOKEN({ app: undefined }),
      TOKEN({ form: { grant_type: 'client_credentials' } }),
      TOKEN({ form: { grant_type: 'password', username: 'x', password: 'y' } }),
      TOKEN({ form: { grant_type: 'refresh_token', client_secret: 'attacker' } }),
      TOKEN({ form: { grant_type: 'refresh_token', client_id: 'other' } }),
      TOKEN({ form: { grant_type: 'refresh_token', refresh_token: '' } }),
      TOKEN({ form: undefined }),
      TOKEN({ bearer: 'access-token-0123456789' }),
      TOKEN({ body: enc('x'), bodyType: 'json' }),
      TOKEN({ abilities: ALL }),
      TOKEN({ method: 'GET' }),
    ];
    for (const r of bad) expect(await code(egress.linkedFetch(r)), `${JSON.stringify(r.form)} ${r.path} ${r.target}`).toBe('internal');
    expect(seen).toHaveLength(0);
    expect(state.callCount('secretGet')).toBe(0);
  });

  it('no stored secret, a secret sealed for another client id, or a weak key: disabled, nothing sent', async () => {
    const a = await setup(undefined, { secrets: false });
    expect(await code(a.egress.linkedFetch(TOKEN()))).toBe('disabled');
    const b = await setup();
    expect(await code(b.egress.linkedFetch(TOKEN({ app: { ...appOf(MS_APP), clientId: 'ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee' } })))).toBe('disabled');
    const c = await setup(undefined, { key: 'short' });
    expect(await code(c.egress.linkedFetch(TOKEN()))).toBe('disabled');
    expect(a.seen.length + b.seen.length + c.seen.length).toBe(0);
  });

  it('a state failure reading the secret is internal{state_unavailable}, never the secret or a name', async () => {
    const { egress, state, seen } = await setup();
    state.failNext('secretGet');
    expect(await code(egress.linkedFetch(TOKEN()))).toBe('internal:state_unavailable');
    expect(seen).toHaveLength(0);
  });
});

describe('google-revoke', () => {
  it('POSTs the token only, with no client credentials and no secret read', async () => {
    const { egress, seen, state } = await setup();
    await egress.linkedFetch({ target: 'google-revoke', path: '/revoke', form: { token: 'rt-0123456789' }, app: appOf(G_APP), timeoutMs: 5000, maxResponseBytes: 1024 });
    expect(seen[0]!.url).toBe('https://oauth2.googleapis.com/revoke');
    expect(Object.fromEntries(new URLSearchParams(String(seen[0]!.init.body)))).toEqual({ token: 'rt-0123456789' });
    expect(state.callCount('secretGet')).toBe(0);
  });

  it('refuses another path, other form keys, a Microsoft app', async () => {
    const { egress, seen } = await setup();
    const base = { target: 'google-revoke' as const, path: '/revoke', form: { token: 'rt-0123456789' }, app: appOf(G_APP), timeoutMs: 5000, maxResponseBytes: 1024 };
    const cases: LinkedHttpRequest[] = [{ ...base, path: '/token' }, { ...base, form: { token: 'x1234567', client_id: 'y' } }, { ...base, form: {} }, { ...base, app: appOf(MS_APP) }];
    for (const r of cases) {
      expect(await code(egress.linkedFetch(r))).toBe('internal');
    }
    expect(seen).toHaveLength(0);
  });
});

describe('responses', () => {
  it('never follows a redirect', async () => {
    const { egress, seen } = await setup(() => new Response(null, { status: 302, headers: { Location: 'https://evil.tld/' } }));
    expect(await code(egress.linkedFetch(API()))).toBe('upstream_unavailable:redirect_rejected');
    expect(seen).toHaveLength(1);
  });

  it('returns non-2xx answers to the caller as they are (the caller maps them)', async () => {
    const { egress } = await setup(() => new Response('{"error":"x"}', { status: 401 }));
    const r = await egress.linkedFetch(API());
    expect(r.status).toBe(401);
    expect(new TextDecoder().decode(r.bytes)).toBe('{"error":"x"}');
  });

  it('bounds the body (declared and streamed); the token label keeps its pre-S2 spelling', async () => {
    const declared = await setup(() => new Response('x'.repeat(10), { status: 200, headers: { 'Content-Length': '5000' } }));
    expect(await code(declared.egress.linkedFetch(API()))).toBe('too_large:graph_response');
    expect(await code(declared.egress.linkedFetch(TOKEN()))).toBe('too_large:m365-token_response');
    const streamed = await setup(() => new Response(new ReadableStream({
      start(c) { c.enqueue(new Uint8Array(800)); c.enqueue(new Uint8Array(800)); c.close(); },
    }), { status: 200 }));
    expect(await code(streamed.egress.linkedFetch(API()))).toBe('too_large:graph_response');
  });

  it('a network failure is upstream_unavailable, never the raw error', async () => {
    const state = new FakeState();
    const env = testEnv({ LINKED_TOKEN_KEY: LINK_KEY, STATE: stateNamespace(state) });
    const egress = createEgress(env, testConfig(), { fetch: async () => { throw new TypeError('connect ECONNREFUSED secret-host'); } });
    expect(await code(egress.linkedFetch(API()))).toBe('upstream_unavailable:network');
  });

  it('validates the timeout and size bounds', async () => {
    const { egress } = await setup();
    expect(await code(egress.linkedFetch(API({ timeoutMs: 0 })))).toBe('internal');
    expect(await code(egress.linkedFetch(API({ maxResponseBytes: Number.NaN })))).toBe('internal');
  });

  it('the client secret never appears in an error', async () => {
    const { egress } = await setup(() => { throw new TypeError(`boom ${MS_SECRET}`); });
    const e = await egress.linkedFetch(TOKEN()).then(() => null, (x: unknown) => x);
    expect(e).toBeInstanceOf(BridgeError);
    expect(JSON.stringify(e)).not.toContain(MS_SECRET);
    expect(String((e as Error).message)).not.toContain(MS_SECRET);
  });
});
