// test/kit/fake-bearer.ts: REAL handles and the REAL compiled checker of a bearer declaration over a scripted transport.
// A request on a declared route reaches the script byte-identical with that route's response limit and the handles'
// timeout; a request no declared route accepts (an undeclared route, a path outside the pattern, another host, another
// method, a caller header, a body) never reaches it and is refused with the checker's error; calls are recorded in order;
// after end() every handle refuses; both linked declarations work; the deadline and the recordError pass-through behave
// as the header says.
import { describe, expect, it } from 'vitest';
import { gmailMail } from '../../../src/connectors/gmail-mail/manifest';
import { graphMail } from '../../../src/connectors/graph-mail/manifest';
import { BridgeError } from '../../../src/core/errors';
import type { ConnectorManifestDecl, HttpRequest } from '../../../src/gateway/contract';
import { BEARER_ACCOUNT, bearerResponse, fakeBearer, FakeBearerExhausted } from '../../kit/fake-bearer';
import { FakeClock } from '../../kit/fake-clock';

const GRAPH = graphMail as ConnectorManifestDecl;
const GMAIL = gmailMail as ConnectorManifestDecl;
const JSON_MAX = 2_097_152;

/** One accepted request per route of each declaration, with the route's response limit. */
const ACCEPTED: readonly (readonly [ConnectorManifestDecl, string, string, number])[] = [
  [GRAPH, 'folders', '/v1.0/me/mailFolders?$select=id,displayName,totalItemCount,unreadItemCount,childFolderCount&$top=100', JSON_MAX],
  [GRAPH, 'folder-children', '/v1.0/me/mailFolders/AAMkAGI2-_x~!*%27()/childFolders?$select=id&$top=100&$skiptoken=abc', JSON_MAX],
  [GRAPH, 'well-known', '/v1.0/me/mailFolders/sentitems?$select=id,displayName', JSON_MAX],
  [GRAPH, 'folder-get', '/v1.0/me/mailFolders/AAMkAGI2THVS%3D?$select=displayName', JSON_MAX],
  [GRAPH, 'messages-list', '/v1.0/me/mailFolders/inbox/messages?$select=id&$top=25&$filter=receivedDateTime%20ge%201900-01-01T00%3A00%3A00Z', JSON_MAX],
  [GRAPH, 'message-meta', '/v1.0/me/messages/AAMkAGI2THVSAAA%3D?$select=id,parentFolderId', JSON_MAX],
  [GRAPH, 'message-raw', '/v1.0/me/messages/AAMkAGI2THVSAAA%3D/$value', 4_194_304],
  [GRAPH, 'attachments', '/v1.0/me/messages/AAMkAGI2THVSAAA%3D/attachments?$select=name,contentType,size,isInline&$top=100', JSON_MAX],
  [GMAIL, 'labels', '/gmail/v1/users/me/labels', JSON_MAX],
  [GMAIL, 'label', '/gmail/v1/users/me/labels/Label_12', JSON_MAX],
  [GMAIL, 'messages-list', '/gmail/v1/users/me/messages?maxResults=20&labelIds=INBOX&q=is%3Aunread', JSON_MAX],
  [GMAIL, 'message', '/gmail/v1/users/me/messages/18c2f0a9b7d4e611?format=metadata&metadataHeaders=From', JSON_MAX],
  [GMAIL, 'message-raw', '/gmail/v1/users/me/messages/18c2f0a9b7d4e611?format=raw', 6_291_456],
];

async function refusal(p: Promise<unknown>): Promise<BridgeError> {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(BridgeError);
    return e as BridgeError;
  }
  throw new Error('expected a refusal');
}

describe('fakeBearer: accepted requests reach the script exactly as checked', () => {
  for (const [decl, route, path, limit] of ACCEPTED) {
    it(`${decl.id} ${route}: the target byte-identical, the route's limit ${limit}, the handles' timeout`, async () => {
      const f = fakeBearer(decl, [bearerResponse(200, { ok: true }, { 'X-Thing': 'v', 'WWW-Authenticate': 'Bearer zz', 'Set-Cookie': 'a=b' })]);
      const res = await f.handles.http({ route, method: 'GET', path });
      expect(f.calls).toEqual([{ path, maxBytes: limit, timeoutMs: 20_000 }]);
      expect(res.status).toBe(200);
      expect(new TextDecoder().decode(res.body)).toBe('{"ok":true}');
      // Lowercased names; set-cookie and www-authenticate never reach a connector.
      expect(res.headers).toEqual({ 'content-type': 'application/json', 'x-thing': 'v' });
      expect(f.pending).toBe(0);
      expect(f.exhausted).toBe(0);
      expect(f.lines).toEqual([]);
      f.end();
    });
  }

  it('a status is returned, never thrown (the connector maps it); the transport host is the declaration\'s fixed host', async () => {
    for (const [decl, host] of [[GRAPH, 'graph.microsoft.com'], [GMAIL, 'gmail.googleapis.com']] as const) {
      const f = fakeBearer(decl, [bearerResponse(404, ''), bearerResponse(429, '', { 'Retry-After': '7' })]);
      expect(f.transport.host).toBe(host);
      const route = decl === GRAPH ? 'well-known' : 'labels';
      const path = decl === GRAPH ? '/v1.0/me/mailFolders/archive?$select=id,displayName' : '/gmail/v1/users/me/labels';
      expect((await f.handles.http({ route, method: 'GET', path })).status).toBe(404);
      const r = await f.handles.http({ route, method: 'GET', path });
      expect(r.status).toBe(429);
      expect(r.headers['retry-after']).toBe('7');
      f.end();
    }
  });
});

describe('fakeBearer: refused requests never reach the script', () => {
  const graphGet = (patch: Partial<HttpRequest>): HttpRequest => ({ route: 'message-meta', method: 'GET', path: '/v1.0/me/messages/AAMk?$select=id', ...patch });
  const CASES: readonly (readonly [string, ConnectorManifestDecl, HttpRequest, string])[] = [
    ['an undeclared route', GRAPH, graphGet({ route: 'contacts' }), 'route_refused'],
    ['a path outside the route\'s pattern', GRAPH, graphGet({ route: 'folders', path: '/v1.0/me/contacts' }), 'route_refused'],
    ['a dot-segment traversal', GRAPH, graphGet({ path: '/v1.0/me/messages/../mailFolders' }), 'route_refused'],
    ['an encoded traversal', GRAPH, graphGet({ path: '/v1.0/me/messages/%2E%2E' }), 'route_refused'],
    ['an undeclared query key', GRAPH, graphGet({ path: '/v1.0/me/messages/AAMk?$select=id&$format=x' }), 'route_refused'],
    ['another host', GRAPH, graphGet({ host: 'graph.example.net' }), 'host_refused'],
    ['the other provider\'s host', GRAPH, graphGet({ host: 'gmail.googleapis.com' }), 'host_refused'],
    ['another method', GRAPH, graphGet({ method: 'POST' }), 'route_refused'],
    ['a caller header', GRAPH, graphGet({ headers: { authorization: 'Bearer zz' } }), 'route_refused'],
    ['a harmless-looking caller header', GRAPH, graphGet({ headers: { prefer: 'outlook.body-content-type="text"' } }), 'route_refused'],
    ['a body', GRAPH, graphGet({ body: 'x' }), 'route_refused'],
    ['a Gmail id outside the class', GMAIL, { route: 'message', method: 'GET', path: '/gmail/v1/users/me/messages/XYZ' }, 'route_refused'],
    ['a Graph route name on Gmail', GMAIL, { route: 'folders', method: 'GET', path: '/gmail/v1/users/me/labels' }, 'route_refused'],
    ['a Gmail path under the Graph route', GRAPH, { route: 'folders', method: 'GET', path: '/gmail/v1/users/me/labels' }, 'route_refused'],
  ];
  for (const [label, decl, req, reason] of CASES) {
    it(`${decl.id}: ${label} → internal{${reason}}, nothing sent`, async () => {
      const f = fakeBearer(decl, () => { throw new Error('the script must not be reached'); });
      const e = await refusal(f.handles.http(req));
      expect({ code: e.code, detail: e.detail }).toEqual({ code: 'internal', detail: { reason } });
      expect(f.calls).toEqual([]);
      // One closed refusal line: the code and a rule, never a value of the request.
      expect(f.lines).toHaveLength(1);
      expect(JSON.parse(f.lines[0]!)).toMatchObject({ level: 'warn', event: 'upstream', code: reason });
      expect(f.lines[0]).not.toContain('zz');
      f.end();
    });
  }

  it('a transport pinned to another host than the endpoint\'s refuses every request (host_refused), nothing sent', async () => {
    const f = fakeBearer(GRAPH, [bearerResponse(200, {})], { host: 'graph.example.net' });
    const e = await refusal(f.handles.http(graphGet({})));
    expect({ code: e.code, detail: e.detail }).toEqual({ code: 'internal', detail: { reason: 'host_refused' } });
    expect(f.calls).toEqual([]);
    expect(f.pending).toBe(1);
  });
});

describe('fakeBearer: recording, the end of the call, the deadline and the script forms', () => {
  it('calls are recorded in order (sequential and concurrent), each before its answer', async () => {
    const seen: string[] = [];
    const f = fakeBearer(GMAIL, (path) => { seen.push(path); return bearerResponse(200, { path }); });
    const p = (id: string): string => `/gmail/v1/users/me/messages/${id}?format=minimal`;
    await f.handles.http({ route: 'labels', method: 'GET', path: '/gmail/v1/users/me/labels' });
    await Promise.all(['aaaaaa', 'bbbbbb', 'cccccc'].map((id) => f.handles.http({ route: 'message', method: 'GET', path: p(id) })));
    expect(f.calls.map((c) => c.path)).toEqual(['/gmail/v1/users/me/labels', p('aaaaaa'), p('bbbbbb'), p('cccccc')]);
    expect(seen).toEqual(f.calls.map((c) => c.path));
    expect(Object.isFrozen(f.calls[0])).toBe(true);
  });

  it('after end() every handle refuses with internal{session_closed}; nothing more is sent', async () => {
    for (const decl of [GRAPH, GMAIL]) {
      const f = fakeBearer(decl, [bearerResponse(200, {}), bearerResponse(200, {})]);
      const req: HttpRequest = decl === GRAPH ? { route: 'folders', method: 'GET', path: '/v1.0/me/mailFolders' } : { route: 'labels', method: 'GET', path: '/gmail/v1/users/me/labels' };
      await f.handles.http(req);
      f.end();
      f.end();
      const e = await refusal(f.handles.http(req));
      expect({ code: e.code, detail: e.detail }).toEqual({ code: 'internal', detail: { reason: 'session_closed' } });
      await expect(f.handles.cache.get('k')).rejects.toMatchObject({ code: 'internal', detail: { reason: 'session_closed' } });
      expect(f.handles.signal.aborted).toBe(true);
      expect(f.calls).toHaveLength(1);
      expect(f.pending).toBe(1);
    }
  });

  it('the timeout is min(the declaration\'s requestMs, the time left); a passed deadline refuses before sending', async () => {
    const clock = new FakeClock();
    const f = fakeBearer(GRAPH, () => bearerResponse(200, {}), { clock, deadlineMs: 30_000 });
    const req: HttpRequest = { route: 'folders', method: 'GET', path: '/v1.0/me/mailFolders' };
    expect(f.deadlineAt).toBe(clock.now() + 30_000);
    expect(f.handles.deadlineAt).toBe(f.deadlineAt);
    await f.handles.http(req);
    clock.advance(25_000);
    await f.handles.http(req);
    clock.advance(5_000);
    const e = await refusal(f.handles.http(req));
    expect({ code: e.code, detail: e.detail }).toEqual({ code: 'upstream_unavailable', detail: { reason: 'deadline' } });
    expect(f.calls.map((c) => c.timeoutMs)).toEqual([20_000, 5_000]);
  });

  it('queue entries: a response, a function for one request, a thrown error; an empty queue answers FakeBearerExhausted', async () => {
    const relink = new BridgeError('disabled', { reason: 'relink_required' });
    const f = fakeBearer(GMAIL, [bearerResponse(200, 'a'), (path, o) => bearerResponse(201, `${path}|${o.maxBytes}`), relink, new Error('socket')]);
    const req: HttpRequest = { route: 'labels', method: 'GET', path: '/gmail/v1/users/me/labels' };
    expect((await f.handles.http(req)).status).toBe(200);
    const second = await f.handles.http(req);
    expect(new TextDecoder().decode(second.body)).toBe(`/gmail/v1/users/me/labels|${JSON_MAX}`);
    // A BridgeError from the transport passes by identity; anything else becomes upstream_unavailable{network}.
    expect(await refusal(f.handles.http(req))).toBe(relink);
    expect(await refusal(f.handles.http(req))).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'network' } });
    expect(f.exhausted).toBe(0);
    expect(await refusal(f.handles.http(req))).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'network' } });
    expect(f.exhausted).toBe(1);
    expect(f.calls).toHaveLength(5);
    expect(new FakeBearerExhausted()).toBeInstanceOf(Error);
  });

  it('an oversized answer is refused by the handle (too_large), after the transport was asked with the route\'s limit', async () => {
    const f = fakeBearer(GRAPH, [bearerResponse(200, new Uint8Array(JSON_MAX + 1))]);
    const e = await refusal(f.handles.http({ route: 'folders', method: 'GET', path: '/v1.0/me/mailFolders' }));
    expect(e.code).toBe('too_large');
    expect(f.calls).toEqual([{ path: '/v1.0/me/mailFolders', maxBytes: JSON_MAX, timeoutMs: 20_000 }]);
  });

  it('defaults: a read call, not writable, the m365 account, settings {}; recordError is forwarded only when given', () => {
    const hook = (): void => {};
    const f = fakeBearer(GRAPH, [], { recordError: hook });
    expect(f.input.recordError).toBe(hook);
    expect(f.input.callKind).toBe('read');
    expect(f.input.writable).toBe(false);
    expect(f.handles.mode).toEqual({ read: true, write: false });
    expect(f.handles.account).toEqual(BEARER_ACCOUNT);
    expect(f.handles.settings).toEqual({});
    expect(f.input.transports).toEqual({ bearer: f.transport });
    expect('recordError' in fakeBearer(GMAIL, []).input).toBe(false);
  });

  it('a declaration without a fixed bearer host needs `host`; one that does not compile throws', () => {
    const noBearer = { ...GRAPH, egress: { http: [{ ...GRAPH.egress.http![0]!, auth: 'basic' }] } } as unknown as ConnectorManifestDecl;
    expect(() => fakeBearer({ ...GRAPH, id: 'Bad Id' } as ConnectorManifestDecl, [])).toThrow(/does not compile/);
    expect(() => fakeBearer(noBearer, [])).toThrow();
  });
});
