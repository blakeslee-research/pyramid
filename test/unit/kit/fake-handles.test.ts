// fakeHandles (test/kit/fake-handles.ts) and FakeClock (test/kit/fake-clock.ts): REAL connector handles over the
// scripted IMAP world, with one call-scoped session, recordings, and the fake clock linked to the session's deadline.
import { describe, expect, it } from 'vitest';
import { icloudMail } from '../../../src/connectors/icloud-mail/manifest';
import { imap as imapDecl } from '../../../src/connectors/imap/manifest';
import { BridgeError } from '../../../src/core/errors';
import type { ConnectorManifestDecl, ImapWriteSession } from '../../../src/gateway/contract';
import { FakeClock, KIT_EPOCH } from '../../kit/fake-clock';
import { fakeHandles, KIT_DEADLINE_MS } from '../../kit/fake-handles';
import { ICLOUD_CAPABILITIES } from '../../kit/scripted-imap-server';
import type { MailWorldSeed } from '../../../src/categories/mail/conformance';

const SEED: MailWorldSeed = {
  capabilities: ICLOUD_CAPABILITIES,
  canaries: ['zqKITcanary'],
  mailboxes: [
    { name: 'INBOX', delimiter: '/', attributes: [], uidValidity: 5, listed: true, messages: [] },
    { name: 'Drafts', delimiter: '/', attributes: [], uidValidity: 6, listed: true, messages: [] },
  ],
};

async function caught(p: Promise<unknown>): Promise<BridgeError> {
  try {
    await p;
  } catch (e) {
    if (e instanceof BridgeError) return e;
    throw e;
  }
  throw new Error('expected a BridgeError');
}

describe('FakeClock', () => {
  it('starts at the kit epoch, advances, sets and tells its listeners', () => {
    const c = new FakeClock();
    expect(c.now()).toBe(KIT_EPOCH);
    const seen: number[] = [];
    const off = c.onChange((n) => seen.push(n));
    c.advance(5);
    c.set(KIT_EPOCH + 100);
    off();
    c.advance(1);
    expect(seen).toEqual([KIT_EPOCH + 5, KIT_EPOCH + 100]);
    expect(() => c.advance(-1)).toThrow();
  });
});

describe('fakeHandles', () => {
  it('builds the real, frozen handles: the account, the deadline from the clock, an IMAP handle, no HTTP transport', async () => {
    const f = fakeHandles(icloudMail, { seed: SEED, deadlineMs: 30_000 });
    expect(Object.isFrozen(f.handles) && Object.isFrozen(f.real)).toBe(true);
    expect(f.handles.account.id).toBe('icloud');
    expect(f.handles.deadlineAt).toBe(f.clock.now() + 30_000);
    expect(typeof f.handles.imap).toBe('function');
    const e = await caught(f.handles.http({ route: 'x', method: 'GET', path: '/' }));
    expect([e.code, e.detail.reason]).toEqual(['internal', 'route_refused']);
    expect(f.calls).toEqual([{ kind: 'http', name: 'x', target: null, refused: 'route_refused' }]);
    await f.end();
    expect(fakeHandles(icloudMail).handles.deadlineAt - KIT_EPOCH).toBe(KIT_DEADLINE_MS);
  });

  it('one session per instance: two h.imap calls share one login and one folder memo; end() logs out', async () => {
    const f = fakeHandles(icloudMail, { seed: SEED });
    const imap = f.handles.imap!;
    await imap('read', async (s) => s.folders());
    await imap('write', async (s) => { await s.folders(); await s.select('INBOX'); });
    expect(f.server.connections).toBe(1);
    expect(f.world.commands().map((c) => c.verb)).toEqual(['AUTHENTICATE', 'LIST', 'SELECT']);
    expect(f.world.timeline().map((c) => c.verb)).toEqual(['AUTHENTICATE', 'cache.get', 'LIST', 'cache.put', 'SELECT']);
    expect(f.calls.map((c) => [c.kind, c.name, c.target])).toEqual([['imap', 'folders', null], ['imap', 'folders', null], ['imap', 'select', 'INBOX']]);
    await f.end();
    expect(f.world.commands().map((c) => c.verb).at(-1)).toBe('LOGOUT');
    expect(f.world.folderCacheHeld()).toBe(true);
  });

  it('a read call: h.imap("write") is refused internal{read_session} and nothing connects; a read facade has no write method', async () => {
    const f = fakeHandles(icloudMail, { seed: SEED, mode: 'read' });
    const e = await caught(f.handles.imap!('write', async () => 1));
    expect([e.code, e.detail.reason]).toEqual(['internal', 'read_session']);
    expect(f.server.connections).toBe(0);
    const keys = await f.handles.imap!('read', async (s) => Object.keys(s));
    expect(keys).not.toContain('select');
    await f.end();
    const w = fakeHandles(icloudMail, { seed: SEED, mode: 'write' });
    expect(await w.handles.imap!('read', async (s) => 'select' in s)).toBe(false);   // a read facade over the write session
    await w.end();
  });

  it('after end(): every handle refuses, the use is recorded, and the session is closed', async () => {
    const f = fakeHandles(icloudMail, { seed: SEED });
    let kept: ImapWriteSession | null = null;
    await f.handles.imap!('write', async (s) => { kept = s; });
    await f.end();
    const e = await caught(f.handles.imap!('read', async () => 1));
    expect([e.code, e.detail.reason]).toEqual(['internal', 'session_closed']);
    // The facade refuses synchronously once its h.imap callback returned.
    const late = await caught(Promise.resolve().then(() => kept!.select('INBOX')));
    expect([late.code, late.detail.reason]).toEqual(['internal', 'session_closed']);
    expect(f.usedAfterEnd).toEqual(['imap']);
    expect(f.calls.at(-1)).toEqual({ kind: 'imap', name: 'h.imap', target: null, refused: 'ended' });
    expect(f.ended).toBe(true);
  });

  it('the fake clock passing the deadline aborts the session: the next command is refused, the handles\' signal aborts', async () => {
    const f = fakeHandles(icloudMail, { seed: SEED, deadlineMs: 10_000 });
    await f.handles.imap!('read', async (s) => {
      await s.status('INBOX');
      f.world.advance(10_000);
      const e = await caught(s.status('Drafts'));
      expect([e.code, e.detail.reason]).toEqual(['upstream_unavailable', 'deadline']);
    });
    expect(f.handles.signal.aborted).toBe(true);
    expect(f.world.commands().filter((c) => c.verb === 'STATUS')).toHaveLength(1);
    await f.end();
    // A slow command: the world advances the clock when it receives the verb.
    const g = fakeHandles(icloudMail, { seed: SEED, deadlineMs: 10_000 });
    g.world.advanceOn('STATUS', 4_000);
    await g.handles.imap!('read', async (s) => { await s.status('INBOX'); });
    expect(g.handles.deadlineAt - g.handles.now()).toBe(6_000);
    await g.end();
  });

  it('records attempted log events (own data only, getters unrun) and the cache port; log lines are captured', async () => {
    const f = fakeHandles(icloudMail, { seed: SEED });
    f.handles.log.event('page', { count: 3 });
    f.handles.log.event('page', { reason: 'zqKITcanary' });   // dropped by the real handle, still recorded as attempted
    let ran = 0;
    f.handles.log.event('page', Object.defineProperty({}, 'reason', { get: () => { ran++; return 'x'; }, enumerable: true }));
    expect(ran).toBe(0);
    expect(f.world.connectorLogAttempts()).toEqual([
      JSON.stringify({ code: 'page', fields: { count: '3' } }), JSON.stringify({ code: 'page', fields: { reason: 'zqKITcanary' } }),
      JSON.stringify({ code: 'page', fields: { reason: '<accessor>' } }),
    ]);
    expect(f.world.logLines().filter((l) => l.includes('"code":"page"'))).toHaveLength(1);
    expect(f.world.logLines().join('\n')).not.toContain('zqKITcanary');
    await f.handles.cache.put('k1', 'v', 60);
    expect(await f.handles.cache.get('k1')).toBe('v');
    expect(f.calls.map((c) => [c.kind, c.name, c.target])).toEqual([['cache', 'put', 'icloud-mail:k1'], ['cache', 'get', 'icloud-mail:k1']]);
    await f.end();
  });

  it('the world facade: priming the folder cache serves the next listing without LIST', async () => {
    const f = fakeHandles(icloudMail, { seed: SEED });
    expect(f.world.folderCacheHeld()).toBe(false);
    f.world.primeFolderCache();
    expect(f.world.folderCacheHeld()).toBe(true);
    const names = await f.handles.imap!('read', async (s) => (await s.folders()).entries.map((e) => e.name));
    expect(names).toEqual(['INBOX', 'Drafts']);
    expect(f.world.commands().map((c) => c.verb)).toEqual(['AUTHENTICATE']);
    expect(f.world.canaries()).toEqual(['zqKITcanary']);
    expect(f.world.deadline()).toBe(f.handles.deadlineAt);
    await f.end();
  });

  it('the declaration is compiled and bound with the real checker: bad settings and a broken declaration throw', () => {
    expect(() => fakeHandles(imapDecl, { settings: {} })).toThrow(/settings do not parse/);
    expect(() => fakeHandles(imapDecl, { settings: { imapHost: 'bad host', smtpHost: 'smtp.example.com' } })).toThrow(/do not bind/);
    const ok = fakeHandles(imapDecl, { settings: { imapHost: 'imap.example.com', smtpHost: 'smtp.example.com' } });
    expect(ok.handles.settings).toEqual({ imapHost: 'imap.example.com', smtpHost: 'smtp.example.com' });
    const broken = { ...icloudMail, id: 'Bad Id' } as unknown as ConnectorManifestDecl;
    expect(() => fakeHandles(broken)).toThrow(/does not compile/);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// The bearer mode (fakeBearerHandles) and the IMAP world's core adapter (imapCoreWorld)
import { GMAIL_MAIL_SEED, GRAPH_MAIL_SEED, ICLOUD_MAIL_SEED } from '../../../src/categories/mail/conformance';
import { gmailMail } from '../../../src/connectors/gmail-mail/manifest';
import { graphMail } from '../../../src/connectors/graph-mail/manifest';
import { fakeBearerHandles, type HttpCoreErrorsLike, imapCoreWorld } from '../../kit/fake-handles';
import { scriptedGmailServer, scriptedGraphServer } from '../../kit/fake-http';

/** A spy with the recorder's members, to see how the bearer mode wires them (the kit's runs use production's). */
function recorderSpy(): HttpCoreErrorsLike & { readonly wrapped: number; readonly recorded: unknown[]; ended: boolean } {
  const recorded: unknown[] = [];
  const spy = {
    wrapped: 0, recorded, ended: false,
    wrap<A extends unknown[], R>(f: (...args: A) => Promise<R>): (...args: A) => Promise<R> {
      spy.wrapped++;
      return async (...args: A) => {
        try {
          return await f(...args);
        } catch (e) {
          if (e instanceof BridgeError) recorded.push(e);
          throw e;
        }
      };
    },
    record(e: BridgeError): void { recorded.push(e); },
    coreError(e: unknown): unknown { return recorded.includes(e) ? e : undefined; },
    end(): void { spy.ended = true; },
  };
  return spy;
}

describe('fakeBearerHandles: real handles and the real checker over a scripted provider', () => {
  it('sends only checked targets, on the declaration\'s host, with the route\'s limit and the handle\'s timeout; a target no route accepts never reaches the provider', async () => {
    const server = scriptedGraphServer(GRAPH_MAIL_SEED);
    const f = fakeBearerHandles(graphMail, { server, recorder: null });
    const res = await f.handles.http({ route: 'well-known', method: 'GET', path: '/v1.0/me/mailFolders/inbox?$select=id,displayName' });
    expect(res.status).toBe(200);
    expect(server.requests()).toEqual([{ route: 'well-known', path: '/v1.0/me/mailFolders/inbox?$select=id,displayName', maxBytes: 2_097_152, timeoutMs: 20_000 }]);
    const e = await caught(f.handles.http({ route: 'folders', method: 'GET', path: '/v1.0/users/victim/mailFolders' }));
    expect([e.code, e.detail.reason]).toEqual(['internal', 'route_refused']);
    expect(server.requests()).toHaveLength(1);
    expect(f.calls.map((c) => [c.name, c.refused])).toEqual([['well-known', null], ['folders', 'route_refused']]);
    await f.end();
  });

  it('the handle strips credential headers before the connector sees them; the world records the names it handed over', async () => {
    const server = scriptedGmailServer(GMAIL_MAIL_SEED);
    server.headerAt('*', 'set-cookie', `s=${server.token()}`);
    server.headerAt('*', 'www-authenticate', `Bearer token="${server.token()}"`);
    server.headerAt('*', 'x-ms-diagnostics', 'diag');
    const f = fakeBearerHandles(gmailMail, { server, recorder: null });
    expect(f.handles.account.id).toBe('gmail');
    const res = await f.handles.http({ route: 'labels', method: 'GET', path: '/gmail/v1/users/me/labels' });
    expect(Object.keys(res.headers).sort()).toEqual(['content-type', 'request-id', 'x-ms-diagnostics']);
    expect(f.world.responseHeadersSeen()).toEqual(Object.keys(res.headers));
    await f.end();
  });

  it('with a recorder: the transport goes through its wrap, an error raised below reaches it by identity, the handle\'s own refusals are handed to it, and end() ends it', async () => {
    const server = scriptedGraphServer(GRAPH_MAIL_SEED);
    server.redirectAt('folders', 1, 'https://evil.example/');
    const spy = recorderSpy();
    const f = fakeBearerHandles(graphMail, { server, recorder: spy });
    expect(spy.wrapped).toBe(1);
    const below = await caught(f.handles.http({ route: 'folders', method: 'GET', path: '/v1.0/me/mailFolders?$top=100' }));
    expect(below).toBe(server.raisedBelow()[0]);
    expect(f.coreError(below)).toBe(below);
    const refused = await caught(f.handles.http({ route: 'folders', method: 'GET', path: '/v1.0/me/contacts' }));
    expect(spy.recorded).toEqual([below, refused]);
    expect(spy.recorded[1]).toBe(refused);
    await f.end();
    expect(spy.ended).toBe(true);
    expect(f.coreError(new BridgeError('internal'))).toBe(undefined);
  });

  it('end(): every handle refuses, a use is recorded, nothing more reaches the provider; the clock drives the server and the deadline', async () => {
    const server = scriptedGraphServer(GRAPH_MAIL_SEED);
    server.slowAt('well-known', 1, 1_000);
    const f = fakeBearerHandles(graphMail, { server, recorder: null, deadlineMs: 5_000 });
    const t0 = f.world.now();
    await f.handles.http({ route: 'well-known', method: 'GET', path: '/v1.0/me/mailFolders/inbox' });
    expect(f.world.now() - t0).toBe(1_000);
    expect(f.world.deadline()).toBe(t0 + 5_000);
    await f.end();
    const e = await caught(f.handles.http({ route: 'well-known', method: 'GET', path: '/v1.0/me/mailFolders/drafts' }));
    expect(e.detail.reason).toBe('session_closed');
    expect(f.usedAfterEnd).toEqual(['http']);
    expect(f.lateRequests()).toBe(0);
    expect(server.requests()).toHaveLength(1);
  });

  it('the HTTP world\'s core counts: upstream, write and body requests, the inbox, a planted large message', async () => {
    const server = scriptedGraphServer(GRAPH_MAIL_SEED);
    const f = fakeBearerHandles(graphMail, { server, recorder: null });
    expect([f.world.provider(), f.world.inboxCount()]).toEqual(['graph', 7]);
    const id = f.world.plantLargeMessage();
    expect(f.world.inboxCount()).toBe(8);
    await f.handles.http({ route: 'message-raw', method: 'GET', path: `/v1.0/me/messages/${id}/$value` });
    await f.handles.http({ route: 'message-meta', method: 'GET', path: `/v1.0/me/messages/${id}?$select=id` });
    expect([f.world.upstreamRequests(), f.world.writeRequests(), f.world.bodyRequests()]).toEqual([2, 0, 1]);
    await f.end();
  });
});

describe('imapCoreWorld: the IMAP world as a core world', () => {
  it('keeps every IMAP world method and adds the core counts and a planted large message', async () => {
    const f = fakeHandles(icloudMail, { seed: ICLOUD_MAIL_SEED });
    const w = imapCoreWorld(f.world);
    expect(w.commands()).toEqual([]);
    expect(w.server).toBe(f.world.server);
    expect(w.inboxCount()).toBe(7);
    const local = w.plantLargeMessage();
    expect(w.inboxCount()).toBe(8);
    expect(w.messages('INBOX')?.at(-1)?.size).toBe(4 * 1024 * 1024 + 1);
    expect(typeof local).toBe('string');
    await f.handles.imap!('write', async (s) => { await (s as ImapWriteSession).select('INBOX'); });
    expect([w.upstreamRequests() > 0, w.writeRequests(), w.bodyRequests()]).toEqual([true, 1, 0]);
    await f.end();
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// S2: write mode of the bearer handles (writable, method/body/bodyType forwarding, the call state the draft inspectors read,
// a real write count); read mode refuses every write route before the transport.

describe('fakeBearerHandles in write mode', () => {
  const RAW = 'From: owner@work.example\r\nTo: friend@example.org\r\nSubject: Plan\r\nMessage-ID: <w@work.example>\r\n\r\nHello\r\n';

  it('a Graph draft reaches the provider only as the exact base64 of what the call composed; any other body is refused before the transport', async () => {
    const server = scriptedGraphServer(GRAPH_MAIL_SEED);
    const f = fakeBearerHandles(graphMail, { server, recorder: null, mode: 'write' });
    const other = await caught(f.handles.http({ route: 'draft-create', method: 'POST', path: '/v1.0/me/messages', body: btoa(RAW) }));
    expect([other.code, other.detail.reason]).toEqual(['internal', 'inspector_refused']);   // nothing composed yet
    expect(f.world.writeRequests()).toBe(0);
    const m = f.world.composeDraft(RAW);
    expect([m.mode, m.messageIdHeader, m.from, m.envelopeRecipients]).toEqual(['draft', '<w@work.example>', 'owner@work.example', ['friend@example.org']]);
    const res = await f.handles.http({ route: 'draft-create', method: 'POST', path: '/v1.0/me/messages', body: btoa(RAW) });
    expect(res.status).toBe(201);
    expect(f.world.writeRequests()).toBe(1);
    expect(f.world.createdDrafts().map((d) => d.raw)).toEqual([RAW]);
    const changed = await caught(f.handles.http({ route: 'draft-create', method: 'POST', path: '/v1.0/me/messages', body: btoa(`${RAW} `) }));
    expect(changed.detail.reason).toBe('inspector_refused');
    expect(f.world.writeRequests()).toBe(1);
    await f.end();
  });

  it('a Gmail draft may carry only a thread id the connector\'s threadRef answered in this call (read from the connector\'s answers)', async () => {
    const server = scriptedGmailServer(GMAIL_MAIL_SEED);
    const f = fakeBearerHandles(gmailMail, { server, recorder: null, mode: 'write' });
    f.world.composeDraft(RAW);
    const raw = btoa(RAW).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const draft = (thread: string): ReturnType<typeof f.handles.http> => f.handles.http({
      route: 'draft-create', method: 'POST', path: '/gmail/v1/users/me/drafts', body: JSON.stringify({ message: { raw, threadId: thread } }),
    });
    expect((await caught(draft('18c2f0a1b2c3d401'))).detail.reason).toBe('inspector_refused');
    f.recordAnswer({ method: 'threadRef', threw: false, value: '18c2f0a1b2c3d401' });
    expect((await draft('18c2f0a1b2c3d401')).status).toBe(200);
    expect((await caught(draft('18c2f0a1b2c3d402'))).detail.reason).toBe('inspector_refused');
    expect(f.world.createdDrafts().map((d) => d.threadId)).toEqual(['18c2f0a1b2c3d401']);
    await f.end();
  });

  // S2 (review finding C-2): the kit's read call is now built as production builds one for a writable binding, so its write
  // route is refused as internal{route_refused} (write_in_read_call); it was disabled{read_only}, which production answers
  // only for a binding that may not write (`writable: false`, the second half).
  it('write routes in read mode are refused by the handle as production refuses them, and no write ever reaches the provider', async () => {
    for (const [decl, server, route, method, path, body] of [
      [graphMail, scriptedGraphServer(GRAPH_MAIL_SEED), 'message-flags', 'PATCH', '/v1.0/me/messages/AAMkMsg0002', '{"isRead":true}'],
      [gmailMail, scriptedGmailServer(GMAIL_MAIL_SEED), 'message-trash', 'POST', '/gmail/v1/users/me/messages/18c2f0a1b2c3d402/trash', undefined],
    ] as const) {
      const f = fakeBearerHandles(decl, { server, recorder: null });
      const e = await caught(f.handles.http({ route, method, path, ...(body !== undefined ? { body } : {}) }));
      expect([e.code, e.detail.reason]).toEqual(['internal', 'route_refused']);
      expect(JSON.parse(f.logs.at(-1)!).reason).toBe('write_in_read_call');
      expect([f.world.writeRequests(), f.world.upstreamRequests()]).toEqual([0, 0]);
      await f.end();
    }
  });

  it('a read call of a binding that may not write (writable: false) refuses a write route as disabled{read_only}, as production does', async () => {
    for (const [decl, server, route, method, path, body] of [
      [graphMail, scriptedGraphServer(GRAPH_MAIL_SEED), 'message-flags', 'PATCH', '/v1.0/me/messages/AAMkMsg0002', '{"isRead":true}'],
      [gmailMail, scriptedGmailServer(GMAIL_MAIL_SEED), 'message-trash', 'POST', '/gmail/v1/users/me/messages/18c2f0a1b2c3d402/trash', undefined],
    ] as const) {
      const f = fakeBearerHandles(decl, { server, recorder: null, writable: false });
      const e = await caught(f.handles.http({ route, method, path, ...(body !== undefined ? { body } : {}) }));
      expect([e.code, e.detail.reason]).toEqual(['disabled', 'read_only']);
      expect([f.world.writeRequests(), f.world.upstreamRequests()]).toEqual([0, 0]);
      await f.end();
    }
  });
});
