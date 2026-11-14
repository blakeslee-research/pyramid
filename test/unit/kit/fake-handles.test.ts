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
