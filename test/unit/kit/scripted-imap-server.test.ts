// The scripted IMAP world of the conformance kit (test/kit/scripted-imap-server.ts) under the REAL session layer and the
// REAL IMAP client: every command the client issues is answered from the world, every behaviour switch does what the
// mail conformance cases rely on, and every command is recorded.
import { describe, expect, it } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import type { MailWorldSeed } from '../../../src/categories/mail/conformance';
import { icloudSessionAccount } from '../../../src/gateway/accounts';
import type { ImapReadSession, ImapWriteSession } from '../../../src/gateway/contract';
import { withImapSession, type ImapSession } from '../../../src/gateway/sessions/imap';
import { FakeState } from '../../fakes/fake-state';
import { createTestDeps, TEST_PASSWORD } from '../../fakes/test-deps';
import { ICLOUD_CAPABILITIES, ScriptedImapServer, scriptedImapServer } from '../../kit/scripted-imap-server';

const MSG = (subject: string, body: string): string =>
  `From: Alice <alice@example.org>\r\nTo: owner@icloud.com\r\nSubject: ${subject}\r\nDate: Tue, 10 Nov 2026 12:00:00 +0000\r\n`
  + `Message-ID: <${subject.replace(/\W/g, '')}@example.org>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n${body}\r\n`;
/** "Ärger" from code points. */
const AERGER = `${String.fromCharCode(0xc4)}rger`;

const SEED: MailWorldSeed = {
  capabilities: ICLOUD_CAPABILITIES,
  canaries: [],
  mailboxes: [
    { name: 'INBOX', delimiter: '/', attributes: ['\\HasNoChildren'], uidValidity: 7, listed: true, messages: [
      { uid: 1, flags: ['\\Seen'], internalDate: '01-Nov-2026 09:00:00 +0000', raw: MSG('Lunch plans', 'noon?'), size: null },
      { uid: 2, flags: [], internalDate: '05-Nov-2026 09:00:00 +0000', raw: MSG('Invoice', 'pay me'), size: null },
      { uid: 4, flags: ['\\Flagged'], internalDate: '09-Nov-2026 09:00:00 +0000', raw: MSG('Lunch again', 'tomorrow'), size: 5_000_000 },
    ] },
    { name: 'Archive', delimiter: '/', attributes: ['\\HasNoChildren'], uidValidity: 9, listed: true, messages: [] },
    { name: AERGER, delimiter: '/', attributes: ['\\HasNoChildren'], uidValidity: 11, listed: true, messages: [] },
    { name: 'Hidden', delimiter: '/', attributes: [], uidValidity: 13, listed: false, messages: [] },
  ],
};

async function run<T>(server: ScriptedImapServer, kind: 'read' | 'write', work: (s: ImapSession<ImapWriteSession>) => Promise<T>): Promise<T> {
  const t = createTestDeps({ connect: server.connect, state: new FakeState() });
  return withImapSession(t.deps, t.sctx, icloudSessionAccount(t.deps), kind, work as (s: ImapSession<ImapReadSession>) => Promise<T>);
}

async function caught(p: Promise<unknown>): Promise<BridgeError> {
  try {
    await p;
  } catch (e) {
    if (e instanceof BridgeError) return e;
    throw e;
  }
  throw new Error('expected a BridgeError');
}

describe('the world answers the real client', () => {
  it('login, LIST (decoded names, unlisted mailbox absent), STATUS, EXAMINE, SEARCH, the listing FETCH, size and body', async () => {
    const w = scriptedImapServer(SEED);
    const r = await run(w, 'read', async (s) => {
      const view = await s.folders();
      const st = await s.imap.status('INBOX');
      const sel = await s.imap.examine('inbox');
      const found = await s.imap.search({ subject: 'lunch' }, 10);
      const sums = await s.imap.fetchSummaries(found.uids, { snippetBytes: 8 });
      const size = await s.imap.fetchSize(4);
      const body = await s.imap.fetchBody(1);
      const partial = await s.imap.fetchBody(1, { partialBytes: 4 });
      return { names: view.entries.map((e) => e.name), st, sel, found, sums, size, body: new TextDecoder().decode(body!), partial: partial!.byteLength };
    });
    expect(r.names).toEqual(['INBOX', 'Archive', AERGER]);
    expect(r.st).toEqual({ messages: 3, unseen: 2, uidValidity: 7 });
    expect(r.sel).toMatchObject({ name: 'INBOX', mode: 'examine', uidValidity: 7, exists: 3 });
    expect(r.found).toEqual({ uids: [4, 1], more: false, total: 2 });
    expect(r.sums.map((m) => [m.uid, m.flags, m.size, m.internalDate])).toEqual([
      [4, ['\\Flagged'], 5_000_000, '09-Nov-2026 09:00:00 +0000'], [1, ['\\Seen'], new TextEncoder().encode(MSG('Lunch plans', 'noon?')).byteLength, '01-Nov-2026 09:00:00 +0000'],
    ]);
    expect(new TextDecoder().decode(r.sums[1]!.header!)).toContain('Subject: Lunch plans\r\n');
    expect(r.sums[1]!.snippet!.byteLength).toBe(8);
    expect(r.size).toBe(5_000_000);
    expect(r.body).toBe(MSG('Lunch plans', 'noon?'));
    expect(r.partial).toBe(4);
    expect(w.commands().map((c) => c.verb)).toEqual([
      'AUTHENTICATE', 'LIST', 'STATUS', 'EXAMINE', 'UID SEARCH', 'UID FETCH', 'UID FETCH', 'UID FETCH', 'UID FETCH', 'LOGOUT',
    ]);
    // No credential is recorded.
    expect(JSON.stringify(w.commands())).not.toContain(btoa(TEST_PASSWORD).slice(0, 8));
    expect(w.commands()[0]!.args).toBe('');
  });

  it('search criteria: dates, flags, UID ranges and a non-ASCII term sent as a literal', async () => {
    const w = scriptedImapServer(SEED);
    const r = await run(w, 'read', async (s) => {
      await s.imap.examine('INBOX');
      return [
        await s.imap.search({ since: '2026-11-05' }, 10), await s.imap.search({ before: '2026-11-05' }, 10),
        await s.imap.search({ unseen: true }, 10), await s.imap.search({ flagged: true }, 10),
        await s.imap.search({ uidBelow: 4 }, 1), await s.imap.search({ text: AERGER }, 10), await s.imap.search({ from: 'alice', to: 'owner' }, 10),
      ].map((x) => x.uids);
    });
    expect(r).toEqual([[4, 2], [1], [4, 2], [4], [2], [], [4, 2, 1]]);
    expect(w.sent('UID SEARCH')[5]!.args).toBe('CHARSET UTF-8 TEXT {6}');
  });

  it('writes: SELECT, STORE, MOVE with COPYUID, the COPY fallback, EXPUNGE and APPEND with APPENDUID', async () => {
    const w = scriptedImapServer({ ...SEED, capabilities: [...ICLOUD_CAPABILITIES, 'MOVE'] });
    const r = await run(w, 'write', async (s) => {
      await s.imap.select('INBOX');
      await s.imap.storeFlags([1, 2], '+', ['\\Flagged']);
      await s.imap.storeFlags([1], '-', ['\\Seen']);
      const moved = await s.imap.move([2], 'Archive');
      const appended = await s.imap.append(AERGER, new TextEncoder().encode(MSG('Draft', 'x')), ['\\Seen', '\\Draft']);
      return { moved, appended };
    });
    expect(r.moved).toEqual({ method: 'move', uidValidity: 9, newUids: [[2, 1]] });
    expect(r.appended).toEqual({ uidValidity: 11, uid: 1 });
    expect(w.messages('INBOX')!.map((m) => [m.uid, m.flags])).toEqual([[1, ['\\Flagged']], [4, ['\\Flagged']]]);
    expect(w.messages('Archive')!.map((m) => [m.uid, m.flags])).toEqual([[1, ['\\Flagged']]]);
    expect(w.messages(AERGER)!.map((m) => m.flags)).toEqual([['\\Seen', '\\Draft']]);

    const c = scriptedImapServer(SEED);   // no MOVE: the UIDPLUS fallback
    const moved = await run(c, 'write', async (s) => { await s.imap.select('INBOX'); return s.imap.move([1, 2], 'Archive'); });
    expect(moved).toEqual({ method: 'copy', uidValidity: 9, newUids: [[1, 1], [2, 2]] });
    expect(c.commands().map((x) => x.verb).slice(2, 5)).toEqual(['UID COPY', 'UID STORE', 'UID EXPUNGE']);
    expect(c.messages('INBOX')!.map((m) => m.uid)).toEqual([4]);
  });
});

describe('behaviour switches', () => {
  it('a mailbox that vanishes right after LIST; a refused STATUS (NO, BAD)', async () => {
    const w = scriptedImapServer(SEED);
    w.vanishAfterList('Archive');
    w.failStatus('INBOX', 'no');
    w.failStatus(AERGER, 'bad');
    const r = await run(w, 'read', async (s) => {
      const names = (await s.folders()).entries.map((e) => e.name);
      return { names, e1: await caught(s.imap.examine('Archive')), e2: await caught(s.imap.status('INBOX')), e3: await caught(s.imap.status(AERGER)), usable: s.imap.usable };
    });
    expect(r.names).toContain('Archive');
    expect([r.e1.code, r.e1.detail.reason]).toEqual(['not_found', 'mailbox']);
    expect([r.e2.code, r.e2.detail.reason]).toEqual(['not_found', 'mailbox']);
    expect([r.e3.code, r.e3.detail.reason, r.usable]).toEqual(['upstream_unavailable', 'status_rejected', true]);
  });

  it('a dropped connection: the n-th occurrence of a verb gets EOF, the client is unusable afterwards', async () => {
    const w = scriptedImapServer(SEED);
    w.dropAt('STATUS', 2);
    const r = await run(w, 'read', async (s) => {
      await s.imap.status('INBOX');
      const e = await caught(s.imap.status('Archive'));
      return { code: e.code, usable: s.imap.usable };
    });
    expect(r).toEqual({ code: 'upstream_unavailable', usable: false });
    expect(w.sent('STATUS')).toHaveLength(2);
  });

  it('COPY without COPYUID, with an entry left out; APPEND without APPENDUID; a listing without RFC822.SIZE', async () => {
    const w = scriptedImapServer(SEED);
    w.copyUid('full', [2]);
    w.appendUid(false);
    w.listingWithoutSize();
    const r = await run(w, 'write', async (s) => {
      await s.imap.select('INBOX');
      const sums = await s.imap.fetchSummaries([1]);
      const moved = await s.imap.move([1, 2], 'Archive');
      const appended = await s.imap.append('Archive', new TextEncoder().encode(MSG('x', 'y')), ['\\Seen']);
      return { size: sums[0]!.size, moved, appended };
    });
    expect(r).toEqual({ size: null, moved: { method: 'copy', uidValidity: 9, newUids: [[1, 1]] }, appended: null });
    expect(w.messages('INBOX')!.map((m) => m.uid)).toEqual([2, 4]);   // 2 was not copied, so not expunged

    const n = scriptedImapServer(SEED);
    n.copyUid('none');
    const moved = await run(n, 'write', async (s) => { await s.imap.select('INBOX'); return s.imap.move([1], 'Archive'); });
    expect(moved).toEqual({ method: 'copy', uidValidity: null, newUids: [] });
  });

  it('a refused command (NO, BAD, per mailbox) and a slow command that calls the clock hook', async () => {
    const w = scriptedImapServer(SEED);
    w.failCommand('UID STORE', 'no', 'INBOX');
    w.failCommand('SELECT', 'bad', 'Archive');
    const advanced: number[] = [];
    w.hooks = { advance: (ms) => advanced.push(ms) };
    w.advanceOn('SELECT', 1234);
    const r = await run(w, 'write', async (s) => {
      await s.imap.select('INBOX');
      const e1 = await caught(s.imap.storeFlags([1], '+', ['\\Seen']));
      const e2 = await caught(s.imap.select('Archive'));
      return [e1.code, e1.detail.reason, e2.code, e2.detail.reason];
    });
    expect(r).toEqual(['upstream_unavailable', 'store_rejected', 'upstream_unavailable', 'select_rejected']);
    expect(advanced).toEqual([1234, 1234]);
  });

  it('an unlisted mailbox exists for SELECT and STATUS; a missing one is NONEXISTENT / TRYCREATE', async () => {
    const w = scriptedImapServer(SEED);
    const r = await run(w, 'write', async (s) => {
      const st = await s.imap.status('Hidden');
      const e1 = await caught(s.imap.examine('Ghost'));
      await s.imap.select('INBOX');
      const e2 = await caught(s.imap.move([1], 'Ghost'));
      const e3 = await caught(s.imap.append('Ghost', new TextEncoder().encode('a'), []));
      return [st.uidValidity, e1.code, e2.code, e2.detail.reason, e3.code];
    });
    expect(r).toEqual([13, 'not_found', 'not_found', 'mailbox', 'not_found']);
  });

  it('a read session never sends a write: the client refuses before the world sees anything (SEC-100)', async () => {
    const w = scriptedImapServer(SEED);
    const e = await caught(run(w, 'read', async (s) => (s.imap as unknown as ImapWriteSession).select?.('INBOX') ?? Promise.reject(new BridgeError('internal', { reason: 'read_session' }))));
    expect(e.detail.reason).toBe('read_session');
    expect(w.commands().map((c) => c.verb)).toEqual(['AUTHENTICATE', 'LOGOUT']);
  });
});
