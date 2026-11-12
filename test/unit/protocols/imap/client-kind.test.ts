// The IMAP client's session kind (SEC-100, GATEWAY-P4b plan §4(c)). A client is created for a 'read' or a 'write'
// session. In a read session every state-changing command (STORE, COPY, MOVE, the uid expunge, APPEND: anything the
// client's single write chokepoint `exec` runs with `write: true`) and SELECT are refused with internal{read_session}
// BEFORE anything reaches the wire: the scripted transport records not one byte for them. Everything a read flow uses
// (EXAMINE, SEARCH, FETCH, STATUS, LIST, CAPABILITY, LOGOUT) works as before, and a write session's transcript is
// exactly today's.
import { describe, expect, it } from 'vitest';
import { BridgeError } from '../../../../src/core/errors';
import {
  buildAppend, buildUidCopy, buildUidExpunge, buildUidMove, buildUidStoreDeleted, buildUidStoreFlags, type Command,
} from '../../../../src/protocols/imap/commands';
import { IMAP_DEFAULTS, ImapClient, type ImapClientOptions } from '../../../../src/protocols/imap/client';
import { ScriptedTransport, type ScriptStep } from '../../../fakes/scripted-transport';
import { ICLOUD_LIST, ICLOUD_USER, icloudLogin } from '../../../fixtures/mail/imap/icloud';
import {
  append, bytes, copyMove, fetchBody, fetchSize, fetchSummaries, list, logout, move, MOVE_CAPS, open, PW, search, status, store, Tags, UV,
} from '../../mail/helpers';

const BASE = { ...IMAP_DEFAULTS, commandTimeoutMs: 2_000 } as const;
const MSG = 'From: a@example.org\r\nTo: b@example.org\r\nSubject: hi\r\nMessage-ID: <1@example.org>\r\n\r\nbody\r\n';
const enc = new TextEncoder();

interface Harness { t: ScriptedTransport; c: ImapClient }

async function session(kind: 'read' | 'write', steps: ScriptStep[], caps?: string): Promise<Harness> {
  const t = new ScriptedTransport([...icloudLogin(PW, caps), ...steps]);
  const c = new ImapClient(t, { ...BASE, kind });
  await c.greeting();
  await c.login(ICLOUD_USER, PW);
  return { t, c };
}

async function caught(p: Promise<unknown>): Promise<BridgeError> {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(BridgeError);
    return e as BridgeError;
  }
  throw new Error('expected a rejection');
}

/** The client's private chokepoint, reached directly so every write builder can be shown to stop there. */
function exec(c: ImapClient, command: Command, o: { write?: boolean }): Promise<unknown> {
  return (c as unknown as { exec(cmd: Command, opts: { write?: boolean }): Promise<unknown> }).exec(command, o);
}

const READ_SESSION = { code: 'internal', detail: { reason: 'read_session' } };

describe('construction', () => {
  it('the kind is required, must be read or write, and is fixed', () => {
    for (const kind of [undefined, '', 'READ', 'admin', 1, null]) {
      expect(() => new ImapClient(new ScriptedTransport([]), { ...BASE, kind } as unknown as ImapClientOptions), String(kind)).toThrow(BridgeError);
    }
    const r = new ImapClient(new ScriptedTransport([]), { ...BASE, kind: 'read' });
    const w = new ImapClient(new ScriptedTransport([]), { ...BASE, kind: 'write' });
    expect([r.kind, w.kind]).toEqual(['read', 'write']);
    // Frozen at runtime, not only `readonly` in TypeScript.
    expect(() => { (r as { kind: string }).kind = 'write'; }).toThrow(TypeError);
    expect(() => Object.defineProperty(r, 'kind', { value: 'write' })).toThrow(TypeError);
    expect(r.kind).toBe('read');
    // The chokepoint reads the value the constructor validated, never the caller's (mutable) option object.
    const opts: ImapClientOptions = { ...BASE, kind: 'read' };
    const c = new ImapClient(new ScriptedTransport([]), opts);
    opts.kind = 'write';
    expect(c.kind).toBe('read');
  });
});

describe('a read session refuses every write and SELECT before anything is sent', () => {
  it('select, storeFlags, move (MOVE and UIDPLUS servers), append: internal{read_session}, zero bytes written', async () => {
    for (const caps of [MOVE_CAPS, undefined]) {
      const h = await session('read', [...open('a2', 'EXAMINE', 'INBOX'), ...search('a3', 'ALL', [7, 5]), ...logout('a4')], caps);
      await h.c.examine('INBOX');
      const before = h.t.written();
      expect(await caught(h.c.select('INBOX'))).toMatchObject(READ_SESSION);
      expect(await caught(h.c.select('Archive', { expectUidValidity: UV }))).toMatchObject(READ_SESSION);
      expect(await caught(h.c.storeFlags([5], '+', ['\\Seen']))).toMatchObject(READ_SESSION);
      expect(await caught(h.c.storeFlags([5], '-', ['\\Flagged']))).toMatchObject(READ_SESSION);
      expect(await caught(h.c.move([5, 7], 'Archive'))).toMatchObject(READ_SESSION);
      expect(await caught(h.c.append('Drafts', bytes(MSG), ['\\Seen', '\\Draft']))).toMatchObject(READ_SESSION);
      expect(await caught(h.c.append('INBOX', bytes(MSG), []))).toMatchObject(READ_SESSION);
      expect(h.t.written()).toBe(before);
      // Nothing was sent, so the connection is in sync, still usable, and the EXAMINEd mailbox is still open.
      expect(h.c.usable).toBe(true);
      expect(h.c.selected).toMatchObject({ name: 'INBOX', mode: 'examine' });
      expect(await h.c.search({}, 10)).toMatchObject({ uids: [7, 5] });
      await h.c.logout();
      h.t.assertDone();
    }
  });

  it('the chokepoint itself: every state-changing builder run with write: true is refused before rendering', async () => {
    const h = await session('read', [...open('a2', 'EXAMINE', 'INBOX'), ...logout('a3')]);
    await h.c.examine('INBOX');
    const before = h.t.written();
    const writes: Command[] = [
      buildUidStoreFlags([5], '+', ['\\Seen']), buildUidCopy([5], 'Archive'), buildUidMove([5], 'Archive'),
      buildUidStoreDeleted([5]), buildUidExpunge([5]), buildAppend('Drafts', ['\\Draft'], enc.encode(MSG)),
    ];
    for (const w of writes) expect(await caught(exec(h.c, w, { write: true }))).toMatchObject(READ_SESSION);
    expect(h.t.written()).toBe(before);
    await h.c.logout();
    h.t.assertDone();
  });

  it('refused before the session is even authenticated (no state needed to refuse)', async () => {
    const t = new ScriptedTransport([]);
    const c = new ImapClient(t, { ...BASE, kind: 'read' });
    expect(await caught(c.select('INBOX'))).toMatchObject(READ_SESSION);
    expect(await caught(c.append('INBOX', bytes(MSG), []))).toMatchObject({ code: 'internal' });
    expect(t.written()).toBe('');
  });
});

describe('a read session keeps every read working, byte for byte', () => {
  it('EXAMINE, STATUS, LIST, SEARCH, the listing FETCH, RFC822.SIZE, BODY.PEEK[], CAPABILITY and LOGOUT', async () => {
    const stored = { uid: 5, raw: MSG };
    const h = await session('read', [
      ...status('a2', 'INBOX', 10, 2),
      ...list('a3', ICLOUD_LIST),
      ...open('a4', 'EXAMINE', 'INBOX'),
      ...search('a5', 'UNSEEN', [5]),
      ...fetchSummaries('a6', [stored]),
      ...fetchSize('a7', 5, bytes(MSG).byteLength),
      ...fetchBody('a8', 5, MSG),
      { c: 'a9 CAPABILITY' }, { s: '* CAPABILITY IMAP4rev1 UIDPLUS' }, { s: 'a9 OK done' },
      ...logout('a10'),
    ]);
    expect((await h.c.status('INBOX')).messages).toBe(10);
    expect((await h.c.list()).map((e) => e.name)).toContain('Sent Messages');
    expect(await h.c.examine('INBOX', { expectUidValidity: UV })).toMatchObject({ mode: 'examine', uidValidity: UV });
    expect((await h.c.search({ unseen: true }, 10)).uids).toEqual([5]);
    expect((await h.c.fetchSummaries([5])).map((m) => m.uid)).toEqual([5]);
    expect(await h.c.fetchSize(5)).toBe(bytes(MSG).byteLength);
    expect(new TextDecoder().decode((await h.c.fetchBody(5))!)).toBe(MSG);
    expect(h.c.hasCapability('UIDPLUS')).toBe(true);
    expect([...(await h.c.capability())]).toContain('UIDPLUS');
    await h.c.logout();
    h.t.assertDone();
  });
});

describe('a write session is unchanged', () => {
  it('SELECT, STORE, MOVE, APPEND: today\'s transcript', async () => {
    const msg = bytes(MSG);
    const h = await session('write', [
      ...open('a2', 'SELECT', 'INBOX'),
      ...store('a3', [5], '+', '\\Seen'),
      ...move('a4', [5], 'Archive', { uv: 99, dest: [100] }),
      ...append('a5', 'Drafts', '\\Seen \\Draft', msg, { uv: 33, uid: 7 }),
      ...logout('a6'),
    ], MOVE_CAPS);
    expect((await h.c.select('INBOX')).mode).toBe('select');
    await h.c.storeFlags([5], '+', ['\\Seen']);
    expect(await h.c.move([5], 'Archive')).toEqual({ method: 'move', uidValidity: 99, newUids: new Map([[5, 100]]) });
    expect(await h.c.append('Drafts', msg, ['\\Seen', '\\Draft'])).toEqual({ uidValidity: 33, uid: 7 });
    await h.c.logout();
    h.t.assertDone();
  });

  it('the UIDPLUS fallback: UID COPY, \\Deleted and the uid expunge of exactly the copied UIDs', async () => {
    const tags = new Tags(3);
    const h = await session('write', [...open('a2', 'SELECT', 'INBOX'), ...copyMove(tags, [5, 7], 'Archive', { uv: 99, dest: [100, 101] }), ...logout(tags.next())]);
    await h.c.select('INBOX');
    expect(await h.c.move([5, 7], 'Archive')).toEqual({ method: 'copy', uidValidity: 99, newUids: new Map([[5, 100], [7, 101]]) });
    await h.c.logout();
    h.t.assertDone();
  });

  it('EXAMINE still never permits a write in a write session (writes need SELECT)', async () => {
    const h = await session('write', [...open('a2', 'EXAMINE', 'INBOX'), ...logout('a3')]);
    await h.c.examine('INBOX');
    const before = h.t.written();
    const e = await caught(h.c.storeFlags([5], '+', ['\\Seen']));
    expect(e.code).toBe('internal');
    expect(e.detail.reason).toBeUndefined();
    expect(h.t.written()).toBe(before);
    await h.c.logout();
    h.t.assertDone();
  });
});

describe('the mailbox record examine and select return is frozen (the client consults this very object)', () => {
  const mutate = (rec: object, field: string, value: unknown): void => {
    (rec as Record<string, unknown>)[field] = value;
  };

  it('examine and select return a frozen record; assigning, adding or deleting a field throws and changes nothing', async () => {
    const h = await session('write', [
      ...open('a2', 'EXAMINE', 'INBOX'), ...open('a3', 'SELECT', 'INBOX'), ...logout('a4'),
    ]);
    for (const [name, call] of [['examine', () => h.c.examine('INBOX')], ['select', () => h.c.select('INBOX')]] as const) {
      const rec = await call();
      expect(Object.isFrozen(rec), name).toBe(true);
      const before = { ...rec };
      for (const field of ['mode', 'uidValidity', 'exists', 'name']) {
        expect(() => mutate(rec, field, field === 'mode' ? 'select' : 1), `${name}.${field}`).toThrow(TypeError);
      }
      expect(() => mutate(rec, 'extra', true), name).toThrow(TypeError);
      expect(() => { delete (rec as unknown as Record<string, unknown>).mode; }, name).toThrow(TypeError);
      expect(() => Object.defineProperty(rec, 'mode', { value: 'other' }), name).toThrow(TypeError);
      expect({ ...rec }, name).toEqual(before);
      // The client's own view is the same, unchanged record.
      expect(h.c.selected).toBe(rec);
    }
    await h.c.logout();
    h.t.assertDone();
  });

  it('the attack: examine, set the record\'s mode to select, then store flags: no STORE reaches the wire, and the usual refusal is raised', async () => {
    const h = await session('write', [...open('a2', 'EXAMINE', 'INBOX'), ...logout('a3')]);
    const rec = await h.c.examine('INBOX');
    expect(() => mutate(rec, 'mode', 'select')).toThrow(TypeError);
    const before = h.t.written();
    // The refusal a mailbox that is not open for writing has always had: internal, with no reason.
    const e = await caught(h.c.storeFlags([5], '+', ['\\Seen']));
    expect(e).toMatchObject({ code: 'internal' });
    expect(e.detail.reason).toBeUndefined();
    expect(h.t.written()).toBe(before);
    expect(h.t.written()).not.toMatch(/STORE/);
    expect(h.c.selected).toMatchObject({ mode: 'examine' });
    await h.c.logout();
    h.t.assertDone();
  });

  it('the UIDVALIDITY the stale-id check compares cannot be rewritten through the returned record', async () => {
    const h = await session('write', [...open('a2', 'SELECT', 'INBOX'), ...logout('a3')]);
    const rec = await h.c.select('INBOX');
    expect(() => mutate(rec, 'uidValidity', UV + 1)).toThrow(TypeError);
    expect(rec.uidValidity).toBe(UV);
    expect(h.c.selected?.uidValidity).toBe(UV);
    await h.c.logout();
    h.t.assertDone();
  });
});
