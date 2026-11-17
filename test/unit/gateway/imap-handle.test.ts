// The typed IMAP session handle (GATEWAY-P4b plan §4(c); SEC-84, SEC-100). What a callback of withImapSession receives:
// a frozen session object whose `imap` is a frozen handle of closures over the client. The handle never exposes the
// client, login, logout, close, LIST or a raw command; a read handle has no write method at all; every method the IMAP
// connector uses is on it (and the mail service uses none); move returns plain [source, destination] pairs; and once the
// callback has returned every method throws internal{session_closed}.
import { describe, expect, it } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import type { ImapReadSession, ImapWriteSession } from '../../../src/gateway/contract';
import { imapHandle, withImapSession, type ImapSession } from '../../../src/gateway/sessions/imap';
import { icloudSessionAccount } from '../../../src/gateway/accounts';
import { IMAP_DEFAULTS, ImapClient } from '../../../src/protocols/imap/client';
import type { ImapOpener } from '../../../src/gateway/handles';
import { ScriptedTransport } from '../../fakes/scripted-transport';
import { ICLOUD_LIST } from '../../fixtures/mail/imap/icloud';
import { caught, harness, imapLogin, list, logout, move, MOVE_CAPS, open, PW, search, UV } from '../mail/helpers';
import { harness as connectorHarness } from './canary-connector';
import { importsOf, matchingBracket, resolveSpec, stripSource } from '../../security/scan-lib';

// D4c-mail-1 (plan §2.2): the four folder helpers are on the typed handle too (the session's own closures).
const FOLDER_HELPERS = ['folders', 'forgetFolders', 'resolveFolder', 'roleFolder'];
const READ_METHODS = ['capability', 'examine', 'fetchBody', 'fetchSize', 'fetchSummaries', ...FOLDER_HELPERS, 'hasCapability', 'search', 'status', 'usable'].sort();
const WRITE_ONLY = ['append', 'move', 'select', 'storeFlags'];
const NEVER = ['client', 'login', 'logout', 'close', 'list', 'exec', 'command', 'raw', 'greeting', 'authenticate', 'capabilities', 'selected', 'kind'];
const SESSION_KEYS = ['folders', 'forgetFolders', 'imap', 'resolveFolder', 'roleFolder'];

/** Every value reachable through own properties (and the prototype chain's own properties) of `root`. */
function reachable(root: unknown): unknown[] {
  const out: unknown[] = [];
  const seen = new Set<unknown>();
  const walk = (v: unknown, depth: number): void => {
    if (v === null || (typeof v !== 'object' && typeof v !== 'function') || seen.has(v) || depth > 6) { out.push(v); return; }
    seen.add(v);
    out.push(v);
    for (let o: object | null = v as object; o !== null && o !== Object.prototype && o !== Function.prototype; o = Object.getPrototypeOf(o)) {
      for (const k of Reflect.ownKeys(o)) {
        const d = Object.getOwnPropertyDescriptor(o, k)!;
        if ('value' in d) walk(d.value, depth + 1);
      }
    }
  };
  walk(root, 0);
  return out;
}

async function capture<K extends 'read' | 'write'>(kind: K, steps = [...imapLogin(MOVE_CAPS), ...logout('a2')]) {
  const h = await harness([steps]);
  let kept: ImapSession<ImapReadSession | ImapWriteSession> | null = null;
  await withImapSession(h.deps, h.sctx, icloudSessionAccount(h.deps), kind, async (s) => { kept = s; });
  h.connector.assertDone();
  return { h, s: kept! as ImapSession<ImapReadSession | ImapWriteSession> };
}

describe('shape', () => {
  it('a read session: frozen session and handle; the handle has exactly the read methods', async () => {
    const { s } = await capture('read');
    expect(Object.isFrozen(s)).toBe(true);
    expect(Object.isFrozen(s.imap)).toBe(true);
    expect(Object.keys(s).sort()).toEqual(SESSION_KEYS);
    expect(Object.keys(s.imap).sort()).toEqual(READ_METHODS);
    for (const k of [...WRITE_ONLY, ...NEVER]) expect(k in s.imap, k).toBe(false);
    for (const k of ['client', 'login', 'logout', 'close', 'list']) expect(k in s, k).toBe(false);
  });

  it('a write session: the read methods plus select, storeFlags, move and append, and nothing else', async () => {
    const { s } = await capture('write');
    expect(Object.isFrozen(s)).toBe(true);
    expect(Object.isFrozen(s.imap)).toBe(true);
    expect(Object.keys(s.imap).sort()).toEqual([...READ_METHODS, ...WRITE_ONLY].sort());
    for (const k of NEVER) expect(k in s.imap, k).toBe(false);
  });

  it('no client, transport or credential is reachable from the session object', async () => {
    for (const kind of ['read', 'write'] as const) {
      const { s } = await capture(kind);
      const all = reachable(s);
      expect(all.some((v) => v instanceof ImapClient), kind).toBe(false);
      expect(all.some((v) => v instanceof ScriptedTransport), kind).toBe(false);
      for (const v of all) if (typeof v === 'string') expect(v).not.toContain(PW);
      expect(JSON.stringify(s)).not.toContain(PW);
      // The handle cannot be extended or rewired.
      expect(() => { (s.imap as unknown as Record<string, unknown>).select = () => undefined; }).toThrow(TypeError);
      expect(() => { (s as unknown as Record<string, unknown>).imap = {}; }).toThrow(TypeError);
    }
  });

  it('imapHandle refuses an unknown kind', () => {
    const c = new ImapClient(new ScriptedTransport([]), { ...IMAP_DEFAULTS, kind: 'read' });
    const none = async (): Promise<never> => { throw new Error('unused'); };
    const helpers = { folders: none, resolveFolder: none, roleFolder: none, forgetFolders: none };
    expect(() => imapHandle(c, 'admin' as 'read', { closed: false }, helpers)).toThrow(BridgeError);
  });
});

/** What the IMAP connector uses of the facade; `satisfies` makes `tsc --noEmit` refuse a name the facade's type lacks. */
const CONNECTOR_USES = [
  'append', 'examine', 'fetchBody', 'fetchSize', 'fetchSummaries', 'folders', 'forgetFolders', 'hasCapability', 'move', 'resolveFolder', 'roleFolder',
  'search', 'select', 'status', 'storeFlags', 'usable',
] as const satisfies readonly (keyof ImapWriteSession)[];

describe('every method the IMAP connector uses is on the handle', () => {
  it('src/connectors/imap/index.ts reaches IMAP only through `s.<member>` inside its `imap(kind, async (s) => …)` callbacks, each member exists; src/categories/mail/entry.ts (D6c: the body of the deleted src/mail/service.ts) has no IMAP or SMTP use at all', async () => {
    const connectorSrc = Object.values(import.meta.glob('/src/connectors/imap/index.ts', { query: '?raw', import: 'default', eager: true }))[0]! as string;
    const serviceSrc = Object.values(import.meta.glob('/src/categories/mail/entry.ts', { query: '?raw', import: 'default', eager: true }))[0]! as string;
    const { code, noComments } = stripSource(connectorSrc);
    // Each callback: `imap('read' | 'write', async (s) => { … })`, its body found by bracket matching on the lexed code.
    const opens = [...noComments.matchAll(/\bimap\('(?:read|write)', async \(s\) => \{/g)].map((m) => (m.index ?? 0) + m[0].length - 1);
    expect(opens.length).toBeGreaterThanOrEqual(7);
    expect(opens.some((at) => /'write'/.test(noComments.slice(at - 30, at)))).toBe(true);
    const used = new Set<string>();
    for (const open of opens) {
      const close = matchingBracket(code, open);
      expect(close, `callback at ${open}`).toBeGreaterThan(open);
      for (const m of code.slice(open, close).matchAll(/(?<![\w$.])s\s*\.\s*(\w+)/g)) used.add(m[1]!);
    }
    expect([...used].sort()).toEqual([...CONNECTOR_USES]);
    expect(code).not.toMatch(/\.\s*client\b/);
    expect(code).not.toMatch(/(?<![\w$])(?:ImapClient|SmtpClient)(?![\w$])/);
    const { s } = await capture('write');
    for (const m of CONNECTOR_USES) expect(m in s.imap, m).toBe(true);
    // The service: no handle member, session opener, SMTP submission, client, or import of a session, send or client module.
    const service = stripSource(serviceSrc);
    expect(service.code).not.toMatch(/(?<![\w$.])s\s*\.\s*imap\b|\.\s*imap\s*\./);
    expect(service.code).not.toMatch(/(?<![\w$])(?:withImapSession|withSmtpSession|imapSessionScope|createConnectorHandles|submitSmtp)(?![\w$])/);
    expect(service.code).not.toMatch(/\.\s*client\b|(?<![\w$])(?:ImapClient|SmtpClient)(?![\w$])/);
    expect(importsOf(service.noComments).map((r) => resolveSpec('src/categories/mail/entry.ts', r.spec)).filter((t) => /^src\/(?:mail\/session|gateway\/sessions\/|gateway\/send$|gateway\/handles$|gateway\/session-scope$|protocols\/(?:imap|smtp)\/client$)/.test(t))).toEqual([]);
  });
});

describe('behaviour', () => {
  it('move returns plain [source, destination] pairs (never a Map), frozen', async () => {
    const h = await harness([[...imapLogin(MOVE_CAPS), ...open('a2', 'SELECT', 'INBOX'), ...move('a3', [5, 7], 'Archive', { uv: 99, dest: [100, 101] }), ...logout('a4')]]);
    const r = await withImapSession(h.deps, h.sctx, icloudSessionAccount(h.deps), 'write', async (s) => {
      await s.imap.select('INBOX');
      return s.imap.move([5, 7], 'Archive');
    });
    h.connector.assertDone();
    expect(r).toEqual({ method: 'move', uidValidity: 99, newUids: [[5, 100], [7, 101]] });
    expect(r.newUids instanceof Map).toBe(false);
    expect(Array.isArray(r.newUids)).toBe(true);
    expect(Object.isFrozen(r) && Object.isFrozen(r.newUids) && r.newUids.every((p) => Object.isFrozen(p))).toBe(true);
    expect(JSON.parse(JSON.stringify(r))).toEqual(r);
  });

  it('capability() and hasCapability() answer from the post-login set without a command', async () => {
    const h = await harness([[...imapLogin(MOVE_CAPS), ...logout('a2')]]);
    const got = await withImapSession(h.deps, h.sctx, icloudSessionAccount(h.deps), 'read', async (s) => ({
      caps: await s.imap.capability(), move: s.imap.hasCapability('move'), usable: s.imap.usable,
    }));
    h.connector.assertDone();   // no CAPABILITY command was sent
    expect(got.caps).toContain('MOVE');
    expect(Object.isFrozen(got.caps)).toBe(true);
    expect(got.move).toBe(true);
    expect(got.usable).toBe(true);
  });

  it('after the callback returned: every handle method and the folder list throw internal{session_closed}; nothing is sent', async () => {
    for (const kind of ['read', 'write'] as const) {
      const { h, s } = await capture(kind);
      const before = h.connector.transports[0]!.written();
      const closed = { code: 'internal', detail: { reason: 'session_closed' } };
      expect(s.imap.usable).toBe(false);
      expect(() => s.imap.hasCapability('MOVE')).toThrow(BridgeError);
      for (const p of [s.imap.capability(), s.imap.status('INBOX'), s.imap.examine('INBOX'), s.imap.search({}, 5), s.imap.fetchSummaries([1]),
        s.imap.fetchSize(1), s.imap.fetchBody(1), s.folders(), s.resolveFolder('inbox', 'folder'), s.roleFolder('drafts')]) {
        expect(await caught(p)).toMatchObject(closed);
      }
      if (kind === 'write') {
        const w = s.imap as ImapWriteSession;
        for (const p of [w.select('INBOX'), w.storeFlags([1], '+', ['\\Seen']), w.move([1], 'Archive'), w.append('Drafts', new Uint8Array([65]), [])]) {
          expect(await caught(p)).toMatchObject(closed);
        }
      }
      expect(h.connector.transports[0]!.written()).toBe(before);
    }
  });

  it('a session that failed is closed too (the handle cannot outlive the connection)', async () => {
    const h = await harness([[...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'), ...search('a3', 'ALL', [3]), ...logout('a4')]]);
    let kept: ImapSession | null = null;
    const e = await caught(withImapSession(h.deps, h.sctx, icloudSessionAccount(h.deps), 'read', async (s) => {
      kept = s;
      await s.imap.examine('INBOX');
      await s.imap.search({}, 5);
      throw new BridgeError('not_found');
    }));
    expect(e.code).toBe('not_found');
    h.connector.assertDone();
    expect(await caught(kept!.imap.search({}, 5))).toMatchObject({ code: 'internal', detail: { reason: 'session_closed' } });
  });
});

describe('the mailbox record a handle returns cannot be mutated to enable a write', () => {
  const setField = (rec: object, field: string, value: unknown): void => {
    (rec as Record<string, unknown>)[field] = value;
  };

  it('examine and select return frozen records', async () => {
    const h = await harness([[...imapLogin(MOVE_CAPS), ...open('a2', 'EXAMINE', 'INBOX'), ...open('a3', 'SELECT', 'INBOX'), ...logout('a4')]]);
    await withImapSession(h.deps, h.sctx, icloudSessionAccount(h.deps), 'write', async (s) => {
      const ex = await s.imap.examine('INBOX');
      const sel = await s.imap.select('INBOX');
      expect([Object.isFrozen(ex), Object.isFrozen(sel)]).toEqual([true, true]);
      expect(ex).toMatchObject({ mode: 'examine' });
      expect(sel).toMatchObject({ mode: 'select' });
      for (const rec of [ex, sel]) {
        expect(() => setField(rec, 'mode', 'select')).toThrow(TypeError);
        expect(() => setField(rec, 'uidValidity', 1)).toThrow(TypeError);
      }
    });
    h.connector.assertDone();
  });

  it('write session: examine, set the returned mode to select, storeFlags: no STORE is sent, internal is raised', async () => {
    const h = await harness([[...imapLogin(MOVE_CAPS), ...open('a2', 'EXAMINE', 'INBOX'), ...logout('a3')]]);
    await withImapSession(h.deps, h.sctx, icloudSessionAccount(h.deps), 'write', async (s) => {
      const rec = await s.imap.examine('INBOX');
      expect(() => setField(rec, 'mode', 'select')).toThrow(TypeError);
      const before = h.connector.transports[0]!.written();
      const e = await caught(s.imap.storeFlags([5], '+', ['\\Seen']));
      expect(e).toMatchObject({ code: 'internal' });
      expect(e.detail.reason).toBeUndefined();
      expect(h.connector.transports[0]!.written()).toBe(before);
      expect(h.connector.transports[0]!.written()).not.toMatch(/STORE/);
    });
    h.connector.assertDone();
  });
});

// =====================================================================================================================
// D4c-mail-1 (plan §2.2): the folder helpers on the typed handle are the session's own closures (one view memo, one
// folder-cache read per session, no extra LIST), and a connector facade over the REAL handle copies its arguments.
describe('D4c-mail-1: the folder helpers on the typed handle', () => {
  it('share the session\'s view memo: one cache read, the same frozen view, the same answers', async () => {
    const h = await harness([[...imapLogin(), ...logout('a2')]]);
    await withImapSession(h.deps, h.sctx, icloudSessionAccount(h.deps), 'read', async (s) => {
      const fromHandle = await s.imap.folders();
      expect(await s.folders()).toBe(fromHandle);
      expect(await s.imap.roleFolder('drafts')).toBe(await s.roleFolder('drafts'));
      expect(await s.imap.resolveFolder('Archive', 'folder')).toBe('Archive');
      expect(await s.imap.resolveFolder('trash', 'folder')).toBe(await s.resolveFolder('trash', 'folder'));
      expect(Object.isFrozen(fromHandle) && Object.isFrozen(fromHandle.entries) && Object.isFrozen(fromHandle.roles)).toBe(true);
    });
    h.connector.assertDone();   // no LIST was sent
    expect(h.state.calls.filter((c) => c.method === 'cacheGet').map((c) => c.args)).toEqual([['mail:folders']]);
  });

  it('forgetFolders through the handle drops the shared memo and the cache: the next folders() reads it, then lists', async () => {
    const h = await harness([[...imapLogin(), ...list('a2', ICLOUD_LIST), ...logout('a3')]]);
    await withImapSession(h.deps, h.sctx, icloudSessionAccount(h.deps), 'write', async (s) => {
      const first = await s.folders();
      expect(first.fromCache).toBe(true);
      await s.imap.forgetFolders();
      const second = await s.imap.folders();
      expect(second).not.toBe(first);
      expect(second.fromCache).toBe(false);
      expect(await s.folders()).toBe(second);
    });
    h.connector.assertDone();
    expect(h.state.calls.map((c) => c.method).filter((m) => m.startsWith('cache'))).toEqual(['cacheGet', 'cacheDelete', 'cacheGet', 'cachePut']);
  });

  it('a fresh LIST through the handle is the session\'s (one LIST, one cache write), and the listed view is deep-frozen', async () => {
    const h = await harness([[...imapLogin(), ...list('a2', ICLOUD_LIST), ...logout('a3')]], { cachedFolders: false });
    await withImapSession(h.deps, h.sctx, icloudSessionAccount(h.deps), 'read', async (s) => {
      const v = await s.imap.folders();
      expect(v.fromCache).toBe(false);
      expect(await s.folders()).toBe(v);
      for (const e of v.entries) expect(Object.isFrozen(e) && Object.isFrozen(e.flags)).toBe(true);
    });
    h.connector.assertDone();
    expect(h.state.calls.map((c) => c.method).filter((m) => m.startsWith('cache'))).toEqual(['cacheGet', 'cachePut']);
  });

  it('after the callback returned, every folder helper on the handle throws session_closed; no storage call is made', async () => {
    const { h, s } = await capture('read');
    const before = h.state.calls.length;
    for (const p of [s.imap.folders(), s.imap.resolveFolder('inbox', 'folder'), s.imap.roleFolder('drafts'), s.imap.forgetFolders()]) {
      expect(await caught(p)).toMatchObject({ code: 'internal', detail: { reason: 'session_closed' } });
    }
    expect(h.state.calls.length).toBe(before);
  });
});

describe('D4c-mail-1: a connector facade over the REAL handle copies its arguments (what reaches the wire)', () => {
  it('a uid array and an option object mutated after the call started: the wire carries the values at the call', async () => {
    const h = await harness([[...imapLogin(MOVE_CAPS), ...open('a2', 'SELECT', 'INBOX', UV), ...move('a3', [5, 7], 'Archive', { uv: 99, dest: [100, 101] }), ...logout('a4')]]);
    const opener: ImapOpener = (kind, work) => withImapSession(h.deps, h.sctx, icloudSessionAccount(h.deps), kind, (s) => work(s.imap));
    const t = connectorHarness({ imapOpener: opener });
    const r = await t.h.imap!('write', async (s) => {
      const o = { expectUidValidity: UV };
      const sel = s.select('INBOX', o);
      o.expectUidValidity = 1;
      await sel;
      const uids = [5, 7];
      const moving = s.move(uids, 'Archive');
      uids[0] = 1;
      uids.push(2, 3);
      return moving;
    });
    h.connector.assertDone();   // the script pins `a2 SELECT INBOX` and `a3 UID MOVE 5,7 Archive` exactly
    expect(r).toEqual({ method: 'move', uidValidity: 99, newUids: [[5, 100], [7, 101]] });
  });
});
