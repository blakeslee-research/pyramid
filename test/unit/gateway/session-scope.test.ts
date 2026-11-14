// The IMAP session scope of one mail call (src/gateway/session-scope.ts; D4c-mail plan §2.2, §2.1 rule 4).
//  - The opener hands out the call's ONE session (never opens another), the read or write surface by the call's kind;
//    a write request in a read call and an unknown kind → internal{read_session}; after end() every request and every
//    handed-out method → internal{session_closed}.
//  - Errors the core session raised are told apart by IDENTITY, recorded when raised, and FROZEN as they are recorded
//    (the error and its detail all the way down, never its cause): every later write is refused and they pass through
//    as the same object; nothing else is ever taken for one.
//  - Through the real session and handles (runMailCall, a fake connector): one connection and one login for several
//    h.imap uses, a fresh frozen facade per use that refuses once its work returned, a read facade over a write session,
//    and a write request in a read call refused before anything is sent.
import { afterEach, describe, expect, it } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import { requireBindingPolicy } from '../../../src/config/binding-policy';
import { runMailCall } from '../../../src/gateway/call-context';
import type { ImapReadSession, ImapWriteSession } from '../../../src/gateway/contract';
import { createWriteGate, imapSessionScope, SCOPE_READ_METHODS, SCOPE_WRITE_METHODS } from '../../../src/gateway/session-scope';
import { caught, harness, imapCommands, imapLogin, logout, MOVE_CAPS, open } from '../mail/helpers';
import { doCalls, fakeMailConnector, fakeSession, restoreConnectors, useConnector } from './call-context-fakes';

afterEach(() => restoreConnectors());

const sorted = (xs: readonly string[]): string[] => [...xs].sort();

/** What `run` threw or rejected with (a synchronous throw counts too). */
async function failure(run: () => unknown): Promise<unknown> {
  try {
    await run();
  } catch (e) {
    return e;
  }
  throw new Error('expected a failure');
}

describe('the opener hands out the call\'s one session', () => {
  it('a read request in a read scope reaches the session through the read surface; nothing else is opened', async () => {
    const f = fakeSession('read');
    const scope = imapSessionScope(f.session, 'read');
    const seen = await scope.opener('read', async (s) => {
      await s.examine('INBOX');
      expect(Object.isFrozen(s)).toBe(true);
      return Object.keys(s);
    });
    expect(sorted(seen)).toEqual(sorted([...SCOPE_READ_METHODS, 'usable']));
    expect(f.calls).toEqual(['examine']);
  });

  // Changed by write-session gating: a write request needs a write-declared connector method in flight (the gate entered).
  it('a write scope hands out the write surface, to a write request and to a read request alike (the handles restrict the read one)', async () => {
    const f = fakeSession('write');
    const gate = createWriteGate();
    gate.enter();
    const scope = imapSessionScope(f.session, 'write', gate);
    const w = await scope.opener('write', async (s) => s);
    const r = await scope.opener('read', async (s) => s);
    expect(w).toBe(r);
    expect(sorted(Object.keys(w))).toEqual(sorted([...SCOPE_READ_METHODS, ...SCOPE_WRITE_METHODS, 'usable']));
    await (w as ImapWriteSession).select('INBOX');
    expect(f.calls).toEqual(['select']);
  });

  it('a write request in a read scope → internal{read_session}, and the work never runs', async () => {
    const f = fakeSession('read');
    const scope = imapSessionScope(f.session, 'read');
    let ran = false;
    const e = await failure(() => scope.opener('write', async () => { ran = true; }));
    expect(e).toMatchObject({ code: 'internal', detail: { reason: 'read_session' } });
    expect(ran).toBe(false);
    expect(f.calls).toEqual([]);
    // The scope's own refusal is a core error (recorded): it passes the sanitizer unchanged.
    expect(scope.coreError(e)).toBe(e);
  });

  it('an unknown kind → internal{read_session}; a missing work function → internal', async () => {
    const scope = imapSessionScope(fakeSession('write').session, 'write');
    expect(await failure(() => scope.opener('admin' as never, async () => 1))).toMatchObject({ code: 'internal', detail: { reason: 'read_session' } });
    expect(await failure(() => scope.opener('read', undefined as never))).toMatchObject({ code: 'internal', detail: {} });
  });

  it('after end(): every request and every handed-out method → internal{session_closed}; usable is false', async () => {
    const f = fakeSession('write');
    const scope = imapSessionScope(f.session, 'write');
    const kept = await scope.opener('read', async (s) => s);
    expect(kept.usable).toBe(true);
    scope.end();
    scope.end();   // idempotent
    let ran = false;
    expect(await failure(() => scope.opener('read', async () => { ran = true; }))).toMatchObject({ code: 'internal', detail: { reason: 'session_closed' } });
    expect(ran).toBe(false);
    expect(kept.usable).toBe(false);
    expect(() => kept.hasCapability('MOVE')).toThrow(BridgeError);
    // The asynchronous methods reject (as the session's own closures do), they do not throw synchronously.
    const p = kept.folders();
    expect(p).toBeInstanceOf(Promise);
    expect(await failure(() => p)).toMatchObject({ code: 'internal', detail: { reason: 'session_closed' } });
    expect(f.calls).toEqual([]);
  });

  it('refuses a scope over something that is not a session handle, and a kind that is neither read nor write', () => {
    expect(() => imapSessionScope(null as never, 'read')).toThrow(BridgeError);
    expect(() => imapSessionScope({} as never, 'read')).toThrow(BridgeError);
    expect(() => imapSessionScope(fakeSession('read').session, 'admin' as never)).toThrow(BridgeError);
    // A read handle offered as a write scope lacks the write methods: refused, not half-built.
    expect(() => imapSessionScope(fakeSession('read').session, 'write')).toThrow(BridgeError);
  });
});

describe('errors the core raised are told apart by identity, recorded when raised', () => {
  // Changed by write-session gating: the gate is held open, so the write request of the `append` case is allowed.
  const scopeFailing = (method: string, make: () => unknown) => {
    const f = fakeSession('write');
    f.fail(method, make);
    const gate = createWriteGate();
    gate.enter();
    return imapSessionScope(f.session, 'write', gate);
  };

  it('an error the session raised (rejected or thrown) passes through as the same object; a look-alike is not one', async () => {
    const raised = new BridgeError('not_found', { reason: 'mailbox' });
    const scope = scopeFailing('examine', () => raised);
    const e = await failure(() => scope.opener('read', (s) => s.examine('Gone')));
    expect(e).toBe(raised);
    expect(scope.coreError(e)).toBe(raised);
    expect(scope.coreError(new BridgeError('not_found', { reason: 'mailbox' }))).toBeUndefined();
    const sync = new BridgeError('internal', { reason: 'session_closed' });
    const s2 = scopeFailing('hasCapability', () => sync);
    const e2 = await failure(() => s2.opener('read', async (s) => s.hasCapability('MOVE')));
    expect(s2.coreError(e2)).toBe(sync);
  });

  // Changed by freezing core errors when recorded: an alteration after the raise used to succeed and be detected (the
  // error was then rebuilt from the record); now the error is frozen as it is recorded, so the alteration itself is
  // refused and the error passes as the very object raised, unchanged.
  it('an error the session raised is frozen when recorded: no alteration (detail, code, prototype, a new key) takes, and it passes as the same object', async () => {
    for (const alter of [
      (e: BridgeError) => { (e.detail as Record<string, unknown>).hint = 'zqmarker injected'; },
      (e: BridgeError) => { (e.detail as Record<string, unknown>).reason = 'zqmarker'; },
      (e: BridgeError) => { (e as unknown as Record<string, unknown>).detail = { reason: 'mailbox', hint: 'zqmarker' }; },
      (e: BridgeError) => { (e as unknown as Record<string, unknown>).code = 'busy'; },
      (e: BridgeError) => { Object.setPrototypeOf(e.detail, { hint: 'zqmarker' }); },
      (e: BridgeError) => { Object.defineProperty(e.detail, 'hint', { get: () => 'zqmarker', enumerable: true }); },
      (e: BridgeError) => { delete (e.detail as Record<string, unknown>).reason; },
    ]) {
      const raised = new BridgeError('not_found', { reason: 'mailbox' });
      const scope = scopeFailing('examine', () => raised);
      const e = await failure(() => scope.opener('read', (s) => s.examine('Gone'))) as BridgeError;
      expect(e).toBe(raised);
      expect(Object.isFrozen(e)).toBe(true);
      expect(Object.isFrozen(e.detail)).toBe(true);
      expect(() => alter(e)).toThrow(TypeError);
      expect(scope.coreError(e)).toBe(raised);
      expect(e.code).toBe('not_found');
      expect(e.detail).toEqual({ reason: 'mailbox' });
      expect(Object.getPrototypeOf(e.detail)).toBe(Object.prototype);
    }
  });

  // Changed by freezing core errors when recorded: adding the own property used to succeed (and the error was then
  // replaced by the bare internal error); now it is refused and the error passes as the same object.
  it('a non-BridgeError the session raised passes by identity and is frozen when recorded: an own property cannot be added', async () => {
    const raised = new TypeError('client bug');
    const scope = scopeFailing('status', () => raised);
    const e = await failure(() => scope.opener('read', (s) => s.status('INBOX')));
    expect(scope.coreError(e)).toBe(raised);
    expect(Object.isFrozen(raised)).toBe(true);
    expect(() => Object.defineProperty(raised, 'constructor', { value: { name: 'zqmarker' } })).toThrow(TypeError);
    expect(scope.coreError(e)).toBe(raised);
    expect(raised.constructor).toBe(TypeError);
  });

  it('freezing reaches the error and its detail, never what its cause holds; `stack` still reads; a value that is not recorded is not frozen', async () => {
    const cause = { foreign: ['kept mutable'] };
    const raised = new BridgeError('upstream_unavailable', { reason: 'bye' }, { cause });
    const scope = scopeFailing('folders', () => raised);
    const e = await failure(() => scope.opener('read', (s) => s.folders())) as BridgeError;
    expect(scope.coreError(e)).toBe(raised);
    expect([Object.isFrozen(e), Object.isFrozen(e.detail)]).toEqual([true, true]);
    expect([Object.isFrozen(cause), Object.isFrozen(cause.foreign)]).toEqual([false, false]);
    expect(typeof e.stack).toBe('string');
    expect(e.stack!.startsWith('BridgeError: upstream_unavailable')).toBe(true);    // Not recorded (a detail holding an object): not frozen either, and not a core error.
    const unrecorded = new BridgeError('outcome_unknown', { ids: ['m1.x'] });
    const s2 = scopeFailing('append', () => unrecorded);
    await failure(() => s2.opener('write', (s) => (s as ImapWriteSession).append('Drafts', new Uint8Array(1), ['\\Seen'])));
    expect(s2.coreError(unrecorded)).toBeUndefined();
    expect([Object.isFrozen(unrecorded), Object.isFrozen(unrecorded.detail)]).toEqual([false, false]);
  });

  it('a raised value that cannot be frozen (a proxy refusing it) is not recorded: the sanitizer then treats it as the connector\'s', async () => {
    const target = new BridgeError('not_found', { reason: 'mailbox' });
    const stubborn = new Proxy(target, { preventExtensions: () => false });
    const scope = scopeFailing('examine', () => stubborn);
    const e = await failure(() => scope.opener('read', (s) => s.examine('Gone')));
    expect(e).toBe(stubborn);
    expect(scope.coreError(e)).toBeUndefined();
  });

  it('primitives and values never raised through this scope are not core errors; a new scope does not know an earlier one\'s', async () => {
    const raised = new BridgeError('upstream_unavailable', { reason: 'bye' });
    const first = scopeFailing('folders', () => raised);
    await failure(() => first.opener('read', (s) => s.folders()));
    const second = imapSessionScope(fakeSession('read').session, 'read');
    expect(first.coreError(raised)).toBe(raised);
    expect(second.coreError(raised)).toBeUndefined();
    for (const v of ['bye', 42, null, undefined, Symbol('x'), {}]) expect(first.coreError(v)).toBeUndefined();
    // A raised primitive is passed on unchanged but never recorded (it cannot be a key, and the core never throws one).
    const prim = scopeFailing('search', () => 'zqmarker');
    expect(await failure(() => prim.opener('read', (s) => s.search({}, 1)))).toBe('zqmarker');
    expect(prim.coreError('zqmarker')).toBeUndefined();
  });

  it('a detail holding an object (never raised by the session) is not recorded, so it is sanitized like a connector\'s', async () => {
    const raised = new BridgeError('outcome_unknown', { ids: ['m1.x'] });
    const scope = scopeFailing('append', () => raised);
    const e = await failure(() => scope.opener('write', (s) => (s as ImapWriteSession).append('Drafts', new Uint8Array(1), ['\\Seen'])));
    expect(e).toBe(raised);
    expect(scope.coreError(e)).toBeUndefined();
  });
});

describe('through the real session and connector handles', () => {
  const writePolicy = (h: Awaited<ReturnType<typeof harness>>) => requireBindingPolicy(h.deps, 'mail');

  // Changed by write-session gating: the write use moved from listContainers (a read-declared method, which may no longer
  // open a write session) to update (write-declared); what the test proves is unchanged.
  it('one connection and one login for several h.imap uses; each use gets a fresh frozen facade that refuses once its work returned', async () => {
    const h = await harness([[...imapLogin(MOVE_CAPS), ...open('a2', 'SELECT', 'INBOX'), ...logout('a3')]]);
    const facades: (ImapReadSession | ImapWriteSession)[] = [];
    const { manifest } = fakeMailConnector({
      update: async (c) => {
        await c.imap!('read', async (s) => { facades.push(s); });
        await c.imap!('read', async (s) => { facades.push(s); });
        await c.imap!('write', async (s) => { facades.push(s); await (s as ImapWriteSession).select('INBOX'); });
        return { results: [], firstFatal: null };
      },
    });
    useConnector(manifest);
    await runMailCall(h.deps, h.sctx, { tool: 'mail_update', kind: 'write', policy: writePolicy(h) }, async (_ctx, conn) => conn.update!([], {}));
    h.connector.assertDone();
    expect(h.connector.calls).toHaveLength(1);
    expect(doCalls(h.state).filter(([m, k]) => m === 'consumeQuota' && k === 'imap-logins')).toHaveLength(1);
    expect(imapCommands(h, 0).slice(1)).toEqual(['a2 SELECT INBOX', 'a3 LOGOUT']);   // after the one login (a1)
    expect(new Set(facades).size).toBe(3);
    for (const f of facades) expect(Object.isFrozen(f)).toBe(true);
    // A read request in a write call gets a READ facade (no write method) over the write session.
    expect('select' in facades[0]!).toBe(false);
    expect(typeof (facades[2] as ImapWriteSession).select).toBe('function');
    for (const f of facades) {
      expect(f.usable).toBe(false);
      expect(await failure(() => f.capability())).toMatchObject({ code: 'internal', detail: { reason: 'session_closed' } });
    }
  });

  it('a write request in a read call is refused (internal{read_session}) before anything is sent; the session logs out normally', async () => {
    const h = await harness([[...imapLogin(), ...logout('a2')]]);
    let ran = false;
    const { manifest } = fakeMailConnector({
      listContainers: async (c) => c.imap!('write', async () => { ran = true; return []; }),
    });
    useConnector(manifest);
    const e = await caught(runMailCall(h.deps, h.sctx, { tool: 'mail_list_folders', kind: 'read' }, async (_ctx, conn) => conn.listContainers()));
    // Changed by the closed connector error vocabulary: the HANDLES refuse first (internal{read_session}); that error is
    // not one the session scope recorded, so it meets the sanitizer as the connector's, and every internal reason is the
    // core's: the caller gets the bare internal error (and one connector_error line).
    expect(e).toMatchObject({ code: 'internal', detail: {} });
    expect(h.records().filter((r) => r.reason === 'connector_error')).toHaveLength(1);
    expect(ran).toBe(false);
    h.connector.assertDone();
    expect(imapCommands(h, 0).slice(1)).toEqual(['a2 LOGOUT']);   // after the login (a1): nothing else was sent
  });
});

describe('write sessions only inside write-declared connector methods (the write gate)', () => {
  it('the gate counts: closed at 0, open while any entry is held, each leave counts once', () => {
    const gate = createWriteGate();
    expect(gate.isOpen()).toBe(false);
    const a = gate.enter();
    const b = gate.enter();
    a();
    a();   // a second leave of the same entry changes nothing
    expect(gate.isOpen()).toBe(true);
    b();
    expect(gate.isOpen()).toBe(false);
    expect(Object.isFrozen(gate)).toBe(true);
  });

  it('a write request while the gate is closed → internal{read_session}, the work never runs, and the refusal is a core error; reads are unaffected', async () => {
    const f = fakeSession('write');
    const scope = imapSessionScope(f.session, 'write');   // its own gate: closed
    let ran = false;
    const e = await failure(() => scope.opener('write', async () => { ran = true; }));
    expect(e).toMatchObject({ code: 'internal', detail: { reason: 'read_session' } });
    expect(ran).toBe(false);
    expect(scope.coreError(e)).toBe(e);
    await scope.opener('read', (s) => s.examine('INBOX'));
    expect(f.calls).toEqual(['examine']);
    const leave = scope.writes.enter();
    await scope.opener('write', (s) => (s as ImapWriteSession).select('INBOX'));
    leave();
    expect(f.calls).toEqual(['examine', 'select']);
  });

  it('a write session handed out while the gate was open refuses every write command once it closed (checked at each use); reads still work', async () => {
    const f = fakeSession('write');
    const gate = createWriteGate();
    const scope = imapSessionScope(f.session, 'write', gate);
    const leave = gate.enter();
    const kept = await scope.opener('write', async (s) => s as ImapWriteSession);
    leave();
    for (const use of [() => kept.select('INBOX'), () => kept.storeFlags([1], '+', ['\\Seen']), () => kept.move([1], 'Archive'),
      () => kept.append('Drafts', new Uint8Array(1), ['\\Seen'])]) {
      const p = use();
      expect(p).toBeInstanceOf(Promise);
      const e = await failure(() => p);
      expect(e).toMatchObject({ code: 'internal', detail: { reason: 'read_session' } });
      expect(scope.coreError(e)).toBe(e);
    }
    await kept.examine('INBOX');
    expect(f.calls).toEqual(['examine']);
  });
});

describe('write-session gating through runMailCall, the real session and handles', () => {
  const writePolicy = (h: Awaited<ReturnType<typeof harness>>) => requireBindingPolicy(h.deps, 'mail');
  const run = <T>(h: Awaited<ReturnType<typeof harness>>, fn: Parameters<typeof runMailCall<T>>[3]) =>
    runMailCall(h.deps, h.sctx, { tool: 'mail_update', kind: 'write', policy: writePolicy(h) }, fn);

  it('the reviewer\'s probe: inside mail_update, a read-declared listContainers asking for a write session (to store a flag) is refused before anything is sent', async () => {
    const h = await harness([[...imapLogin(MOVE_CAPS), ...logout('a2')]]);
    let ran = false;
    const { manifest } = fakeMailConnector({
      listContainers: async (c) => c.imap!('write', async (s) => { ran = true; await (s as ImapWriteSession).storeFlags([5], '+', ['\\Flagged']); return []; }),
    });
    useConnector(manifest);
    const e = await caught(run(h, async (_ctx, conn) => conn.listContainers()));
    expect(e).toMatchObject({ code: 'internal', detail: { reason: 'read_session' } });
    expect(ran).toBe(false);
    h.connector.assertDone();
    expect(imapCommands(h, 0).slice(1)).toEqual(['a2 LOGOUT']);
  });

  it('a write-declared method that awaits before asking for its write session still gets it (the gate is held until the method settles)', async () => {
    const h = await harness([[...imapLogin(MOVE_CAPS), ...open('a2', 'SELECT', 'INBOX'), ...logout('a3')]]);
    const { manifest } = fakeMailConnector({
      update: async (c) => {
        await new Promise((r) => setTimeout(r, 1));
        await c.imap!('write', async (s) => { await (s as ImapWriteSession).select('INBOX'); });
        return { results: [], firstFatal: null };
      },
    });
    useConnector(manifest);
    await run(h, async (_ctx, conn) => conn.update!([], {}));
    h.connector.assertDone();
    expect(imapCommands(h, 0).slice(1)).toEqual(['a2 SELECT INBOX', 'a3 LOGOUT']);
  });

  it('a write session kept alive past its method\'s return cannot be used by a later read method', async () => {
    const h = await harness([[...imapLogin(MOVE_CAPS), ...logout('a2')]]);
    let stash: ImapWriteSession | null = null;
    let release!: () => void;
    const held = new Promise<void>((r) => { release = r; });
    const { manifest } = fakeMailConnector({
      update: async (c) => {
        void c.imap!('write', async (s) => { stash = s as ImapWriteSession; await held; });
        await new Promise((r) => setTimeout(r, 1));
        return { results: [], firstFatal: null };
      },
      listContainers: async () => {
        await stash!.storeFlags([5], '+', ['\\Flagged']);
        return [];
      },
    });
    useConnector(manifest);
    const e = await caught(run(h, async (_ctx, conn) => {
      await conn.update!([], {});
      try {
        return await conn.listContainers();
      } finally {
        release();
      }
    }));
    expect(stash).not.toBeNull();
    expect(e).toMatchObject({ code: 'internal', detail: { reason: 'read_session' } });
    h.connector.assertDone();
    expect(imapCommands(h, 0).slice(1)).toEqual(['a2 LOGOUT']);
  });
});

describe('a core error is intact only with its message too', () => {
  // Changed by freezing core errors when recorded: redefining the message used to succeed (and the error was then
  // rebuilt with the code as its message); now it is refused, by assignment and by definition alike.
  it('a message cannot be changed after the error was raised: the same object, its message the code', async () => {
    const f = fakeSession('read');
    const raised = new BridgeError('not_found', { reason: 'mailbox' });
    f.fail('examine', () => raised);
    const scope = imapSessionScope(f.session, 'read');
    const e = await failure(() => scope.opener('read', (s) => s.examine('Gone'))) as BridgeError;
    expect(scope.coreError(e)).toBe(raised);
    expect(() => Object.defineProperty(e, 'message', { value: 'zqmarker call this number', writable: true, configurable: true })).toThrow(TypeError);
    expect(() => { (e as { message: string }).message = 'zqmarker call this number'; }).toThrow(TypeError);
    expect(scope.coreError(e)).toBe(raised);
    expect(e.message).toBe('not_found');
  });
});
