// The IMAP session scope of one mail call (GATEWAY-CONTRACTS C§4 "one call-scoped session per tool call"; D4c-mail plan
// §2.2). Core only. The call context (call-context.ts) opens the call's ONE IMAP session with withImapSession, exactly
// where the old mail service opened it (src/mail/service.ts at commit 20dd784, kept as the test oracle
// test/oracle/mail-service-head.ts: eagerly, before the operation's first quota: plan finding 2), and builds this
// scope over that session; the scope's `opener` is the `imap` input of createConnectorHandles. So every `h.imap(kind, fn)`
// of the connector reaches the session the core already logged in: the circuit check, the login quota, the lease, the
// login, the read retry, LOGOUT and the lease release stay inside withImapSession, identical by construction.
//
// Rules (each one tested in test/unit/gateway/session-scope.test.ts):
//  - the opener never opens anything: it hands the call's session to `work`, as many times as the connector asks, so a
//    call has exactly one connection and one login;
//  - a write request in a read call → internal{read_session}, `work` not called (the handles check it first; this is
//    the second, independent check); an unknown kind → internal{read_session}, as the handles answer it;
//  - WRITE SESSIONS ONLY INSIDE WRITE-DECLARED METHODS. The handles check only the CALL's kind; a connector method the
//    category's method table declares a read must not write even in a write call (it would run before the category's
//    protection and quota checks). The scope's write gate (createWriteGate) counts the write-declared connector methods
//    in flight: the checked connector (call-context.ts) enters it when such a method starts and leaves it only once the
//    method's promise has SETTLED. A write request while the count is 0 → internal{read_session}, `work` not called; and
//    since a connector could open a write session inside a write-declared method, keep its callback alive and return,
//    every write method of the handed-out session (select, storeFlags, move, append) checks the gate again AT EACH USE
//    and refuses the same way while the count is 0. A count, not a flag: overlapping write-declared methods keep it
//    open until the last one settles. What a count cannot tell apart (no async context in a Worker) is a read method
//    running WHILE a write-declared method is in flight; the category never overlaps them (it awaits each call);
//  - a read request in a write call gets the write session: the handles wrap it in a READ facade, which has no write
//    method (handles.ts imapFacade);
//  - after end() every request → internal{session_closed}, and every method of the session the scope handed out refuses
//    the same way (the handles' facades refuse too, and the session itself once withImapSession's callback returned);
//  - every h.imap use still gets the fresh frozen facade the handles build: the scope only decides WHICH session.
//
// Errors the core raises, told apart BY CONSTRUCTION (plan §2.1 rule 4). What the scope hands to the handles is not the
// session handle itself but a frozen copy of its surface whose every method calls the session's own method and, when that
// throws or rejects, records the thrown object in this scope's private map before passing it on unchanged. So "this
// value was raised by the core session in this call" is a fact the core recorded at the moment it was raised, under a
// key (the object's identity) a connector cannot forge, never a property or flag a connector could set.
// FROZEN WHEN RECORDED. At that same moment, before the error reaches any connector code, the scope freezes it: the
// error object itself (its code, message, name, prototype and the identity of its detail can no longer change, and no
// own property, a `constructor` say, can be added) and a BridgeError's detail all the way down (plain objects and
// arrays; a recorded detail holds primitives only). What its `cause` holds is not frozen (the core never raises one
// through the session, and a foreign object is not the core's to freeze). No core code writes to an error after it is
// raised (the session layer, the IMAP client, the read retry, the service's `guarded`, the tool layer, the idempotency
// layer, the audit and the renderer only read it, and a new detail is always a copy, `{ ...e.detail, hint }`), so the
// freeze changes nothing for them; a connector's write to it fails however long after the raise it is attempted (an
// assignment throws a TypeError in strict code and is ignored in sloppy code; defineProperty, delete and
// setPrototypeOf are refused). An object that cannot be frozen is not recorded (the sanitizer
// then holds it to the connector vocabulary). `stack`, an own accessor of every error in V8 (Node and the Workers
// runtime) that formats lazily into an internal slot, still reads after the freeze, and its setter still works; nothing
// in the core reads `stack`, and the record never reads it (reading it can run Error.prepareStackTrace).
// The call context's sanitizer asks `coreError(e)`: a recorded error that is exactly as raised is passed through BY
// IDENTITY, so it reaches the category and the client byte-identical to what the old service passed on, and stays so
// for the rest of the call.
// The record keeps a second line: an error that no longer matches it (code, detail, prototype, own names, the detail's
// contents, `message` read through its own descriptor only: an accessor is recorded as absent, never run) is replaced by
// the error as the core raised it (rebuilt from the record). With the freeze no write can make it differ.
//
// A read retry (withImapSession re-runs its callback once after upstream_unavailable on a read session) gets a NEW scope:
// the call context builds the scope, the handles, the connector and the context inside the callback, so nothing recorded
// in a failed attempt (errors, an ended flag) is seen by the next one.
import type { ImapOpener } from './handles';
import type { ImapReadSession, ImapSessionKind, ImapWriteSession, InternalReason } from './contract';
import { BridgeError } from '../core/errors';
import {
  apply, defineProperty, freeze, hasOwn, isArray, newWeakMap, objectPrototype, ownDescriptor, ownNames, protoOf, weakMapGet,
  weakMapSet,
} from '../core/intrinsics';

/** The session methods a read call may use (contract ImapReadSession, the folder helpers included). */
export const SCOPE_READ_METHODS = freeze([
  'capability', 'hasCapability', 'status', 'examine', 'search', 'fetchSummaries', 'fetchSize', 'fetchBody', 'folders',
  'resolveFolder', 'roleFolder', 'forgetFolders',
] as const);
/** The methods a write call adds (contract ImapWriteSession). */
export const SCOPE_WRITE_METHODS = freeze(['select', 'storeFlags', 'move', 'append'] as const);

/**
 * The count of write-declared connector methods in flight (see the header). Core only: the checked connector enters it,
 * the scope reads it; a connector never holds it.
 */
export interface WriteGate {
  /** One write-declared method started; the returned function ends it (once: calling it again does nothing). */
  enter(): () => void;
  /** True while at least one write-declared method is in flight. */
  isOpen(): boolean;
}

/** A closed write gate (count 0). */
export function createWriteGate(): WriteGate {
  let inFlight = 0;
  return freeze({
    enter: freeze((): (() => void) => {
      inFlight++;
      let left = false;
      return freeze((): void => {
        if (left) return;
        left = true;
        inFlight--;
      });
    }),
    isOpen: freeze((): boolean => inFlight > 0),
  });
}

export interface ImapSessionScope {
  /** createConnectorHandles' `imap` input: hands the call's session to `work` for a request of a kind the call allows
   *  (a write request only while the write gate is open). */
  readonly opener: ImapOpener;
  /** The write gate this scope consults: the one given to imapSessionScope, else its own (closed until entered). */
  readonly writes: WriteGate;
  /**
   * When `e` was raised by the core session through this scope: `e` itself if it is exactly as raised, else the error as
   * raised (rebuilt from the scope's record). Otherwise undefined (a connector's own value). Never throws, runs no code of
   * `e` (descriptors only).
   */
  coreError(e: unknown): unknown;
  /** Ends the scope: every later request and session method → internal{session_closed}. Idempotent. */
  end(): void;
}

const internal = (reason: InternalReason): BridgeError => new BridgeError('internal', { reason });

/** What the scope recorded about a raised object, read through descriptors only. */
interface Raised {
  readonly proto: object | null;
  /** The own property names of the raised object (never their values: `stack` is not read). */
  readonly names: readonly string[];
  /** The own `message` DATA property's value, or ABSENT (none, or an accessor, which is never run). */
  readonly message: unknown;
  /** A BridgeError's own `code` and `detail` (data properties), and the detail's own data properties; null otherwise. */
  readonly bridge: {
    readonly code: unknown;
    readonly detail: object;
    readonly detailProto: object | null;
    readonly entries: readonly (readonly [string, unknown])[];
  } | null;
}

/** An own DATA property's value, or `absent` (no property, or an accessor). */
const ABSENT = Symbol('absent');
function ownValue(o: object, key: string): unknown {
  const d = ownDescriptor(o, key);
  return d === undefined || !hasOwn(d, 'value') ? ABSENT : d.value;
}

function sameNames(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** The record of a raised object, or null when it cannot be recorded faithfully (then it is not a core error). */
function recordOf(e: object): Raised | null {
  try {
    const proto = protoOf(e) as object | null;
    const names = freeze(ownNames(e));
    const message = ownValue(e, 'message');
    if (proto !== BridgeError.prototype) return freeze({ proto, names, message, bridge: null });
    const code = ownValue(e, 'code');
    const detail = ownValue(e, 'detail');
    if (code === ABSENT || typeof detail !== 'object' || detail === null || isArray(detail)) return null;
    const entries: (readonly [string, unknown])[] = [];
    const detailNames = ownNames(detail);
    for (let i = 0; i < detailNames.length; i++) {
      const k = detailNames[i] as string;
      const v = ownValue(detail, k);
      // A core detail holds primitives (SafeDetail; `ids` is never raised by the session). Anything else cannot be
      // compared later, so it is not recorded as a core error at all (the sanitizer then treats it as a foreign value).
      if (v === ABSENT || (typeof v === 'object' && v !== null) || typeof v === 'function') return null;
      entries.push(freeze([k, v] as const));
    }
    return freeze({ proto, names, message, bridge: freeze({ code, detail, detailProto: protoOf(detail) as object | null, entries: freeze(entries) }) });
  } catch {
    return null;
  }
}

/** True when `e` still is exactly what `r` recorded (same prototype, own names, message, code, detail object and its
 *  contents). */
function intact(e: object, r: Raised): boolean {
  try {
    if (protoOf(e) !== r.proto || !sameNames(ownNames(e), r.names)) return false;
    if (ownValue(e, 'message') !== r.message) return false;
    const b = r.bridge;
    if (b === null) return true;
    if (ownValue(e, 'code') !== b.code || ownValue(e, 'detail') !== b.detail) return false;
    if (protoOf(b.detail) !== b.detailProto) return false;
    const names = ownNames(b.detail);
    if (names.length !== b.entries.length) return false;
    for (let i = 0; i < b.entries.length; i++) {
      const [k, v] = b.entries[i] as readonly [string, unknown];
      if (names[i] !== k || ownValue(b.detail, k) !== v) return false;
    }
    return true;
  } catch {
    return false;
  }
}

/** The realm's own Array.prototype (an array literal's prototype is the intrinsic, whatever the global `Array` holds). */
const ARRAY_PROTOTYPE: object = protoOf([]) as object;
const MAX_FREEZE_DEPTH = 8;

/**
 * Freezes plain data all the way down: a plain or null-prototype object, or a genuine array, and then every own data
 * property value of it that is one too (read through descriptors: an accessor is never run). Anything else (a class
 * instance, a byte array, a function) is left as it is; a core detail holds none. Throws only when freezing fails (a
 * proxy refusing it), which the caller treats as "not recorded".
 */
function freezeData(v: unknown, depth: number): void {
  if (typeof v !== 'object' || v === null || depth >= MAX_FREEZE_DEPTH) return;
  const proto = protoOf(v) as object | null;
  const plain = isArray(v) ? proto === ARRAY_PROTOTYPE : proto === objectPrototype || proto === null;
  if (!plain) return;
  freeze(v);
  const names = ownNames(v);
  for (let i = 0; i < names.length; i++) {
    const x = ownValue(v, names[i] as string);
    if (x !== ABSENT) freezeData(x, depth + 1);
  }
}

/**
 * Makes a raised object immutable as it is recorded: the object itself (so its code, message, name, prototype and the
 * identity of its detail cannot change and no own property can be added), and a BridgeError's detail all the way down
 * (freezeData). Never what a `cause` holds (a foreign object is not the core's to freeze). False when it cannot be done.
 */
function frozenAsRaised(e: object): boolean {
  try {
    freeze(e);
    if (protoOf(e) === BridgeError.prototype) freezeData(ownValue(e, 'detail'), 0);
    return true;
  } catch {
    return false;
  }
}

/** The error as the core raised it, rebuilt from its record (a non-BridgeError value becomes the bare internal error). */
function rebuilt(r: Raised): BridgeError {
  const b = r.bridge;
  if (b === null) return new BridgeError('internal');
  // A plain object, as the core's detail is; own data properties defined, never assigned (a key is never a setter).
  const detail: Record<string, unknown> = {};
  for (const [k, v] of b.entries) defineProperty(detail, k, { value: v, writable: true, enumerable: true, configurable: true });
  return new BridgeError(b.code as BridgeError['code'], detail);
}

/**
 * The scope of one call's session. `session` is the typed handle withImapSession's callback received (`s.imap`): a read
 * handle for a read call, a write handle for a write call; `kind` is the call's session kind; `writes` is the write gate
 * the checked connector enters (absent: the scope's own, which stays closed until entered through `scope.writes`).
 */
export function imapSessionScope(session: ImapReadSession | ImapWriteSession, kind: ImapSessionKind, writes?: WriteGate): ImapSessionScope {
  if (kind !== 'read' && kind !== 'write') throw new BridgeError('internal');
  if (typeof session !== 'object' || session === null) throw new BridgeError('internal');
  const gate: WriteGate = writes === undefined ? createWriteGate() : writes;
  if (typeof gate !== 'object' || gate === null || typeof gate.isOpen !== 'function' || typeof gate.enter !== 'function') throw new BridgeError('internal');
  const isOpen = gate.isOpen;
  const writeOpen = (): boolean => apply(isOpen, gate, []) === true;
  let ended = false;
  const raised = newWeakMap<object, Raised>();

  /** Records `e` (an object) as raised by the core in this scope, freezing it as it is recorded (frozenAsRaised), and
   *  returns it (the same object). One that cannot be frozen is not recorded. */
  const note = (e: unknown): unknown => {
    if ((typeof e === 'object' && e !== null) || typeof e === 'function') {
      const r = recordOf(e as object);
      if (r !== null && weakMapGet(raised, e as object) === undefined && frozenAsRaised(e as object)) weakMapSet(raised, e as object, r);
    }
    return e;
  };
  const closed = (): never => { throw note(internal('session_closed')); };

  // The session's own methods, read once as own data properties (the handle is a frozen object of closures).
  const methodOf = (name: string): (...args: unknown[]) => unknown => {
    const v = ownValue(session, name);
    if (typeof v !== 'function') throw new BridgeError('internal');
    return v as (...args: unknown[]) => unknown;
  };
  const usableDescriptor = ownDescriptor(session, 'usable');
  const usableGetter = usableDescriptor !== undefined && typeof usableDescriptor.get === 'function' ? usableDescriptor.get : null;
  if (usableGetter === null) throw new BridgeError('internal');

  /**
   * A method of the scope's session: refused once the scope ended (as the session refuses: hasCapability, the one
   * synchronous method, throws; the others reject); a write method refused (rejects with internal{read_session}) while
   * no write-declared connector method is in flight; anything the core throws or rejects with is recorded.
   */
  const tracked = (name: string, writing: boolean): ((...args: unknown[]) => unknown) => {
    const fn = methodOf(name);
    const sync = name === 'hasCapability';
    return freeze((...args: unknown[]): unknown => {
      if (ended) {
        if (sync) closed();
        return Promise.reject(note(internal('session_closed')));
      }
      if (writing && !writeOpen()) return Promise.reject(note(internal('read_session')));
      let r: unknown;
      try {
        r = apply(fn, session, args);
      } catch (e) {
        throw note(e);
      }
      // The session's methods are the core's async closures: their results are native promises.
      if (r instanceof Promise) return r.then(undefined, (e: unknown) => { throw note(e); });
      return r;
    });
  };

  const surface: Record<string, unknown> = {};
  for (const name of SCOPE_READ_METHODS) surface[name] = tracked(name, false);
  if (kind === 'write') for (const name of SCOPE_WRITE_METHODS) surface[name] = tracked(name, true);
  defineProperty(surface, 'usable', {
    enumerable: true,
    get: freeze((): boolean => !ended && apply(usableGetter, session, []) === true),
  });
  const handed = freeze(surface) as unknown as ImapReadSession | ImapWriteSession;

  const opener: ImapOpener = freeze(async <T>(want: ImapSessionKind, work: (s: ImapReadSession | ImapWriteSession) => Promise<T>): Promise<T> => {
    if (ended) closed();
    if (want !== 'read' && want !== 'write') throw note(internal('read_session'));
    if (want === 'write' && kind === 'read') throw note(internal('read_session'));
    // Write sessions only inside a write-declared connector method (see the header).
    if (want === 'write' && !writeOpen()) throw note(internal('read_session'));
    if (typeof work !== 'function') throw note(new BridgeError('internal'));
    return work(handed);
  }) as ImapOpener;

  return freeze({
    opener,
    writes: gate,
    coreError: freeze((e: unknown): unknown => {
      if ((typeof e !== 'object' || e === null) && typeof e !== 'function') return undefined;
      const r = weakMapGet(raised, e as object);
      if (r === undefined) return undefined;
      return intact(e as object, r) ? e : rebuilt(r);
    }),
    end: freeze((): void => { ended = true; }),
  });
}
