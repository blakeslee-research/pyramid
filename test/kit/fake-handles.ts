// Test kit (GATEWAY-CONTRACTS C§11 "Test helpers", C§15): REAL connector handles for one connector
// instance (one binding, one tool call) over fakes that sit only UNDER the core. Test code.
//
//   const f = fakeHandles(icloudMailManifest, { mode: 'write', seed });
//   const conn = icloudMailManifest.create(f.handles);
//   await conn.listContainers();
//   await f.end();                       // the call ends: handles refuse, the IMAP session logs out
//   f.world.commands(); f.calls; f.logs;
//
// What is real: the handles factory (src/gateway/handles.ts createConnectorHandles), the route checker compiled from the
// declaration and bound to the settings (src/gateway/routes.ts compileManifest + bindSettings, a problem fails loudly),
// the IMAP session (src/gateway/sessions/imap.ts withImapSession: deadline, secret presence, circuit, login quota, lease,
// login, folder memo and folder cache, logout, lease release), the egress pins (createTestDeps) and the IMAP client.
// What is fake: the socket (the scripted IMAP world, test/kit/scripted-imap-server.ts), the Durable Object
// (test/fakes/fake-state.ts, recording its folder-cache calls into the world's timeline), the connector cache port (an
// in-memory map), the clock (test/kit/fake-clock.ts) and the logger's sink (an array).
//
// THE CALL-SCOPED SESSION (plan §2.2). One IMAP session per instance: it is opened at the first h.imap and stays open
// until end(), and every h.imap of the instance runs on it (a write call's session serves read requests through a read
// facade, which the handles build). That is the shape the call context gives connectors in production, so a connector's
// several h.imap calls share one login and one folder memo here too. The session's own deadline is wall-clock (the
// client checks Date.now()); the kit links it to the fake clock by aborting the session's signal once the fake clock
// reaches the handles' deadline, so a "slow command" or `world.advance()` past the deadline makes the real client and
// the real session refuse every further command.
//
// THE SESSION SCOPE. The session reaches the handles through the REAL session scope (src/gateway/session-scope.ts
// imapSessionScope), as in production: the scope hands the call's session to every h.imap, records every error the core
// session raises (by identity, for the sanitizer of the checked connector), refuses a write session while its write
// gate is closed, and refuses everything once the call ended. The gate is `writes` (option): the conformance runner
// passes the gate its checked connector enters while a write-declared method runs, so a read-declared method is refused a
// write session exactly as in production. Without the option the gate is held open for the whole call (nothing else
// would ever enter it), so a test that drives the handles or a raw connector directly may open write sessions as before.
// One difference with production remains: the kit opens the session at the first h.imap (so a case can observe that
// nothing connected), where runMailCall opens it before the connector exists; an error of that opening (or the kit's own
// read-call refusal) reaches the connector through h.imap, and `coreError` reports it as the core's, by identity, as the
// scope does for the errors it records.
//
// Recording: `calls` (the contract's RecordedCall) holds every IMAP session method the handles passed on (name, mailbox
// argument), every connector-cache call and every h.http request, and every use of a handle after end() (refused
// 'ended'). The handles object returned is the real one behind a thin recording layer: `imap` and `http` are recorded
// and passed to the real handle unchanged, and `log.event` is recorded (as attempted, own data only) before the real
// handle filters it. An IMAP method is recorded beneath the scope: a method the scope refuses never reaches the session
// and is not recorded. `recordAnswer` keeps what the connector under test answered (the conformance runner calls it from
// beneath the checked connector); the world returns them (MailConformanceWorld.connectorAnswers).
import { BridgeError } from '../../src/core/errors';
import type { Logger } from '../../src/core/log';
import type {
  MailConformanceWorld, MailConnectorAnswer, MailWorldBoxSeed, MailWorldCommand, MailWorldMessage, MailWorldMessageSeed, MailWorldSeed,
} from '../../src/categories/mail/conformance';
import type {
  AnyConnectorManifest, ConnectorHandles, ConnectorManifestDecl, ImapReadSession, ImapWriteSession, OutboundDecision, RecordedCall,
} from '../../src/gateway/contract';
import { icloudSessionAccount } from '../../src/gateway/accounts';
import { type AccountCachePort, createConnectorHandles, type ImapOpener } from '../../src/gateway/handles';
import { NO_CALL_STATE, type CallStateView, type RestCallStateView } from '../../src/gateway/inspect';
import { bindSettings, compileManifest } from '../../src/gateway/routes';
import { createWriteGate, imapSessionScope, type ImapSessionScope, type WriteGate } from '../../src/gateway/session-scope';
import { withImapSession, type ImapSession } from '../../src/gateway/sessions/imap';
import { encodeFolderCache } from '../../src/protocols/imap/folders';
import { FakeState } from '../fakes/fake-state';
import { createTestDeps } from '../fakes/test-deps';
import { FakeClock } from './fake-clock';
import { ScriptedImapServer } from './scripted-imap-server';

/** The public hostname the checker is compiled with (test-deps' PUBLIC_HOSTNAME). */
export const KIT_PUBLIC_HOSTNAME = 'bridge.test';
/** The account the handles serve: `icloud`, whose session the test configuration defines (test/fakes/test-deps.ts). */
export const KIT_ACCOUNT = Object.freeze({
  id: 'icloud', address: 'owner@icloud.com', selfAddresses: Object.freeze(['owner@icloud.com']), timeZone: 'Europe/Paris',
});
/** The handles' deadline when the options name none: today's tool budget. */
export const KIT_DEADLINE_MS = 120_000;
/** The correlation id of every kit call (its log lines carry it). */
export const KIT_CORRELATION_ID = 'cid-kit-0001';
const FOLDER_CACHE_KEY = 'mail:folders';

export interface FakeHandlesOptions {
  /** The tool call's op class (default 'write'): a read call never opens a write session nor sends a write route. */
  readonly mode?: 'read' | 'write';
  /** The binding is writable under policy (default true). */
  readonly writable?: boolean;
  /** The binding's settings (validated by the declaration's schema first; default {}). */
  readonly settings?: unknown;
  /** The handles' deadline, ms after the clock's start (default 120 s). */
  readonly deadlineMs?: number;
  /** The clock's start (epoch ms); ignored when `clock` is given. */
  readonly now?: number;
  readonly clock?: FakeClock;
  /** The world to serve; default a new one over `seed` (or empty). */
  readonly server?: ScriptedImapServer;
  readonly seed?: MailWorldSeed;
  /** The gate's recorded decision, for routes and inspectors that need one (not used by IMAP). */
  readonly outbound?: OutboundDecision;
  /** Where console lines of this call are collected (the conformance runner captures the console per case). */
  readonly consoleLines?: string[];
  /** The write gate the session scope consults (the conformance runner passes the one its checked connector enters).
   *  Default: a gate held open for the whole call. */
  readonly writes?: WriteGate;
}

export interface FakeHandles {
  /** The handles to give the connector (the real handles behind the recording layer). */
  readonly handles: ConnectorHandles<unknown>;
  /** The real handles object createConnectorHandles returned. */
  readonly real: ConnectorHandles<unknown>;
  /** Ends the call: the real instance's end(), then the IMAP session's logout and lease release. Idempotent. */
  end(): Promise<void>;
  readonly ended: boolean;
  readonly calls: readonly RecordedCall[];
  readonly world: MailCallWorld;
  readonly server: ScriptedImapServer;
  readonly clock: FakeClock;
  /** Every log line (handles and session). */
  readonly logs: readonly string[];
  /** Handle uses after end(), by handle name. */
  readonly usedAfterEnd: readonly string[];
  /** The Durable Object fake the session used. */
  readonly state: FakeState;
  /** The call's op class (the handles' callKind and the session's kind). */
  readonly mode: 'read' | 'write';
  /** The write gate the session scope consults. */
  readonly writes: WriteGate;
  /** The session scope's coreError (see the header): what the sanitizer of a checked connector needs. */
  coreError(e: unknown): unknown;
  /** The call's logger (its lines are `logs`) and correlation id: the checked connector writes its lines there. */
  readonly log: Logger;
  readonly correlationId: string;
  /** Keeps one answer of the connector under test (the conformance runner, beneath the checked connector). */
  recordAnswer(a: MailConnectorAnswer): void;
}

/** A write gate held open for the whole call (entered once, never left). */
function openGate(): WriteGate {
  const g = createWriteGate();
  g.enter();
  return g;
}

/** FakeState whose folder-cache calls are also put in the world's timeline. */
class TimelineState extends FakeState {
  constructor(now: () => number, private readonly note: (verb: string, key: string) => void) {
    super({ now });
  }
  override async cacheGet(key: Parameters<FakeState['cacheGet']>[0]): Promise<string | null> {
    this.note('cache.get', key);
    return super.cacheGet(key);
  }
  override async cachePut(key: Parameters<FakeState['cachePut']>[0], value: string, ttlSec: number): Promise<void> {
    this.note('cache.put', key);
    return super.cachePut(key, value, ttlSec);
  }
  override async cacheDelete(key: Parameters<FakeState['cacheDelete']>[0]): Promise<void> {
    this.note('cache.delete', key);
    return super.cacheDelete(key);
  }
}

/** The connector cache port over a map; every call recorded. */
class MapCache implements AccountCachePort {
  readonly store = new Map<string, string>();
  constructor(private readonly rec: (c: RecordedCall) => void) {}
  async get(account: string, key: string): Promise<string | null> {
    this.rec({ kind: 'cache', name: 'get', target: key, refused: null });
    return this.store.get(`${account}|${key}`) ?? null;
  }
  async put(account: string, key: string, value: string): Promise<void> {
    this.rec({ kind: 'cache', name: 'put', target: key, refused: null });
    this.store.set(`${account}|${key}`, value);
  }
  async delete(account: string, key: string): Promise<void> {
    this.rec({ kind: 'cache', name: 'delete', target: key, refused: null });
    this.store.delete(`${account}|${key}`);
  }
}

/** What the handles' log wrapper records of an event: the code and the own data fields, never running a getter. */
function describeEvent(code: unknown, f: unknown): string {
  const fields: Record<string, string> = {};
  if (typeof f === 'object' && f !== null) {
    for (const k of Object.getOwnPropertyNames(f)) {
      const d = Object.getOwnPropertyDescriptor(f, k);
      fields[k] = d !== undefined && 'value' in d ? String(d.value) : '<accessor>';
    }
  }
  return JSON.stringify({ code: String(code), fields });
}

const MAILBOX_ARG: Readonly<Record<string, number>> = {
  status: 0, examine: 0, select: 0, append: 0, resolveFolder: 0, roleFolder: 0, move: 1,
};

/** A recording session handle over the real one: the same methods (write methods only when present) and `usable`. */
function recordingSession(s: ImapReadSession | ImapWriteSession, rec: (c: RecordedCall) => void): ImapReadSession | ImapWriteSession {
  const out: Record<string, unknown> = {};
  for (const name of Object.keys(s)) {
    if (name === 'usable') continue;
    const fn = (s as unknown as Record<string, unknown>)[name];
    if (typeof fn !== 'function') continue;
    out[name] = (...args: unknown[]): unknown => {
      const i = MAILBOX_ARG[name];
      const target = i === undefined ? null : typeof args[i] === 'string' ? (args[i] as string) : null;
      rec({ kind: 'imap', name, target, refused: null });
      return (fn as (...a: unknown[]) => unknown)(...args);
    };
  }
  Object.defineProperty(out, 'usable', { enumerable: true, get: () => s.usable });
  return Object.freeze(out) as unknown as ImapReadSession | ImapWriteSession;
}

/**
 * Builds REAL handles for `m` (a full manifest or a declaration) over the scripted IMAP world. A declaration that does
 * not compile or bind with the real checker throws (a broken manifest is a test failure, never a silent pass).
 */
export function fakeHandles(m: AnyConnectorManifest | ConnectorManifestDecl, o: FakeHandlesOptions = {}): FakeHandles {
  const decl: ConnectorManifestDecl = 'decl' in m ? m.decl : m;
  const compiled = compileManifest(decl, KIT_PUBLIC_HOSTNAME);
  if (!compiled.ok) throw new Error(`fakeHandles: the declaration does not compile: ${JSON.stringify(compiled.problems)}`);
  const parsedSettings = decl.settings.safeParse(o.settings ?? {});
  if (!parsedSettings.success) throw new Error('fakeHandles: the settings do not parse with the declaration\'s schema');
  const bound = bindSettings(compiled.manifest, parsedSettings.data);
  if (!bound.ok) throw new Error(`fakeHandles: the settings do not bind: ${JSON.stringify(bound.problems)}`);

  const mode = o.mode ?? 'write';
  const clock = o.clock ?? new FakeClock(o.now);
  const deadlineMs = o.deadlineMs ?? KIT_DEADLINE_MS;
  const deadlineAt = clock.now() + deadlineMs;
  const server = o.server ?? new ScriptedImapServer(o.seed);
  const calls: RecordedCall[] = [];
  const rec = (c: RecordedCall): void => { calls.push(Object.freeze(c)); };
  const usedAfterEnd: string[] = [];
  const attempts: string[] = [];
  const consoleLines = o.consoleLines ?? [];

  // The timeline: the world's commands and the session's folder-cache calls, in order.
  const timeline: MailWorldCommand[] = [];
  server.hooks = {
    advance: (ms) => clock.advance(ms),
    record: (c) => { timeline.push(c); },
  };
  const state = new TimelineState(clock.now, (verb, key) => { timeline.push({ verb, mailbox: null, args: key, session: 0 }); });

  // The session's deadline and signal: wall-clock for the client, aborted when the fake clock reaches the deadline.
  const t = createTestDeps({ connect: server.connect, state, now: clock.now, budgetMs: Math.max(deadlineMs, 1) });
  const sessionAbort = new AbortController();
  const stopWatch = clock.onChange((now) => { if (now >= deadlineAt) sessionAbort.abort(); });
  if (clock.now() >= deadlineAt) sessionAbort.abort();
  const sctx = { ...t.sctx, signal: sessionAbort.signal };
  const sessionAccount = icloudSessionAccount(t.deps);
  if (sessionAccount === null) throw new Error('fakeHandles: the test configuration defines no icloud mail account');

  // One call-scoped session, opened at the first h.imap.
  let release!: () => void;
  const done = new Promise<void>((r) => { release = r; });
  let opened: Promise<ImapSession<ImapReadSession | ImapWriteSession>> | null = null;
  let finished: Promise<void> = Promise.resolve();
  const session = (): Promise<ImapSession<ImapReadSession | ImapWriteSession>> => {
    if (opened === null) {
      opened = new Promise((resolve, reject) => {
        finished = withImapSession(t.deps, sctx, sessionAccount, mode, async (s) => {
          resolve(s as ImapSession<ImapReadSession | ImapWriteSession>);
          await done;
        }).then(() => undefined, (e: unknown) => { reject(e); });
      });
    }
    return opened;
  };
  // The session scope over the opened session (built once, at the first h.imap), and the errors the kit itself raised
  // on the way there (the opening of the session, the read-call refusal), which coreError reports as the core's.
  const writes = o.writes ?? openGate();
  let scope: ImapSessionScope | null = null;
  const kitRaised = new WeakSet<object>();
  const raise = (e: unknown): never => {
    if ((typeof e === 'object' && e !== null) || typeof e === 'function') kitRaised.add(e as object);
    throw e;
  };
  const opener: ImapOpener = async <T>(kind: Parameters<ImapOpener>[0], work: (s: ImapReadSession | ImapWriteSession) => Promise<T>): Promise<T> => {
    if (kind === 'write' && mode === 'read') raise(new BridgeError('internal', { reason: 'read_session' }));
    let s: ImapSession<ImapReadSession | ImapWriteSession>;
    try {
      s = await session();
    } catch (e) {
      return raise(e);
    }
    if (scope === null) scope = imapSessionScope(recordingSession(s.imap, rec), mode, writes);
    return scope.opener(kind, work);
  };
  const coreError = (e: unknown): unknown => {
    const r = scope === null ? undefined : scope.coreError(e);
    if (r !== undefined) return r;
    return ((typeof e === 'object' && e !== null) || typeof e === 'function') && kitRaised.has(e as object) ? e : undefined;
  };
  const answers: MailConnectorAnswer[] = [];

  const callState: CallStateView = o.outbound === undefined ? NO_CALL_STATE : Object.freeze({
    ...NO_CALL_STATE, outbound: () => o.outbound ?? null,
  });
  const budget = { left: 1_000, take(n: number): boolean { if (n > this.left) return false; this.left -= n; return true; }, get remaining(): number { return this.left; } };
  const instance = createConnectorHandles({
    decl, checker: bound.checker, account: KIT_ACCOUNT, writable: o.writable ?? true, callKind: mode,
    settings: parsedSettings.data, transports: {}, imap: opener, cache: new MapCache(rec), log: t.log,
    correlationId: KIT_CORRELATION_ID, now: clock.now, deadlineAt, signal: sessionAbort.signal, budget, call: callState,
  });
  const real = instance.handles;

  let ended = false;
  let ending: Promise<void> | null = null;
  const after = (name: string): void => {
    if (!ended) return;
    usedAfterEnd.push(name);
    rec({ kind: name === 'http' ? 'http' : name === 'cache' ? 'cache' : 'imap', name: `h.${name}`, target: null, refused: 'ended' });
  };
  const realImap = real.imap;
  const imap = realImap === undefined ? undefined : Object.freeze(((kind: 'read' | 'write', fn: (s: never) => Promise<unknown>) => {
    after('imap');
    return (realImap as unknown as (k: string, f: unknown) => Promise<unknown>)(kind, fn);
  }) as unknown as NonNullable<ConnectorHandles['imap']>);
  const handles: ConnectorHandles<unknown> = Object.freeze({
    account: real.account,
    settings: real.settings,
    mode: real.mode,
    http: Object.freeze(async (req: Parameters<ConnectorHandles['http']>[0]) => {
      after('http');
      const d = typeof req === 'object' && req !== null ? Object.getOwnPropertyDescriptor(req, 'route') : undefined;
      const route = d !== undefined && 'value' in d && typeof d.value === 'string' ? d.value : '';
      try {
        const r = await real.http(req);
        rec({ kind: 'http', name: route, target: null, refused: null });
        return r;
      } catch (e) {
        rec({ kind: 'http', name: route, target: null, refused: e instanceof BridgeError ? (e.detail.reason ?? e.code) : 'error' });
        throw e;
      }
    }),
    ...(imap !== undefined ? { imap } : {}),
    cache: Object.freeze({
      get: (k: string) => { after('cache'); return real.cache.get(k); },
      put: (k: string, v: string, ttl: number) => { after('cache'); return real.cache.put(k, v, ttl); },
      delete: (k: string) => { after('cache'); return real.cache.delete(k); },
    }),
    log: Object.freeze({
      event: (code: Parameters<ConnectorHandles['log']['event']>[0], f?: Parameters<ConnectorHandles['log']['event']>[1]) => {
        after('log');
        attempts.push(describeEvent(code, f));
        real.log.event(code, f);
      },
    }),
    now: real.now,
    deadlineAt: real.deadlineAt,
    signal: real.signal,
    budget: real.budget,
  });

  const world = new MailCallWorld(server, state, clock, deadlineAt, timeline, t.logs, attempts, consoleLines, answers);

  return {
    handles, real, calls, world, server, clock, logs: t.logs, usedAfterEnd, state,
    mode, writes, coreError, log: t.log, correlationId: KIT_CORRELATION_ID,
    recordAnswer: (a: MailConnectorAnswer): void => { answers.push(Object.freeze({ ...a })); },
    get ended(): boolean { return ended; },
    end(): Promise<void> {
      if (ending !== null) return ending;
      ended = true;
      // As runMailCall ends a call: the handle instance, then the session scope; then the session itself.
      instance.end();
      scope?.end();
      release();
      stopWatch();
      ending = finished;
      return ending;
    },
  };
}

/** The mail world of one call: the scripted server, plus the call's folder cache, logs, console and clock. */
export class MailCallWorld implements MailConformanceWorld {
  constructor(
    readonly server: ScriptedImapServer, private readonly state: FakeState, private readonly clock: FakeClock,
    private readonly deadlineAt: number, private readonly events: readonly MailWorldCommand[], private readonly lines: readonly string[],
    private readonly attempts: readonly string[], private readonly consoleOut: readonly string[],
    private readonly answers: readonly MailConnectorAnswer[] = [],
  ) {}

  load(seed: MailWorldSeed): void { this.server.load(seed); }
  setCapabilities(caps: readonly string[]): void { this.server.setCapabilities(caps); }
  addMailbox(b: MailWorldBoxSeed): void { this.server.addMailbox(b); }
  removeMailbox(name: string): void { this.server.removeMailbox(name); }
  addMessage(mailbox: string, m: MailWorldMessageSeed): void { this.server.addMessage(mailbox, m); }
  setUidValidity(mailbox: string, uv: number): void { this.server.setUidValidity(mailbox, uv); }
  primeFolderCache(): void {
    const value = encodeFolderCache(this.server.listed());
    if (value === null) throw new Error('MailCallWorld: the folder list is too large to cache');
    this.state.cache.set(FOLDER_CACHE_KEY, { value, expiresAt: this.clock.now() + 600_000 });
  }
  folderCacheHeld(): boolean {
    const e = this.state.cache.get(FOLDER_CACHE_KEY);
    return e !== undefined && e.expiresAt > this.clock.now();
  }
  vanishAfterList(name: string): void { this.server.vanishAfterList(name); }
  failStatus(name: string, answer: 'no' | 'bad'): void { this.server.failStatus(name, answer); }
  failCommand(verb: string, answer: 'no' | 'bad', mailbox?: string): void { this.server.failCommand(verb, answer, mailbox); }
  dropAt(verb: string, occurrence: number): void { this.server.dropAt(verb, occurrence); }
  copyUid(mode: 'full' | 'none', omit?: readonly number[]): void { this.server.copyUid(mode, omit); }
  appendUid(on: boolean): void { this.server.appendUid(on); }
  listingWithoutSize(): void { this.server.listingWithoutSize(); }
  advanceOn(verb: string, ms: number): void { this.server.advanceOn(verb, ms); }
  commands(): readonly MailWorldCommand[] { return this.server.commands(); }
  timeline(): readonly MailWorldCommand[] { return [...this.events]; }
  messages(mailbox: string): readonly MailWorldMessage[] | null { return this.server.messages(mailbox); }
  uidValidityOf(mailbox: string): number | null { return this.server.uidValidityOf(mailbox); }
  logLines(): readonly string[] { return [...this.lines]; }
  connectorLogAttempts(): readonly string[] { return [...this.attempts]; }
  consoleLines(): readonly string[] { return [...this.consoleOut]; }
  connectorAnswers(): readonly MailConnectorAnswer[] { return [...this.answers]; }
  now(): number { return this.clock.now(); }
  advance(ms: number): void { this.clock.advance(ms); }
  deadline(): number { return this.deadlineAt; }
  canaries(): readonly string[] { return this.server.canaries(); }
}

// =====================================================================================================================
// The bearer mode (amendment A-M17): REAL handles for a bearer (OAuth) connector over a scripted HTTP provider.
//
//   const server = scriptedGraphServer(GRAPH_MAIL_SEED);                 // test/kit/fake-http.ts
//   const f = fakeBearerHandles(graphMail, { server, recorder: httpCoreErrors() });
//   const conn = graphMailConnector.create(f.handles);
//   await conn.listContainers();
//   await f.end();
//   server.requests(); f.world.logLines();
//
// What is real: everything test/kit/fake-bearer.ts makes real (createConnectorHandles, the checker compiled from the
// declaration and bound with {}, the logger), and THE RECORDER production uses for errors raised below the connector
// (src/gateway/call-context.ts httpCoreErrors(), injected as `recorder`): it wraps the transport exactly as
// runLinkedMailCall wraps the vault's request, is handed to the handles as their `recordError` hook, and its `coreError`
// is what the checked connector's sanitizer consults, so an error the vault, the egress or the handle raised reaches the
// category by identity, as in production. `recorder: null` builds the handles without one (the kit's own tests use it to
// show that such errors then arrive rebuilt or as the bare internal error). What is fake: the provider (the scripted
// server, whose clock hooks are bound to the fake clock here), the clock, and the logger's sink.
//
// Recording, as in the IMAP mode: `calls` (h.http requests and their refusals, handle uses after end()), every attempted
// h.log.event (own data only), the response header names the handle handed the connector, and the connector's answers
// (recordAnswer, from beneath the checked connector).
//
// WRITES (S2). `mode: 'write'` makes the call a write call of a writable binding (so the write routes of the declaration
// reach the transport) and gives the handles a call state: `composedDrafts` is what the case registered with
// `world.composeDraft(rawMime)` (as ctx.compose records the DRAFT-mode message of a call; the draft inspectors accept exactly
// those bytes and refuse every other body), and `threadRefs` is what the connector's own `threadRef` answered in this call
// (the Gmail draft inspector accepts that thread id only). A test supplies drafts by calling composeDraft on the world
// BEFORE it calls saveDraft; it supplies thread references by calling the connector's threadRef first. The call state also
// records WRITE TARGETS as the category does (ctx.recordWriteTargets, review finding C-4): the conformance runner calls
// `recordWriteTargets` with the ids and destinations of every `update` before the connector runs it (the ids handed to
// update, and `change.moveTo` or each value of `o.destinations`), so the flag, move, modify and trash inspectors, which
// refuse without recorded targets (fail closed), see exactly what the category would have recorded. In `mode: 'read'`
// (the default) a write route is refused before any request, as production refuses it (review finding C-2): for the
// kit's writable binding as internal{route_refused} (write_in_read_call), and with `writable: false` as disabled{read_only}.
import type {
  MailCoreRole, MailCoreWorld, MailHttpMessageState, MailHttpRequestRecord, MailHttpWorld, MailNextLinkForm,
} from '../../src/categories/mail/conformance';
import type { ComposedMessage, LocalId } from '../../src/gateway/contract';
import { packMessageLocal as packImapMessageLocal } from '../../src/protocols/imap/local-id';
import { coreHeaderFields } from '../../src/categories/mail/conformance';
import { BEARER_ACCOUNT, fakeBearer } from './fake-bearer';
import type { ScriptedHttpServer } from './fake-http';

/** The recorder of errors raised below a linked connector, as call-context's httpCoreErrors() returns it (the
 *  recorder of GATEWAY-CONTRACTS C§21.6; restated here as a type so this file compiles against the signature). */
export interface HttpCoreErrorsLike {
  wrap<A extends unknown[], R>(f: (...args: A) => Promise<R>): (...args: A) => Promise<R>;
  record(e: BridgeError): void;
  coreError(e: unknown): unknown;
  end(): void;
}

export interface FakeBearerHandlesOptions {
  /** The scripted provider (fake-http.ts) the transport stands for. */
  readonly server: ScriptedHttpServer;
  /** The recorder (see the header), or null for none. */
  readonly recorder: HttpCoreErrorsLike | null;
  /** The tool call's op class (default 'read', as every linked call). */
  readonly mode?: 'read' | 'write';
  /**
   * S2 (review finding C-2): whether the binding may write at all (default true: the kit's REST account has writing
   * switched on, as the write cases need). As production computes the handles' `writable` (call-context.ts
   * runRestMailCall): a write call is writable exactly when this is true; a READ call of a writable binding refuses a
   * write route as internal{route_refused} (write_in_read_call), of a binding that may not write as disabled{read_only}.
   */
  readonly writable?: boolean;
  /** The handles' deadline, ms after the clock's start (default 120 s). */
  readonly deadlineMs?: number;
  readonly now?: number;
  readonly clock?: FakeClock;
  /** Where console lines of this call are collected. */
  readonly consoleLines?: string[];
}

export interface FakeBearerHandles {
  readonly handles: ConnectorHandles<unknown>;
  readonly real: ConnectorHandles<unknown>;
  /** Ends the call: the handles instance, then the recorder (as runLinkedMailCall ends it). Idempotent. */
  end(): Promise<void>;
  readonly ended: boolean;
  readonly calls: readonly RecordedCall[];
  readonly world: HttpCallWorld;
  readonly server: ScriptedHttpServer;
  readonly clock: FakeClock;
  readonly logs: readonly string[];
  readonly usedAfterEnd: readonly string[];
  /** Requests that reached the provider after end() (the handles refuse them: always 0 unless a handle is broken). */
  lateRequests(): number;
  readonly mode: 'read' | 'write';
  readonly writes: WriteGate;
  coreError(e: unknown): unknown;
  readonly log: Logger;
  readonly correlationId: string;
  recordAnswer(a: MailConnectorAnswer): void;
  /** Records write targets as ctx.recordWriteTargets does: message ids (strings of `ids`) and destination container locals. */
  recordWriteTargets(ids: unknown, destinations: readonly unknown[]): void;
}

/** The linked account a bearer declaration serves (`m365` for Microsoft, `gmail` for Google). */
function bearerAccountOf(decl: ConnectorManifestDecl): typeof BEARER_ACCOUNT {
  const auth = decl.auth as { readonly kind?: unknown; readonly provider?: unknown };
  return auth.kind === 'oauth2' && auth.provider === 'google'
    ? Object.freeze({ ...BEARER_ACCOUNT, id: 'gmail', address: 'owner@corp.example' }) : BEARER_ACCOUNT;
}

/** REAL handles for the bearer declaration of `m` over `o.server` (see the section header). */
export function fakeBearerHandles(m: AnyConnectorManifest | ConnectorManifestDecl, o: FakeBearerHandlesOptions): FakeBearerHandles {
  const decl: ConnectorManifestDecl = 'decl' in m ? m.decl : m;
  const mode = o.mode ?? 'read';
  const clock = o.clock ?? new FakeClock(o.now);
  const server = o.server;
  server.hooks = { now: clock.now, advance: (ms) => clock.advance(ms) };
  const recorder = o.recorder;
  const send = server.transport.request;
  const request = recorder === null ? send : recorder.wrap(send);
  // S2, write mode: the call is writable (as a write call of a writable binding is) and its call state supplies what the
  // draft inspectors read: the DRAFT-mode messages the case "composed" (world.composeDraft: what ctx.compose records) and the
  // thread references the connector's threadRef returned in this call (read from the connector's own answers). In read mode
  // the call has no call state, as before: a write route is refused before any request (write_in_read_call).
  const composedDrafts: Uint8Array[] = [];
  const answers: MailConnectorAnswer[] = [];
  // The write targets (finding C-4): the messages and destinations recorded before each update, as the category does.
  const targetIds: string[] = [];
  const destinations: string[] = [];
  const call: RestCallStateView = Object.freeze({
    ...NO_CALL_STATE,
    resolved: () => Object.freeze([...destinations]),
    composedDrafts: () => composedDrafts.map((b) => new Uint8Array(b)),
    threadRefs: () => answers.filter((a) => a.method === 'threadRef' && !a.threw && typeof a.value === 'string').map((a) => a.value as string),
    targets: () => Object.freeze([...targetIds]),
  });
  const recordWriteTargets = (ids: unknown, dests: readonly unknown[]): void => {
    if (Array.isArray(ids)) for (const id of ids) if (typeof id === 'string' && !targetIds.includes(id)) targetIds.push(id);
    for (const d of dests) if (typeof d === 'string' && !destinations.includes(d)) destinations.push(d);
  };
  // The binding's writability as production computes it (see FakeBearerHandlesOptions.writable): a read call of a writable
  // binding is writable too, so its write route is refused for what it is (write_in_read_call), never as read_only.
  const fb = fakeBearer(decl, (path, ro) => request(path, ro), {
    host: server.host, callKind: mode, writable: o.writable ?? true, account: bearerAccountOf(decl), clock, deadlineMs: o.deadlineMs ?? KIT_DEADLINE_MS,
    ...(recorder !== null ? { recordError: recorder.record } : {}),
    ...(mode === 'write' ? { call } : {}),
  });
  const real = fb.handles;
  const calls: RecordedCall[] = [];
  const rec = (c: RecordedCall): void => { calls.push(Object.freeze(c)); };
  const usedAfterEnd: string[] = [];
  const attempts: string[] = [];
  const seenHeaders: string[] = [];
  const consoleLines = o.consoleLines ?? [];
  let ended = false;
  let requestsAtEnd = 0;
  const after = (name: string): void => {
    if (!ended) return;
    usedAfterEnd.push(name);
    rec({ kind: name === 'http' ? 'http' : name === 'cache' ? 'cache' : 'imap', name: `h.${name}`, target: null, refused: 'ended' });
  };
  const handles: ConnectorHandles<unknown> = Object.freeze({
    account: real.account,
    settings: real.settings,
    mode: real.mode,
    http: Object.freeze(async (req: Parameters<ConnectorHandles['http']>[0]) => {
      after('http');
      const d = typeof req === 'object' && req !== null ? Object.getOwnPropertyDescriptor(req, 'route') : undefined;
      const route = d !== undefined && 'value' in d && typeof d.value === 'string' ? d.value : '';
      try {
        const r = await real.http(req);
        for (const k of Object.keys(r.headers)) seenHeaders.push(k);
        rec({ kind: 'http', name: route, target: null, refused: null });
        return r;
      } catch (e) {
        rec({ kind: 'http', name: route, target: null, refused: e instanceof BridgeError ? (e.detail.reason ?? e.code) : 'error' });
        throw e;
      }
    }),
    cache: Object.freeze({
      get: (k: string) => { after('cache'); return real.cache.get(k); },
      put: (k: string, v: string, ttl: number) => { after('cache'); return real.cache.put(k, v, ttl); },
      delete: (k: string) => { after('cache'); return real.cache.delete(k); },
    }),
    log: Object.freeze({
      event: (code: Parameters<ConnectorHandles['log']['event']>[0], f?: Parameters<ConnectorHandles['log']['event']>[1]) => {
        after('log');
        attempts.push(describeEvent(code, f));
        real.log.event(code, f);
      },
    }),
    now: real.now,
    deadlineAt: real.deadlineAt,
    signal: real.signal,
    budget: real.budget,
  });
  const world = new HttpCallWorld(server, clock, fb.deadlineAt, fb.lines, attempts, consoleLines, answers, seenHeaders, composedDrafts);
  return {
    handles, real, calls, world, server, clock, logs: fb.lines, usedAfterEnd, mode, writes: createWriteGate(),
    coreError: recorder === null ? () => undefined : (e: unknown) => recorder.coreError(e),
    log: fb.log, correlationId: fb.correlationId,
    recordAnswer: (a: MailConnectorAnswer): void => { answers.push(Object.freeze({ ...a })); },
    recordWriteTargets,
    lateRequests: () => (ended ? server.requests().length - requestsAtEnd : 0),
    get ended(): boolean { return ended; },
    end(): Promise<void> {
      if (!ended) {
        ended = true;
        requestsAtEnd = server.requests().length;
        // As runLinkedMailCall ends a call: the handles instance, then the recorder.
        fb.end();
        recorder?.end();
      }
      return Promise.resolve();
    },
  };
}

/** The HTTP world of one call: the scripted provider, plus the call's logs, console, answers and clock. */
export class HttpCallWorld implements MailHttpWorld {
  constructor(
    readonly server: ScriptedHttpServer, private readonly clock: FakeClock, private readonly deadlineAt: number,
    private readonly lines: readonly string[], private readonly attempts: readonly string[], private readonly consoleOut: readonly string[],
    private readonly answers: readonly MailConnectorAnswer[], private readonly seenHeaders: readonly string[], private readonly drafts: Uint8Array[] = [],
  ) {}

  provider(): 'graph' | 'gmail' { return this.server.provider; }
  requests(): readonly MailHttpRequestRecord[] { return this.server.requests(); }
  statusAt(route: string, occurrence: number | 'every', status: number, retryAfter?: string): void { this.server.statusAt(route, occurrence, status, retryAfter); }
  malformedAt(route: string, occurrence: number | 'every'): void { this.server.malformedAt(route, occurrence); }
  oversizedAt(route: string, occurrence: number | 'every'): void { this.server.oversizedAt(route, occurrence); }
  slowAt(route: string, occurrence: number, ms: number): void { this.server.slowAt(route, occurrence, ms); }
  redirectAt(route: string, occurrence: number, location: string): void { this.server.redirectAt(route, occurrence, location); }
  headerAt(route: string, name: string, value: string): void { this.server.headerAt(route, name, value); }
  pageSize(route: string, n: number): void { this.server.pageSize(route, n); }
  nextLink(form: MailNextLinkForm): void { this.server.nextLink(form); }
  rawEncoding(form: 'unpadded' | 'padded' | 'malformed'): void { this.server.rawEncoding(form); }
  raisedBelow(): readonly unknown[] { return this.server.raisedBelow(); }
  responseHeadersSeen(): readonly string[] { return [...this.seenHeaders]; }
  maxInFlight(): number { return this.server.maxInFlight(); }
  token(): string { return this.server.token(); }
  canaries(): readonly string[] { return this.server.canaries(); }
  logLines(): readonly string[] { return [...this.lines]; }
  connectorLogAttempts(): readonly string[] { return [...this.attempts]; }
  consoleLines(): readonly string[] { return [...this.consoleOut]; }
  connectorAnswers(): readonly MailConnectorAnswer[] { return [...this.answers]; }
  now(): number { return this.clock.now(); }
  advance(ms: number): void { this.clock.advance(ms); }
  deadline(): number { return this.deadlineAt; }
  upstreamRequests(): number { return this.server.requests().length; }
  /** Requests of the write routes (POST, PATCH) that reached the provider; a read-mode world never sends one (the handle
   *  refuses a write route in a read call before the transport). */
  writeRequests(): number { return this.server.requests().filter((r) => r.method !== undefined).length; }
  /**
   * What ctx.compose records for a DRAFT-mode message: registers `raw` (CRLF MIME text) in this call's state, so the draft
   * inspectors accept exactly these bytes, and returns the composed message a case hands to saveDraft. Only a write-mode
   * call has a call state: in a read call the draft route is refused before this matters.
   */
  composeDraft(raw: string): ComposedMessage {
    const bytes = new TextEncoder().encode(raw);
    this.drafts.push(new Uint8Array(bytes));
    const h = coreHeaderFields(raw);
    const get = (n: string): string => h.find((x) => x.name.toLowerCase() === n)?.value ?? '';
    const addrs = (v: string): string[] => v.split(',').map((s) => (/<([^>]+)>/.exec(s)?.[1] ?? s).trim().toLowerCase()).filter((s) => s.length > 0);
    return {
      mode: 'draft', bytes, messageIdHeader: get('message-id'), from: addrs(get('from'))[0] ?? '',
      envelopeRecipients: [...new Set([...addrs(get('to')), ...addrs(get('cc')), ...addrs(get('bcc'))])],
    };
  }
  moveIssuesNewIds(): void { this.server.moveIssuesNewIds(); }
  dropRole(role: MailCoreRole): void { this.server.dropRole(role); }
  messageState(id: string): MailHttpMessageState | null { return this.server.messageState(id); }
  createdDrafts(): readonly { readonly id: string; readonly raw: string; readonly threadId: string | null }[] { return this.server.createdDrafts(); }
  bodyRequests(): number {
    return this.server.requests().filter((r) => r.route === 'message-raw' || r.route === 'attachments'
      || (r.route === 'message-meta' && r.path.includes('internetMessageHeaders'))).length;
  }
  inboxCount(): number { return this.server.inboxCount(); }
  plantLargeMessage(): LocalId { return this.server.plantLargeMessage() as LocalId; }
}

/** IMAP verbs that write. */
const IMAP_WRITE_VERBS: ReadonlySet<string> = new Set(['SELECT', 'UID STORE', 'UID COPY', 'UID MOVE', 'UID EXPUNGE', 'APPEND']);

/**
 * The IMAP world of `w` as a core world too (for the cases of every world): an object whose prototype is `w` (so every
 * MailCallWorld method and field is `w`'s own, unchanged) with the core world's methods added.
 */
export function imapCoreWorld(w: MailCallWorld): MailCallWorld & MailCoreWorld {
  const core: Omit<MailCoreWorld, keyof MailConformanceWorld> = {
    upstreamRequests: () => w.commands().length,
    writeRequests: () => w.commands().filter((c) => IMAP_WRITE_VERBS.has(c.verb)).length,
    bodyRequests: () => w.commands().filter((c) => c.verb === 'UID FETCH' && c.args.includes('BODY.PEEK[]')).length,
    inboxCount: () => w.messages('INBOX')?.length ?? 0,
    plantLargeMessage: () => {
      const uid = Math.max(89, ...(w.messages('INBOX') ?? []).map((x) => x.uid)) + 1;
      w.addMessage('INBOX', {
        uid, flags: [], internalDate: '10-Nov-2026 09:00:00 +0000', size: 4 * 1024 * 1024 + 1,
        raw: 'From: Boss <boss@example.org>\r\nTo: owner@icloud.com\r\nSubject: Big deck\r\nDate: Tue, 10 Nov 2026 09:30:00 +0000\r\n'
          + 'Message-ID: <big@example.org>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nDeck attached.\r\n',
      });
      const uv = w.uidValidityOf('INBOX');
      const local = uv === null ? null : packImapMessageLocal('INBOX', uv, uid);
      if (local === null) throw new Error('imapCoreWorld: the world has no INBOX');
      return local as LocalId;
    },
  };
  return Object.assign(Object.create(w) as MailCallWorld, core) as MailCallWorld & MailCoreWorld;
}

// =====================================================================================================================
// The basic mode (GATEWAY-CONTRACTS C§23.8): REAL handles for a basic-auth DAV connector (the CalDAV connectors) over the
// scripted calendar server, built as the calendar call entry builds a calendar call's handles (src/gateway/calendar-call.ts)
// with the same factory, call state, legacy DAV option, transport shape, cache port, error hook, `writable` (true exactly
// in a write call) and account address (null). What still differs from the call entry: the account's owner addresses and
// time zone are the kit's constants (KIT_ACCOUNT), not the configuration's; the expansion budget is a plain 1,000-unit
// counter, not LIMITS.expansionMaxIterations; the settings are the case's, parsed with the declaration's schema (the call
// entry binds the empty settings unparsed); the checker is compiled for KIT_PUBLIC_HOSTNAME; the DAV client is one per
// handles instance over the test egress (test-deps), with no observe-mode decorator below it, and its deadline is the
// kit's (120 s unless a case names one); and no calendar call context is built (the category's part is played by the
// world, below).
//
//   const server = new ScriptedDavWorld(CALENDAR_WORLD_SEED);          // test/kit/scripted-dav-world.ts
//   const f = fakeDavHandles(icloudCalendar, { server, recorder: httpCoreErrors() });
//   const conn = icloudCalendarConnector.create(f.handles);
//   await conn.listCalendars();
//   await f.end();
//   server.requests(); f.world.cacheOps(); f.world.logLines();
//
// What is real: the handles factory (createConnectorHandles) with the checker compiled from the declaration and bound to
// the settings, ONE call state (createCallState: the handles record every snapshot into it, the participants inspector
// reads its decision), the core-only legacy DAV option (`davLegacy: true`, set by the calendar call entry alone), the basic
// transport `{ service: 'caldav', davFetch }` whose davFetch is the DAV client's `send` (src/protocols/dav/client.ts:
// retry, circuit, status mapping, per-attempt log lines) over the REAL egress (test-deps' pins, header allowlist and
// redirect checks) over the scripted server, wrapped by the recorder of errors raised below the connector (`recorder`,
// production's httpCoreErrors() by default in the kit) whose `record` is the handles' recordError hook and whose
// `coreError` is what the checked connector's sanitizer consults; the account cache port over the account-state helpers
// (as the call context builds it) over the Durable Object fake that holds the discovery cache; the circuit port over the
// same fake; the clock Date.now and the deadline. What is fake: the server, the Durable Object and the logger's sink.
//
// The category's part. Where the contract requires the category to act around a connector method, the world plays it on
// the SAME call state the handles use: `decide(...)` records the outbound decision (as ctx.outbound does), `backup()` reads
// the recorded snapshot's text and marks it backed up (as ctx.backup does after its putBackup resolved).
//
// Recording, as in the bearer mode: `calls` (h.http requests and their refusals, handle uses after end()), every attempted
// h.log.event (own data only), every request the connector named (route, method, host, path), every value raised below
// the connector (thrown by the transport or handed to recordError) and the connector's answers.
import type {
  CalendarCacheOp, CalendarConformanceWorld, CalendarConnectorAnswer, CalendarConnectorRequest, CalendarWorldCalendarSeed, CalendarWorldFault,
  CalendarWorldRequest, CalendarWorldSnapshot,
} from '../../src/categories/calendar/conformance';
import type { DavHttpRequest } from '../../src/core/egress';
import { secretFingerprint } from '../../src/core/secrets';
import { cacheDeleteFor, cacheGetFor, cachePutFor, davCircuitPort, LEGACY_ACCOUNT } from '../../src/gateway/account-state';
import { type CallStateWriter, createCallState } from '../../src/gateway/inspect';
import { DavClient } from '../../src/protocols/dav/client';
import type { ScriptedDavWorld } from './scripted-dav-world';

/** The home cache key a CalDAV connector names (src/protocols/dav/connector-io.ts davHomeCacheKey('caldav')). */
const DAV_HOME_KEY = 'dav:caldav';

export interface FakeDavHandlesOptions {
  /** The scripted calendar server and its state (test/kit/scripted-dav-world.ts). */
  readonly server: ScriptedDavWorld;
  /** The recorder of errors raised below the connector (production's httpCoreErrors()), or null for none. */
  readonly recorder: HttpCoreErrorsLike | null;
  /** The tool call's op class (default 'write'). */
  readonly mode?: 'read' | 'write';
  /** The binding's settings (validated by the declaration's schema first; default {}). */
  readonly settings?: unknown;
  /** The handles' deadline, ms from now (default 120 s; 0: already passed). */
  readonly deadlineMs?: number;
  /** Where console lines of this call are collected. */
  readonly consoleLines?: string[];
}

export interface FakeDavHandles {
  readonly handles: ConnectorHandles<unknown>;
  readonly real: ConnectorHandles<unknown>;
  /** Ends the call: the handles instance, then the recorder (as the calendar call entry ends it). Idempotent. */
  end(): Promise<void>;
  readonly ended: boolean;
  readonly calls: readonly RecordedCall[];
  readonly world: DavCallWorld;
  readonly server: ScriptedDavWorld;
  readonly logs: readonly string[];
  readonly usedAfterEnd: readonly string[];
  /** Requests that reached the server after end() (the handles refuse them: always 0 unless a handle is broken). */
  lateRequests(): number;
  readonly mode: 'read' | 'write';
  readonly writes: WriteGate;
  coreError(e: unknown): unknown;
  readonly log: Logger;
  readonly correlationId: string;
  /** The call state the handles record into (the category's part acts on it). */
  readonly callState: CallStateWriter;
  recordAnswer(a: CalendarConnectorAnswer): void;
}

/** REAL handles for the basic (DAV) declaration of `m` over `o.server` (see the section header). */
export function fakeDavHandles(m: AnyConnectorManifest | ConnectorManifestDecl, o: FakeDavHandlesOptions): FakeDavHandles {
  const decl: ConnectorManifestDecl = 'decl' in m ? m.decl : m;
  const compiled = compileManifest(decl, KIT_PUBLIC_HOSTNAME);
  if (!compiled.ok) throw new Error(`fakeDavHandles: the declaration does not compile: ${JSON.stringify(compiled.problems)}`);
  const parsedSettings = decl.settings.safeParse(o.settings ?? {});
  if (!parsedSettings.success) throw new Error('fakeDavHandles: the settings do not parse with the declaration\'s schema');
  const bound = bindSettings(compiled.manifest, parsedSettings.data);
  if (!bound.ok) throw new Error(`fakeDavHandles: the settings do not bind: ${JSON.stringify(bound.problems)}`);
  if (!(decl.egress.http ?? []).some((ep) => ep.auth === 'basic')) throw new Error(`fakeDavHandles: ${decl.id} has no basic HTTP endpoint`);

  const mode = o.mode ?? 'write';
  const server = o.server;
  // D4c-contacts: a contacts declaration is CardDAV (its own home key); every other basic declaration is CalDAV, as before.
  const davService: 'caldav' | 'carddav' = decl.category === 'contacts' ? 'carddav' : 'caldav';
  const deadlineMs = o.deadlineMs ?? KIT_DEADLINE_MS;
  const t = createTestDeps({ dav: server.dav, state: server.state, budgetMs: Math.max(deadlineMs, 1) });
  const deadlineAt = Date.now() + deadlineMs;
  const sctx = { ...t.sctx, deadlineAt };
  const client = new DavClient({
    egress: t.egress, service: davService, circuit: davCircuitPort(t.deps.state, LEGACY_ACCOUNT, () => secretFingerprint(t.env, 'APPLE_APP_PASSWORD')),
    log: t.log, sctx,
  });
  const recorder = o.recorder;
  const raised: unknown[] = [];
  const below = async (req: DavHttpRequest): ReturnType<DavClient['send']> => {
    try {
      return await client.send(req.method, req.url, req.headers ?? {}, req.body, req.onRedirect !== undefined ? { onRedirect: req.onRedirect } : undefined);
    } catch (e) {
      raised.push(e);
      throw e;
    }
  };
  const davFetch = recorder === null ? below : recorder.wrap(below);
  const state = server.state;
  const callState = createCallState();
  const budget = { left: 1_000, take(n: number): boolean { if (n > this.left) return false; this.left -= n; return true; }, get remaining(): number { return this.left; } };
  const instance = createConnectorHandles({
    decl, checker: bound.checker, account: { ...KIT_ACCOUNT, address: null }, writable: mode === 'write', callKind: mode, settings: parsedSettings.data,
    transports: { basic: { service: davService, davFetch } },
    cache: {
      get: (account: string, key: string) => cacheGetFor(state, account, key),
      put: (account: string, key: string, value: string, ttlSec: number) => cachePutFor(state, account, key, value, ttlSec),
      delete: (account: string, key: string) => cacheDeleteFor(state, account, key),
    },
    log: t.log, correlationId: t.sctx.correlationId, now: () => Date.now(), deadlineAt, signal: sctx.signal, budget, call: callState,
    davLegacy: true,
    recordError: (e: BridgeError) => { raised.push(e); recorder?.record(e); },
  });
  const real = instance.handles;
  const calls: RecordedCall[] = [];
  const rec = (c: RecordedCall): void => { calls.push(Object.freeze(c)); };
  const usedAfterEnd: string[] = [];
  const attempts: string[] = [];
  const named: CalendarConnectorRequest[] = [];
  const consoleLines = o.consoleLines ?? [];
  const answers: CalendarConnectorAnswer[] = [];
  let ended = false;
  let requestsAtEnd = 0;
  const after = (name: string): void => {
    if (!ended) return;
    usedAfterEnd.push(name);
    rec({ kind: name === 'http' ? 'http' : name === 'cache' ? 'cache' : 'imap', name: `h.${name}`, target: null, refused: 'ended' });
  };
  const ownString = (req: unknown, k: string): string | null => {
    const d = typeof req === 'object' && req !== null ? Object.getOwnPropertyDescriptor(req, k) : undefined;
    return d !== undefined && 'value' in d && typeof d.value === 'string' ? d.value : null;
  };
  const handles: ConnectorHandles<unknown> = Object.freeze({
    account: real.account,
    settings: real.settings,
    mode: real.mode,
    http: Object.freeze(async (req: Parameters<ConnectorHandles['http']>[0]) => {
      after('http');
      const route = ownString(req, 'route') ?? '';
      named.push(Object.freeze({ route, method: ownString(req, 'method') ?? '', host: ownString(req, 'host'), path: ownString(req, 'path') ?? '' }));
      try {
        const r = await real.http(req);
        rec({ kind: 'http', name: route, target: null, refused: null });
        return r;
      } catch (e) {
        rec({ kind: 'http', name: route, target: null, refused: e instanceof BridgeError ? (e.detail.reason ?? e.code) : 'error' });
        throw e;
      }
    }),
    cache: Object.freeze({
      get: (k: string) => { after('cache'); return real.cache.get(k); },
      put: (k: string, v: string, ttl: number) => { after('cache'); return real.cache.put(k, v, ttl); },
      delete: (k: string) => { after('cache'); return real.cache.delete(k); },
    }),
    log: Object.freeze({
      event: (code: Parameters<ConnectorHandles['log']['event']>[0], f?: Parameters<ConnectorHandles['log']['event']>[1]) => {
        after('log');
        attempts.push(describeEvent(code, f));
        real.log.event(code, f);
      },
    }),
    now: real.now,
    deadlineAt: real.deadlineAt,
    signal: real.signal,
    budget: real.budget,
  });
  const world = new DavCallWorld(server, real, callState, t.logs, attempts, consoleLines, answers, named, raised, davService === 'carddav' ? 'dav:carddav' : DAV_HOME_KEY);
  return {
    handles, real, calls, world, server, logs: t.logs, usedAfterEnd, mode, writes: createWriteGate(),
    coreError: recorder === null ? () => undefined : (e: unknown) => recorder.coreError(e),
    log: t.log, correlationId: t.sctx.correlationId, callState,
    recordAnswer: (a: CalendarConnectorAnswer): void => { answers.push(Object.freeze({ ...a })); },
    lateRequests: () => (ended ? server.dav.requests.length - requestsAtEnd : 0),
    get ended(): boolean { return ended; },
    end(): Promise<void> {
      if (!ended) {
        ended = true;
        requestsAtEnd = server.dav.requests.length;
        // As the calendar call entry ends a call: the handles instance, then the recorder.
        instance.end();
        recorder?.end();
      }
      return Promise.resolve();
    },
  };
}

/** The calendar world of one call: the scripted server, plus the call's state, logs, console, answers and requests. */
export class DavCallWorld implements CalendarConformanceWorld {
  constructor(
    readonly server: ScriptedDavWorld, private readonly real: ConnectorHandles<unknown>, private readonly callState: CallStateWriter,
    private readonly lines: readonly string[], private readonly attempts: readonly string[], private readonly consoleOut: readonly string[],
    private readonly answers: readonly CalendarConnectorAnswer[], private readonly named: readonly CalendarConnectorRequest[],
    private readonly raised: readonly unknown[], private readonly homeKey: string = DAV_HOME_KEY,
  ) {}

  // ---- contacts (D4c-contacts): the address book's cards over the same server ----
  /** Creates or replaces a card; answers its new entity tag. */
  putCard(path: string, vcf: string): string { return this.server.putEvent(path, vcf); }
  removeCard(path: string): void { this.server.removeEvent(path); }
  /** A card as the server holds it now (raw path), or null. */
  storedCard(path: string): { readonly body: string; readonly etag: string } | null { return this.server.storedEvent(path); }

  addCalendar(s: CalendarWorldCalendarSeed): void { this.server.addCalendar(s); }
  putEvent(path: string, ics: string): string { return this.server.putEvent(path, ics); }
  removeEvent(path: string): void { this.server.removeEvent(path); }
  answer(method: string, path: string, a: Parameters<CalendarConformanceWorld['answer']>[2]): void { this.server.answer(method, path, a); }
  fault(f: CalendarWorldFault): void { this.server.fault(f); }
  redirect(r: Parameters<CalendarConformanceWorld['redirect']>[0]): void { this.server.redirect(r); }
  failAuth(): void { this.server.failAuth(); }
  etagStyle(s: 'strong' | 'weak-get'): void { this.server.etagStyle(s); }
  omitPutEtag(on: boolean): void { this.server.omitPutEtag(on); }
  failCache(op: 'get' | 'put' | 'delete', times: number, kind: 'error' | 'missing-method'): void { this.server.failCache(op, times, kind); }
  async seedHomeCache(raw: string): Promise<void> {
    await this.real.cache.put(this.homeKey, raw, 86_400);
    this.server.markCache();
  }
  decide(d: { readonly allowed: readonly string[]; readonly mode: 'write' | 'respond'; readonly notify: boolean }): void {
    this.callState.recordOutbound({ kind: 'attendee', mode: d.mode, allowed: [...d.allowed], notify: d.notify });
  }
  backup(): boolean {
    this.callState.snapshotText();
    this.callState.markBackedUp();
    return this.callState.snapshot()?.backedUp === true;
  }
  snapshot(): CalendarWorldSnapshot | null {
    const s = this.callState.snapshot();
    if (s === null) return null;
    const r = s.recorded;
    return Object.freeze({ route: r.route, item: r.item, owner: r.owner, host: r.host, collection: r.collection, path: r.path, etag: r.etag, backedUp: s.backedUp });
  }
  /** The recorded text (reading it marks nothing: only backup() calls markBackedUp). */
  snapshotText(): string | null { return this.callState.snapshotText(); }
  requests(): readonly CalendarWorldRequest[] { return this.server.requests(); }
  connectorRequests(): readonly CalendarConnectorRequest[] { return [...this.named]; }
  cacheOps(): readonly CalendarCacheOp[] { return this.server.cacheOps(); }
  storedEvent(path: string): { readonly body: string; readonly etag: string } | null { return this.server.storedEvent(path); }
  raisedBelow(): readonly unknown[] { return [...this.raised]; }
  logLines(): readonly string[] { return [...this.lines]; }
  connectorLogAttempts(): readonly string[] { return [...this.attempts]; }
  consoleLines(): readonly string[] { return [...this.consoleOut]; }
  connectorAnswers(): readonly CalendarConnectorAnswer[] { return [...this.answers]; }
  canaries(): readonly string[] { return this.server.canaries(); }
}
