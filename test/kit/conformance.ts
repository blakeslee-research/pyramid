// Test kit (GATEWAY-CONTRACTS C§15): the conformance runner. Test code.
//
// A connector author's test file is one call:
//
//   import { describe } from 'vitest';
//   import { runConformance } from '../../kit/conformance';
//   import { icloudMail } from '../../../src/connectors/icloud-mail';
//   runConformance(icloudMail, { notApplicable: { 'mail.update.stable-ids': 'IMAP UIDs change on a move' } });
//
// For the manifest's category it takes the category's suite from the kit's table (test/kit/suites.ts: the category module
// carries no suite, so no case reaches the Worker's bundle) and registers one vitest test per case, plus the kit's own
// cases. Every case runs over a target whose `handles()` builds REAL handles (test/kit/fake-handles.ts: the real handles
// factory, the real compiled and bound route checker, the real session scope, IMAP session and client) over a FRESH world
// built from the suite's fixtures.
//
// THE CONNECTOR UNDER TEST IS THE ONE PRODUCTION CALLS. `connector(h)` creates the manifest's connector over `h` and
// builds the CHECKED connector over it with the very factory the call context uses (src/gateway/call-context.ts
// checkedMailConnector, exported for this): the category's method table (CATEGORIES[category].connectorMethods), the
// declaration, the handles' call kind, the declaration's base capabilities, the handles' logger and correlation id, the
// session scope's coreError and the write gate the scope consults. So a case calls exactly what a category operation
// holds: every argument is a frozen copy, a result is the category schema's parse output, an error is sanitized against
// the closed connector vocabulary and the declaration's entitlements, a method outside the table is unreachable, and a
// read-declared method is refused a write session. Between the checked connector and the connector sits only an
// observer (not a second wrapper: it passes every call and its outcome through unchanged), which keeps what the
// connector itself answered for the generic checks below and for the cases that must see it (the world's
// `connectorAnswers()`; see src/categories/mail/conformance.ts). What runMailCall does around the checked connector and
// the kit does NOT reproduce: it sanitizes an error thrown by the manifest's `create` (here it is recorded and rethrown
// as thrown; no case expects `create` to throw) and validates `capabilities()` for liveCapabilities (no case calls it);
// neither is part of the exported factory.
//
// After every case, whatever it asserted itself, the runner checks what every connector must do in every category:
//  - every checked connector and handles instance the case built is ended (as the core ends a call), and no handle is
//    used afterwards;
//  - every result a connector method returned is plain data that the category's schema for that method accepts (the
//    method table of the category module: `connectorMethods[m].output`), checked on the connector's own answer;
//  - no log line, no console line and no error the connector threw (as it threw it, before the sanitizer) carries a
//    canary string the world planted (or the test password).
// A case whose `needs` capability the manifest lacks is skipped only when `notApplicable` names it with a reason; a
// `notApplicable` entry for a case that is not capability-gated, or whose capability is present, fails. A case about an
// OPTIONAL method (`optionalMethod` on the case: the mail suite's describe cases) is skipped by the runner itself, with
// a reason, for a connector that does not implement the method.
//
// WORLDS (amendment A-M17). The target's world comes from the declaration: an `egress.imap` declaration runs in the IMAP
// world (the scripted IMAP server, fake-handles.ts); a declaration whose HTTP egress is a bearer endpoint runs in the HTTP
// world (the scripted Graph or Gmail API by its OAuth provider, test/kit/fake-http.ts, under the bearer mode of
// fake-handles.ts, with production's recorder of errors raised below the connector). A case tagged for another world is
// not registered at all (no test, no verdict): it is not a capability gap, so it is never "not applicable"; the kit's
// own tests pin which cases each world registers. In the HTTP world the generic "no handle used after the call ended"
// check reads: nothing reached the provider after the call ended; a handle use after the end (refused by the handles)
// fails the case unless a connector method of the case failed (the declared dangling continuations of a failed fan-out,
// which the ended handles refuse and never send).
//
// WRITES IN THE HTTP WORLD (S2). `handles({ mode: 'write' })` builds a write call of a writable binding, so the declaration's
// write routes (Graph draft-create, message-move, message-flags; Gmail message-modify, message-trash, draft-create) reach the
// scripted provider (test/kit/fake-http.ts), which holds real mailbox state the case then inspects (`world.messageState`,
// `world.createdDrafts`). The call's state is the one the core's call context gives a REST mail call: the draft inspectors
// accept only the DRAFT-mode bytes the case registered with `world.composeDraft(raw)` (what ctx.compose records) and, for a
// Gmail reply, only a thread id this connector's own `threadRef` answered in the call (the observer below the checked
// connector records it). A read-mode world refuses every write route before the transport. The write cases of the suite
// (src/categories/mail/conformance.ts: `mail.http.update-*`, `save-draft*`, `thread-ref`, `original`, `write-*`) run for every
// bearer declaration through this one target; nothing here is specific to Graph or Gmail.
import { describe, it } from 'vitest';
import { MAIL_HTTP_FIXTURES, type MailWorldSeed, type MailWorldSeedCore } from '../../src/categories/mail/conformance';
import { checkedMailConnector, type CheckedMailConnector, httpCoreErrors, linkedCoreDetailRules } from '../../src/gateway/call-context';
import type {
  AnyConnectorManifest, ConformanceCase, ConformanceHandleOptions, ConformanceSuite, ConformanceTarget, ConnectorHandles,
  DtoSchema, Json, MailCapability, RecordedCall,
} from '../../src/gateway/contract';
import { CATEGORIES } from '../../src/gateway/registry';
import { BridgeError } from '../../src/core/errors';
import { TEST_PASSWORD } from '../fakes/test-deps';
import {
  fakeBearerHandles, fakeHandles, type FakeBearerHandles, type FakeHandles, HttpCallWorld, type HttpCoreErrorsLike, imapCoreWorld, type MailCallWorld,
} from './fake-handles';
import { type HttpProviderKind, ScriptedHttpServer, scriptedGmailServer, scriptedGraphServer } from './fake-http';
import { ScriptedImapServer } from './scripted-imap-server';
import { createWriteGate } from '../../src/gateway/session-scope';
import { CONFORMANCE_SUITES, type SuiteCategory } from './suites';
// The `dav` world (GATEWAY-CONTRACTS C§23.8): a calendar declaration whose HTTP egress is a basic endpoint runs in the
// scripted calendar server (test/kit/scripted-dav-world.ts) under the basic mode of fake-handles.ts (the real handles,
// built as the calendar call entry builds them except where that mode's header says otherwise, with production's
// recorder of errors raised below the connector), behind the
// checked connector over the calendar method table and the calendar error vocabulary. Its target is DavKitTarget (below);
// the IMAP and HTTP worlds and KitTarget are unchanged.
import type { CalendarWorldSeed } from '../../src/categories/calendar/conformance';
import { CalendarConnectorErrorDto } from '../../src/categories/calendar/dto';
import { CALENDAR_CONNECTOR_METHODS, calendarModule } from '../../src/categories/calendar/module';
import { ContactsConnectorErrorDto } from '../../src/categories/contacts/dto';
import { CONTACTS_CONNECTOR_METHODS, contactsModule } from '../../src/categories/contacts/module';
import { DavCallWorld, fakeDavHandles, type FakeDavHandles } from './fake-handles';
import { ScriptedDavWorld } from './scripted-dav-world';

/** What a connector author supplies besides the manifest (C§15 WireScript). Neither world needs anything: the scripted
 *  IMAP server speaks IMAP over the suite's world, the scripted HTTP providers serve the HTTP fixtures. */
export interface WireScript {
  /** Another IMAP world over the suite's fixtures (default: scriptedImapServer(fixtures)). */
  readonly imap?: (fixtures: MailWorldSeed) => ScriptedImapServer;
  /** Another HTTP world for the declaration's provider (default: scriptedGraphServer / scriptedGmailServer over
   *  MAIL_HTTP_FIXTURES[provider]). */
  readonly http?: (provider: HttpProviderKind, fixtures: MailWorldSeedCore) => ScriptedHttpServer;
  /** Another calendar server over the suite's fixtures (default: new ScriptedDavWorld(fixtures)). */
  readonly dav?: (fixtures: CalendarWorldSeed) => ScriptedDavWorld;
}

export interface ConformanceOptions {
  /** The binding's settings (default {}): parsed by the declaration's schema and bound to the checker. */
  readonly settings?: Json;
  readonly wire?: WireScript;
  /** Case name → why it does not apply (only for a case whose `needs` capability the manifest lacks). */
  readonly notApplicable?: Readonly<Record<string, string>>;
  /** Another suite than the one the kit's table joins to the manifest's category (the kit's own tests use this). */
  readonly suite?: ConformanceSuite<unknown>;
  /** HTTP world: a fresh recorder of errors raised below the connector, per handles (default: production's,
   *  KIT_HTTP_RECORDER); null builds the handles without one (the kit's own tests use it). */
  readonly httpRecorder?: (() => HttpCoreErrorsLike) | null;
}

/** The world a declaration's handles serve: 'imap' for an `egress.imap` declaration, 'http' for one whose HTTP egress is
 *  a bearer endpoint, 'dav' for a calendar declaration whose HTTP egress is a basic endpoint; anything else has no
 *  conformance world (yet). */
export function worldOf(m: AnyConnectorManifest): 'imap' | 'http' | 'dav' {
  const egress = m.decl.egress;
  if (egress.imap !== undefined) return 'imap';
  if ((egress.http ?? []).some((ep) => ep.auth === 'bearer')) return 'http';
  if ((m.decl.category === 'calendar' || m.decl.category === 'contacts') && (egress.http ?? []).some((ep) => ep.auth === 'basic')) return 'dav';
  throw new Error(`conformance: ${m.decl.id} has neither an IMAP nor a bearer HTTP egress: no conformance world serves it`);
}

/** The scripted provider of a bearer declaration: Graph for Microsoft, Gmail for Google. */
function httpProviderOf(m: AnyConnectorManifest): HttpProviderKind {
  const auth = m.decl.auth as { readonly kind?: unknown; readonly provider?: unknown };
  if (auth.kind === 'oauth2' && auth.provider === 'microsoft') return 'graph';
  if (auth.kind === 'oauth2' && auth.provider === 'google') return 'gmail';
  throw new Error(`conformance: ${m.decl.id} is a bearer declaration of no provider the HTTP world scripts`);
}

/**
 * The recorder the HTTP world wraps the transport with by default: production's (src/gateway/call-context.ts
 * httpCoreErrors), the very factory runLinkedMailCall uses. Its checked connectors take production's detail rules for
 * errors the recorder vouched for (linkedCoreDetailRules, as runLinkedMailCall passes them).
 */
export const KIT_HTTP_RECORDER: (() => HttpCoreErrorsLike) | null = httpCoreErrors;

/** Whether `c` is registered for a target of world `world` (its own world, or none). */
export function inWorld(c: ConformanceCase, world: 'imap' | 'http' | 'dav'): boolean {
  return c.world === undefined || c.world === world;
}

/** The checked-connector factory of each category: the one its call context uses (calendar and contacts join with their
 *  categories; until then a manifest of theirs has no suite either). A calendar connector runs in the dav world, whose
 *  target builds it with the calendar inputs (checkedCalendarConnector below); KitTarget never sees one. */
const CHECKED: { readonly [C in SuiteCategory]: typeof checkedMailConnector } = { mail: checkedMailConnector, calendar: checkedMailConnector, contacts: checkedMailConnector };

function categoryOf(m: AnyConnectorManifest): SuiteCategory {
  const c = m.decl.category;
  if (!Object.prototype.hasOwnProperty.call(CONFORMANCE_SUITES, c) || !Object.prototype.hasOwnProperty.call(CATEGORIES, c)) {
    throw new Error(`conformance: no category module or suite for ${c}`);
  }
  return c as SuiteCategory;
}

/** The suite the runner uses for `m`. */
export function suiteFor(m: AnyConnectorManifest, o: ConformanceOptions = {}): ConformanceSuite<unknown> {
  return o.suite ?? (CONFORMANCE_SUITES[categoryOf(m)] as unknown as ConformanceSuite<unknown>);
}

/** The method table of `m`'s category (CATEGORIES[category].connectorMethods). */
function methodsOf(m: AnyConnectorManifest): Readonly<Record<string, { readonly output: DtoSchema }>> {
  return CATEGORIES[categoryOf(m)].connectorMethods as unknown as Readonly<Record<string, { readonly output: DtoSchema }>>;
}

/** One handles instance of a case: the IMAP mode's, the bearer mode's or the basic (DAV) mode's. */
type KitInstance = FakeHandles | FakeBearerHandles | FakeDavHandles;
/** The world of a case's handles. */
export type KitWorld = MailCallWorld | HttpCallWorld;

/** What one case run collected. */
interface CaseRun {
  readonly instances: KitInstance[];
  readonly checked: CheckedMailConnector[];
  readonly schemaFailures: string[];
  readonly thrown: unknown[];
  readonly console: string[];
}

/** The tool name the checked connector's log lines carry in the kit. */
export const KIT_TOOL = 'conformance';

/** A method of `o`, own or inherited, as the checked connector reads it (descriptors only, up to Object.prototype). */
function methodDescriptor(o: object, name: string): PropertyDescriptor | undefined {
  let at: object | null = o;
  for (let hops = 0; hops < 8 && at !== null && at !== Object.prototype; hops++) {
    const d = Object.getOwnPropertyDescriptor(at, name);
    if (d !== undefined) return d;
    at = Object.getPrototypeOf(at) as object | null;
  }
  return undefined;
}

/** The ConformanceTarget the cases receive (the contract's type, with the kit's mail world). */
export class KitTarget implements ConformanceTarget<unknown, KitWorld> {
  readonly settings: Json;
  /** The world the declaration's handles serve (worldOf). */
  readonly world: 'imap' | 'http';
  private run: CaseRun | null = null;
  /** The handles object handed to the case → the kit's instance behind it. */
  private readonly owners = new WeakMap<object, KitInstance>();

  constructor(readonly manifest: AnyConnectorManifest, private readonly o: ConformanceOptions = {}) {
    this.settings = o.settings ?? {};
    const world = worldOf(manifest);
    if (world === 'dav') throw new Error(`conformance: ${manifest.decl.id} runs in the dav world: use davConformanceTarget`);
    this.world = world;
  }

  /** Starts collecting for one case. */
  begin(): CaseRun {
    this.run = { instances: [], checked: [], schemaFailures: [], thrown: [], console: [] };
    return this.run;
  }

  end(): void {
    this.run = null;
  }

  private current(): CaseRun {
    if (this.run === null) throw new Error('conformance: handles() or connector() called outside a case run');
    return this.run;
  }

  handles(o: ConformanceHandleOptions = {}): ConnectorHandles<unknown> & { readonly calls: readonly RecordedCall[]; readonly world: KitWorld } {
    const run = this.current();
    if (this.world === 'http') {
      const provider = httpProviderOf(this.manifest);
      const fixtures = MAIL_HTTP_FIXTURES[provider];
      const server = this.o.wire?.http?.(provider, fixtures) ?? (provider === 'graph' ? scriptedGraphServer(fixtures) : scriptedGmailServer(fixtures));
      const factory = this.o.httpRecorder === undefined ? KIT_HTTP_RECORDER : this.o.httpRecorder;
      const b = fakeBearerHandles(this.manifest, {
        server, recorder: factory === null ? null : factory(),
        ...(o.mode !== undefined ? { mode: o.mode } : {}),
        ...(o.now !== undefined ? { now: o.now } : {}),
        ...(o.deadlineMs !== undefined ? { deadlineMs: o.deadlineMs } : {}),
        consoleLines: run.console,
      });
      run.instances.push(b);
      const hb = Object.freeze({ ...b.handles, calls: b.calls, world: b.world });
      this.owners.set(hb, b);
      return hb;
    }
    const seed = suiteFor(this.manifest, this.o).fixtures as unknown as MailWorldSeed;
    const server = this.o.wire?.imap?.(seed) ?? new ScriptedImapServer(seed);
    const f = fakeHandles(this.manifest, {
      ...(o.mode !== undefined ? { mode: o.mode } : {}),
      ...(o.now !== undefined ? { now: o.now } : {}),
      ...(o.deadlineMs !== undefined ? { deadlineMs: o.deadlineMs } : {}),
      ...(o.outbound !== undefined ? { outbound: o.outbound } : {}),
      settings: this.settings, server, consoleLines: run.console,
      // Closed until the checked connector enters it for a write-declared method (as in production).
      writes: createWriteGate(),
    });
    run.instances.push(f);
    const h = Object.freeze({ ...f.handles, calls: f.calls, world: imapCoreWorld(f.world) });
    this.owners.set(h, f);
    return h;
  }

  /** The manifest's connector over `h` (handles from handles()), behind the core's checked connector (see the header). */
  connector(h: ConnectorHandles<unknown>): unknown {
    const run = this.current();
    const f = typeof h === 'object' && h !== null ? this.owners.get(h) : undefined;
    if (f === undefined) throw new Error('conformance: connector(h) takes handles from handles()');
    let created: unknown;
    try {
      created = this.manifest.create(h);
    } catch (e) {
      run.thrown.push(e);
      throw e;
    }
    const checked = CHECKED[categoryOf(this.manifest)]({
      connector: this.observed(created, run, f),
      methods: methodsOf(this.manifest),
      decl: this.manifest.decl,
      kind: f.mode,
      baseCapabilities: this.manifest.decl.baseCapabilities as readonly MailCapability[],
      log: f.log,
      correlationId: f.correlationId,
      tool: KIT_TOOL,
      coreError: f.coreError,
      writes: f.writes,
      // The HTTP world: production's detail rules for an error the recorder vouched for (runLinkedMailCall's); the IMAP
      // world passes nothing, as runMailCall does.
      ...('lateRequests' in f ? { coreDetailRules: linkedCoreDetailRules } : {}),
    });
    run.checked.push(checked);
    return checked.conn;
  }

  /**
   * The observer beneath the checked connector: an object with the connector's table methods (own or inherited, read
   * from descriptors), each passing the call to the connector unchanged and returning or throwing exactly what the
   * connector did, after keeping the answer (the world's connectorAnswers), a thrown value (the canary check) and a
   * schema refusal (the schema check). A method the connector lacks is absent; an accessor or a non-function in its place
   * is copied as it is (never run here), so the checked connector refuses it as it would refuse the connector's own.
   * Anything that is not an object or function is passed on as it is.
   */
  private observed(c: unknown, run: CaseRun, f: KitInstance): unknown {
    if ((typeof c !== 'object' && typeof c !== 'function') || c === null) return c;
    const methods = methodsOf(this.manifest);
    const out: Record<string, unknown> = {};
    for (const name of Object.keys(methods)) {
      const d = methodDescriptor(c, name);
      if (d === undefined || ('value' in d && d.value === undefined)) continue;
      if (!('value' in d) || typeof d.value !== 'function') {
        Object.defineProperty(out, name, { ...d, enumerable: true, configurable: false });
        continue;
      }
      const fn = d.value as (...a: unknown[]) => unknown;
      const schema = methods[name]!.output;
      out[name] = async (...args: unknown[]): Promise<unknown> => {
        // S2 (finding C-4): an update's write targets are recorded first, as the mail category records them before it
        // calls update (the REST handles' inspectors refuse a write without them). The IMAP and DAV worlds record none.
        if (name === 'update' && 'recordWriteTargets' in f) f.recordWriteTargets(args[0], updateDestinations(args[1], args[2]));
        let result: unknown;
        try {
          result = await fn.apply(c, args);
        } catch (e) {
          run.thrown.push(e);
          f.recordAnswer({ method: name, threw: true, value: e });
          throw e;
        }
        f.recordAnswer({ method: name, threw: false, value: result });
        let r: ReturnType<DtoSchema['safeParse']> | null;
        try {
          r = schema.safeParse(result);
        } catch {
          r = null;
        }
        if (r === null) run.schemaFailures.push(`${name}: the schema threw`);
        else if (!r.success) run.schemaFailures.push(`${name}: paths ${JSON.stringify(r.error.issues.map((i) => i.path.map(String).join('.')))}`);
        return result;
      };
    }
    return Object.freeze(out);
  }
}

/** A target for `m` (the kit's own tests drive cases through it; runConformance builds one per manifest). */
export function conformanceTarget(m: AnyConnectorManifest, o: ConformanceOptions = {}): KitTarget {
  return new KitTarget(m, o);
}

/**
 * The checked connector of a calendar connector: the very factory the calendar call entry uses (call-context.ts
 * checkedMailConnector, generalized with the category's error vocabulary), over the calendar method table
 * (CALENDAR_CONNECTOR_METHODS), the declaration, the call kind, the declaration's base capabilities, the handles' logger
 * and correlation id, the recorder's coreError and the calendar error vocabulary (CalendarConnectorErrorDto). The one place
 * the kit builds it.
 */
function checkedCalendarConnector(connector: unknown, m: AnyConnectorManifest, f: FakeDavHandles): CheckedMailConnector {
  if (m.decl.category === 'contacts') {
    // D4c-contacts: the same factory over the contacts method table, vocabulary and error vocabulary (contacts-call.ts).
    return checkedMailConnector({
      connector, methods: CONTACTS_CONNECTOR_METHODS as unknown as typeof CALENDAR_CONNECTOR_METHODS, decl: m.decl, kind: f.mode,
      baseCapabilities: m.decl.baseCapabilities, capabilityVocabulary: contactsModule.capabilities,
      errorDto: ContactsConnectorErrorDto as unknown as typeof CalendarConnectorErrorDto,
      log: f.log, correlationId: f.correlationId, tool: KIT_TOOL, coreError: f.coreError, writes: f.writes,
    });
  }
  return checkedMailConnector({
    connector, methods: CALENDAR_CONNECTOR_METHODS, decl: m.decl, kind: f.mode, baseCapabilities: m.decl.baseCapabilities,
    capabilityVocabulary: calendarModule.capabilities, errorDto: CalendarConnectorErrorDto,
    log: f.log, correlationId: f.correlationId, tool: KIT_TOOL, coreError: f.coreError, writes: f.writes,
  });
}

/** The ConformanceTarget of a `dav`-world declaration (a calendar connector over a basic endpoint): as KitTarget, over the
 *  scripted calendar server and the basic mode of the fake handles. */
export class DavKitTarget implements ConformanceTarget<unknown, DavCallWorld> {
  readonly settings: Json;
  readonly kitWorld = 'dav' as const;
  private run: CaseRun | null = null;
  private readonly owners = new WeakMap<object, FakeDavHandles>();

  constructor(readonly manifest: AnyConnectorManifest, private readonly o: ConformanceOptions = {}) {
    this.settings = o.settings ?? {};
    if (worldOf(manifest) !== 'dav') throw new Error(`conformance: ${manifest.decl.id} does not run in the dav world`);
  }

  begin(): CaseRun {
    this.run = { instances: [], checked: [], schemaFailures: [], thrown: [], console: [] };
    return this.run;
  }

  end(): void {
    this.run = null;
  }

  private current(): CaseRun {
    if (this.run === null) throw new Error('conformance: handles() or connector() called outside a case run');
    return this.run;
  }

  handles(o: ConformanceHandleOptions = {}): ConnectorHandles<unknown> & { readonly calls: readonly RecordedCall[]; readonly world: DavCallWorld } {
    const run = this.current();
    const seed = suiteFor(this.manifest, this.o).fixtures as unknown as CalendarWorldSeed;
    const server = this.o.wire?.dav?.(seed) ?? new ScriptedDavWorld(seed);
    const factory = this.o.httpRecorder === undefined ? KIT_HTTP_RECORDER : this.o.httpRecorder;
    const f = fakeDavHandles(this.manifest, {
      server, recorder: factory === null ? null : factory(), settings: this.settings, consoleLines: run.console,
      ...(o.mode !== undefined ? { mode: o.mode } : {}),
      ...(o.deadlineMs !== undefined ? { deadlineMs: o.deadlineMs } : {}),
    });
    run.instances.push(f);
    const h = Object.freeze({ ...f.handles, calls: f.calls, world: f.world });
    this.owners.set(h, f);
    return h;
  }

  /** The manifest's connector over `h`, behind the core's checked connector (an observer between them, as KitTarget's). */
  connector(h: ConnectorHandles<unknown>): unknown {
    const run = this.current();
    const f = typeof h === 'object' && h !== null ? this.owners.get(h) : undefined;
    if (f === undefined) throw new Error('conformance: connector(h) takes handles from handles()');
    let created: unknown;
    try {
      created = this.manifest.create(h);
    } catch (e) {
      run.thrown.push(e);
      throw e;
    }
    const checked = checkedCalendarConnector(this.observed(created, run, f), this.manifest, f);
    run.checked.push(checked);
    return checked.conn;
  }

  /** KitTarget's observer, over the calendar method table. */
  private observed(c: unknown, run: CaseRun, f: FakeDavHandles): unknown {
    if ((typeof c !== 'object' && typeof c !== 'function') || c === null) return c;
    const methods = (this.manifest.decl.category === 'contacts' ? CONTACTS_CONNECTOR_METHODS : CALENDAR_CONNECTOR_METHODS) as unknown as Readonly<Record<string, { readonly output: DtoSchema }>>;
    const out: Record<string, unknown> = {};
    for (const name of Object.keys(methods)) {
      const d = methodDescriptor(c, name);
      if (d === undefined || ('value' in d && d.value === undefined)) continue;
      if (!('value' in d) || typeof d.value !== 'function') {
        Object.defineProperty(out, name, { ...d, enumerable: true, configurable: false });
        continue;
      }
      const fn = d.value as (...a: unknown[]) => unknown;
      const schema = methods[name]!.output;
      out[name] = async (...args: unknown[]): Promise<unknown> => {
        let result: unknown;
        try {
          result = await fn.apply(c, args);
        } catch (e) {
          run.thrown.push(e);
          f.recordAnswer({ method: name, threw: true, value: e });
          throw e;
        }
        f.recordAnswer({ method: name, threw: false, value: result });
        let r: ReturnType<DtoSchema['safeParse']> | null;
        try {
          r = schema.safeParse(result);
        } catch {
          r = null;
        }
        if (r === null) run.schemaFailures.push(`${name}: the schema threw`);
        else if (!r.success) run.schemaFailures.push(`${name}: paths ${JSON.stringify(r.error.issues.map((i) => i.path.map(String).join('.')))}`);
        return result;
      };
    }
    return Object.freeze(out);
  }
}

/** The destination container locals of an update's arguments: `change.moveTo.local`, else each `o.destinations` value's
 *  local (plain data read through own properties; anything malformed contributes nothing). */
function updateDestinations(change: unknown, o: unknown): string[] {
  const localOf = (t: unknown): unknown => (typeof t === 'object' && t !== null && Object.hasOwn(t, 'local') ? (t as { local: unknown }).local : undefined);
  const out: unknown[] = [];
  if (typeof change === 'object' && change !== null && Object.hasOwn(change, 'moveTo')) out.push(localOf((change as { moveTo: unknown }).moveTo));
  if (typeof o === 'object' && o !== null && Object.hasOwn(o, 'destinations')) {
    const ds = (o as { destinations: unknown }).destinations;
    if (typeof ds === 'object' && ds !== null) for (const k of Object.keys(ds)) out.push(localOf((ds as Record<string, unknown>)[k]));
  }
  return out.filter((x): x is string => typeof x === 'string');
}

/** A target for a `dav`-world declaration (the kit's own tests drive cases through it). */
export function davConformanceTarget(m: AnyConnectorManifest, o: ConformanceOptions = {}): DavKitTarget {
  return new DavKitTarget(m, o);
}

/** The target of `m`'s world: DavKitTarget for the dav world, KitTarget for the others. */
function targetFor(m: AnyConnectorManifest, o: ConformanceOptions): KitTarget | DavKitTarget {
  return worldOf(m) === 'dav' ? davConformanceTarget(m, o) : conformanceTarget(m, o);
}

const CONSOLE_METHODS = ['log', 'info', 'warn', 'error', 'debug'] as const;

function errorText(e: unknown): string {
  if (e instanceof BridgeError) return `${e.name} ${e.message} ${JSON.stringify(e.detail)}`;
  return e instanceof Error ? `${e.name} ${e.message}` : String(e);
}

/**
 * Runs one case over `t` with the generic checks around it. Throws the case's own failure (with any generic problem
 * appended), or the generic problems alone.
 */
export async function runConformanceCase(t: KitTarget | DavKitTarget, c: ConformanceCase): Promise<void> {
  const run = t.begin();
  const saved = CONSOLE_METHODS.map((k) => [k, console[k]] as const);
  for (const k of CONSOLE_METHODS) {
    console[k] = (...args: unknown[]): void => { run.console.push(args.map((a) => (typeof a === 'string' ? a : JSON.stringify(a) ?? String(a))).join(' ')); };
  }
  let failure: unknown = null;
  try {
    await c.run();
  } catch (e) {
    failure = e;
  } finally {
    // As runMailCall ends a call: the checked connector, then the handles (and with them the scope and the session).
    for (const k of run.checked) k.end();
    for (const f of run.instances) await f.end();
    await new Promise((r) => setTimeout(r, 0));
    await new Promise((r) => setTimeout(r, 0));
    for (const [k, fn] of saved) console[k] = fn;
    t.end();
  }
  const problems: string[] = [];
  for (const f of run.instances) {
    if ('lateRequests' in f) {
      // The HTTP world (see the header): nothing may reach the provider after the end; a refused late use only after a
      // connector method of the case failed.
      if (f.lateRequests() > 0) problems.push(`a request reached the provider after the call ended (${f.lateRequests()})`);
      if (f.usedAfterEnd.length > 0 && run.thrown.length === 0) problems.push(`a handle was used after the call ended: ${f.usedAfterEnd.join(', ')}`);
    } else if (f.usedAfterEnd.length > 0) problems.push(`a handle was used after the call ended: ${f.usedAfterEnd.join(', ')}`);
    const canaries = [...f.world.canaries(), TEST_PASSWORD];
    for (const line of [...f.logs, ...run.console]) {
      for (const k of canaries) if (line.includes(k)) problems.push(`a log or console line carries the canary ${k === TEST_PASSWORD ? '<password>' : k}`);
    }
    for (const e of run.thrown) {
      const text = errorText(e);
      for (const k of canaries) if (text.includes(k)) problems.push(`an error the connector threw carries the canary ${k === TEST_PASSWORD ? '<password>' : k}`);
    }
  }
  for (const s of run.schemaFailures) problems.push(`a result the category's schema refuses: ${s}`);
  const generic = [...new Set(problems)];
  if (failure !== null) {
    const base = failure instanceof Error ? failure : new Error(String(failure));
    if (generic.length > 0) base.message += `\n  and the kit's generic checks: ${generic.join('; ')}`;
    throw base;
  }
  if (generic.length > 0) throw new Error(`${c.name}: the kit's generic checks failed: ${generic.join('; ')}`);
}

/** The kit's own cases, which every connector of every category runs first. */
export function kitCases(t: KitTarget | DavKitTarget): ConformanceCase[] {
  return [
    {
      name: 'kit.manifest-matches-suite',
      run: async () => {
        const suite = suiteFor(t.manifest);
        if (t.manifest.decl.category !== suite.category) throw new Error(`the manifest's category ${t.manifest.decl.category} is not the suite's ${suite.category}`);
        if (typeof t.manifest.create !== 'function' || typeof t.manifest.capabilities !== 'function') throw new Error('the manifest has no create or capabilities');
      },
    },
    {
      name: 'kit.create-makes-no-request',
      run: async () => {
        const h = t.handles({ mode: 'write' });
        t.connector(h);
        await new Promise((r) => setTimeout(r, 0));
        if (h.calls.length > 0) throw new Error(`create() made requests: ${JSON.stringify(h.calls)}`);
        if (h.world instanceof HttpCallWorld) {
          if (h.world.requests().length > 0) throw new Error('create() sent a request to the provider');
        } else if (h.world instanceof DavCallWorld) {
          if (h.world.requests().length > 0 || h.world.cacheOps().length > 0) throw new Error('create() sent a request to the server or touched the cache');
        } else if (h.world.commands().length > 0 || h.world.server.connections > 0) throw new Error('create() opened an IMAP connection');
      },
    },
  ];
}

export type CaseVerdict =
  | { readonly name: string; readonly status: 'pass' }
  | { readonly name: string; readonly status: 'fail'; readonly error: string }
  | { readonly name: string; readonly status: 'skip'; readonly reason: string };

/** How the runner treats `c` for `m`: run it, skip it (with the author's reason), or fail it (a misused notApplicable). */
export function caseDisposition(m: AnyConnectorManifest, c: ConformanceCase, notApplicable: Readonly<Record<string, string>> = {}):
  { readonly kind: 'run' } | { readonly kind: 'skip'; readonly reason: string } | { readonly kind: 'error'; readonly message: string } {
  const listed = Object.prototype.hasOwnProperty.call(notApplicable, c.name) ? notApplicable[c.name] : undefined;
  const lacks = c.needs !== undefined && !(m.decl.baseCapabilities as readonly string[]).includes(c.needs);
  if (listed !== undefined) {
    if (!lacks) return { kind: 'error', message: `${c.name} is listed as not applicable, but ${c.needs === undefined ? 'it is not capability-gated' : `the manifest has ${c.needs}`}` };
    if (listed.trim().length === 0) return { kind: 'error', message: `${c.name}: a notApplicable entry needs a reason` };
    return { kind: 'skip', reason: listed };
  }
  if (lacks) return { kind: 'error', message: `${c.name} needs ${c.needs}, which the manifest lacks: list it in notApplicable with a reason` };
  return { kind: 'run' };
}

/** Whether the connector `t` builds has the method `name`: asked of the checked connector over fresh handles (creating a
 *  connector makes no request). A connector that cannot be built counts as having it, so its case runs and says why. */
function implementsMethod(t: KitTarget, name: string): boolean {
  t.begin();
  try {
    const c = t.connector(t.handles()) as object;
    return Object.prototype.hasOwnProperty.call(c, name);
  } catch {
    return true;
  } finally {
    t.end();
  }
}

/** caseDisposition, after the one skip the runner makes itself: a case about an optional method the connector lacks. */
function dispositionFor(t: KitTarget | DavKitTarget, c: ConformanceCase, notApplicable: Readonly<Record<string, string>> | undefined):
  ReturnType<typeof caseDisposition> {
  const method = (c as { readonly optionalMethod?: string }).optionalMethod;
  if (method !== undefined && t instanceof KitTarget && !implementsMethod(t, method)) {
    return { kind: 'skip', reason: `the connector does not implement the optional method ${method}` };
  }
  return caseDisposition(t.manifest, c, notApplicable);
}

/** The cases registered for `t`: the kit's own, then the suite's cases of t's world (or of every world), in order. */
export function registeredCases(t: KitTarget | DavKitTarget, o: ConformanceOptions = {}): ConformanceCase[] {
  return [...kitCases(t), ...suiteFor(t.manifest, o).cases(t).filter((c) => inWorld(c, t instanceof DavKitTarget ? t.kitWorld : t.world))];
}

/** Every case of `m`'s suite (and the kit's), run in order; the verdicts (the kit's own tests and reports use this). */
export async function conformanceVerdicts(m: AnyConnectorManifest, o: ConformanceOptions = {}): Promise<CaseVerdict[]> {
  const t = targetFor(m, o);
  const out: CaseVerdict[] = [];
  for (const c of registeredCases(t, o)) {
    const d = dispositionFor(t, c, o.notApplicable);
    if (d.kind === 'skip') {
      out.push({ name: c.name, status: 'skip', reason: d.reason });
      continue;
    }
    if (d.kind === 'error') {
      out.push({ name: c.name, status: 'fail', error: d.message });
      continue;
    }
    try {
      await runConformanceCase(t, c);
      out.push({ name: c.name, status: 'pass' });
    } catch (e) {
      out.push({ name: c.name, status: 'fail', error: e instanceof Error ? e.message : String(e) });
    }
  }
  return out;
}

/** Registers the conformance suite of `m`'s category as vitest tests: one per case (C§15 runConformance). */
export function runConformance(m: AnyConnectorManifest, o: ConformanceOptions = {}): void {
  const t = targetFor(m, o);
  const cases = registeredCases(t, o);
  describe(`conformance: ${m.decl.id} (${m.decl.category})`, () => {
    for (const c of cases) {
      const d = dispositionFor(t, c, o.notApplicable);
      const title = `${c.name}${c.sec !== undefined ? ` [${c.sec}]` : ''}`;
      if (d.kind === 'skip') it.skip(`${title}: not applicable (${d.reason})`, () => undefined);
      else if (d.kind === 'error') it(title, () => { throw new Error(d.message); });
      else it(title, () => runConformanceCase(t, c), 60_000);
    }
    it('every notApplicable entry names a case of the suite', () => {
      const names = new Set(cases.map((c) => c.name));
      const unknown = Object.keys(o.notApplicable ?? {}).filter((n) => !names.has(n));
      if (unknown.length > 0) throw new Error(`notApplicable names no case: ${unknown.join(', ')}`);
    });
  });
}
