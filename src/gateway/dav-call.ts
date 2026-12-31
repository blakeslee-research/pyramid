// The shared wiring of a DAV call entry (GATEWAY-CONTRACTS C§2.2, C§2.3, C§23.1, C§23.4, C§24). Core. Steps 1 to 5 of
// the calendar call entry (src/gateway/calendar-call.ts), extracted unchanged and parameterised by the category (its
// name, DAV service, account → connector table, tool → kind table, connector method table, connector error DTO and
// capability vocabulary) and by the manifest lookup (each entry keeps its own guarded test seam). Value-imported by
// src/gateway/calendar-call.ts and src/gateway/contacts-call.ts only; each entry builds its own call context.
//
//   runDavCall(deps, sctx, category, spec, fn, contextOf)
//
// It makes no storage call and no network request and writes no log line of its own, before or after the operation: every
// one a call makes is the operation's, the connector's, the handles' or the DAV client's, at the old service's points.
//  1. The spec, each part read once as an own data property: one of the category's tools, the kind that tool has, the
//     facade's DAV client (an object with a `send` method), the backup target (absent or a string), and an operation.
//     Anything else → the bare internal error, with no log line and no I/O. Then a write call without a policy →
//     internal{policy_unavailable} (the facade always passes its writePolicy()).
//  2. The wiring, from the category's fixed table, never from the typed config model: the legacy account `icloud` → its
//     connector; its manifest (the category's lookup: the CONNECTORS table or the entry's test-seam overlay; a missing
//     entry fails closed); a declaration of that id and of the category; the route checker, compiled once per isolate
//     (per declaration and public hostname) and bound per call to the empty settings (the iCloud presets' hosts are fixed
//     and their settings are never read); the declaration's base capabilities, all in the category's vocabulary. A failure
//     writes ONE `internal_error` line {cid, tool, reason, connector, code?} with a closed reason (connector_unavailable,
//     connector_malformed, connector_mismatch, checker_unavailable, capabilities_invalid) and answers the bare internal
//     error, before any I/O (unreachable in the live configuration). S5a: any other account takes the connector and the
//     settings of its own binding; an account at another provider also needs `deps` to be its own (accountDeps).
//  3. Fresh per call: the call state (createCallState, src/gateway/inspect.ts), the recorder of the errors raised below the
//     connector (httpCoreErrors, src/gateway/call-context.ts), and the handles (createConnectorHandles): the basic
//     transport `{ service: <the category's DAV service>, davFetch }`, davFetch being the recorder's wrap of the facade
//     client's `send` (so the circuit, the retries, the per-attempt lines and the status mapping stay today's DavClient's,
//     once per service instance); the account `icloud` with the owner's own addresses; writable exactly in a write call;
//     the account cache port (the account-state helpers over the state stub; the handles map the connector's key to the
//     legacy bare key of LEGACY_CACHE_KEYS, `dav:caldav` or `dav:carddav`); the service log, correlation id, deadline and
//     signal; the clock Date.now; a fresh expansion budget; the call state; `davLegacy` (today's three request spellings
//     and today's DAV lines; the two DAV call entries alone set it, both through here); the recorder's `record` as the
//     error hook.
//  4. The connector from the manifest's create(handles): anything it throws is the bare internal error and one
//     `internal_error` line {cid, connector, tool, method: 'create', reason: 'connector_error', errName}. Then the checked
//     connector (checkedMailConnector): the category's method table, capability vocabulary and connector error DTO, the
//     call's kind, the recorder's coreError; then the entry's call context (contextOf).
//  5. fn(ctx, conn). Its errors propagate UNCHANGED. In `finally`, on success and on every failure, the context, the
//     checked connector, the handle instance and the recorder are ended, in that order.
// Run 2 S2: every Config read here and by the calendar operations is `deps.cfg`, the request's settings overlay
// (withSettings in src/mcp/handler.ts), so the writable shared calendars are the panel's list under the deployment's
// ceiling (cfg.calendarWriteShared) and the binding is the overlaid model's; nothing here reads the deployment Config.
import { getGatewayConfigFor } from '../config/load';
import { icloudUserOf } from '../core/config';
import type { GatewayBinding } from '../config/schema';
import type { AppDeps, ServiceContext } from '../core/context';
import type { DavHttpRequest, DavHttpResponse, DavService } from '../core/egress';
import { BridgeError } from '../core/errors';
import {
  apply, defineProperty, freeze, hasOwn, hasOwnProperty, isArray, isSafeInteger, mapGet, mapSet, newMap, newSet, newWeakMap,
  ownDescriptor, setAdd, setHas, weakMapGet, weakMapSet,
} from '../core/intrinsics';
import { LIMITS } from '../core/limits';
import type { LogFields } from '../core/log';
import type { EffectivePolicy } from '../core/policy';
import { cacheDeleteFor, cacheGetFor, cachePutFor, LEGACY_ACCOUNT } from './account-state';
import {
  checkedMailConnector, type CheckedMailConnector, type CheckedMailConnectorInput, createToolLog, httpCoreErrors, thrownKind,
} from './call-context';

/** D6a: the category log interface builder (call-context.ts createToolLog), for the two DAV call contexts: re-exported
 *  here so that the call entries keep reaching the call context only through this shared wiring. */
export { createToolLog };
import type { AnyConnectorManifest, Checked, ConnectorHandles, ConnectorManifestDecl, Counter, InternalReason } from './contract';
import { type AccountCachePort, type BasicTransport, createConnectorHandles, type ConnectorInstance } from './handles';
import { type CallStateWriter, createCallState } from './inspect';
import { bindSettings, type BoundChecker, compileManifest, type CompileResult } from './routes';
import { createWriteGate } from './session-scope';

/** What a DAV call entry passes about its category (fixed per entry, built once). */
export interface DavCallCategory<Tool extends string> {
  /** The category every wired declaration must name. */
  readonly category: 'calendar' | 'contacts';
  /** The DAV service of the basic transport (the facade client's). */
  readonly service: DavService;
  /** Account → its connector id. Today's tools serve the legacy account only. */
  readonly connectors: Readonly<{ icloud: string }>;
  /** The kind of each tool (step 1): the call kind the facade must pass with it. */
  readonly tools: Readonly<Record<Tool, 'read' | 'write'>>;
  /** The category's connector method table (module.connectorMethods). */
  readonly methods: object;
  /** The category's closed capability vocabulary (module.capabilities). */
  readonly capabilities: readonly string[];
  /** The category's closed connector error vocabulary (its dto's ConnectorErrorDto). */
  readonly errorDto: NonNullable<CheckedMailConnectorInput['errorDto']>;
  /** The manifest of a connector id: the CONNECTORS table, or the entry's test-seam overlay. */
  readonly manifestFor: (id: string) => AnyConnectorManifest | undefined;
}

/** The spec's parts, each read once (step 1 of the header). */
export interface DavCall<Tool extends string> {
  readonly tool: Tool;
  /** D6b: the account the call acts for (the call's target binding); `icloud` when the spec names none (today's calls). */
  readonly account: string;
  readonly kind: 'read' | 'write';
  /** The facade's very policy object (a write call); null for a read call. */
  readonly policy: EffectivePolicy | null;
  readonly dav: object;
  /** The client's `send`, read once. */
  readonly send: (...args: unknown[]) => unknown;
  readonly backupTarget: string | null;
}

/** An entry's call context and the function that ends it. */
export interface DavContextHandle<X> {
  readonly ctx: X;
  end(): void;
}

const internal = (reason: InternalReason): BridgeError => new BridgeError('internal', { reason });

/** An account id (src/gateway/contract.ts AccountId grammar). */
const ACCOUNT_RE = /^[a-z][a-z0-9-]{1,30}$/;

/** An own data property's value, or ABSENT (no such property, or an accessor, which is never run). */
const ABSENT: unique symbol = Symbol('absent');
function ownData(o: object, key: string): unknown {
  const d = ownDescriptor(o, key);
  return d === undefined || !hasOwn(d, 'value') ? ABSENT : (d.value as unknown);
}

// =====================================================================================================================
// The call

/**
 * Runs one DAV tool call: `fn` with the entry's call context (built by `contextOf`) and the checked connector of the
 * account's connector (see the header).
 */
export async function runDavCall<Tool extends string, X, C, T>(
  deps: AppDeps, sctx: ServiceContext, category: DavCallCategory<Tool>, spec: unknown, fn: (ctx: X, conn: Checked<C>) => Promise<T>,
  contextOf: (call: DavCall<Tool>, state: CallStateWriter) => DavContextHandle<X>,
): Promise<T> {
  const call = davCallOf(category, spec, fn);
  const w = davWiring(deps, sctx, category, call.tool, call.account);
  const recorder = httpCoreErrors();
  const state = createCallState();
  const client = call.dav;
  const send = call.send;
  // The DAV transport below the handle: the facade's client, its errors recorded (and frozen) by identity as they pass.
  const davFetch = recorder.wrap((req: DavHttpRequest): Promise<DavHttpResponse> => apply(send, client, [
    req.method, req.url, req.headers ?? {}, req.body, req.onRedirect !== undefined ? { onRedirect: req.onRedirect } : undefined,
  ]) as Promise<DavHttpResponse>);
  const basic: BasicTransport = freeze({ service: category.service, davFetch });
  let instance: ConnectorInstance<unknown> | null = null;
  let checked: CheckedMailConnector | null = null;
  let context: DavContextHandle<X> | null = null;
  try {
    instance = createConnectorHandles<unknown>({
      decl: w.decl,
      checker: w.checker,
      account: { id: call.account, address: null, selfAddresses: [...deps.cfg.selfAddresses], timeZone: category.category === 'calendar' ? deps.cfg.timeZone : 'UTC' },
      writable: call.kind === 'write',
      callKind: call.kind,
      settings: w.settings,
      transports: { basic },
      cache: cachePort(deps, w.cacheMark),
      log: sctx.log,
      correlationId: sctx.correlationId,
      now: () => Date.now(),
      deadlineAt: sctx.deadlineAt,
      signal: sctx.signal,
      budget: expansionBudget(),
      call: state,
      davLegacy: true,
      recordError: recorder.record,
    });
    let made: unknown;
    try {
      made = apply(w.create, w.manifest, [instance.handles]);
    } catch (e) {
      sctx.log.error('internal_error', {
        cid: sctx.correlationId, connector: w.decl.id, tool: call.tool, method: 'create', reason: 'connector_error', errName: thrownKind(e),
      });
      throw new BridgeError('internal');
    }
    checked = checkedMailConnector({
      connector: made, methods: category.methods, decl: w.decl, kind: call.kind, baseCapabilities: w.baseCaps,
      capabilityVocabulary: category.capabilities, errorDto: category.errorDto,
      log: sctx.log, correlationId: sctx.correlationId, tool: call.tool, coreError: recorder.coreError, writes: createWriteGate(),
    });
    context = contextOf(call, state);
    return await fn(context.ctx, checked.conn as unknown as Checked<C>);
  } finally {
    context?.end();
    checked?.end();
    instance?.end();
    recorder.end();
  }
}

/** Step 1: the spec, each part read once as an own data property; anything else → bare internal (no line, no I/O); then a
 *  write call without a policy → internal{policy_unavailable}. */
function davCallOf<Tool extends string>(category: DavCallCategory<Tool>, spec: unknown, fn: unknown): DavCall<Tool> {
  const refused = (): never => { throw new BridgeError('internal'); };
  if (typeof spec !== 'object' || spec === null || typeof fn !== 'function') return refused();
  const tool = ownData(spec, 'tool');
  const accountIn = ownData(spec, 'account');
  const kind = ownData(spec, 'kind');
  const policy = ownData(spec, 'policy');
  const dav = ownData(spec, 'dav');
  const backupTarget = ownData(spec, 'backupTarget');
  const tools = category.tools;
  if (typeof tool !== 'string' || !hasOwnProperty(tools, tool) || tools[tool as Tool] !== kind) return refused();
  if (typeof dav !== 'object' || dav === null) return refused();
  // D6b: the account of the call (absent: today's `icloud`); anything but a well-formed account id is refused like any other bad spec.
  if (accountIn !== ABSENT && accountIn !== undefined && (typeof accountIn !== 'string' || !ACCOUNT_RE.test(accountIn))) return refused();
  const account = typeof accountIn === 'string' ? accountIn : LEGACY_ACCOUNT;
  const send: unknown = (dav as { readonly send?: unknown }).send;
  if (typeof send !== 'function') return refused();
  if (backupTarget !== ABSENT && backupTarget !== undefined && typeof backupTarget !== 'string') return refused();
  if (kind === 'write' && (typeof policy !== 'object' || policy === null)) throw internal('policy_unavailable');
  return freeze({
    tool: tool as Tool, account, kind: kind as 'read' | 'write',
    policy: kind === 'write' ? policy as EffectivePolicy : null,
    dav, send: send as DavCall<Tool>['send'],
    backupTarget: typeof backupTarget === 'string' ? backupTarget : null,
  });
}

// =====================================================================================================================
// Wiring (before any I/O; fails closed with one line)

interface DavWiring {
  readonly manifest: AnyConnectorManifest;
  readonly decl: ConnectorManifestDecl;
  readonly checker: BoundChecker;
  readonly baseCaps: readonly string[];
  readonly create: (h: ConnectorHandles<unknown>) => unknown;
  /** The binding's settings (`{}` for the legacy `icloud` account: its presets' hosts are fixed). */
  readonly settings: Readonly<Record<string, unknown>>;
  /** What every cached value of the account starts with (cachePort); '' for iCloud under the config file's sign-in name. */
  readonly cacheMark: string;
}

/** D6b: the binding of `account` for the category in the typed config model, or null (fail closed: the caller answers the
 *  bare internal error with one `connector_unavailable` line). Never throws. */
function bindingOf(deps: AppDeps, category: 'calendar' | 'contacts', account: string): GatewayBinding | null {
  try {
    const model = getGatewayConfigFor(deps.env, deps.cfg);
    if (model.mode !== 'synthesized' && model.mode !== 'declared') return null;
    const a = model.accounts.find((x) => x.id === account);
    const b = a === undefined || !hasOwnProperty(a.services, category) ? undefined : a.services[category];
    return b ?? null;
  } catch {
    return null;
  }
}

/** Declarations compiled once per isolate, per declaration object and public hostname (a failure is kept too). */
const COMPILED = newWeakMap<object, Map<string, CompileResult>>();
const MAX_HOSTNAMES = 4;

function compiledFor(decl: ConnectorManifestDecl, hostname: string): CompileResult {
  let per = weakMapGet(COMPILED, decl);
  if (per === undefined) {
    per = newMap<string, CompileResult>();
    weakMapSet(COMPILED, decl, per);
  }
  const hit = mapGet(per, hostname);
  if (hit !== undefined) return hit;
  if (per.size >= MAX_HOSTNAMES) per.clear();
  const r = compileManifest(decl, hostname);
  mapSet(per, hostname, r);
  return r;
}

/** Each category's capability vocabulary as a set, built once per vocabulary object. */
const VOCABULARIES = newWeakMap<object, ReadonlySet<string>>();

function vocabularyOf(list: readonly string[]): ReadonlySet<string> {
  const hit = weakMapGet(VOCABULARIES, list);
  if (hit !== undefined) return hit;
  const s = newSet<string>();
  for (const c of list) setAdd(s, c);
  weakMapSet(VOCABULARIES, list, s);
  return s;
}

/** Step 2 of the header: the account's connector, its declaration, the bound checker and the base capabilities. */
function davWiring<Tool extends string>(deps: AppDeps, sctx: ServiceContext, category: DavCallCategory<Tool>, tool: string, account: string): DavWiring {
  const fail = (reason: string, f: LogFields = {}): never => {
    sctx.log.error('internal_error', { cid: sctx.correlationId, tool, reason, ...f });
    throw new BridgeError('internal');
  };
  // S5a: one Config is one account. A provider account's Config runs that account's calls and no other, iCloud's included.
  if (deps.cfg.account != null && deps.cfg.account.id !== account) return fail('account_mismatch');
  // The legacy account reads its connector from the category's fixed table (today's wiring, never the typed model); any other
  // account takes the connector and the settings of its own binding (D6b: the account of the call).
  let id = category.connectors.icloud;
  let settings: Readonly<Record<string, unknown>> = {};
  // S5b: with a sign-in name from the panel iCloud's cached values carry it, so a home found under another name is a miss (R13).
  const icloudUser = account === LEGACY_ACCOUNT ? icloudUserOf(deps.cfg) : undefined;
  let cacheMark = icloudUser === undefined ? '' : `basics:${icloudUser}\n`;
  if (account !== LEGACY_ACCOUNT) {
    const binding = bindingOf(deps, category.category, account);
    if (binding === null) return fail('connector_unavailable');
    // S5a: an account at another provider (its binding names a sealed password of its own) runs only over its own Config
    // (accountDeps): with the request's, the call would act with iCloud's addresses, shared calendars and password. Its
    // cached values start with that name (cachePort).
    if (typeof binding.secret === 'string' && binding.secret.startsWith(`acct:${account}:`)) {
      if (deps.cfg.account?.id !== account) return fail('connector_unavailable');
      cacheMark = `${binding.secret}\n`;
    }
    id = binding.connector;
    settings = binding.settings;
  }
  const manifest = category.manifestFor(id);
  if (manifest === undefined || typeof manifest !== 'object' || manifest === null) return fail('connector_unavailable', { connector: id });
  const decl = ownData(manifest, 'decl');
  const create = ownData(manifest, 'create');
  const capabilities = ownData(manifest, 'capabilities');
  if (typeof decl !== 'object' || decl === null || typeof create !== 'function' || typeof capabilities !== 'function') {
    return fail('connector_malformed', { connector: id });
  }
  if (ownData(decl, 'id') !== id || ownData(decl, 'category') !== category.category) return fail('connector_mismatch', { connector: id });
  const d = decl as ConnectorManifestDecl;
  let hostname = '';
  try {
    hostname = typeof deps.cfg.hostname === 'string' ? deps.cfg.hostname : '';
  } catch {
    hostname = '';
  }
  const compiled = compiledFor(d, hostname);
  if (!compiled.ok) return fail('checker_unavailable', { connector: id, code: compiled.problems[0]?.code ?? 'declaration_malformed' });
  const bound = bindSettings(compiled.manifest, settings);
  if (!bound.ok) return fail('checker_unavailable', { connector: id, code: bound.problems[0]?.code ?? 'checker_unknown' });
  const declared = ownData(decl, 'baseCapabilities');
  if (!isArray(declared)) return fail('capabilities_invalid', { connector: id });
  const vocabulary = vocabularyOf(category.capabilities);
  const baseCaps: string[] = [];
  for (const c of declared as readonly unknown[]) {
    if (typeof c !== 'string' || !setHas(vocabulary, c)) return fail('capabilities_invalid', { connector: id });
    baseCaps.push(c);
  }
  return freeze({ manifest, decl: d, checker: bound.checker, baseCaps: freeze(baseCaps), create: create as DavWiring['create'], settings, cacheMark });
}

/**
 * The per-account cache methods the handles take (the account-state helpers over the state stub). `mark` (S5a) is '' for
 * iCloud under the config file's sign-in name, and names the panel's otherwise (S5b); for a provider account it is the name of
 * its sealed password, which hashes every server and user name. Each value is stored behind it. A value with another or no mark
 * was cached before a server or user name changed, or under an earlier account of this id, and is a miss.
 */
function cachePort(deps: AppDeps, mark: string): AccountCachePort {
  const state = deps.state;
  const get = mark === ''
    ? (account: string, key: string) => cacheGetFor(state, account, key)
    : async (account: string, key: string) => {
      const v = await cacheGetFor(state, account, key);
      return typeof v === 'string' && v.startsWith(mark) ? v.slice(mark.length) : null;
    };
  return freeze({
    get,
    put: (account: string, key: string, value: string, ttlSec: number) => cachePutFor(state, account, key, mark + value, ttlSec),
    delete: (account: string, key: string) => cacheDeleteFor(state, account, key),
  });
}

/** The call's expansion budget (SEC-59; the DAV connectors expand nothing, the handles require one). */
function expansionBudget(): Counter {
  let left: number = LIMITS.expansionMaxIterations;
  const c = {
    take: freeze((n: number): boolean => {
      if (typeof n !== 'number' || !isSafeInteger(n) || n < 0 || n > left) return false;
      left -= n;
      return true;
    }),
  };
  defineProperty(c, 'remaining', { enumerable: true, get: freeze((): number => left) });
  return freeze(c) as unknown as Counter;
}
