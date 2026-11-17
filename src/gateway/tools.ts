// The tool layer (D6b). The MCP tools are specs of their categories (src/categories/<c>/tools.ts: MAIL_TOOLS,
// CALENDAR_TOOLS, CONTACTS_TOOLS); this module registers them (registerCategoryTools, through registerBridgeTool,
// src/mcp/server.ts, which renders) and runs every call of them through ONE wrapper, in this order (plan §3):
//   1. re-check category and op (the legacy family AND a visible binding with the op enabled; else `disabled`);
//   2. the legacy pre-scan (Δ1): a first-format id (m1./mo1./mg1./k1./e1./c1.) in a declared id field, or a `p1.`
//      cursor → stale_id{field, reason:'legacy_format', hint}, BEFORE the schema; then a read tool's `account` (Δ4) →
//      invalid_input{field:'account', reason:'unknown_field', hint};
//   3. zod over the spec's input extended with the selectors (toolInputSchema);
//   4. resolveCall (src/gateway/resolve.ts): targets, id decoding to the legacy form, W1-W3 (SEC-80/81) - before any
//      idempotency, quota, lease or network;
//   5. the category's `validate` hook;
//   6. writes only: idempotency, key `tool:key` for `icloud` and `tool:<account>:key` otherwise (SEC-96), fingerprint
//      over TODAY's input form (ids legacy, `account` removed), so `icloud` rows equal the rows written before D6b;
//   7. one run (`spec.run`) or the fan-out (`runFanout`, `p2.` cursors); idempotency stores this inner, legacy result;
//   8. encodeOutputIds over the spec's `outputIds` (the same for a fresh result and a replay);
//   9. label (SEC-88): `account` (and `tags` on items and by-id results) from the binding, right after `id`;
//  10. audit (writes): today's input form and the inner result, `account` passed (byte-identical rows for `icloud`);
//  11. render (registerBridgeTool).
// runToolCore runs 1-5 and 7-9 (a comparison side for the tests).
//
// THE RULES A SPEC FOLLOWS (checked by specProblem at registration: a named error in test mode, the tool left out and
// logged in a deployed Worker):
//  - `input` is a STRICT zod object of the CATEGORY fields only (a `.superRefine` is fine). The core appends, with
//    `.extend` (new keys last): `accounts?: AccountRef[1..12]` and `tags?: TagRef[1..8]` for targeting 'fanout'; a
//    required `account: AccountRef` for targeting 'account'; nothing for 'byId'. A spec never declares `account`,
//    `accounts` or `tags`. A PAGING fan-out declares its own `cursor: CursorRefP2.optional()` (only fan-outs may);
//    `idempotencyKey` stays in the spec's input as today. `write` is true exactly for targeting 'account'.
//  - Input id fields are `GlobalIdZ(kind)` (or `ContainerRef` for a container that `accepts` roles or names), from
//    src/mcp/schemas.ts. `run` / `page` get them in the LEGACY form (what the entries take today); a container field
//    arrives as resolve.ts's ContainerRef ({local} | {role} | {name}). `page` gets no `cursor`, `accounts` or `tags`, and
//    `req.position` is the source's own legacy cursor.
//  - `outputIds` paths are relative to the RESULT for a single tool (e.g. 'draftId', 'results[].newId') and to ONE ITEM
//    for a fan-out tool (e.g. 'id', 'calendarId'). Results and items hold legacy ids; the core encodes them. A result
//    never carries `account` or `tags`: the core adds them (in test mode a result that does is a named error).
//
// It also owns what src/services/registry.ts `createServices` did per request:
//  - the per-call deps view: the observe-mode checked egress over the request's deps (MOVED VERBATIM, same timing: the
//    view is built once per request, when the request's service context is made, and `egress` is wrapped lazily on its
//    first read through the view; test/unit/gateway/deps-view.test.ts pins it);
//  - the once-per-isolate realm observation (observeRealmOnce, same timing: on the request that first builds a call
//    state, i.e. in buildServer when any tool family is effective; test/unit/gateway/realm-observe.test.ts);
//  - UNTIL STAGE 3: today's service groups behind `ToolCall.legacyService(group)` (today's `requireService`), built once
//    per request and lazily per group, and the services test seam whose fakes the existing tool tests drive.
//
// Module-cycle note: src/mcp/server.ts imports this module and this module imports server.ts (registerBridgeTool, used
// only inside functions) and the category tool modules; nothing here reads an imported value at module top level, and
// the spec lists are read only when a function runs.
import type { McpServer } from '@modelcontextprotocol/server';
import type { z } from 'zod';
import { CALENDAR_TOOLS } from '../categories/calendar/tools';
import { createCalendarEntry } from '../categories/calendar/entry';
import { CONTACTS_TOOLS } from '../categories/contacts/tools';
import { createContactsEntry } from '../categories/contacts/entry';
import { createGmailMailEntry, createGraphMailEntry, createIcloudMailEntry } from '../categories/mail/entry';
import { MAIL_TOOLS } from '../categories/mail/tools';
import { LEGACY_ACCOUNT } from '../config/binding-policy';
import { getGatewayConfigFor } from '../config/load';
import type { Family } from '../core/config';
import { makeServiceContext, type AppDeps, type RequestScope, type ServiceContext } from '../core/context';
import { BridgeError } from '../core/errors';
import { withIdempotency } from '../core/idempotency';
import { realmIntact } from '../core/intrinsics';
import type { Logger } from '../core/log';
import { auditRecord } from '../mcp/audit';
import { registerBridgeTool, type BridgeAnnotations, type ToolDeps } from '../mcp/server';
import { FANOUT_SELECTORS, parseToolInput, WRITE_SELECTOR } from '../mcp/schemas';
import type { Services } from '../services/registry';
import { visibleBindings, type GrantView, type VisibleBinding } from './accounts';
import { checkedEgress } from './checked-egress';
import type { AccountId, CategoryName, OpClass } from './contract';
import { cursorGrant, cursorQueryHash, putCursor, takeCursor } from './cursors';
import { hasMore, runFanout, type FanoutOutcome } from './fanout';
import { decodeGlobalIdOf, encodeGlobalId, isLegacyFormat } from './ids';
import { CATEGORIES } from './registry';
import { resolveCall } from './resolve';

// ----- the interface (plan §5; writers C and D code against it) -----

/** The kinds of id a tool takes or emits (encoded and decoded at the tool boundary, src/gateway/ids.ts). */
export type IdKind = 'message' | 'folder' | 'calendar' | 'event' | 'contact';

/** One declared id field of a tool's input or output: e.g. 'ids[]', 'replyToId', 'items[].id', 'results[].newId'. */
export interface IdField {
  /** Dotted path; `[]` steps into every array element. Output paths of a fan-out tool are relative to ONE item. */
  readonly path: string;
  /** What the field holds. */
  readonly kind: IdKind;
  /** Containers only: what forms the field accepts besides an id ('role': a role keyword; 'name': an exact name). */
  readonly accepts?: readonly ('id' | 'role' | 'name')[];
}

/** Until stage 3 deletes the facades: today's service groups (src/services/registry.ts `Services`). */
export type LegacyGroup = keyof Services;

/** What a spec's `run` / `page` gets for one call (one source of a fan-out). */
export interface ToolCall {
  /** The per-call deps view: the observe-mode checked egress over `deps` (and the test seam's deps in test mode). */
  readonly deps: AppDeps;
  /** The service context of this call (one per source in a fan-out, with its own deadline and abort signal). */
  readonly sctx: ServiceContext;
  /** The request scope (correlation id, control state, grant id). */
  readonly scope: RequestScope;
  /** The binding the call targets: the id's account (byId), the named account (account) or this source (fanout). Null
   *  only when a runToolCore caller resolves no binding (never on the live path). */
  readonly target: VisibleBinding | null;
  /** The request's logger. */
  readonly log: Logger;
  /**
   * Until stage 3 deletes the facades: the service of `group` for this call (the fake-services seam of the unit tests,
   * or the group's entry over `deps` above, built once per call state). An absent group → BridgeError('disabled').
   */
  legacyService<G extends LegacyGroup>(group: G): NonNullable<Services[G]>;
}

interface SpecBase<I> {
  /** Tool name (unchanged from today). */
  readonly name: string;
  /** Tool title (unchanged from today). */
  readonly title: string;
  /** Static description: never names an account, label or tag (SEC-82); says "call accounts_list" where it matters. */
  readonly description: string;
  /** The category the tool belongs to. */
  readonly category: CategoryName;
  /** The operation class (read / write / send). */
  readonly op: OpClass;
  /** MCP annotations (all four hints). */
  readonly annotations: BridgeAnnotations;
  /** Write tools: `account` required, idempotency (when a key is given) and audit. */
  readonly write: boolean;
  /**
   * The validating schema: a STRICT zod object of the category's fields only (`.superRefine` is fine). The core extends
   * it (`.extend`, new keys only, appended) with `accounts?`/`tags?` for 'fanout' and a required `account` for 'account'
   * targeting. A paging fan-out declares its own `cursor: CursorRefP2.optional()`; `idempotencyKey` stays the spec's.
   * Id fields use `GlobalIdZ(kind)` / `ContainerRef` (src/mcp/schemas.ts); the core decodes them to their legacy form
   * before `run`/`page`.
   */
  readonly input: z.ZodType<I>;
  /** Declared id fields of the input (legacy pre-scan, decoding, account checks). */
  readonly idFields: readonly IdField[];
  /** Declared id fields of the output (encoding, legacy → v2). For a fan-out: paths within one item. */
  readonly outputIds: readonly IdField[];
  /** Fail-closed AND with the op until P8: listed and callable only while one of these is effective. */
  readonly legacyFamilies: readonly Family[];
}

/** A tool that runs once: by id (the id decides the account) or on one named account. */
export interface SingleSpec<I, O> extends SpecBase<I> {
  readonly targeting: 'byId' | 'account';
  /** The tool body; ids in legacy form in, legacy form out; `call.target` is the binding. Throws BridgeError. */
  run(input: I, call: ToolCall): Promise<O>;
}

/** One source's page of a fan-out. `next`: the category's own legacy cursor (null: no more). */
export interface SourcePage<Item> { readonly items: readonly Item[]; readonly next: string | null; readonly skipped?: number }

/** How a fan-out merges its sources' items. */
export interface MergeSpec { readonly key: string; readonly dir: 'asc' | 'desc'; readonly compare: 'instant' | 'collated' | 'number' | 'none' }

/** A tool that runs per account (one page per source) and merges. */
export interface FanoutSpec<I, Item> extends SpecBase<I> {
  readonly targeting: 'fanout';
  readonly merge: MergeSpec;
  /**
   * One page of one source (`call.target`): at most `req.limit` items, from `req.position` (this source's legacy
   * cursor; null = the first page). `input` has its ids in legacy form and no `cursor`, `accounts` or `tags`.
   */
  page(input: I, call: ToolCall, req: { readonly limit: number; readonly position: string | null }): Promise<SourcePage<Item>>;
  /**
   * ADDITION to plan §5 (replaces stage 1's legacyShape for the one case that needs it): extra top-level fields of the
   * merged result, computed from the merged items (ids still legacy; each with the `account` runFanout added, no
   * `tags`) and the summed `skipped` (calendar
   * events: `note`). Appended after `items, sources, partial, nextCursor[, skipped]`. Must not return those keys.
   */
  summarize?(merged: { readonly items: readonly Item[]; readonly skipped: number }): Readonly<Record<string, unknown>>;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type AnyToolSpec = SingleSpec<any, any> | FanoutSpec<any, any>;

// ----- test seams (test mode only; inert in a deployed Worker) -----

/** Test mode (Vite/Vitest set `import.meta.env.MODE`; the wrangler bundle leaves it undefined). Same check as app.ts. */
function isTestMode(): boolean {
  return (import.meta as { env?: { MODE?: string } }).env?.MODE === 'test';
}

type ServicesFactory = (deps: AppDeps, sctx: ServiceContext) => Services;

let callDepsOverride: ((d: AppDeps) => AppDeps) | null = null;
let servicesOverride: ServicesFactory | null = null;

/**
 * Test mode only: replaces the deps the per-call view wraps (`f(deps)`, called once per request when its call state is
 * built; null removes it). The view, the realm observation and the real service groups still run over the result, so
 * the end-to-end tests change only the outermost I/O. Inert outside test mode (it neither sets nor is read).
 */
export function __setCallDepsForTest(f: ((d: AppDeps) => AppDeps) | null): void {
  if (!isTestMode()) return;
  callDepsOverride = f;
}

/**
 * Stage 1, test mode only: app.ts `__setServicesFactoryForTest` installs its factory here too, so `legacyService` (and
 * the listing) serve the factory's groups exactly as createServices's override did. Never call this from anywhere else.
 */
export function __setServicesSeamForTest(f: ServicesFactory | null): void {
  if (!isTestMode()) return;
  servicesOverride = f;
}

// ----- the realm observation (moved from src/services/registry.ts createServices) -----

/** D4c-mail-1: true once this isolate ran the realm observation below (never reset; once per isolate). */
let realmObserved = false;

/**
 * D4c-mail-1 realm observation (plan §2.9 item 4; owner decision 2026-11-13: OBSERVE FIRST). Once per isolate, on the
 * first call: is every captured built-in (src/core/intrinsics.ts) still the live one? If not, ONE closed-code error line
 * (`realm_tampered` and the number of changed entries, never a name or value). Nothing is refused, nothing changes. It
 * reads no deps, never throws (a failing check or logger is swallowed), and costs a boolean test on every later call.
 * Called when a request's call state is first built (in buildServer, at the first effective tool family), where
 * createServices ran it before D6b.
 */
export function observeRealmOnce(log: Logger, cid: string): void {
  if (realmObserved) return;
  realmObserved = true;
  try {
    const r = realmIntact();
    if (!r.intact) log.error('internal_error', { cid, reason: 'realm_tampered', count: r.changed.length });
  } catch {
    // observation only
  }
}

// ----- the per-call deps view (moved verbatim from src/services/registry.ts createServices) -----

/**
 * GATEWAY-P4c D4c-0: every service built for a call sees the observe-mode checked egress (the request always goes out as
 * today; a request no declared route matches is only logged). See src/gateway/checked-egress.ts. A transparent view of
 * `deps`: every read passes through unchanged, and `egress` is wrapped only when something reads it (a constructor
 * inside its group, so a failing read still disables only that group, with the same error); the wrapper is reused per
 * egress. REQUIRES that `deps.egress` is not a non-configurable, non-writable data property: a Proxy `get` trap may not
 * return another value for one (TypeError). The deps object app.ts makeDeps builds is a plain extensible object with a
 * writable, configurable `egress`; freezing deps would make the calendar and contacts groups unavailable.
 * test/unit/gateway/deps-view.test.ts pins both.
 */
function depsView(raw: AppDeps, sctx: ServiceContext): AppDeps {
  let wrapped: { inner: unknown; outer: unknown } | null = null;
  return new Proxy(raw, {
    get(t, p) {
      const v: unknown = Reflect.get(t, p);
      if (p !== 'egress' || v === null || typeof v !== 'object') return v;
      if (wrapped === null || wrapped.inner !== v) {
        let publicHostname = '';
        try { publicHostname = t.cfg.hostname; } catch { /* the observer then applies no public-hostname rule */ }
        wrapped = { inner: v, outer: checkedEgress(v as AppDeps['egress'], { log: sctx.log, publicHostname }) };
      }
      return wrapped.outer;
    },
  });
}

// ----- the call state of one request (what the services memo held before D6b) -----

interface CallState {
  readonly sctx: ServiceContext;
  /** The per-call deps view. */
  readonly deps: AppDeps;
  /** Test mode: the services seam's groups (built when the state is, as createServices's override was). */
  readonly seamed: Services | null;
  /** Stage 1: the groups built so far (null = unavailable), lazily, each at most once. */
  readonly built: { [G in LegacyGroup]?: Services[G] };
}

/** One call state per request (per ToolDeps, which handler.ts makes once per request). */
const states = new WeakMap<ToolDeps, CallState>();

function newState(t: ToolDeps, sctx: ServiceContext, observe: boolean): CallState {
  const seam = servicesOverride !== null && isTestMode() ? servicesOverride : null;
  // The services seam replaced createServices wholesale (no realm observation, the raw deps): unchanged.
  const seamed = seam === null ? null : seam(t.deps, sctx);
  const base = callDepsOverride !== null && isTestMode() ? callDepsOverride(t.deps) : t.deps;
  if (seam === null && observe) observeRealmOnce(sctx.log, sctx.correlationId);
  return { sctx, deps: depsView(base, sctx), seamed, built: {} };
}

/**
 * The request's call state, built on first use: in buildServer at the first effective family (today's moment). A test's
 * own ToolDeps.services never reached createServices, so it observes nothing (as before).
 */
function stateOf(t: ToolDeps): CallState {
  let s = states.get(t);
  if (s === undefined) {
    s = newState(t, makeServiceContext(t.scope, t.deps.log), t.services === undefined);
    states.set(t, s);
  }
  return s;
}

/** The per-call deps view of this request (built once per request). */
export function callDeps(t: ToolDeps): AppDeps {
  return stateOf(t).deps;
}

// ----- stage 1: today's service groups -----

const GROUPS: readonly LegacyGroup[] = ['mail', 'calendar', 'contacts', 'm365', 'gmail'];

/** Today's group of each family (familyAvailable's second argument). */
const GROUP_OF: Readonly<Record<Family, LegacyGroup>> = {
  'mail.read': 'mail', 'mail.write': 'mail', 'mail.send': 'mail', 'calendar.read': 'calendar', 'calendar.write': 'calendar',
  'contacts.read': 'contacts', 'contacts.write': 'contacts', 'm365.mail.read': 'm365', 'gmail.mail.read': 'gmail',
};

/** The order in which today's register*Tools asked familyAvailable, each family once. */
const LISTING_ORDER: readonly Family[] = [
  'mail.read', 'm365.mail.read', 'gmail.mail.read', 'mail.write', 'mail.send', 'calendar.read', 'calendar.write', 'contacts.read', 'contacts.write',
];

function groupEnabled(e: Readonly<Record<Family, boolean>>, g: LegacyGroup): boolean {
  switch (g) {
    case 'mail': return e['mail.read'] || e['mail.write'] || e['mail.send'];
    case 'calendar': return e['calendar.read'] || e['calendar.write'];
    case 'contacts': return e['contacts.read'] || e['contacts.write'];
    case 'm365': return e['m365.mail.read'];
    case 'gmail': return e['gmail.mail.read'];
  }
}

function construct(g: LegacyGroup, deps: AppDeps, sctx: ServiceContext): unknown {
  switch (g) {
    case 'mail': return createIcloudMailEntry(deps, sctx);
    case 'calendar': return createCalendarEntry(deps, sctx);
    case 'contacts': return createContactsEntry(deps, sctx);
    case 'm365': return createGraphMailEntry(deps, sctx);
    case 'gmail': return createGmailMailEntry(deps, sctx);
  }
}

function errNameOf(e: unknown): string {
  return e !== null && typeof e === 'object' && typeof (e as { constructor?: unknown }).constructor === 'function'
    ? (e as { constructor: { name: string } }).constructor.name : typeof e;
}

/**
 * One service group, built independently of the others (registry.ts buildGroup, moved): a constructor that throws makes
 * only its own group null and is logged with a reason code and the error's class name only.
 */
function buildGroup<T>(sctx: ServiceContext, group: LegacyGroup, enabled: boolean, build: () => T): T | null {
  if (!enabled) return null;
  try {
    return build();
  } catch (e) {
    try {
      sctx.log.error('internal_error', { cid: sctx.correlationId, reason: `service_unavailable_${group}`, errName: errNameOf(e) });
    } catch {
      // logging never breaks the other groups
    }
    return null;
  }
}

/** The group of this call state: the seam's, or built once over the view (null = unavailable). */
function groupOf<G extends LegacyGroup>(s: CallState, g: G): Services[G] {
  if (s.seamed !== null) return s.seamed[g];
  if (!(g in s.built)) {
    const built = s.built as Record<LegacyGroup, unknown>;
    built[g] = buildGroup(s.sctx, g, groupEnabled(s.deps.cfg.effective, g), () => construct(g, s.deps, s.sctx));
  }
  return s.built[g] as Services[G];
}

function errName(e: unknown): string {
  return e instanceof Error ? e.constructor.name : typeof e;
}

/** A test's own ToolDeps.services; a construction failure counts as "not available" (logged). Was server.ts servicesOrNull. */
function servicesOrNull(t: ToolDeps, services: () => Services): Services | null {
  try {
    return services();
  } catch (e) {
    t.deps.log.error('internal_error', { cid: t.scope.correlationId, reason: 'services', errName: errName(e) });
    return null;
  }
}

/** Today's requireService: the group for a call; absent → `disabled` (fail closed even if a tool were somehow registered). */
function legacyService<G extends LegacyGroup>(t: ToolDeps, s: CallState, g: G): NonNullable<Services[G]> {
  const v = t.services !== undefined ? servicesOrNull(t, t.services)?.[g] : groupOf(s, g);
  if (v == null) throw new BridgeError('disabled');
  return v as NonNullable<Services[G]>;
}

/**
 * Stage 1, for tests: every group of this request, in createServices's order, as legacyService would build it (null =
 * unavailable). With `opts.sctx` a fresh, unshared call state over that context (no realm observation).
 */
export function legacyServices(t: ToolDeps, opts: { readonly sctx?: ServiceContext } = {}): Services {
  const s = opts.sctx !== undefined ? newState(t, opts.sctx, false) : stateOf(t);
  const out = {} as Record<LegacyGroup, unknown>;
  for (const g of GROUPS) out[g] = groupOf(s, g);
  return out as Services;
}


// ----- spec consistency (named errors at registration, not wrong output) -----

/** Keys the core appends or reserves: a spec's own input may not declare them. */
const RESERVED_INPUT_KEYS: readonly string[] = ['account', 'accounts', 'tags'];

type ObjectSchema = z.ZodObject<Record<string, z.ZodType>>;

/** The zod object of a spec's input, or null when it is not a strict zod object. */
function objectInput(spec: AnyToolSpec): ObjectSchema | null {
  const def = (spec.input as unknown as { _zod?: { def?: { type?: unknown; catchall?: { _zod?: { def?: { type?: unknown } } } } } })._zod?.def;
  if (def?.type !== 'object' || def.catchall?._zod?.def?.type !== 'never') return null;
  const shape = (spec.input as unknown as { shape?: unknown }).shape;
  return shape !== null && typeof shape === 'object' ? spec.input as unknown as ObjectSchema : null;
}

function topKey(path: string): string {
  const seg = path.split('.')[0] ?? '';
  return seg.endsWith('[]') ? seg.slice(0, -2) : seg;
}

/** What is wrong with a spec against the rules above (null: nothing). */
export function specProblem(spec: AnyToolSpec): string | null {
  const obj = objectInput(spec);
  if (obj === null) return 'input is not a strict zod object';
  const shape = obj.shape as Record<string, unknown>;
  for (const k of RESERVED_INPUT_KEYS) if (Object.prototype.hasOwnProperty.call(shape, k)) return `input declares the core's key '${k}'`;
  if (spec.write !== (spec.targeting === 'account')) return `write=${String(spec.write)} with targeting '${spec.targeting}'`;
  if ((spec.op === 'read') === spec.write) return `op '${spec.op}' with write=${String(spec.write)}`;
  if (Object.prototype.hasOwnProperty.call(shape, 'cursor') && spec.targeting !== 'fanout') return 'a cursor on a tool that is not a fan-out';
  for (const f of spec.idFields) if (!Object.prototype.hasOwnProperty.call(shape, topKey(f.path))) return `id field '${f.path}' is not an input key`;
  if (typeof spec.description !== 'string') return 'description is not a string';
  return null;
}

/** A spec mistake found while running (test mode only; the live path never throws these). */
function specMistake(spec: AnyToolSpec, what: string): never {
  throw new Error(`tool spec ${spec.name}: ${what}`);
}

// ----- the full validating schema (spec input + selectors), the published one -----

const fullInputs = new WeakMap<AnyToolSpec, z.ZodType>();

/**
 * The schema a tool validates with and publishes: the spec's strict object extended (new keys appended) with
 * FANOUT_SELECTORS ('fanout') or WRITE_SELECTOR ('account'); a 'byId' tool's input as is. Built once per spec.
 */
export function toolInputSchema(spec: AnyToolSpec): z.ZodType {
  let s = fullInputs.get(spec);
  if (s === undefined) {
    const obj = objectInput(spec);
    if (obj === null) throw new BridgeError('internal', { reason: 'tool_spec_invalid' });
    s = spec.targeting === 'fanout' ? obj.extend(FANOUT_SELECTORS) : spec.targeting === 'account' ? obj.extend(WRITE_SELECTOR) : obj;
    fullInputs.set(spec, s);
  }
  return s;
}

// ----- paths (declared id fields: 'ids[]', 'results[].newId', 'id') -----

function isRecord(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function own(o: Record<string, unknown>, k: string): boolean {
  return Object.prototype.hasOwnProperty.call(o, k);
}

/** Every string at `path` in `v`, with its dotted field name ('ids.2', 'results.0.newId'). */
function stringsAt(v: unknown, segs: readonly string[], i: number, field: string, out: { field: string; value: string }[]): void {
  if (i === segs.length) {
    if (typeof v === 'string') out.push({ field, value: v });
    return;
  }
  const seg = segs[i]!;
  const arr = seg.endsWith('[]');
  const key = arr ? seg.slice(0, -2) : seg;
  if (!isRecord(v) || !own(v, key)) return;
  const at = field === '' ? key : `${field}.${key}`;
  const cur = v[key];
  if (!arr) { stringsAt(cur, segs, i + 1, at, out); return; }
  if (Array.isArray(cur)) cur.forEach((x, n) => stringsAt(x, segs, i + 1, `${at}.${n}`, out));
}

/** `v` with every string at `path` replaced by `f(string)`; copies only along the path (key order kept). */
function rewriteAt(v: unknown, segs: readonly string[], i: number, f: (s: string) => string): unknown {
  if (i === segs.length) return typeof v === 'string' ? f(v) : v;
  const seg = segs[i]!;
  const arr = seg.endsWith('[]');
  const key = arr ? seg.slice(0, -2) : seg;
  if (!isRecord(v) || !own(v, key)) return v;
  const cur = v[key];
  const next = arr ? (Array.isArray(cur) ? cur.map((x) => rewriteAt(x, segs, i + 1, f)) : cur) : rewriteAt(cur, segs, i + 1, f);
  if (next === cur) return v;
  const copy: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(v)) Object.defineProperty(copy, k, { value: k === key ? next : x, enumerable: true, writable: true, configurable: true });
  return copy;
}

const segsOf = (path: string): readonly string[] => path.split('.');

// ----- step 2: the legacy pre-scan (Δ1) and the read tools' `account` (Δ4), before zod -----

const STALE_HINT = 'Search again for current ids.';

/** Δ1: a first-format id in a declared id field, or a `p1.` cursor → stale_id, before the schema sees anything. */
function legacyPreScan(spec: AnyToolSpec, args: unknown): void {
  if (!isRecord(args)) return;
  const found: { field: string; value: string }[] = [];
  for (const f of spec.idFields) stringsAt(args, segsOf(f.path), 0, '', found);
  if (own(args, 'cursor') && typeof args.cursor === 'string') found.push({ field: 'cursor', value: args.cursor });
  for (const x of found) {
    if (isLegacyFormat(x.value)) throw new BridgeError('stale_id', { field: x.field, reason: 'legacy_format', hint: STALE_HINT });
  }
}

/** Δ4: today's `account` argument on a read tool is refused with a pointer to `accounts` (owner decision 2). */
function readAccountArgument(spec: AnyToolSpec, args: unknown): void {
  if (spec.targeting === 'account' || !isRecord(args) || !own(args, 'account')) return;
  throw new BridgeError('invalid_input', { field: 'account', reason: 'unknown_field', hint: 'Read tools take accounts: [...] (see accounts_list).' });
}

// ----- the grant, the bindings and the listing -----

/**
 * The grant view of this request. D6b: every grant is a v1 grant and sees everything (D7a supplies narrower views); a
 * test may set ToolDeps.grant (synthetic grants: SEC-82, the scope matrix).
 */
export function grantOf(t: ToolDeps): GrantView {
  return t.grant ?? { tags: '*' };
}

const DEFAULT_FANOUT_MAX = 8;

/** Fan-out cap of the configuration (global.fanout.maxAccounts; 8 when the model cannot be read). */
function fanoutMax(deps: AppDeps): number {
  try {
    return getGatewayConfigFor(deps.env, deps.cfg).global.fanoutMaxAccounts;
  } catch {
    return DEFAULT_FANOUT_MAX;
  }
}

/** Fail-closed AND until P8: some legacy family of the tool is effective. */
function familyEffective(spec: AnyToolSpec, deps: AppDeps): boolean {
  return spec.legacyFamilies.some((f) => deps.cfg.effective[f] === true);
}

/** Step 1 and the listing: the legacy family AND some visible binding of the category with the op enabled. */
function toolAvailable(spec: AnyToolSpec, t: ToolDeps): boolean {
  if (!familyEffective(spec, t.deps)) return false;
  return visibleBindings(t.deps, grantOf(t), spec.category).some((vb) => vb.ops[spec.op] === true);
}

/**
 * Until stage 3: with a test's own services (ToolDeps.services, or the services seam) a tool is also listed only when
 * one of its effective legacy families has its group (today's familyAvailable). Without them: always true.
 */
function seamAdmits(spec: AnyToolSpec, t: ToolDeps): boolean {
  const seamed = t.services !== undefined ? servicesOrNull(t, t.services) : stateOf(t).seamed;
  if (t.services === undefined && seamed === null) return true;
  return spec.legacyFamilies.some((f) => t.deps.cfg.effective[f] === true && seamed?.[GROUP_OF[f]] != null);
}

// ----- steps 1-5: everything before idempotency, quota, lease or network -----

interface Prepared {
  readonly spec: AnyToolSpec;
  readonly s: CallState;
  readonly targets: readonly VisibleBinding[];
  /** resolveCall's input: selectors removed, ids legacy, containers as ContainerRef. */
  readonly input: Record<string, unknown>;
  readonly perTarget: Readonly<Record<AccountId, Record<string, unknown>>>;
  /**
   * Today's input: `input` with each container field back in today's string form (a role or name as given; an `f2.` id
   * as its legacy value). The idempotency fingerprint and the audit row are computed over it, so `icloud` rows equal the
   * rows written before D6b.
   */
  readonly legacy: Record<string, unknown>;
  /** The account a single call acts in (null for a fan-out). */
  readonly account: AccountId | null;
}

function legacyForm(spec: AnyToolSpec, validated: Record<string, unknown>, resolved: Record<string, unknown>): Record<string, unknown> {
  let out = resolved;
  for (const f of spec.idFields) {
    if (f.accepts === undefined) continue;
    const key = topKey(f.path);
    const copy: Record<string, unknown> = { ...out };
    if (!own(validated, key)) {
      delete copy[key];
    } else {
      const mapped = rewriteAt(validated, segsOf(f.path), 0, (v) => decodeGlobalIdOf(f.kind, v)?.legacy ?? v) as Record<string, unknown>;
      copy[key] = mapped[key];
    }
    out = copy;
  }
  return out;
}

function prepare(spec: AnyToolSpec, args: unknown, t: ToolDeps, s: CallState): Prepared {
  // 1. category and op (fail closed even if the tool is somehow registered). A client holding a stale tool list is told why
  // when bindings of the category are visible but none has the op: W3's reason (read_only when every such binding is
  // read-only, else op_disabled), as resolveCall answers for a named account; no visible binding at all → bare disabled.
  if (!toolAvailable(spec, t)) {
    const inCategory = familyEffective(spec, t.deps) ? visibleBindings(t.deps, grantOf(t), spec.category) : [];
    if (inCategory.length === 0) throw new BridgeError('disabled');
    throw new BridgeError('disabled', { reason: spec.op !== 'read' && inCategory.every((b) => b.readOnly) ? 'read_only' : 'op_disabled' });
  }
  // 2. Δ1 and Δ4, before zod.
  legacyPreScan(spec, args);
  readAccountArgument(spec, args);
  // 3. zod over the spec input plus the selectors.
  const validated = parseToolInput(toolInputSchema(spec), args) as Record<string, unknown>;
  // 4. targets, id decoding, W1-W3 (SEC-80/81): before idempotency, quota, lease or network.
  const r = resolveCall(spec, validated, visibleBindings(t.deps, grantOf(t)), fanoutMax(t.deps));
  if (r.targets.length === 0) throw new BridgeError('invalid_input', { reason: 'no_matching_accounts' });
  if (spec.targeting !== 'fanout' && r.targets.length !== 1) throw new BridgeError('internal', { reason: 'targets' });
  // 5. the category's validate hook (none declared today).
  const hooks = CATEGORIES[spec.category].hooks as unknown as { validate?: (tool: string, input: unknown, caps: ReadonlySet<string>) => void };
  hooks.validate?.(spec.name, r.input, new Set<string>());
  return {
    spec, s, targets: r.targets, input: r.input, perTarget: r.perTarget,
    legacy: legacyForm(spec, validated, r.input),
    account: spec.targeting === 'fanout' ? null : r.targets[0]!.account,
  };
}

// ----- step 7: one run, or the fan-out -----

function callFor(t: ToolDeps, s: CallState, target: VisibleBinding | null, sctx: ServiceContext): ToolCall {
  return {
    deps: s.deps, sctx, scope: t.scope, target, log: t.deps.log,
    legacyService: <G extends LegacyGroup>(g: G) => legacyService(t, s, g),
  };
}

/** What step 7 gives a fan-out (before encoding and labels). */
interface FanoutInner {
  readonly kind: 'fanout';
  readonly out: FanoutOutcome<unknown>;
  readonly nextCursor: string | null;
  readonly extra: Readonly<Record<string, unknown>>;
}

const PAGE_OMIT: readonly string[] = ['cursor'];

/** The `limit` of a fan-out tool that has none (a listing): no cap. */
const NO_CAP = Number.MAX_SAFE_INTEGER;

function withoutKeys(o: Record<string, unknown>, keys: readonly string[]): Record<string, unknown> {
  const c: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(o)) if (!keys.includes(k)) c[k] = v;
  return c;
}

/**
 * A source's input with each container field that came in as a role word handed over as `{role, text}`, `text` the caller's
 * own spelling (from today's input form): the category makes its per-account cursor's query from the caller's text, as it
 * always did ('INBOX' and 'inbox' are the same role but page with their own cursors). The p2 query hash stays over the
 * resolved input. Anything else is unchanged.
 */
function withRoleText(spec: AnyToolSpec, input: Record<string, unknown>, legacy: Record<string, unknown>): Record<string, unknown> {
  let out = input;
  for (const f of spec.idFields) {
    if (f.accepts?.includes('role') !== true) continue;
    const key = topKey(f.path);
    const ref = out[key];
    const given = legacy[key];
    if (!isRecord(ref) || typeof ref.role !== 'string' || Object.keys(ref).length !== 1 || typeof given !== 'string' || given.toLowerCase() !== ref.role) continue;
    out = { ...out, [key]: { role: ref.role, text: given } };
  }
  return out;
}

async function runFan(p: Prepared, spec: FanoutSpec<unknown, unknown>, t: ToolDeps): Promise<FanoutInner> {
  const state = p.s.deps.state;
  const grant = cursorGrant(t.scope.grantId);
  const accounts = p.targets.map((vb) => vb.account);
  const paging = own(objectInput(spec)!.shape as Record<string, unknown>, 'cursor');
  const q = paging ? await cursorQueryHash(spec.name, p.input, accounts) : '';
  const cursor = p.input.cursor;
  const parts = paging && typeof cursor === 'string' ? await takeCursor(state, grant, spec.name, q, cursor, accounts) : null;
  // `limit` = the tool's own limit. A tool without one (mail_list_folders, calendar_list_calendars) has NO CAP: every
  // item of every source, per account in target order (merge compare 'none'); runFanout's merge keeps at most `limit`
  // items (0 would keep none), so the cap is passed as the largest safe integer (the listing pages ignore req.limit).
  const limit = typeof p.input.limit === 'number' ? p.input.limit : NO_CAP;
  const out = await runFanout(spec, withoutKeys(p.input, PAGE_OMIT), p.targets, parts, limit,
    (vb, sctx) => callFor(t, p.s, vb, sctx), p.s.sctx,
    { inputFor: (vb) => withoutKeys(withRoleText(spec, p.perTarget[vb.account] ?? p.input, p.legacy), PAGE_OMIT) });
  const more = hasMore(out.parts);
  // A spec mistake only when a source that answered in full ('ok') says it has more (a listing page with a next page); a
  // cut ('truncated') or failed source of a listing is reported as such, with nextCursor null.
  if (!paging && isTestMode() && out.sources.some((x) => x.status === 'ok' && x.more)) specMistake(spec, 'a source has more items but the tool declares no cursor');
  const nextCursor = paging && more ? await putCursor(state, grant, spec.name, q, out.parts) : null;
  const extra = spec.summarize?.({ items: out.items, skipped: out.skipped }) ?? {};
  return { kind: 'fanout', out, nextCursor, extra };
}

/** Step 7: the spec's run (single) or the fan-out; the inner result keeps every id in its legacy form. */
async function execute(p: Prepared, t: ToolDeps): Promise<unknown> {
  const spec = p.spec;
  if (spec.targeting === 'fanout') return runFan(p, spec, t);
  return spec.run(p.input, callFor(t, p.s, p.targets[0]!, p.s.sctx));
}

// ----- steps 8 and 9: ids to the second format, then labels -----

/** Step 8: every declared output id of `v` (a result, or one fan-out item) in the second format of `account`. */
export function encodeOutputIds(spec: AnyToolSpec, v: unknown, account: AccountId): unknown {
  let out = v;
  for (const f of spec.outputIds) {
    if (isTestMode() && isRecord(out) && !own(out, topKey(f.path))) specMistake(spec, `output id '${f.path}' matches nothing in a result`);
    out = rewriteAt(out, segsOf(f.path), 0, (s) => encodeGlobalId(f.kind, account, s));
  }
  return out;
}

/**
 * Step 9 (SEC-88): `account` (and `tags` when `withTags`) from the binding, right after `id`, or first when there is no
 * `id`. Any `account` or `tags` already in `v` is dropped: labels never come from a connector or an operation.
 */
export function label(v: unknown, vb: VisibleBinding, withTags: boolean): unknown {
  if (!isRecord(v)) return v;
  const out: Record<string, unknown> = {};
  const put = (k: string, x: unknown): void => { Object.defineProperty(out, k, { value: x, enumerable: true, writable: true, configurable: true }); };
  const labels = (): void => { put('account', vb.account); if (withTags) put('tags', [...vb.tags]); };
  if (!own(v, 'id')) labels();
  for (const [k, x] of Object.entries(v)) {
    if (k === 'account' || k === 'tags') continue;
    put(k, x);
    if (k === 'id') labels();
  }
  return out;
}

/** Steps 8 and 9 over the inner result: the caller-visible result. */
function present(p: Prepared, inner: unknown): unknown {
  const spec = p.spec;
  if (spec.targeting !== 'fanout') {
    const vb = p.targets[0]!;
    if (isTestMode() && isRecord(inner) && (own(inner, 'account') || own(inner, 'tags'))) {
      specMistake(spec, 'the result carries account or tags (labels are the core\'s)');
    }
    return label(encodeOutputIds(spec, inner, vb.account), vb, spec.targeting === 'byId');
  }
  const f = inner as FanoutInner;
  const byAccount = new Map(p.targets.map((vb) => [vb.account, vb] as const));
  const items = f.out.items.map((it) => {
    const vb = byAccount.get(it.account);
    if (vb === undefined) throw new BridgeError('internal', { reason: 'fanout_account' });
    return label(encodeOutputIds(spec, it, vb.account), vb, true);
  });
  return {
    items,
    sources: f.out.sources,
    partial: f.out.sources.some((x) => x.status !== 'ok'),
    nextCursor: f.nextCursor,
    ...(f.out.skipped > 0 ? { skipped: f.out.skipped } : {}),
    ...f.extra,
  };
}

// ----- steps 6 and 10: idempotency and audit (writes) -----

/**
 * SEC-96: idempotency keys are namespaced by tool (SEC-41) and, for any account but `icloud`, by account, so `icloud`
 * keys are exactly today's. The state layer also binds the tool and the input fingerprint.
 */
export function idemKeyFor(tool: string, account: AccountId | null, input: Record<string, unknown>): string | undefined {
  const k = input.idempotencyKey;
  if (typeof k !== 'string') return undefined;
  return account === null || account === LEGACY_ACCOUNT ? `${tool}:${k}` : `${tool}:${account}:${k}`;
}

/**
 * Records one write-tool call (§6.13): over today's input form and the inner (legacy) result, so an `icloud` row is
 * byte-identical to today's; another account is recorded with the row (SEC-96). A failure to record never changes the
 * tool result.
 */
async function writeAudit(t: ToolDeps, tool: string, input: unknown, outcome: { result?: unknown; error?: unknown },
  account: AccountId | null): Promise<void> {
  const cid = t.scope.correlationId;
  try {
    await t.deps.state.recordAudit(auditRecord(tool, input, outcome, cid, account));
  } catch (e) {
    t.deps.log.warn('audit', { cid, tool, errName: errName(e) });
  }
}

/**
 * One MCP call of a category tool, steps 1-10 (render, step 11, is registerBridgeTool's). Write tools: a call refused
 * before resolution is audited as today's fixed row (no targets); after it, over today's input form.
 */
async function handleCall(spec: AnyToolSpec, args: unknown, t: ToolDeps): Promise<unknown> {
  const s = stateOf(t);
  let prepared: Prepared | null = null;
  let audited = false;
  try {
    prepared = prepare(spec, args, t, s);
    const p = prepared;
    // 6 and 7. Idempotency stores (and replays) the inner legacy result.
    const run = (): Promise<unknown> => execute(p, t);
    const inner = spec.write ? await withIdempotency(t.deps.state, idemKeyFor(spec.name, p.account, p.legacy), spec.name, p.legacy, run) : await run();
    // 8 and 9 (the same for a fresh result and a replay); 10 even if they fail: the write is done.
    let shown: unknown;
    let presentError: { e: unknown } | null = null;
    try {
      shown = present(p, inner);
    } catch (e) {
      presentError = { e };
    }
    if (spec.write) {
      audited = true;
      await writeAudit(t, spec.name, p.legacy, { result: inner }, p.account);
    }
    // A write that ran but cannot be shown: the write may have happened, so never a bare internal (a retry would repeat it).
    if (presentError !== null) {
      if (spec.write) throw new BridgeError('outcome_unknown', { reason: 'result_unavailable' });
      throw presentError.e;
    }
    return shown;
  } catch (e) {
    if (spec.write && !audited) await writeAudit(t, spec.name, prepared?.legacy, { error: e }, prepared?.account ?? null);
    throw e;
  }
}

// ----- registration and the tool core -----

/** Every category tool spec, in today's registration order (read when a function runs, never at module load). */
function allSpecs(): readonly AnyToolSpec[] {
  return [...MAIL_TOOLS, ...CALENDAR_TOOLS, ...CONTACTS_TOOLS];
}

/**
 * Registers the category tools (mail, calendar, contacts, in today's order). A tool is listed iff its legacy family is
 * effective AND some binding the grant sees has its op enabled after policy; its name, title, description, annotations
 * and schema are static (SEC-82: the same for every configuration and grant). The request's call state is built first
 * when any family is effective (today's moment: it runs the realm observation). A spec that breaks the rules above is a
 * named error in test mode and is left out (logged) in a deployed Worker. `only` restricts it to one category.
 */
export function registerCategoryTools(server: McpServer, t: ToolDeps, only?: CategoryName): void {
  if (t.services === undefined && LISTING_ORDER.some((f) => t.deps.cfg.effective[f] === true)) stateOf(t);
  for (const spec of allSpecs()) {
    if (only !== undefined && spec.category !== only) continue;
    const problem = specProblem(spec);
    if (problem !== null) {
      if (isTestMode()) specMistake(spec, problem);
      t.deps.log.error('internal_error', { cid: t.scope.correlationId, reason: 'tool_spec_invalid', tool: spec.name });
      continue;
    }
    if (!toolAvailable(spec, t) || !seamAdmits(spec, t)) continue;
    registerBridgeTool(server, t, {
      name: spec.name,
      title: spec.title,
      description: spec.description,
      family: { category: spec.category, op: spec.op },
      annotations: spec.annotations,
      input: toolInputSchema(spec),
      call: (args) => handleCall(spec, args, t),
    });
  }
}

/**
 * The tool core without idempotency, audit or rendering (a comparison side for the tests): steps 1-5 and 7-9 for the
 * spec named `name`. Throws BridgeError; writes no tool_call or audit line. With `opts.sctx` the call uses that context
 * as is (a fresh, unshared call state: no new service context, no timer, no realm observation); the live handler never
 * passes it.
 */
export async function runToolCore(name: string, args: unknown, t: ToolDeps, opts: { readonly sctx?: ServiceContext } = {}): Promise<unknown> {
  const spec = allSpecs().find((x) => x.name === name);
  if (spec === undefined) throw new BridgeError('disabled');
  const problem = specProblem(spec);
  if (problem !== null) specMistake(spec, problem);
  const s = opts.sctx !== undefined ? newState(t, opts.sctx, false) : stateOf(t);
  const p = prepare(spec, args, t, s);
  return present(p, await execute(p, t));
}
