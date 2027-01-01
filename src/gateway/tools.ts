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
// S3 (renamed, re-described and hidden tools; presets). Registration iterates the request's tool surface
// (src/gateway/surface.ts, ToolDeps.surface; absent → the identity surface, every text and object S2's): a hidden
// built-in is not registered; a preset is registered when its BASE's condition holds (the base's hidden flag is ignored)
// and its fixed selectors leave at least one target. A call of an entry runs `handleCall(base spec, args, t, entry)`:
// after step 1, a key the preset fixes or removes that the model supplied is refused (invalid_input{field,
// reason:'fixed_by_preset'}) before anything else; then `merged = {...args, ...fixed}` and steps 2-10 run UNCHANGED on
// `merged`, under the BASE's name: its own schema, every gate, switch, allowlist, draft-only rule, limit and per-call
// ability, its idempotency key and cursors, its audit decision. Below the wrapper nothing sees the called name; only the
// audit `tool` column (`<base>/<called>` when called by another name) and the tool_call line (`called`) record it.
// A preset's fixed `account` or `accounts` naming an account the grant no longer sees unlists it (presetTargetProblem
// 'account_gone'), as resolveCall would refuse every call of it.
//
// THE MAIL FILTER (AppDeps.mailFilter, set by the /mcp handler; null: no filter is stored and nothing here differs). It is
// applied below this layer, where an operation gets its connector (src/gateway/mail-filter/enforce.ts), so presets inherit
// it. This layer does four things:
//  - a filter that CANNOT BE APPLIED (its view is unreadable) refuses, first of all in handleCall, every mail call that
//    reads or names stored mail (mailFilterRefuses): upstream_unavailable{reason:'mail_filter_unavailable'} with
//    MAIL_FILTER_HINT, or MAIL_FILTER_UNKNOWN_HINT when the settings could not be read; before any entry, egress, quota or
//    idempotency call (a write leaves the fixed small audit row);
//  - every service context carries `notes`, where the filter counts, per account, what it could not judge;
//  - the fan-out marks such an account's source (src/gateway/fanout.ts);
//  - a mail cursor's query hash covers the filter's version, so a page never resumes under other rules.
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
// It also owns what the service registry's `createServices` did per request (before D6b):
//  - the per-call deps view: the observe-mode checked egress over the request's deps (MOVED VERBATIM, same timing: the
//    view is built once per request, when the request's service context is made, and `egress` is wrapped lazily on its
//    first read through the view; test/unit/gateway/deps-view.test.ts pins it);
//  - the once-per-isolate realm observation (observeRealmOnce, same timing: on the request that first builds a call
//    state, i.e. in buildServer when any tool family is effective; test/unit/gateway/realm-observe.test.ts);
//  - the request's entries (one per connector group) behind `ToolCall.entry(group)`, built once per request and lazily
//    per group, and the entry test seam (`__setEntriesForTest`) whose fakes the tool tests drive;
//  - since Run 2 S2, the entries of the Google and Microsoft mail accounts: ONE PER (group, account) behind
//    `ToolCall.restEntry(group, target)` (group 'graph' or 'gmail'), so any number of accounts per provider works. With an
//    empty settings document there are none, and nothing here changes what is listed or called.
//
//  - S5a: an account at another provider has no entry here: its category's tools build one per call context, over accountDeps
//    (src/gateway/accounts.ts). This layer lists the tools for it (the `other.*` families) and adds a fixed hint to an error of
//    its calls, because the texts of the error codes name iCloud (withAccountHint).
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
import { createIcloudMailEntry, createRestMailEntry } from '../categories/mail/entry';
import { MAIL_TOOLS } from '../categories/mail/tools';
import { LEGACY_ACCOUNT } from '../config/binding-policy';
import { getGatewayConfigFor } from '../config/load';
import { modelConfigOf, type Family } from '../core/config';
import { makeServiceContext, type AppDeps, type RequestScope, type ServiceContext } from '../core/context';
import { noteErrorProvider, type ErrorProvider } from '../core/error-source';
import { BridgeError } from '../core/errors';
import { withIdempotency } from '../core/idempotency';
import { realmIntact } from '../core/intrinsics';
import type { Logger } from '../core/log';
import type { CalendarService, ContactsService, MailService, ReadMailService } from '../core/services';
import { auditRecord } from '../mcp/audit';
import { registerBridgeTool, type BridgeAnnotations, type ToolDeps } from '../mcp/server';
import { FANOUT_SELECTORS, parseToolInput, WRITE_SELECTOR } from '../mcp/schemas';
import { mailFilterVersion } from '../settings/mail-filter-doc';
import { accountKindOf, isProviderBinding, opEnabled, restKindOfConnector, visibleBindings, type GrantView, type VisibleBinding } from './accounts';
import { checkedEgress } from './checked-egress';
import type { AccountId, CategoryName, OpClass } from './contract';
import { cursorGrant, cursorQueryHash, putCursor, takeCursor } from './cursors';
import { hasMore, runFanout, type FanoutOutcome } from './fanout';
import { decodeGlobalIdOf, encodeGlobalId, isLegacyFormat, kindByName, type AccountKindOf } from './ids';
import { unreadableRefusal } from './mail-filter/enforce';
import { CATEGORIES } from './registry';
import { resolveCall } from './resolve';
import { toolSurface, type SurfaceEntry, type ToolSurface } from './surface';
import { fieldSchema } from './tool-catalog';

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

/**
 * The per-request entry groups of the seam: `mail` (iCloud), `calendar`, `contacts`, and `m365` / `gmail`, which stand for
 * the Microsoft and Google mail accounts (Run 2 S2: reads and writes). The real REST entries are per account
 * (restEntry); the seam's `m365` / `gmail` entry serves every account of that provider unless `rest` names the account.
 */
export type EntryGroup = 'mail' | 'calendar' | 'contacts' | 'm365' | 'gmail';

/** A REST mail entry group: Microsoft Graph or the Gmail API (src/categories/mail/entry.ts mailGroupOf). */
export type RestMailGroup = 'graph' | 'gmail';

/** The seam group standing for each REST mail group. */
const SEAM_GROUP_OF: Readonly<Record<RestMailGroup, 'm365' | 'gmail'>> = { graph: 'm365', gmail: 'gmail' };

/** One request's entries (null = unavailable). The test seam supplies them through `EntriesFactory`. */
export type Entries = {
  mail: MailService | null; calendar: CalendarService | null; contacts: ContactsService | null;
  m365: MailService | ReadMailService | null; gmail: MailService | ReadMailService | null;
  /** Test seam only: per REST account, keyed `<group>:<account>` (e.g. `graph:work`); absent → the provider's group above. */
  rest?: Readonly<Record<string, MailService | null>>;
};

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
   * The entry of `group` for this call (the entry seam of the unit tests, or the group's entry over `deps` above, built
   * once per call state). An absent group → BridgeError('disabled').
   */
  entry<G extends EntryGroup>(group: G): NonNullable<Entries[G]>;
  /**
   * Run 2 S2: the mail entry of the Google or Microsoft account of `target` (one per account and call state; the seam's
   * per-account entry, else its provider group). An unavailable entry, or a target of another group → BridgeError('disabled').
   */
  restEntry(group: RestMailGroup, target: VisibleBinding): MailService;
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

/** Test seam: the entries of a request, given the request's raw deps and service context. */
export type EntriesFactory = (deps: AppDeps, sctx: ServiceContext) => Entries;

let callDepsOverride: ((d: AppDeps) => AppDeps) | null = null;
let entriesOverride: EntriesFactory | null = null;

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
 * Test mode only: replaces the entries of every request (null removes it). The factory runs when the request's call state
 * is built, over the raw deps (no per-call view, no realm observation), and supplies the entry of each group for
 * `ToolCall.entry` and the listing. Inert outside test mode (it neither sets nor is read).
 */
export function __setEntriesForTest(f: EntriesFactory | null): void {
  if (!isTestMode()) return;
  entriesOverride = f;
}

// ----- the realm observation (moved from the service registry's createServices) -----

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

// ----- the per-call deps view (moved verbatim from the service registry's createServices) -----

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
  /** Test mode: the entry seam's groups (built when the state is). */
  readonly seamed: Entries | null;
  /** The entries built so far (null = unavailable), lazily, each at most once. */
  readonly built: { [G in EntryGroup]?: Entries[G] };
  /** The REST entries built so far, per `<group>:<account>` (null = unavailable), each at most once. */
  readonly rest: Map<string, MailService | null>;
}

/** One call state per request (per ToolDeps, which handler.ts makes once per request). */
const states = new WeakMap<ToolDeps, CallState>();

/** The context as it is without a mail filter; with one, the context with `notes` (the entries of a request all run over
 *  this one context, so the notes are per account). */
function withNotes(t: ToolDeps, sctx: ServiceContext): ServiceContext {
  if (t.deps.mailFilter === null || t.deps.mailFilter === undefined || sctx.notes !== undefined) return sctx;
  return { ...sctx, notes: { undecided: new Map<AccountId, number>() } };
}

function newState(t: ToolDeps, given: ServiceContext, observe: boolean): CallState {
  const sctx = withNotes(t, given);
  const seam = entriesOverride !== null && isTestMode() ? entriesOverride : null;
  // The entry seam supplies the entries wholesale (no realm observation, the raw deps).
  const seamed = seam === null ? null : seam(t.deps, sctx);
  const base = callDepsOverride !== null && isTestMode() ? callDepsOverride(t.deps) : t.deps;
  if (seam === null && observe) observeRealmOnce(sctx.log, sctx.correlationId);
  return { sctx, deps: depsView(base, sctx), seamed, built: {}, rest: new Map() };
}

/**
 * The request's call state, built on first use: in buildServer at the first effective family (today's moment).
 */
function stateOf(t: ToolDeps): CallState {
  let s = states.get(t);
  if (s === undefined) {
    s = newState(t, makeServiceContext(t.scope, t.deps.log), true);
    states.set(t, s);
  }
  return s;
}

/** The per-call deps view of this request (built once per request). */
export function callDeps(t: ToolDeps): AppDeps {
  return stateOf(t).deps;
}

// ----- the entry groups -----

const GROUPS: readonly EntryGroup[] = ['mail', 'calendar', 'contacts', 'm365', 'gmail'];

/** The group of each family (seamAdmits' second argument). */
const GROUP_OF: Readonly<Record<Family, EntryGroup>> = {
  'mail.read': 'mail', 'mail.write': 'mail', 'mail.send': 'mail', 'calendar.read': 'calendar', 'calendar.write': 'calendar',
  'contacts.read': 'contacts', 'contacts.write': 'contacts', 'm365.mail.read': 'm365', 'gmail.mail.read': 'gmail',
  // S5a: accounts at other providers use the entries of their category (each its own, over its own Config).
  'other.mail.read': 'mail', 'other.calendar.read': 'calendar', 'other.contacts.read': 'contacts',
};

/** The order in which today's register*Tools asked familyAvailable, each family once. */
const LISTING_ORDER: readonly Family[] = [
  'mail.read', 'm365.mail.read', 'gmail.mail.read', 'mail.write', 'mail.send', 'calendar.read', 'calendar.write', 'contacts.read', 'contacts.write',
  'other.mail.read', 'other.calendar.read', 'other.contacts.read',
];

/** Whether the request's own entry of `g` is built: the group's families (for `mail`, `calendar` and `contacts` iCloud's; a
 *  provider account's entry is built by its category's tools and is not one of these). */
function groupEnabled(e: Readonly<Record<Family, boolean>>, g: EntryGroup): boolean {
  switch (g) {
    case 'mail': return e['mail.read'] || e['mail.write'] || e['mail.send'];
    case 'calendar': return e['calendar.read'] || e['calendar.write'];
    case 'contacts': return e['contacts.read'] || e['contacts.write'];
    case 'm365': return e['m365.mail.read'];
    case 'gmail': return e['gmail.mail.read'];
  }
}

/** The first visible mail binding of a REST seam group's provider (requestEntries' `m365` / `gmail`), or null. */
function firstRestBinding(deps: AppDeps, g: 'm365' | 'gmail'): VisibleBinding | null {
  for (const vb of visibleBindings(deps, { tags: '*' }, 'mail')) if (restKindOfConnector(vb.binding.connector) === g) return vb;
  return null;
}

function construct(g: EntryGroup, deps: AppDeps, sctx: ServiceContext): unknown {
  switch (g) {
    case 'mail': return createIcloudMailEntry(deps, sctx);
    case 'calendar': return createCalendarEntry(deps, sctx);
    case 'contacts': return createContactsEntry(deps, sctx);
    case 'm365':
    case 'gmail': {
      // The group as one entry exists for the tests' requestEntries only: the entry of the provider's first account.
      const vb = firstRestBinding(deps, g);
      return vb === null ? null : createRestMailEntry(deps, sctx, vb);
    }
  }
}

function errNameOf(e: unknown): string {
  return e !== null && typeof e === 'object' && typeof (e as { constructor?: unknown }).constructor === 'function'
    ? (e as { constructor: { name: string } }).constructor.name : typeof e;
}

/**
 * One entry group, built independently of the others: a constructor that throws makes only its own group null and is
 * logged with a reason code and the error's class name only.
 */
function buildGroup<T>(sctx: ServiceContext, group: EntryGroup, enabled: boolean, build: () => T): T | null {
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
function groupOf<G extends EntryGroup>(s: CallState, g: G): Entries[G] {
  if (s.seamed !== null) return s.seamed[g];
  if (!(g in s.built)) {
    const built = s.built as Record<EntryGroup, unknown>;
    built[g] = buildGroup(s.sctx, g, groupEnabled(s.deps.cfg.effective, g), () => construct(g, s.deps, s.sctx));
  }
  return s.built[g] as Entries[G];
}

function errName(e: unknown): string {
  return e instanceof Error ? e.constructor.name : typeof e;
}

/** The entry of a group for a call; absent → `disabled` (fail closed even if a tool were somehow registered). */
function entryOf<G extends EntryGroup>(s: CallState, g: G): NonNullable<Entries[G]> {
  const v = groupOf(s, g);
  if (v == null) throw new BridgeError('disabled');
  return v as NonNullable<Entries[G]>;
}

/**
 * Run 2 S2: the REST entry of `target`'s account for a call (see ToolCall.restEntry). The seam's per-account entry, else its
 * provider group; without the seam, built once per (group, account) per call state when the provider's family is
 * effective (a constructor that throws makes only that account's entry unavailable, logged as its group's).
 */
function restEntryOf(s: CallState, group: RestMailGroup, target: VisibleBinding): MailService {
  if (target === null || typeof target !== 'object' || (group !== 'graph' && group !== 'gmail')) throw new BridgeError('disabled');
  const kind = restKindOfConnector(target.binding.connector);
  const seamGroup = SEAM_GROUP_OF[group];
  if (kind !== seamGroup) throw new BridgeError('disabled');
  const key = `${group}:${target.account}`;
  let v: MailService | ReadMailService | null | undefined;
  if (s.seamed !== null) {
    const per = s.seamed.rest;
    v = per !== undefined && Object.prototype.hasOwnProperty.call(per, key) ? per[key] : s.seamed[seamGroup];
  } else {
    if (!s.rest.has(key)) {
      s.rest.set(key, buildGroup(s.sctx, seamGroup, groupEnabled(s.deps.cfg.effective, seamGroup), () => createRestMailEntry(s.deps, s.sctx, target)));
    }
    v = s.rest.get(key);
  }
  if (v == null) throw new BridgeError('disabled');
  return v as MailService;
}

/**
 * For tests: every group of this request, as `ToolCall.entry` would build it (null = unavailable). With `opts.sctx` a
 * fresh, unshared call state over that context (no realm observation).
 */
export function requestEntries(t: ToolDeps, opts: { readonly sctx?: ServiceContext } = {}): Entries {
  const s = opts.sctx !== undefined ? newState(t, opts.sctx, false) : stateOf(t);
  const out = {} as Record<EntryGroup, unknown>;
  for (const g of GROUPS) out[g] = groupOf(s, g);
  return out as Entries;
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
 * With the entry seam a tool is also listed only when one of its effective legacy families has its group (fakes with
 * unavailable groups hide tools). Without the seam: always true.
 */
function seamAdmits(spec: AnyToolSpec, t: ToolDeps): boolean {
  const seamed = stateOf(t).seamed;
  if (seamed === null) return true;
  return spec.legacyFamilies.some((f) => t.deps.cfg.effective[f] === true && seamed[GROUP_OF[f]] != null);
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

function legacyForm(spec: AnyToolSpec, validated: Record<string, unknown>, resolved: Record<string, unknown>, kindOf: AccountKindOf): Record<string, unknown> {
  let out = resolved;
  for (const f of spec.idFields) {
    if (f.accepts === undefined) continue;
    const key = topKey(f.path);
    const copy: Record<string, unknown> = { ...out };
    if (!own(validated, key)) {
      delete copy[key];
    } else {
      const mapped = rewriteAt(validated, segsOf(f.path), 0, (v) => decodeGlobalIdOf(f.kind, v, kindOf)?.legacy ?? v) as Record<string, unknown>;
      copy[key] = mapped[key];
    }
    out = copy;
  }
  return out;
}

const FIXED_HINT = 'The owner fixed this argument in this tool; leave it out. If the tool list looks out of date, start a new conversation.';
const PRESET_VALUE_HINT = 'This preset has a value that is no longer valid; tell the owner.';

/** A fresh, unfrozen copy of a preset's fixed values (JSON values only), so nothing downstream sees the view's objects. */
function copyFixed(fixed: Readonly<Record<string, unknown>>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const k of Object.keys(fixed)) {
    Object.defineProperty(out, k, { value: JSON.parse(JSON.stringify(fixed[k])) as unknown, enumerable: true, writable: true, configurable: true });
  }
  return out;
}

/**
 * S3, a preset's steps 2-3 (after step 1): a key the preset fixes or removes that the model supplied (an own key of the
 * arguments, whatever its value, even the fixed one) → invalid_input{field, reason:'fixed_by_preset', hint}; then the
 * merged input `{...args, ...fixed}` (blocked keys stay absent). A built-in entry, or arguments that are not an object
 * (the base's schema refuses them), pass through unchanged.
 */
function presetInput(entry: SurfaceEntry | null, args: unknown): unknown {
  if (entry === null || entry.kind !== 'preset') return args;
  const fixedKeys = Object.keys(entry.fixed);
  if (isRecord(args)) {
    for (const k of [...fixedKeys, ...entry.blocked]) {
      if (own(args, k)) throw new BridgeError('invalid_input', { field: k, reason: 'fixed_by_preset', hint: FIXED_HINT });
    }
  } else {
    return args;
  }
  const merged: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(args)) Object.defineProperty(merged, k, { value: v, enumerable: true, writable: true, configurable: true });
  const fixed = copyFixed(entry.fixed);
  for (const k of fixedKeys) Object.defineProperty(merged, k, { value: fixed[k], enumerable: true, writable: true, configurable: true });
  return merged;
}

/** The first segment of an invalid_input field ('to.0' → 'to'). */
function topField(field: unknown): string {
  return typeof field === 'string' ? (field.split('.')[0] ?? '') : '';
}

function prepare(spec: AnyToolSpec, args: unknown, t: ToolDeps, s: CallState, entry: SurfaceEntry | null = null): Prepared {
  // 1. category and op (fail closed even if the tool is somehow registered). A client holding a stale tool list is told why
  // when bindings of the category are visible but none has the op: W3's reason (read_only when every such binding is
  // read-only, else op_disabled), as resolveCall answers for a named account; no visible binding at all → bare disabled.
  if (!toolAvailable(spec, t)) {
    const inCategory = familyEffective(spec, t.deps) ? visibleBindings(t.deps, grantOf(t), spec.category) : [];
    if (inCategory.length === 0) throw new BridgeError('disabled');
    throw new BridgeError('disabled', { reason: spec.op !== 'read' && inCategory.every((b) => b.readOnly) ? 'read_only' : 'op_disabled' });
  }
  // S3: a preset's fixed and removed keys are refused before anything else, then the base runs on the merged input.
  const input = presetInput(entry, args);
  // 2. Δ1 and Δ4, before zod.
  legacyPreScan(spec, input);
  readAccountArgument(spec, input);
  // 3. zod over the spec input plus the selectors. A preset whose fixed value the field's own schema refuses (a code change,
  // or a stored value no validator checked) says so, naming the field. A problem reported ON a fixed key by a rule over
  // several fields (too many recipients with the model's cc, a reply and a forward together) is the base's own error,
  // unchanged: the model's arguments may be what is wrong.
  let validated: Record<string, unknown>;
  try {
    validated = parseToolInput(toolInputSchema(spec), input) as Record<string, unknown>;
  } catch (e) {
    if (entry !== null && entry.kind === 'preset' && e instanceof BridgeError && e.code === 'invalid_input') {
      const k = topField(e.detail.field);
      const fixed = entry.fixed as Record<string, unknown>;
      if (own(fixed, k) && fieldSchema(spec.name, k)?.safeParse(fixed[k]).success === false) {
        throw new BridgeError('invalid_input', { field: k, reason: 'preset_value_invalid', hint: PRESET_VALUE_HINT });
      }
    }
    throw e;
  }
  // 4. targets, id decoding, W1-W3 (SEC-80/81): before idempotency, quota, lease or network.
  const visible = visibleBindings(t.deps, grantOf(t));
  const r = resolveCall(spec, validated, visible, fanoutMax(t.deps));
  if (r.targets.length === 0) throw new BridgeError('invalid_input', { reason: 'no_matching_accounts' });
  if (spec.targeting !== 'fanout' && r.targets.length !== 1) throw new BridgeError('internal', { reason: 'targets' });
  // 5. the category's validate hook (none declared today).
  const hooks = CATEGORIES[spec.category].hooks as unknown as { validate?: (tool: string, input: unknown, caps: ReadonlySet<string>) => void };
  hooks.validate?.(spec.name, r.input, new Set<string>());
  return {
    spec, s, targets: r.targets, input: r.input, perTarget: r.perTarget,
    legacy: legacyForm(spec, validated, r.input, accountKindOf(visible)),
    account: spec.targeting === 'fanout' ? null : r.targets[0]!.account,
  };
}

// ----- step 7: one run, or the fan-out -----

/** The fixed hints of S5a (the texts of the error codes speak of iCloud). No account, server, user name or address in them. */
export const PROVIDER_HINT = 'This is about another account than iCloud. The owner can check it on the owner page (Accounts).';
export const ICLOUD_PASSWORD_HINT = 'The owner can replace the password on the owner page (Accounts, iCloud).';
export const PASSWORD_MISSING_HINT = 'The password of this account is missing or can no longer be read. The owner must type it again on the owner page (Accounts).';

const PROVIDER_HINTED: readonly string[] = ['upstream_unavailable', 'upstream_auth_failed', 'circuit_open'];
const ICLOUD_HINTED: readonly string[] = ['upstream_auth_failed', 'circuit_open'];

/** Whether errors of `vb`'s calls may get one of the hints above: a provider account, or iCloud with its password on the panel. */
function hintsApply(vb: VisibleBinding, t: ToolDeps): boolean {
  return isProviderBinding(vb) || (vb.account === LEGACY_ACCOUNT && (modelConfigOf(t.deps.cfg).icloudLogin ?? null) !== null);
}

/** `e` of a call in `vb`'s account with the fixed hint it lacks: the same code and detail in a new error. Anything else (an
 *  error with a hint of its own, another code) is returned as it is. */
function withAccountHint(e: unknown, vb: VisibleBinding): unknown {
  if (!(e instanceof BridgeError) || e.detail.hint !== undefined) return e;
  const provider = isProviderBinding(vb);
  const hint = e.code === 'disabled' && e.detail.reason === 'account_password_missing' ? PASSWORD_MISSING_HINT
    : (provider ? PROVIDER_HINTED : ICLOUD_HINTED).includes(e.code) ? (provider ? PROVIDER_HINT : ICLOUD_PASSWORD_HINT) : null;
  return hint === null ? e : new BridgeError(e.code, { ...e.detail, hint });
}

/** `spec` with the hint added to what a source's page throws; `spec` itself when no target is concerned. */
function hintedFanout(spec: FanoutSpec<unknown, unknown>, targets: readonly VisibleBinding[], t: ToolDeps): FanoutSpec<unknown, unknown> {
  if (!targets.some((vb) => hintsApply(vb, t))) return spec;
  return {
    ...spec,
    page: async (input, call, req) => {
      try {
        return await spec.page(input, call, req);
      } catch (e) {
        throw call.target !== null && hintsApply(call.target, t) ? withAccountHint(e, call.target) : e;
      }
    },
  };
}

function callFor(t: ToolDeps, s: CallState, target: VisibleBinding | null, sctx: ServiceContext): ToolCall {
  return {
    deps: s.deps, sctx, scope: t.scope, target, log: t.deps.log,
    entry: <G extends EntryGroup>(g: G) => entryOf(s, g),
    restEntry: (g: RestMailGroup, vb: VisibleBinding) => restEntryOf(s, g, vb),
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

/** What a cursor's query hash covers: the resolved input, and for a mail tool under a stored filter the filter's version too
 *  (a key no tool input can hold: every input is a strict schema). */
async function hashedInput(spec: AnyToolSpec, input: Record<string, unknown>, t: ToolDeps): Promise<Record<string, unknown>> {
  const view = t.deps.mailFilter?.view;
  if (spec.category !== 'mail' || view === undefined || view.state !== 'ready') return input;
  return { ...input, '#mailFilter': await mailFilterVersion(view) };
}

async function runFan(p: Prepared, spec: FanoutSpec<unknown, unknown>, t: ToolDeps): Promise<FanoutInner> {
  const state = p.s.deps.state;
  const grant = cursorGrant(t.scope.grantId);
  const accounts = p.targets.map((vb) => vb.account);
  const paging = own(objectInput(spec)!.shape as Record<string, unknown>, 'cursor');
  const q = paging ? await cursorQueryHash(spec.name, await hashedInput(spec, p.input, t), accounts) : '';
  const cursor = p.input.cursor;
  const parts = paging && typeof cursor === 'string' ? await takeCursor(state, grant, spec.name, q, cursor, accounts) : null;
  // `limit` = the tool's own limit. A tool without one (mail_list_folders, calendar_list_calendars) has NO CAP: every
  // item of every source, per account in target order (merge compare 'none'); runFanout's merge keeps at most `limit`
  // items (0 would keep none), so the cap is passed as the largest safe integer (the listing pages ignore req.limit).
  const limit = typeof p.input.limit === 'number' ? p.input.limit : NO_CAP;
  const out = await runFanout(hintedFanout(spec, p.targets, t), withoutKeys(p.input, PAGE_OMIT), p.targets, parts, limit,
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
  const target = p.targets[0]!;
  const call = callFor(t, p.s, target, p.s.sctx);
  if (!hintsApply(target, t)) return spec.run(p.input, call);
  try {
    return await spec.run(p.input, call);
  } catch (e) {
    throw withAccountHint(e, target);
  }
}

// ----- steps 8 and 9: ids to the second format, then labels -----

/**
 * Step 8: every declared output id of `v` (a result, or one fan-out item) in the second format of `account`, whose mail
 * KIND `kindOf` gives (the target bindings' kinds; the default reads the accounts of before Run 2 S2 by name).
 */
export function encodeOutputIds(spec: AnyToolSpec, v: unknown, account: AccountId, kindOf: AccountKindOf = kindByName): unknown {
  let out = v;
  for (const f of spec.outputIds) {
    if (isTestMode() && isRecord(out) && !own(out, topKey(f.path))) specMistake(spec, `output id '${f.path}' matches nothing in a result`);
    out = rewriteAt(out, segsOf(f.path), 0, (s) => encodeGlobalId(f.kind, account, s, kindOf));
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
  const kindOf = accountKindOf(p.targets);
  if (spec.targeting !== 'fanout') {
    const vb = p.targets[0]!;
    if (isTestMode() && isRecord(inner) && (own(inner, 'account') || own(inner, 'tags'))) {
      specMistake(spec, 'the result carries account or tags (labels are the core\'s)');
    }
    return label(encodeOutputIds(spec, inner, vb.account, kindOf), vb, spec.targeting === 'byId');
  }
  const f = inner as FanoutInner;
  const byAccount = new Map(p.targets.map((vb) => [vb.account, vb] as const));
  const items = f.out.items.map((it) => {
    const vb = byAccount.get(it.account);
    if (vb === undefined) throw new BridgeError('internal', { reason: 'fanout_account' });
    return label(encodeOutputIds(spec, it, vb.account, kindOf), vb, true);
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
  account: AccountId | null, called?: string): Promise<void> {
  const cid = t.scope.correlationId;
  try {
    // S3: `called` only when the call used another name than the base's (the column is then `<base>/<called>`), so a call
    // by the default name writes exactly the S2 row.
    await t.deps.state.recordAudit(called === undefined ? auditRecord(tool, input, outcome, cid, account) : auditRecord(tool, input, outcome, cid, account, called));
  } catch (e) {
    t.deps.log.warn('audit', { cid, tool, ...(called !== undefined ? { called } : {}), errName: errName(e) });
  }
}

// ----- a mail filter that cannot be applied -----

/** The hints of the refusal: the stored filter cannot be read by this code; the settings could not be read just now. */
export { MAIL_FILTER_HINT, MAIL_FILTER_UNKNOWN_HINT } from './mail-filter/enforce';

/** The mail tools that may compose without naming stored mail; every other mail tool reads or names it. */
const COMPOSE_TOOLS: readonly string[] = ['mail_draft', 'mail_send'];
/** The arguments by which a compose names a stored message. */
const MESSAGE_REFERENCES: readonly string[] = ['replyToId', 'forwardId'];

/**
 * Whether a mail filter that cannot be applied refuses this call (asked only under an unreadable filter view: a stored
 * filter this code cannot read, or settings that could not be read, so mail it would hide must not be shown). A readable
 * filter refuses nothing here: it is applied where the operation gets its connector. Every MAIL tool that reads or names stored mail is refused: mail_list_folders, mail_search, mail_get,
 * mail_get_attachment, mail_update and any mail tool added later (fail closed), and mail_draft / mail_send when the model's
 * arguments or the preset's fixed values give replyToId or forwardId (an own key, whatever its value). A draft or send
 * that names no stored message, and every calendar and contacts tool, run as before. Pure: no storage, entry or egress.
 */
export function mailFilterRefuses(spec: AnyToolSpec, args: unknown, entry: SurfaceEntry | null): boolean {
  if (spec.category !== 'mail') return false;
  if (!COMPOSE_TOOLS.includes(spec.name)) return true;
  const fixed = entry !== null && entry.kind === 'preset' ? entry.fixed as Record<string, unknown> : null;
  return MESSAGE_REFERENCES.some((k) => (isRecord(args) && own(args, k)) || (fixed !== null && own(fixed, k)));
}

/** The provider an error of this call is worded for (error-source.ts): null for iCloud, and while no account is known. */
function providerOf(p: Prepared | null): ErrorProvider | null {
  const kinds = new Set((p?.targets ?? []).map((vb) => restKindOfConnector(vb.binding.connector)));
  if (kinds.size > 1) return 'other';
  return kinds.has('gmail') ? 'Google' : kinds.has('m365') ? 'Microsoft' : null;
}

/**
 * One MCP call of a category tool, steps 1-10 (render, step 11, is registerBridgeTool's). Write tools: a call refused
 * before resolution is audited as today's fixed row (no targets); after it, over today's input form.
 *
 * S3: `entry` is the surface entry the call came through (null: the base by its default name, as S2). A preset's fixed and
 * removed keys are checked and merged in `prepare`; everything else is the base's, keyed by `spec.name` (idempotency,
 * quotas, cursors, the audit decision). The audit row's tool column carries the called name only when it differs.
 */
async function handleCall(spec: AnyToolSpec, args: unknown, t: ToolDeps, entry: SurfaceEntry | null = null): Promise<unknown> {
  const s = stateOf(t);
  const called = entry !== null && entry.published !== spec.name ? entry.published : undefined;
  let prepared: Prepared | null = null;
  let audited = false;
  try {
    // A mail filter that cannot be applied, first of all (a preset inherits it: it runs here, under its base).
    const filter = t.deps.mailFilter?.view;
    if (filter?.state === 'unreadable' && mailFilterRefuses(spec, args, entry)) {
      t.deps.log.info('mail_filter', { cid: t.scope.correlationId, tool: spec.name, reason: 'section_unreadable' });
      throw unreadableRefusal(filter.cause);
    }
    prepared = prepare(spec, args, t, s, entry);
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
      await writeAudit(t, spec.name, p.legacy, { result: inner }, p.account, called);
    }
    // A write that ran but cannot be shown: the write may have happened, so never a bare internal (a retry would repeat it).
    if (presentError !== null) {
      if (spec.write) throw new BridgeError('outcome_unknown', { reason: 'result_unavailable' });
      throw presentError.e;
    }
    return shown;
  } catch (e) {
    const provider = providerOf(prepared);
    if (provider !== null) noteErrorProvider(e, provider);
    if (spec.write && !audited) await writeAudit(t, spec.name, prepared?.legacy, { error: e }, prepared?.account ?? null, called);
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
 *
 * S3: the entries come from the request's tool surface (ToolDeps.surface; absent → the identity surface, whose texts and
 * objects are the specs' own): the category built-ins in S2's order, then the presets sorted by name. A hidden built-in is
 * not registered. A preset is registered when its base's condition holds (the base's hidden flag ignored) and its fixed
 * selectors leave a target (presetHasTarget).
 */
export function registerCategoryTools(server: McpServer, t: ToolDeps, only?: CategoryName): void {
  if (LISTING_ORDER.some((f) => t.deps.cfg.effective[f] === true)) stateOf(t);
  const usable = new Map<string, AnyToolSpec>();
  for (const spec of allSpecs()) {
    if (only !== undefined && spec.category !== only) continue;
    const problem = specProblem(spec);
    if (problem !== null) {
      if (isTestMode()) specMistake(spec, problem);
      t.deps.log.error('internal_error', { cid: t.scope.correlationId, reason: 'tool_spec_invalid', tool: spec.name });
      continue;
    }
    usable.set(spec.name, spec);
  }
  const entries = surfaceOf(t).entries;
  // B-7: a usable spec the surface has no entry for (the catalogue left it out: its spec does not match BUILTIN_TOOLS, a
  // named error in test mode) would vanish silently; one line per such spec and request.
  for (const name of usable.keys()) {
    if (!entries.some((e) => e.base === name)) t.deps.log.error('internal_error', { cid: t.scope.correlationId, reason: 'tool_catalog_missing', tool: name });
  }
  for (const entry of entries) {
    const spec = usable.get(entry.base);
    if (spec === undefined) continue;   // a core tool (registered by registerAccountTools), another category, or a bad spec
    if (entry.kind === 'builtin' && entry.hidden) continue;
    if (!toolAvailable(spec, t) || !seamAdmits(spec, t)) continue;
    if (entry.kind === 'preset' && !presetHasTarget(spec, entry, t)) continue;
    registerBridgeTool(server, t, {
      name: entry.published,
      base: spec.name,
      title: entry.title,
      description: entry.description,
      family: { category: spec.category, op: spec.op },
      annotations: entry.annotations,
      input: toolInputSchema(spec),
      listing: entry.listing(),
      call: (args) => handleCall(spec, args, t, entry),
    });
  }
}

/** The request's tool surface (ToolDeps.surface; absent → the identity surface). */
export function surfaceOf(t: ToolDeps): ToolSurface {
  return t.surface ?? toolSurface(null);
}

function stringsOf(v: unknown): readonly string[] | null {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : null;
}

/** S3: whether a preset's fixed selectors leave a call that can succeed (presetTargetProblem is null). */
export function presetHasTarget(spec: AnyToolSpec, entry: SurfaceEntry, t: ToolDeps): boolean {
  return presetTargetProblem(spec, entry, t) === null;
}

/** Why a preset's fixed selectors leave it no call that can succeed (presetTargetProblem). */
export type PresetTargetProblem = 'account_gone' | 'no_target';

/**
 * S3, a preset's listing condition beyond its base's, with its reason (null: it holds):
 *  - 'account_gone': a fixed `account`, or ANY of the fixed `accounts`, is not an account the grant sees (in any category):
 *    resolveCall would refuse every call as a whole (invalid_input{unknown_account}) over an argument the model cannot
 *    pass, so the preset is not listed;
 *  - 'no_target': no visible binding of the base's category with the base's op on matches the fixed `account` (when
 *    fixed), one of the fixed `accounts` (when fixed) and one of the fixed `tags` (when fixed).
 * The visible set is resolveCall's (every binding the grant sees, all categories); the second check is resolveCall's
 * target predicate over the fixed selectors only.
 */
export function presetTargetProblem(spec: AnyToolSpec, entry: SurfaceEntry, t: ToolDeps): PresetTargetProblem | null {
  const fixed = entry.fixed as Record<string, unknown>;
  const account = own(fixed, 'account') ? fixed.account : undefined;
  const accounts = own(fixed, 'accounts') ? stringsOf(fixed.accounts) : null;
  const tags = own(fixed, 'tags') ? stringsOf(fixed.tags) : null;
  if (account !== undefined || accounts !== null) {
    const visible = new Set<string>(visibleBindings(t.deps, grantOf(t)).map((vb) => vb.account));
    if (account !== undefined && (typeof account !== 'string' || !visible.has(account))) return 'account_gone';
    if (accounts !== null && accounts.some((a) => !visible.has(a))) return 'account_gone';
  }
  const ok = visibleBindings(t.deps, grantOf(t), spec.category).some((vb) => opEnabled(vb, spec.op)
    && (account === undefined || vb.account === account)
    && (accounts === null || accounts.includes(vb.account))
    && (tags === null || vb.tags.some((x) => tags.includes(x))));
  return ok ? null : 'no_target';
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
