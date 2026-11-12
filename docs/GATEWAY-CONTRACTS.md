# Pyramid gateway: contracts companion

Status: **approved by the owner on 2026-11-11** (decision 38), companion to `docs/GATEWAY-DESIGN.md` (cited as "D§n") and
`docs/GATEWAY-SECURITY.md` ("SEC-n"). Nothing here is implemented. Code is written against the repository's
TypeScript 6 (strict) and zod 4.6 and is meant to compile, but it has not been compiled. File references are
`path:line` at commit `f082ab8`. "Decision N" is the owner's binding decision N, listed in D Appendix A.

Contents:

- C§1 Conventions and shared primitives
- C§2 The category module, tool specs and the registry
- C§3 The connector manifest and route specs
- C§4 Handles a connector receives, and what each refuses
- C§5 Body inspectors and snapshot parsers
- C§6 Mail data model and connector interface
- C§7 Calendar data model and connector interface
- C§8 Contacts data model and connector interface
- C§9 Capability vocabulary
- C§10 Errors, reasons and statuses
- C§11 Helpers
- C§12 Skeleton: a Google Calendar REST connector
- C§13 Skeleton: the generic IMAP/SMTP connector (Fastmail and iCloud)
- C§14 Skeleton: a new `tasks` category
- C§15 The conformance kit
- C§16 The typed config file
- C§17 How the pieces fit: one fan-out read and one write

Three rules run through every section:

1. **Strict, normalized, no passthrough** (decision 7). Every connector result is parsed by a `.strict()` zod schema
   before category code sees it. No DTO has an `extra`, `raw`, `provider` or `json` field that carries provider data
   to the agent. Connectors return *raw material* (header strings, MIME bytes, text) inside named fields; category code
   sanitizes it.
2. **Plain data across the boundary** (decision 1). Everything passed between a connector and the core is JSON-like
   data or `Uint8Array`. No `Map`, `Set`, `Date`, class instance or function, except the methods of handles. Optional
   fields are omitted, never `undefined`. A later Workers RPC boundary can therefore carry it unchanged (D§6.10).
3. **Unknown is `null`, never a guess.** A value a provider cannot report is `null`. A behaviour a provider cannot
   perform is a missing capability, which the core turns into `unsupported` or an `approximate` source (C§9).

## C§1 Conventions and shared primitives

```ts
// src/gateway/contract.ts (types only; imported by core, categories and connectors)
export type Json = null | boolean | number | string | readonly Json[] | { readonly [k: string]: Json };
export type AccountId = string;                 // /^[a-z][a-z0-9-]{1,30}$/  (no '.', so global ids parse)
export type Tag = string;                       // /^[a-z][a-z0-9-]{0,23}$/, declared in config
export type OpClass = 'read' | 'write' | 'send';
export type Targeting = 'fanout' | 'byId' | 'account';
export type LocalId = string & { readonly __local: unique symbol };
export type RecurrenceId = string;              // 'YYYY-MM-DDTHH:MM:SSZ' (timed, UTC) | 'YYYY-MM-DD' (all-day)
export interface Counter { take(n: number): boolean; readonly remaining: number }   // shared per call
export interface SourceLabel { readonly account: AccountId; readonly tags: readonly Tag[] }
export type Sourced<T> = T & SourceLabel;       // every agent-visible item; set by the core only (SEC-88)
```

```ts
// src/gateway/dto-common.ts (zod primitives; re-exported by every categories/<c>/dto.ts)
import { z } from 'zod';
import type { LocalId } from './contract';
import { DateZ, DateTimeZ, RecurrenceIdZ, TimeZoneZ } from '../mcp/schemas';   // today's validators

export const LOCAL_ID_RE = /^[\x21-\x7e]{1,1000}$/;
export const LocalIdZ = z.custom<LocalId>((v) => typeof v === 'string' && LOCAL_ID_RE.test(v));
export const RawText = (max: number) => z.string().max(max);          // third-party text; category sanitizes
export const Bytes = (max: number) => z.instanceof(Uint8Array).refine((b) => b.byteLength <= max);
export const Instant = z.string().regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?(Z|[+-]\d{2}:\d{2})$/);
export const EtagZ = z.string().min(1).max(256).regex(/^[\x20-\x7e]+$/);
export const AddressZ = z.string().min(3).max(254);                  // normalized by the category, not trusted
export const PositionZ = z.custom<Json>((v) => jsonBytes(v) <= 4096);  // opaque paging position (below)
export { DateZ, DateTimeZ, RecurrenceIdZ, TimeZoneZ };

/** UTF-8 byte length of JSON.stringify(v); Infinity if v is not plain JSON data (undefined, a function, a cycle,
 *  a non-finite number, a Map, Set, Date or class instance), so such a value never passes a size check. */
export function jsonBytes(v: unknown): number;
```

**LocalId rules.** A LocalId is chosen by the connector and is opaque to everyone else.

- Printable ASCII without space, 1–1000 characters (`LOCAL_ID_RE`). Encode anything else (IMAP mailbox names, paths
  with spaces) with base64url, as today's ids do (`src/core/ids.ts:5-8`).
- Deterministic: the same item yields the same LocalId for as long as the provider keeps it addressable. Where the
  provider's own id changes on a move (IMAP UIDs), the write result reports the new LocalId (`newLocal`) and the old
  one may later answer `stale_id`.
- Self-contained: a LocalId must be enough to address the item without a listing. A Google event LocalId therefore
  carries its calendar (`<encoded calendar id>/<event id>`).
- A **container** LocalId must equal the owner key a snapshot route records (C§3), so the core can match a snapshot to
  a listed container: the decoded `owner` capture for CalDAV (the collection path), Google Calendar (the calendar id)
  and Google Tasks (the list id); the expanded calendar id read from the recorded body for Graph.
- Never a secret, a token, an address book index or another account's data.

**Global ids** are built only by the core: `<letter>2.<account>.<b64url(LocalId)>`. Letters come from the category
modules' `idKinds` (C§2): `m` message, `f` mail container, `k` calendar, `e` event, `c` contact, and for the skeleton
category `t` task and `l` task list. The regex is derived from the registry
(`/^[mfkec]2\.[a-z][a-z0-9-]{1,30}\.[A-Za-z0-9_-]{2,1336}$/` today). Address books get no global id: no tool takes one
(C§8). Cursors are `p2.<22 b64url>` handles
(D§9.5). Old `m1.`/`mo1.`/`mg1.`/`k1.`/`e1.`/`c1.`/`p1.` values answer `stale_id{reason:'legacy_format'}` (D§9.4).

**Paging positions.** A connector pages with an opaque `position: Json` it invents (an IMAP UID, a Graph skiptoken, a
DAV offset). The core stores it server-side in the cursor row and hands it back unchanged; it never shows it to the
agent. A position must serialize to at most 4 KiB (`PositionZ`). Connectors must still validate the shape of a
position they receive, because a new deploy may meet a position written by the previous one.

**Times.** Instants are ISO 8601 with `Z` or an offset. Dates are `YYYY-MM-DD`. Time zones are IANA names validated
with `isValidTimeZone` (`src/core/config.ts`). A connector that receives Windows zone names (Graph) maps them with
`ianaFromWindows` from `protocols/ical/zones.ts` and reports `null` when there is no mapping.

## C§2 The category module, tool specs and the registry

### C§2.1 The module

```ts
// src/gateway/contract.ts (continued)
import type { z } from 'zod';
import type { ToolAnnotations } from '@modelcontextprotocol/server';

export interface CategoryModule<C extends string, Conn, Cap extends string> {
  readonly id: C;
  readonly title: string;
  readonly ops: Readonly<Record<OpClass, boolean>>;                  // contacts: send=false
  readonly capabilities: readonly Cap[];                              // closed vocabulary (C§9)
  readonly idKinds: Readonly<Record<string, IdKindSpec>>;
  readonly quotaActions: readonly QuotaActionSpec[];
  readonly dto: Readonly<Record<string, z.ZodType>>;                 // every connector-facing schema, by name
  readonly connectorMethods: ConnectorMethodTable<Conn, Cap>;
  readonly tools: readonly AnyToolSpec<Conn, Cap>[];
  readonly hooks: CategoryHooks<Cap>;
  readonly instructions: string;                                      // one sentence for SERVER_INSTRUCTIONS
  readonly conformance: ConformanceSuite<Conn>;                       // C§15
}

export interface IdKindSpec {
  readonly letter: string;                                            // /^[a-z]$/, unique across all categories
  readonly container?: ContainerSpec;
}
export interface ContainerSpec {
  /** The connector method that lists them. It takes `{fresh?: boolean}`: the core passes `fresh: true` when it
   *  resolves a container for a write (or a snapshot's owner), and the connector must then bypass any cache (D§9.4). */
  readonly list: string;
  readonly roleKeywords: readonly string[];                           // accepted in place of an id ('inbox', …)
  roleOf(entry: Json): string | null;                                 // role of a listed entry (validated DTO)
  readonly nameMatch: 'exact' | 'none';                               // 'exact': an exact name, single target only
}

export interface QuotaActionSpec { readonly name: string; readonly maxDaily: number }   // name /^[a-z][a-z-]{1,30}$/
export type OutboundKind = 'email' | 'attendee';
export type BackupStrategy = 'snapshot' | 'providerVersioning' | 'refuse' | 'none';

export interface CategoryHooks<Cap extends string> {
  /** Checks that must hold for every connector (calendar: the D-1 RRULE guard). Throw BridgeError to refuse. */
  validate?(tool: string, input: Json, caps: ReadonlySet<Cap>): void;
  /** Per id kind: roles a write may never target, move into, or add as a label (mail: drafts, sent, outbox, system). */
  readonly protectedRoles: Readonly<Record<string, readonly string[]>>;
  /** Tools that open an outbound channel, and which. Drives the gate, draft-only and the inspectors. */
  readonly outbound: Readonly<Record<string, OutboundKind>>;
  /** Every write or send tool must appear here; a missing entry fails the registry test. */
  readonly backup: Readonly<Record<string, BackupStrategy>>;
  readonly inspectors: Readonly<Record<string, InspectorSpec>>;       // C§5
}

/** Which connector methods exist, which op each needs, and the DTO its result must parse as. */
export type ConnectorMethodTable<Conn, Cap extends string> = {
  readonly [M in keyof Conn & string]-?: {
    readonly op: OpClass;            // a method of a disabled op is never called (the core throws `disabled` first)
    readonly output: z.ZodType;      // the result is parsed with this before category code sees it (SEC-79)
    readonly optional: boolean;      // may be absent from create()'s result
    readonly requires?: Cap;         // without this capability the core never calls the method
  };
};
```

**Quota actions.** Each category declares its actions with `maxDaily`; `QuotaAction` is derived (C§2.4). One action is
core-owned because it spans categories: `deletes` (`maxDaily` 100), counted by calendar and contacts deletes. Today's
values carry over (`src/core/config.ts:83-93`):

| Category | Action | `maxDaily` | Charged by |
|---|---|---|---|
| mail | `send` | 500 | a direct send (a draft fallback charges `drafts`) |
| mail | `drafts` | 1000 | `mail_draft`, and a send that became a draft |
| mail | `mail-updates` | 5000 | `mail_update`, one per id |
| mail | `mail-trash` | 500 | `mail_update` with `trash`, or `moveTo` resolving to role `trash` |
| calendar | `calendar-writes` | 1000 | create, update, delete, respond |
| contacts | `contact-writes` | 1000 | upsert, delete |
| core | `deletes` | 100 | calendar and contacts deletes |

### C§2.2 What category code receives

```ts
export interface AccountSummary {
  readonly id: AccountId; readonly label: string; readonly tags: readonly Tag[];   // effective tags of this binding
  readonly address: string | null; readonly selfAddresses: readonly string[]; readonly timeZone: string;
}

export interface CallContext<Cap extends string> {
  readonly tool: string;
  readonly account: AccountSummary;
  readonly caps: ReadonlySet<Cap>;                     // probed capabilities of this binding (D§14)
  readonly policy: EffectivePolicy;                    // D§8.1, resolved for this binding
  readonly ids: IdEncoder;
  readonly deadlineAt: number; readonly signal: AbortSignal;
  readonly budget: { readonly expansionIterations: Counter };
  readonly log: ToolLog;
  readonly idempotencyKey: string | null;
  /** The client-chosen id in that format. The core computes both formats before `run` with the asynchronous
   *  `deriveClientId(tool, account, idempotencyKey, format)` (C§11), so this accessor is synchronous. */
  clientId(format: 'base32hex' | 'uuid'): string;
  /** All scopes (global, each effective tag, account) in one DO transaction; nothing is consumed unless all allow. */
  quota(charges: readonly QuotaCharge[]): Promise<QuotaOutcome>;
  /** Records the gate decision; inspectors, forced queries and send recipes read it. Without it they refuse. */
  outbound(d: OutboundDecision): void;
  /** Composes MIME once (protocols/mime/compose.ts) and registers the bytes for `composed-mime` and `send`. */
  compose(m: ComposeRequest): ComposedMessageDto;
  /** The last snapshot the handle layer recorded in this call (C§3), or null if none. Every later write route must
   *  match its `item` and `owner` (C§4), so the snapshot the category gates on is the one the write targets. */
  snapshotOf(): RecordedSnapshot | null;
  /** Stores the body of the snapshot recorded in this call (the one snapshotOf() returns) as the backup and marks it
   *  backed up for `overwrites` routes (SEC-108); throws internal{backup_failed} if none was recorded. */
  backup(op: 'update' | 'delete'): Promise<number>;
  /** Runs the binding's core send recipe with bytes from `compose` in this call, to exactly the recorded recipients. */
  send(r: SendRequest): Promise<SendOutcome>;
  /** True the first time (purpose, key) is claimed in the DO; used for the Sent copy (D§10.1). */
  claimOnce(purpose: 'sent-append', key: string): Promise<boolean>;
}

/** src/core/policy.ts (pure). Folds four levels only, in this order: global, the legacy safety layer, each effective tag
 *  (sorted, de-duplicated), the account. There is no binding-level policy: a binding supplies its tags (which may replace
 *  the account's), never a policy. `tag.policy` is null for a tag missing from the vocabulary, which forces read-only.
 *  Legacy-layer caps belong to the global scope. Each level is re-checked (`sanitizeLevel`): anything malformed fails
 *  closed (readOnly, allowlist emptied with `invalid`, cap 0). The result is frozen. */
export interface EffectivePolicy {
  readonly readOnly: boolean;
  readonly draftOnly: boolean;
  readonly allowlist: { readonly set: ReadonlySet<string>; readonly invalid: boolean };
  readonly caps: readonly { readonly scope: 'global' | `tag:${Tag}` | `account:${AccountId}`;
                            readonly action: QuotaAction; readonly limit: number }[];
}
export function resolvePolicy(global: PolicySpec, legacy: PolicySpec | null,
  tags: readonly { tag: Tag; policy: PolicySpec | null }[], account: { id: AccountId; policy: PolicySpec }): EffectivePolicy;
export function capFor(policy: EffectivePolicy, action: QuotaAction): number | null;   // minimum limit over every scope
/** null when the model is invalid or the account or binding is missing. */
export function policyForBinding(model: GatewayConfig, account: AccountId, category: CategoryId): EffectivePolicy | null;

/** What the gate (src/core/gate.ts) reads: the `EffectivePolicy` itself. The Config-based gate functions are thin
 *  adapters over the policy-based ones until the category phase. Reason precedence for recipients: invalid allowlist,
 *  then draft-only, then not allowlisted. With draft-only set, an invitation response is refused with `draft_only`
 *  whenever an organizer other than self remains. */
export type GatePolicy = Pick<EffectivePolicy, 'draftOnly' | 'allowlist'>;

export interface QuotaCharge { readonly action: QuotaAction; readonly n: number }
export type QuotaOutcome = { readonly ok: true } | { readonly ok: false; readonly action: QuotaAction; readonly limit: number };
export type OutboundDecision =
  | { readonly kind: 'email'; readonly recipients: readonly string[] }                    // the gate's send list
  | { readonly kind: 'attendee'; readonly mode: 'write' | 'respond';   // respond: C§5 respond rule
      readonly allowed: readonly string[]; readonly notify: boolean };
/** What the handle layer recorded for the last request on a `snapshot` route in this call. */
export interface RecordedSnapshot {
  readonly route: string;                              // the snapshot route's name
  readonly item: string;                               // the route's `item` capture, percent-decoded (Google: ev or ev_<start>)
  readonly owner: string;                              // the owner key: the decoded `owner` capture, or the body value at
                                                       // SnapshotSpec.owner.json (Graph: the expanded calendar id)
  readonly container: ResolvedContainer | null;        // `owner` resolved against a fresh listing; null if not listed
  readonly status: number; readonly etag: string | null;
  readonly parsed: Json;                               // the route's parser output (C§5), e.g. ParticipantSet
}
export interface SendRequest { readonly message: ComposedMessageDto; readonly threadRef: string | null }
export interface SendOutcome { readonly confirmed: boolean }   // false for graph-sendmail's 202 (D§6.6)
export interface IdEncoder {
  encode(kind: string, local: LocalId): string;        // kind must be one of this category's idKinds
}
export interface ToolLog { event(code: 'gate' | 'quota' | 'upstream' | 'source', f: SafeLogFields): void }
```

`ComposeRequest`, `ComposedMessageDto` and `SendRequest` are mail types (C§6). `ctx.send` exists only when the binding
has a send recipe and the `send` op after policy; `ctx.compose` only in categories with an `email` outbound kind.

### C§2.3 Tool specs

```ts
export interface IdFieldSpec {
  readonly path: string;                               // 'ids[]', 'replyToId', 'folder', 'moveTo', 'calendarIds[]'
  readonly kind: string;                               // a key of this category's idKinds
  readonly accepts?: readonly ('id' | 'role' | 'name')[];   // containers only; default ['id']
  readonly default?: string;                           // a role keyword, e.g. 'inbox'
}
export interface ParamCap<Cap extends string> {
  readonly cap: Cap;
  readonly missing: 'emulate' | 'unsupported';         // emulate: the category filters; the source is `approximate`
}
interface ToolBase<Cap extends string, I extends z.ZodObject> {
  readonly name: string; readonly title: string;
  readonly description: string;                        // static; never names an account or tag (SEC-82)
  readonly op: OpClass;
  readonly annotations: ToolAnnotations;
  readonly input: I;                                   // strict; category fields only (selectors are added, D§5.2)
  readonly refine?: (v: z.output<I>, ctx: z.RefinementCtx) => void;
  readonly idFields: readonly IdFieldSpec[];
  readonly requires: readonly Cap[];                   // a binding lacking one cannot serve the tool
  readonly params?: Readonly<Record<string, ParamCap<Cap>>>;
}
export interface FanoutToolSpec<Conn, Cap extends string, I extends z.ZodObject, Raw, Item> extends ToolBase<Cap, I> {
  readonly targeting: 'fanout';
  readonly item: z.ZodType<Item>;                      // the presented item, before source labels
  readonly merge: MergeSpec<Item>;
  run(conn: Checked<Conn>, input: Decoded<z.output<I>>, page: PageRequest, ctx: CallContext<Cap>): Promise<ConnectorPage<Raw>>;
  present(raw: Raw, ctx: CallContext<Cap>): Item;      // untrusted() for text, ctx.ids for ids
}
export interface SingleToolSpec<Conn, Cap extends string, I extends z.ZodObject, O> extends ToolBase<Cap, I> {
  readonly targeting: 'byId' | 'account';              // byId: the id names the account; account: explicit `account`
  readonly output: z.ZodType<O>;
  run(conn: Checked<Conn>, input: Decoded<z.output<I>>, ctx: CallContext<Cap>): Promise<O>;   // ids via ctx.ids
}
export type AnyToolSpec<Conn, Cap extends string> =
  | FanoutToolSpec<Conn, Cap, z.ZodObject, unknown, unknown> | SingleToolSpec<Conn, Cap, z.ZodObject, unknown>;

/** Sorted merges only. Nulls sort last; ties by account id, then LocalId. A `rank` mode is deferred (D§15). */
export interface MergeSpec<Item> {
  readonly key: keyof Item & string;
  readonly dir: 'asc' | 'desc';
  readonly compare: 'instant' | 'collated' | 'number';
}
export interface PageRequest { readonly limit: number; readonly position: Json | null }
export interface ConnectorPage<T> {
  readonly items: readonly T[];
  readonly next: Json | null;                          // position of the following page; null = no more
  /** Optional: positions[i] resumes right after items[i] (IMAP UID-below, DAV offsets). Without it the core
   *  resumes a partly consumed page by re-requesting the same position and skipping the items already returned. */
  readonly positions?: readonly Json[];
}
export interface ResolvedContainer<E = Json> { readonly local: LocalId; readonly role: string | null; readonly entry: E }

/** The input with each declared id field decoded in place: ids → LocalId, containers → ResolvedContainer. */
export type Decoded<I> = { readonly [K in keyof I]: DecodedValue<I[K]> };
type DecodedValue<V> = V extends string ? V | LocalId | ResolvedContainer
  : V extends readonly (infer E)[] ? readonly DecodedValue<E>[] : V;
/** The connector as category code sees it: the same methods, each wrapped by the core so that its result is parsed
 *  with `connectorMethods[m].output`, a method of a disabled op throws `disabled`, and a method whose `requires`
 *  capability is absent throws `unsupported{reason:'capability_missing'}`. Optional methods may be undefined. */
export type Checked<Conn> = Readonly<Conn>;
```

How the core uses a tool spec is in D§5.2 (listing, input schema, call wrapper). The order inside every write `run`
is fixed: `validate` hook (core, before `run`) → `conn.snapshot` and `ctx.snapshotOf()` when the gate or the etag check
needs the existing item (a `container` of `null` is `not_found`) → gate (`ctx.outbound`) → `ctx.quota` →
`ctx.backup(op)` → the connector's write method. The client-chosen ids behind `ctx.clientId` are computed before
`run`.

### C§2.4 The registry

```ts
// src/gateway/registry.ts (core)
import { mailModule } from '../categories/mail/module';
import { calendarModule } from '../categories/calendar/module';
import { contactsModule } from '../categories/contacts/module';
import { icloudMail } from '../connectors/icloud-mail';  /* … one import per connector … */

export const CATEGORIES = { mail: mailModule, calendar: calendarModule, contacts: contactsModule } as const;
export type CategoryId = keyof typeof CATEGORIES;
export type CapabilityOf<C extends CategoryId> = (typeof CATEGORIES)[C]['capabilities'][number];

export const CONNECTORS = {
  'icloud-mail': icloudMail, imap, 'graph-mail': graphMail, 'gmail-mail': gmailMail,
  'icloud-calendar': icloudCalendar, caldav, 'google-calendar': googleCalendar, 'graph-calendar': graphCalendar,
  'icloud-contacts': icloudContacts, carddav,
} as const;
export type ConnectorId = keyof typeof CONNECTORS;
export type ConnectorIdOf<C extends CategoryId> =
  { [K in ConnectorId]: (typeof CONNECTORS)[K]['category'] extends C ? K : never }[ConnectorId];
export type SettingsOf<K extends ConnectorId> = z.input<(typeof CONNECTORS)[K]['settings']>;

/** A connector may import the files of the connector it is based on, and nothing else under src/connectors (SEC-75). */
export const CONNECTOR_BASES: Readonly<Partial<Record<ConnectorId, ConnectorId>>> =
  { 'icloud-mail': 'imap', 'icloud-calendar': 'caldav', 'icloud-contacts': 'carddav' };

export const CORE_QUOTA_ACTIONS = [{ name: 'deletes', maxDaily: 100 }] as const;
export type QuotaAction =
  | (typeof CATEGORIES)[CategoryId]['quotaActions'][number]['name'] | (typeof CORE_QUOTA_ACTIONS)[number]['name'];
```

`src/state/state-keys.ts` mirrors what the Durable Object validates as literal arrays, so the DO never imports
connector code: `QUOTA_ACTIONS` (every action name), `ID_LETTERS`, the cache-key regex
(`^(?:dav:caldav|dav:carddav|mail:folders|caps:[a-z0-9:-]{1,80}|c:[a-z][a-z0-9-]{1,30}:[a-z0-9-]{1,31}:[a-z0-9:_-]{1,64})$`)
and `LEASE_KINDS` (`imap`, `smtp`, and `imap@<account>`, `smtp@<account>`). A registry test asserts that the arrays equal
what the modules declare, so adding a quota action without updating `state-keys.ts` fails CI; the new key must ship in
the DO one deploy before its first caller (D§13.4). The module is pure and is imported by both the real object and the
test fake. Its validators reject the suffixed quota-key forms (`@g`, `@t:`, `@a:`) and the suffixed lease kinds for the
literal account `icloud`: a suffixed key would split today's counter, and a suffixed lease kind would double the
connection pool.

`registry.test.ts` also asserts: category ids are unique; id letters are unique across categories; every tool name is
unique and in `snake_case` starting with the category id (`mail_`, `calendar_`, …) except the two core tools; every
write or send tool has a `hooks.backup` entry; every `hooks.outbound` tool exists; every connector's `category` is a
key of `CATEGORIES`; every `inspect` and `snapshot.parse` id in a manifest exists in that category's `inspectors`;
every `connectorMethods` entry with `optional: false` is present on the object `create()` returns for an empty
handle set.

## C§3 The connector manifest and route specs

```ts
export interface ConnectorManifest<C extends CategoryId, Conn, Cap extends string, S> {
  readonly id: string;                                 // /^[a-z][a-z0-9-]{1,30}$/, a key of CONNECTORS
  readonly category: C;
  readonly label: string;                              // 'Generic IMAP/SMTP server'
  readonly contract: 1;                                // the category contract version it implements
  readonly settings: z.ZodType<S>;                     // strict; per-binding settings
  readonly auth: AuthDecl;
  readonly egress: EgressDecl;
  readonly limits: LimitsDecl;                         // ceilings; settings may only lower them
  readonly send?: SendRecipe;                          // core recipe; closed set (D§6.6)
  readonly sentCopy?: 'client' | 'server';             // mail only
  readonly baseCapabilities: readonly Cap[];           // what is assumed when no probe has succeeded (D§14)
  capabilities(h: ConnectorHandles<S>): Promise<readonly Cap[]>;   // may probe; read handles only; cached 24 h
  create(h: ConnectorHandles<S>): Conn;                // no I/O; once per call per binding
}

export type AuthKind = 'password' | 'oauth2' | 'custom';          // the same names in config (C§16)
export type AuthDecl =
  | { readonly kind: 'password'; readonly protocols: readonly ('imap' | 'smtp' | 'http-basic')[] }
  | { readonly kind: 'oauth2'; readonly provider: 'microsoft' | 'google'; readonly scopes: OAuthScopes }
  | { readonly kind: 'custom'; readonly slots: readonly string[] };   // /^[a-z][a-z0-9-]{1,30}$/ each
export interface OAuthScopes {
  readonly read: readonly string[]; readonly write: readonly string[]; readonly send?: readonly string[];
}
export type SendRecipe = 'smtp' | 'graph-sendmail' | 'gmail-send';

export interface EgressDecl {
  readonly http?: readonly HttpEndpoint[];
  readonly imap?: { readonly host: HostDecl };                       // always 993, implicit TLS
  readonly smtp?: { readonly host: HostDecl; readonly ports: readonly (465 | 587)[]; readonly portSetting?: string };
}
export type HostDecl =
  | { readonly fixed: string }                                       // 'www.googleapis.com'
  | { readonly labels: string; readonly suffix: string }             // labels 'p[0-9]{2}-caldav', suffix 'icloud.com'
  | { readonly setting: string };                                    // a settings key holding a hostname
export interface HttpEndpoint {
  readonly name: string;
  readonly host: HostDecl;                             // the entry host
  readonly alsoHosts?: readonly HostDecl[];            // hosts a request may select (DAV partitions)
  readonly extraHostsSetting?: string;                 // settings key: exact extra hosts for DAV hrefs/redirects
  readonly auth: 'bearer' | 'basic' | 'none' | 'custom';
  readonly secretHeaders?: readonly string[];          // auth 'custom' only: headers that may carry h.secret()
  readonly routes: readonly RouteSpec[];
}
export interface LimitsDecl {
  readonly concurrency: 1 | 2 | 3 | 4;                 // requests in flight per binding
  readonly imapLeases?: 1 | 2 | 3;                     // ceiling (3 for iCloud and generic IMAP); settings.maxConnections may lower it
  readonly loginsPerMinute?: number;                   // ≤ 20 (LIMITS.imapLoginsPerMinute)
  readonly requestMs: number;                          // per request, ≤ 30 000
  readonly maxResponseBytes: number;                   // default for routes, ≤ 8 MiB
}

export type HttpMethod = 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE' | 'PROPFIND' | 'REPORT';
export interface RouteSpec {
  readonly name: string;                               // unique within the manifest
  readonly method: HttpMethod;
  readonly path: string;                               // regex source; compiled as ^(?:…)$ (SEC-98)
  readonly class: 'read' | 'write';                    // write routes exist only while the binding is writable
  readonly query?: { readonly allowed: readonly string[]; readonly forced?: Readonly<Record<string, ForcedQuery>> };
  readonly headers?: readonly string[];                // caller-settable request header names, lowercase
  readonly maxBodyBytes?: number;
  readonly maxResponseBytes?: number;
  readonly inspect?: string;                           // body inspector id from the category (C§5)
  readonly item?: string;                              // named capture group of `path` that identifies the item
  readonly owner?: string;                             // named capture group of `path` naming the owning container
  readonly snapshot?: SnapshotSpec;                    // this GET is the item's snapshot route
  readonly requiresSnapshot?: boolean;                 // the recorded snapshot of this call has the same `item` and `owner`
  readonly overwrites?: boolean;                       // that recorded snapshot was stored as the backup in this call
}
export interface SnapshotSpec {
  /** Where the owner key comes from: 'path' = the route's `owner` capture (decoded); {json} = a JSON pointer into the
   *  recorded body (Graph: '/calendar/id' of the expanded calendar). */
  readonly owner: 'path' | { readonly json: string };
  readonly etag: 'header' | { readonly json: string }; // where the concurrency token is: ETag header or a JSON pointer
  readonly parse?: string;                             // inspector id whose parser reads the body (participants,
}                                                      // contact fields); without it `parsed` is null
export type ForcedQuery = 'calendar.sendUpdates';      // closed; filled by the core from ctx.outbound()
```

**Manifest rules** (checked by `manifest-scan.test.ts` and `registry.test.ts`, SEC-98, SEC-109):

- Route names unique; every `path` compiles anchored; `item` and `owner` name capture groups of that path; `item` is
  present on every route with `snapshot`, `requiresSnapshot` or `overwrites`; a snapshot route with `owner: 'path'`
  declares the route-level `owner`.
- Every `write` route that updates or deletes an existing item has `requiresSnapshot`, and has `overwrites` when the
  category's `hooks.backup` for that operation is `snapshot`.
- Every route with `requiresSnapshot` or `overwrites` declares both `item` and `owner`. At request time the handle
  layer sends it only if its decoded `item` and `owner` captures equal the `item` and `owner` of the snapshot recorded
  last in this call (C§2.2 `RecordedSnapshot`), and, for `overwrites`, that snapshot was stored with `ctx.backup`.
  A connector therefore cannot snapshot one item, or one item under one container, and write another. A later
  recording on the same route with the same `item`, `owner`, and `etag` inherits the backed-up mark; any other
  recording clears it.
- A forced key never appears in `allowed`; `sendUpdates` and `sendNotifications` never appear in `allowed`.
- `auth` on an endpoint agrees with `AuthDecl`: `bearer` needs `oauth2`, `basic` needs `password` with `http-basic`,
  `custom` needs `custom`. `secretHeaders` never contains `authorization`, `cookie` or `host`.
- A `{labels, suffix}` host has a suffix of at least two labels and a `labels` regex that cannot match a dot.
- No route reaches sending, permanent deletion, settings, rules, filters, forwarding, delegation, sharing, ACLs or
  subscriptions (the D§6.2 list).
- `send` is set only for mail connectors; `sentCopy: 'client'` requires a `saveSentCopy` method.
- A setting named by `HostDecl.setting`, `extraHostsSetting` or `portSetting` exists in the settings schema; its value
  passes the owner-host rules (D§12.3: lowercase; no IP literal in any form the URL parser accepts, so a numeric or
  `0x` last label is refused; canonical hostname equal to the configured string) at config load (`host_invalid`,
  `host_forbidden`).

## C§4 Handles a connector receives, and what each refuses

```ts
export interface ConnectorHandles<S> {
  readonly account: AccountDescriptor;
  readonly settings: Readonly<S>;                      // parsed with the manifest schema; frozen
  readonly mode: { readonly read: boolean; readonly write: boolean };   // informational; enforcement is below
  http(req: HttpRequest): Promise<HttpResponse>;       // never throws on an HTTP status (map with statusToError)
  readonly imap?: ImapHandle;                          // only if egress.imap is declared
  secret?(slot: string): Promise<string>;              // only for auth.kind 'custom', declared slots only
  readonly cache: CacheHandle;
  readonly log: ConnectorLog;
  now(): number;                                       // epoch ms; the kit's fake clock in tests
  readonly deadlineAt: number;                         // this binding's deadline (D§9.6)
  readonly signal: AbortSignal;
  readonly budget: { readonly expansionIterations: Counter };   // shared per call (SEC-59)
}
export interface AccountDescriptor {                   // no label and no tags: a connector needs neither
  readonly id: AccountId; readonly address: string | null;
  readonly selfAddresses: readonly string[]; readonly timeZone: string;
}

export interface HttpRequest {
  readonly route: string;                              // a RouteSpec name of this manifest
  readonly method: HttpMethod;                         // must equal the route's
  readonly path: string;                               // percent-encoded, starts with '/'
  readonly host?: string;                              // one of the endpoint's declared hosts; default its entry host
  readonly query?: Readonly<Record<string, string | readonly string[]>>;
  readonly headers?: Readonly<Record<string, string>>; // names lowercase, listed in the route
  readonly body?: Uint8Array | string;                 // a string is sent as UTF-8
}
export interface HttpResponse {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;  // lowercase; set-cookie, www-authenticate removed
  readonly body: Uint8Array;                           // at most the route's maxResponseBytes, else too_large
}

export interface ImapHandle {                          // core-run circuit, login quota, lease, TLS, login (D§6.4)
  <T>(kind: 'read', fn: (s: ImapReadSession) => Promise<T>): Promise<T>;
  <T>(kind: 'write', fn: (s: ImapWriteSession) => Promise<T>): Promise<T>;
}
export type ImapSessionHandle = ImapReadSession | ImapWriteSession;
export interface ImapReadSession {
  capability(): Promise<readonly string[]>;                                     // uppercase atoms, as cached after login
  hasCapability(name: string): boolean;                // synchronous check against the same cached capabilities
  readonly usable: boolean;                            // whether the connection can still carry a command
  folders(o?: { fresh?: boolean }): Promise<readonly ImapFolder[]>;             // LIST, DO-cached 10 min; fresh: re-LIST
  resolveFolder(name: string): Promise<string>;        // an exact, listed, selectable name (re-lists once) or not_found
  status(mailbox: string): Promise<ImapMailboxStatus>;
  examine(mailbox: string, o?: { expectUidValidity?: number }): Promise<ImapSelected>;   // mismatch → stale_id
  search(c: ImapSearchCriteria, limit: number): Promise<ImapSearchResult>;      // in the examined mailbox
  fetchSummaries(uids: readonly number[], o?: { snippetBytes?: number }): Promise<readonly ImapSummary[]>;
  fetchSize(uid: number): Promise<number | null>;
  fetchBody(uid: number, o?: { partialBytes?: number }): Promise<Uint8Array | null>;   // null: no longer exists
}
export interface ImapWriteSession extends ImapReadSession {
  select(mailbox: string, o?: { expectUidValidity?: number }): Promise<ImapSelected>;
  storeFlags(uids: readonly number[], op: '+' | '-', flags: readonly ('\\Seen' | '\\Flagged')[]): Promise<void>;
  move(uids: readonly number[], dest: string): Promise<ImapMoveResult>;        // MOVE, else UIDPLUS COPY fallback
  append(mailbox: string, message: Uint8Array, flags: readonly ('\\Seen' | '\\Draft')[]): Promise<ImapAppended | null>;
}
export interface ImapFolder { readonly name: string; readonly delimiter: string | null; readonly flags: readonly string[] }
export interface ImapSelected {
  readonly name: string; readonly mode: 'examine' | 'select'; readonly uidValidity: number; readonly exists: number | null;
}
export interface ImapMailboxStatus { readonly messages: number | null; readonly unseen: number | null; readonly uidValidity: number | null }
export interface ImapSearchCriteria {                  // today's SearchCriteria (src/protocols/imap/commands.ts:195)
  readonly since?: string; readonly before?: string;   // YYYY-MM-DD, SINCE inclusive, BEFORE exclusive
  readonly from?: string; readonly to?: string; readonly subject?: string; readonly text?: string;
  readonly unseen?: boolean; readonly flagged?: boolean; readonly uidBelow?: number;
}
export interface ImapSearchResult { readonly uids: readonly number[]; readonly more: boolean; readonly total: number }  // newest first
export interface ImapSummary {
  readonly uid: number; readonly flags: readonly string[] | null; readonly size: number | null;
  readonly internalDate: string | null;                // ISO instant
  readonly header: Uint8Array | null;                  // FROM TO CC SUBJECT DATE MESSAGE-ID CONTENT-TYPE fields
  readonly snippet: Uint8Array | null;
}
export interface ImapMoveResult {                      // today's MoveResult, with its Map made plain data
  readonly method: 'move' | 'copy'; readonly uidValidity: number | null;
  readonly newUids: readonly (readonly [number, number])[];   // [source uid, destination uid] pairs, never a Map, so the result stays serializable
}
export interface ImapAppended { readonly uidValidity: number; readonly uid: number }

export interface CacheHandle {                         // DO cache, namespaced c:<account>:<connector>:<key>
  get(key: string): Promise<Json | null>;              // key /^[a-z0-9:_-]{1,64}$/
  put(key: string, value: Json, ttlSec: number): Promise<void>;   // ≤ 64 KiB serialized, ttl 1..86 400
  delete(key: string): Promise<void>;
}
export type ConnectorLogCode = 'page' | 'retry' | 'fallback' | 'skip_malformed' | 'probe' | 'mapping_gap';
export interface SafeLogFields {                       // nothing else is accepted; strings are closed sets or names
  readonly route?: string; readonly status?: number; readonly count?: number; readonly ms?: number;
  readonly reason?: string;                            // /^[a-z][a-z0-9_]{0,40}$/
}
export interface ConnectorLog { event(code: ConnectorLogCode, f?: SafeLogFields): void }
```

The `icloud` account's handles map to today's storage keys (`mail:folders`, `dav:caldav`, `dav:carddav`) through
`storageKeyFor` (C§11, D§13.5). Handles are frozen closures built per binding (D§6.4).

**The IMAP handle as built in P4b** (`src/gateway/contract.ts`, `gateway/sessions/imap.ts`) has these methods, and the
types above are the target the mail category step (P4c) reaches. A read handle: `capability`, `hasCapability`, `usable`,
`status`, `examine`, `search`, `fetchSummaries`, `fetchSize`, `fetchBody`. A write handle adds `select`, `storeFlags`,
`move` (plain-data `[source, destination]` pairs) and `append`. `folders` and `resolveFolder` are not on the P4b handle:
they stay on the session object that carries the handle (`session.imap`, with `resolveFolder`, `roleFolder` and
`forgetFolders` beside `folders`) until P4c. There is no raw client and no `login`, `logout` or `list` on it, and every
method throws `internal{session_closed}` once the session callback returns.

**What P4b ships of this section.** `src/gateway/contract.ts` carries the C§1 primitives and, from this section, only
the account-descriptor, IMAP-session and cache types; the route specs, the HTTP handle, inspectors, manifests, the
connector log and `gateway/kit.ts` (C§11) arrive with the first manifests in the mail category step (D§18). The IMAP
handle types differ from the listing above in one respect until then: `folders` and `resolveFolder` stay on today's
session object (`src/mail/session.ts`) and are not part of the P4b handle. The read session's `usable` flag, its
synchronous `hasCapability` and the plain-data `newUids` pairs are part of the listing above; the P4b handle converts
the client's `Map` of new uids into the pairs inside the handle.

**What each handle refuses.** A refusal that can only come from a connector bug is `internal` with a closed `reason`
and is logged with the route name and the rule, never a value. Conformance tests hit every row (C§15).

| Handle | Refused when | Error |
|---|---|---|
| `http` | route unknown; method differs; path fails the anchored regex or has `.`/`..`/empty segments | `internal{reason:'route_refused'}` |
| `http` | a query key outside `query.allowed`; any forced key, `sendUpdates` or `sendNotifications` from the connector | `internal{reason:'route_refused'}` |
| `http` | a header not in the route's list (always: `authorization`, `cookie`, `host`), CR/LF in a value, body over `maxBodyBytes` | `internal{reason:'route_refused'}` |
| `http` | `host` not declared by the endpoint, or failing the owner-host rules; a redirect to such a host or a 4th redirect | `internal{reason:'host_refused'}` / `upstream_unavailable{reason:'redirect_rejected'}` |
| `http` | a `write` route while the binding is not writable under policy | `disabled{reason:'read_only'}` |
| `http` | a forced query, or an inspector with `needsOutbound`, and no `ctx.outbound` decision recorded in this call | `internal{reason:'gate_missing'}` |
| `http` | the inspector refuses | `gate_refused{reason:'participant_mismatch'}` for participants, else `internal{reason:'inspector_refused'}` |
| `http` | `requiresSnapshot` with no snapshot recorded in this call, or whose `item` or `owner` differs from the request's captures; `overwrites` with that snapshot not backed up | `internal{reason:'snapshot_missing'}` / `internal{reason:'backup_missing'}` |
| `http` | response over `maxResponseBytes`; deadline passed or signal aborted | `too_large` / `upstream_unavailable{reason:'deadline'}` |
| `imap` | `'write'` while not writable; any write command inside a read session (client chokepoint, SEC-100) | `disabled{reason:'read_only'}` / `internal{reason:'read_session'}` |
| `imap` | circuit open; login quota spent; no lease within 10 s; credentials rejected | `circuit_open` / `rate_limited` / `busy` / `upstream_auth_failed` |
| `imap` | a session object used after `fn` returned | `internal{reason:'session_closed'}` |
| `secret` | not a `custom` connector, or a slot the manifest does not declare | `internal{reason:'secret_slot'}` |
| `cache` | a bad key, a value over 64 KiB, a TTL out of range | `internal{reason:'cache_refused'}`; a DO failure makes `get` return `null` and `put` a no-op |
| `log` | an unknown code or field | dropped silently |

The http handle retries a read route once on 429 with `Retry-After` ≤ 2 s when the deadline allows, and refreshes an
OAuth token once on a 401 for a read route; it never retries a write (D§14). A 401 that survives reaches the
connector, which maps it with `statusToError` to `upstream_auth_failed{reason:'linked_auth'}`.

The IMAP session handle has no `login`, `logout`, `close`, `expunge`, `delete`, `create`, `rename`, `subscribe`,
`idle`, raw command or `client` property. `UID EXPUNGE` is emitted only inside `move()`'s UIDPLUS fallback, of exactly
the UIDs it copied (SEC-21).

## C§5 Body inspectors and snapshot parsers

```ts
export interface InspectorSpec {
  readonly id: string;
  readonly format: 'ics' | 'vcard' | 'json' | 'mime';
  readonly needsOutbound: boolean;                     // true: refuses unless ctx.outbound() was recorded
  /** Reads a recorded snapshot body for the category (participants, contact fields). Pure, total; null if unparseable. */
  parse?(body: Uint8Array): Json | null;
  /** Approves or refuses one outgoing request before credentials are attached. Pure. */
  check(req: InspectedRequest, cx: InspectionContext): InspectorVerdict;
}
export interface InspectedRequest {
  readonly route: string; readonly method: HttpMethod; readonly path: string;
  readonly query: Readonly<Record<string, readonly string[]>>; readonly body: Uint8Array | null;
}
export interface InspectionContext {
  readonly outbound: OutboundDecision | null;          // recorded by the category in this call
  readonly self: ReadonlySet<string>;                  // the account's self addresses, normalized
  readonly snapshot: Json | null;                      // `parsed` of the snapshot recorded in this call, whose item and
                                                       // owner this request was checked to match (C§3)
  readonly resolved: ReadonlySet<string>;              // container LocalIds the core resolved in this call
  readonly composed: ReadonlySet<string>;              // sha-256 (hex) of every message ctx.compose produced
}
export type InspectorVerdict = { readonly ok: true } | { readonly ok: false; readonly reason:
  'participant_mismatch' | 'forbidden_field' | 'forbidden_destination' | 'body_mismatch' | 'unparseable' };
export interface ParticipantSet {                      // addresses normalized
  readonly organizer: string | null;
  readonly attendees: readonly string[];               // union over every VEVENT (ICS)
  /** Per VEVENT (ICS) or for the one event (JSON), in document order: each participant's participation status. */
  readonly statuses: readonly Readonly<Record<string, string | null>>[];
}
```

Participant rule for every calendar inspector, **write mode** (`outbound.mode: 'write'`: create, update, and the
participant-bearing bodies of an instance delete): let *A* be `outbound.allowed` ∪ `self`. An outgoing body that names
attendees must name only addresses in *A*; its organizer must be in *A* or be the snapshot's organizer. A body that
omits attendees (a PATCH) is checked as if it carried the snapshot's attendees, never as an empty set; a body that
names attendees *replaces* the set, so the snapshot's set is not added. An unparseable body is refused.

**Respond mode** (`outbound.mode: 'respond'`, used only by `calendar_respond`). The CalDAV PUT and the Google PATCH of
a response carry every attendee, while gate rule 4 allowlists only the organizer (`src/core/gate.ts:84-90`); the write
rule would refuse every response that has a co-invitee outside the allowlist. The category therefore records
`allowed` = the snapshot's participants (organizer and attendees) and `notify` = the organizer is not self, and the
inspector requires: the outgoing organizer and attendee set equal the snapshot's and equal `allowed`; `statuses` has the
same length and, entry by entry, the same participants; and every status equals the snapshot's except self's. This is
today's respond check (`assertParticipants`, `src/protocols/ical/ical-map.ts:118-132`, equality with the existing set) plus the
status rule. An unparseable body is refused.

| Inspector | Format | `parse` returns | `check` rule | Used by |
|---|---|---|---|---|
| `ics-participants` | ics | `ParticipantSet` (union over every VEVENT; `statuses` per VEVENT from `PARTSTAT`) | the participant rule of the decision's mode over every VEVENT; no `VALARM` with `ACTION:EMAIL` (SEC-20) | `caldav`, `icloud-calendar` |
| `google-event-json` | json | `ParticipantSet` from `organizer.email`, `attendees[].email`, `attendees[].responseStatus` | write mode: participant rule; top-level keys ⊆ {`id`, `summary`, `location`, `description`, `start`, `end`, `recurrence`, `attendees`, `reminders`, `transparency`}. Respond mode: respond rule; top-level keys ⊆ {`attendees`} | `google-calendar` |
| `graph-event-json` | json | `ParticipantSet` from `organizer.emailAddress.address`, `attendees[].emailAddress.address`, `attendees[].status.response`; the snapshot route's owner is `/calendar/id` | write mode: participant rule; keys ⊆ {`subject`, `body`, `start`, `end`, `isAllDay`, `location`, `recurrence`, `attendees`, `isReminderOn`, `reminderMinutesBeforeStart`, `showAs`, `transactionId`}. Respond mode (accept, decline, tentativelyAccept, whose bodies carry no participants): keys ⊆ {`sendResponse`, `comment`} and `sendResponse` = `outbound.notify` | `graph-calendar` |
| `graph-message-patch` | json | — | keys ⊆ {`isRead`, `flag`, `categories`}; `flag` ⊆ {`flagStatus`} | `graph-mail` |
| `graph-move` | json | — | exactly `{destinationId}`, one of `inbox`, `archive`, `deleteditems` or a member of `resolved` | `graph-mail` |
| `gmail-modify` | json | — | keys ⊆ {`addLabelIds`, `removeLabelIds`}; added labels ⊆ {`UNREAD`, `STARRED`, `INBOX`, `TRASH`} ∪ `resolved`, never `SENT` or `DRAFT` | `gmail-mail` |
| `composed-mime` | mime | — | the decoded MIME (Graph `text/plain` base64 body, Gmail `message.raw`) hashes to a member of `composed` | `graph-mail`, `gmail-mail` |
| `vcard-contact` | vcard | `ContactSnapshot` (C§8) | on a card whose snapshot has `provenance: false`, every existing contact point and identity line is still present unchanged (add-only, SEC-46); on every update, the provenance lines (`X-ICLOUD-MCP-BRIDGE`, `X-PYRAMID-CREATED`) equal the snapshot's (SEC-113) | `carddav`, `icloud-contacts` |

The same `parse` functions feed `ctx.snapshotOf()` and `check`, so the gate and the wire read participants with one
parser (D§6.3). They live in `src/protocols/ical/participants.ts`, `src/protocols/vcard/snapshot.ts` and
`src/categories/calendar/inspectors.ts` (the two JSON formats).

## C§6 Mail data model and connector interface

### C§6.1 Connector-facing DTOs

Every schema in C§6–C§8 also exports its inferred type under the same name
(`export type MailContainerDto = z.infer<typeof MailContainerDto>`), and each category's `dto.ts` also holds its
connector interface, so a connector imports one file. Strings marked `RawText` are third-party material.

```ts
// src/categories/mail/dto.ts
import { z } from 'zod';
import { AddressZ, Bytes, DateZ, Instant, LocalIdZ, PositionZ, RawText, TimeZoneZ } from '../../gateway/dto-common';

export const MailRoleZ = z.enum(['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive', 'outbox', 'system']);
export type MailRole = z.infer<typeof MailRoleZ>;     // today's MailboxRole plus outbox and system
export const MailContainerDto = z.object({
  local: LocalIdZ,
  name: RawText(1000),                                  // the leaf's display name
  path: z.array(RawText(1000)).min(1).max(8),           // segments from the root; never joined with '/'
  kind: z.enum(['folder', 'label', 'virtual']),         // virtual: e.g. Gmail "All Mail"; never a move target
  role: MailRoleZ.nullable(),                           // 'system': hidden or recoverable-items folders
  selectable: z.boolean(),
  messages: z.number().int().min(0).nullable(), unseen: z.number().int().min(0).nullable(),
}).strict();

export const MailQueryDto = z.object({                  // built by the category; the connector maps it
  container: LocalIdZ,                                  // resolved by the core against the listing
  from: RawText(200).optional(), to: RawText(200).optional(),
  subject: RawText(200).optional(), text: RawText(200).optional(),
  since: DateZ.optional(), before: DateZ.optional(),    // days in `timeZone`; since inclusive, before exclusive
  timeZone: TimeZoneZ,
  unreadOnly: z.literal(true).optional(),               // passed only with mail.search.unread
  flaggedOnly: z.literal(true).optional(),              // passed only with mail.search.flagged
  includeSnippets: z.boolean(),
}).strict();

export const MailFlagsDto = z.object({                  // null = the provider cannot report it
  seen: z.boolean().nullable(), flagged: z.boolean().nullable(),
  answered: z.boolean().nullable(), draft: z.boolean().nullable(),
}).strict();
export const MailHeaderFieldsDto = z.object({           // raw header values (RFC 2047 allowed); null = absent
  from: RawText(8000).nullable(), to: RawText(8000).nullable(), cc: RawText(8000).nullable(),
  subject: RawText(8000).nullable(), date: RawText(200).nullable(), messageId: RawText(998).nullable(),
}).strict();
export const MailEnvelopeRawDto = z.object({
  local: LocalIdZ,
  containers: z.array(LocalIdZ).min(1).max(50),         // every listed container holding it (labels: several)
  receivedAt: Instant.nullable(),                       // INTERNALDATE / receivedDateTime / internalDate
  headers: MailHeaderFieldsDto,
  flags: MailFlagsDto,
  sizeBytes: z.number().int().min(0).nullable(),
  hasAttachments: z.boolean().nullable(),
  snippet: z.discriminatedUnion('kind', [
    z.object({ kind: z.literal('mime'), bytes: Bytes(16_384) }).strict(),       // first bytes of the raw message
    z.object({ kind: z.literal('text'), text: RawText(2000) }).strict(),        // provider preview text
  ]).nullable(),
}).strict();

const RebuiltPart = z.object({ kind: z.enum(['html', 'text']), content: RawText(2_097_152) }).strict();
const AttachmentMetaRaw = z.object({ filename: RawText(1000).nullable(), mimeType: RawText(255),
  sizeBytes: z.number().int().min(0).nullable(), inline: z.boolean() }).strict();
export const RawMessageDto = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('raw'), bytes: Bytes(4 * 1024 * 1024), envelope: MailEnvelopeRawDto }).strict(),
  z.object({ kind: z.literal('rebuilt'), envelope: MailEnvelopeRawDto,          // over LIMITS.fullParseMaxBytes
    headers: z.array(z.object({ name: RawText(100), value: RawText(8000) }).strict()).max(200),
    body: RebuiltPart.nullable(), attachments: z.array(AttachmentMetaRaw).max(100) }).strict(),
]);

export const MailChangeDto = z.object({                 // at least one key; moveTo and trash are exclusive
  markRead: z.boolean().optional(),
  flagged: z.boolean().optional(),
  moveTo: z.object({ local: LocalIdZ, role: MailRoleZ.nullable(), kind: z.enum(['folder', 'label']) }).strict().optional(),
  trash: z.literal(true).optional(),
}).strict();
export const MailUpdateResultDto = z.object({           // one per id, in input order
  local: LocalIdZ, ok: z.boolean(),
  newLocal: LocalIdZ.nullable(),                        // the id after a move; always null with mail.ids.stable
  error: z.enum(['not_found', 'stale_id', 'conflict', 'upstream_unavailable', 'outcome_unknown']).nullable(),
}).strict();

export const ComposedMessageDto = z.object({            // produced only by ctx.compose (core); never by a connector
  mode: z.enum(['send', 'draft']),
  bytes: Bytes(6 * 1024 * 1024),                         // RFC 5322, 7-bit, CRLF (protocols/mime/compose.ts)
  messageIdHeader: z.string().regex(/^<[!-~]{3,250}>$/),
  from: AddressZ,
  envelopeRecipients: z.array(AddressZ).max(150),       // the gate decides on these
}).strict();
export type ComposeRequest = Omit<ComposeInput, 'from' | 'now' | 'uuid'>;   // today's ComposeInput, compose.ts:27
export const DraftSavedDto = z.object({ draftId: LocalIdZ.nullable() }).strict();
export const ThreadRefDto = z.string().regex(/^[0-9a-f]{6,32}$/).nullable();   // Gmail threadId only
```

### C§6.2 The connector interface

```ts
export interface MailConnector {
  listContainers(o?: { fresh?: boolean }): Promise<MailContainerDto[]>;   // fresh: bypass any cache (write path)
  search(q: MailQueryDto, page: PageRequest): Promise<ConnectorPage<MailEnvelopeRawDto>>;   // newest first if it can
  fetch(id: LocalId, o: { maxBytes: number }): Promise<RawMessageDto>;
  update?(ids: readonly LocalId[], change: MailChangeDto): Promise<MailUpdateResultDto[]>;
  saveDraft?(m: ComposedMessageDto): Promise<DraftSavedDto>;
  saveSentCopy?(m: ComposedMessageDto): Promise<boolean>;     // sentCopy 'client' only; false = not saved
  threadRef?(id: LocalId): Promise<ThreadRefDto>;              // for the gmail-send recipe
}
```

| Method | Op | Output DTO | Optional | Requires |
|---|---|---|---|---|
| `listContainers` | read | `MailContainerDto[]` | no | — |
| `search` | read | `ConnectorPage<MailEnvelopeRawDto>` | no | — |
| `fetch` | read | `RawMessageDto` | no | — |
| `update` | write | `MailUpdateResultDto[]` (same length as `ids`) | yes | — (`moveTo` needs `mail.update.move`) |
| `saveDraft` | write | `DraftSavedDto` | yes | `mail.draft` |
| `saveSentCopy` | write | `boolean` | yes | `mail.sentCopy.client` |
| `threadRef` | read | `ThreadRefDto` | yes | manifest `send: 'gmail-send'` |

There is no `send` method: sending is `ctx.send` through the manifest's recipe (D§6.6).

### C§6.3 Agent-facing tools and items

Inputs keep today's fields (`src/mcp/schemas.ts:76-152`) minus `account`; the core adds the selectors (D§9.2). Changed
fields:

```ts
const ContainerRef = Line(1000).min(1)
  .describe('A role (inbox, sent, drafts, trash, junk, archive), an f2. id from mail_list_folders, or an exact folder name (one account only).');
const MessageRef = GlobalIdZ('message');               // m2.<account>.<b64url>, regex from the registry
// mail_search: folder: ContainerRef.default('inbox'); everything else as today.
// mail_update: ids: z.array(MessageRef).min(1).max(50); moveTo: ContainerRef.optional(); markRead, flagged, trash as today.
// mail_draft / mail_send: replyToId, forwardId: MessageRef.optional(); to, cc, bcc, subject, body as today.
// mail_get / mail_get_attachment: id: MessageRef (byId).
```

```ts
export interface MailContainer { id: string; name: string; path: string[]; kind: 'folder' | 'label' | 'virtual';
  role: MailRole | null; messages: number | null; unseen: number | null }
export interface MailEnvelope {
  id: string; folder: string;                           // display name of the container searched (or the first one)
  containerIds: string[];                               // f2 ids of every listed container holding it
  received: string | null;                              // merge key (server-received time, D§9.6)
  date: string | null;                                  // the sender's Date header, parsed; display only
  from: EmailAddress[]; to: EmailAddress[]; cc: EmailAddress[];
  subject: UntrustedText; snippet: UntrustedText | null;
  flags: { seen: boolean | null; flagged: boolean | null; answered: boolean | null; draft: boolean | null };
  sizeBytes: number | null; hasAttachments: boolean | null;
}
export interface MailMessage extends MailEnvelope {     // as today (src/core/services.ts:26-30)
  replyTo: EmailAddress[]; bcc: EmailAddress[]; messageIdHeader: string | null; inReplyTo: string | null;
  body: UntrustedText; bodySource: 'text' | 'html' | 'none'; attachments: AttachmentMeta[]; attachmentsComplete: boolean;
}
export interface MailUpdateResult { results: { id: string; ok: boolean; newId: string | null; error: ErrorCode | null }[] }
export interface SendResult {
  disposition: 'sent' | 'draft'; confirmed: boolean | null;   // null for a draft; false for Graph's 202
  gate: RecipientGate;                                  // today's type plus reason 'draft_only'
  messageIdHeader: string; draftId: string | null;
  sentCopy: 'saved' | 'failed' | 'server' | null;       // replaces sentCopySaved
  outcome: string;                                      // names the account label (W5)
}
```

`mail_list_folders` and `mail_search` return `FanoutResult<MailContainer>` / `FanoutResult<MailEnvelope>` (C§10);
`mail_get` returns `Sourced<MailMessage>`; writes return their result plus `account`.

### C§6.4 Hard cases

- **Folders vs labels.** A binding declares `mail.containers.folders` or `mail.containers.labels`. With labels, an
  envelope's `containers` lists every listed label it carries, `moveTo` means "add this label and remove `INBOX`",
  `trash` means the provider's trash, and a label addition is checked against `protectedRoles` exactly like a move.
  A `virtual` container may be searched but is never a `moveTo` target (`invalid_input{field:'moveTo'}`).
- **Roles.** The connector assigns roles, and protected roles (`drafts`, `sent`, `outbox`, `system`) are only as good
  as those assignments. IMAP: `settings.mailboxOverrides` (fed by `MAILBOX_OVERRIDES` for `icloud` while that variable
  is present, D§7.6), then SPECIAL-USE, then names (`protocols/imap/folders.ts`, today's order). Graph: `graph-mail`
  resolves the ids of the well-known folders `sentitems`, `drafts`, `outbox`, `inbox`, `deleteditems`, `archive` and
  `junkemail` through declared read routes (`GET /v1.0/me/mailFolders/{name}` with `$select=id`) and assigns roles by
  id equality, never by display name; hidden and recoverable-items folders get `system`. Gmail: system labels (no
  `archive`). An unresolved role keyword gets `unsupported{reason:'folder_role_missing'}` for that source. The
  conformance kit checks the fixture's well-known folders come back with exactly their roles (C§15).
- **Unstable and stable ids.** With `mail.ids.stable`, `newLocal` is always `null`. Without it, `update` returns
  `newLocal` after a move and an old id may answer `stale_id`, as today. The generic IMAP connector does not declare it
  even on OBJECTID servers: its LocalId stays mailbox, UIDVALIDITY and UID.
- **Flags and sizes.** `answered` is `null` for Graph and Gmail; `sizeBytes` is `null` when unknown, never `0`.
- **Dates.** `received` (server time) orders and merges; `date` is the sender's claim and is never a sort key. A null
  `received` sorts last.
- **Search semantics.** `text`, `from`, `to`, `subject` are substring matches only with `mail.search.substring`;
  otherwise the source is `approximate`. `unreadOnly`/`flaggedOnly` without `mail.search.unread`/`.flagged` are
  filtered by the category on `flags`, which may yield short pages (`approximate`); a `null` flag never matches.
- **Drafts, send and Sent copy.** The category composes once (`ctx.compose`); `mail_draft` calls `saveDraft`;
  `mail_send` runs the gate, then `ctx.send` for `decision:'send'` or `saveDraft` otherwise. Without `mail.draft`, a
  send that would become a draft is refused (`gate_refused{reason:'draft_unavailable'}`). After a send,
  `sentCopy:'client'` calls `saveSentCopy` once per Message-ID (`ctx.claimOnce`); `sentCopy:'server'` reports
  `'server'`. Graph's 202 gives `confirmed:false`.
- **Attachments** are addressed by MIME part index and readable only from `kind:'raw'`; a `rebuilt` message lists them
  with `readable:false`.

## C§7 Calendar data model and connector interface

### C§7.1 Connector-facing DTOs

```ts
// src/categories/calendar/dto.ts
export const TimeOutDto = z.union([                     // what a connector reports
  z.object({ date: DateZ }).strict(),                   // all-day; an end date is exclusive
  z.object({ dateTime: Instant, timeZone: TimeZoneZ.nullable() }).strict(),   // any offset; IANA zone or null
]);
export const TimeInDto = z.union([                      // what a connector receives (normalized by the category)
  z.object({ date: DateZ }).strict(),
  z.object({ dateTime: z.string().regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/),   // wall time in timeZone
             timeZone: TimeZoneZ, instant: Instant }).strict(),                     // instant: the same moment, Z
]);
export const PartStatZ = z.enum(['needs-action', 'accepted', 'declined', 'tentative', 'delegated']);
export const ParticipantDto = z.object({ email: AddressZ, name: RawText(200).nullable(),
  partStat: PartStatZ.nullable(), role: RawText(32).nullable() }).strict();

export const CalendarDto = z.object({
  local: LocalIdZ, name: RawText(200), color: z.string().regex(/^#[0-9a-fA-F]{6}$/).nullable(),
  readOnly: z.boolean(),                                // the provider denies writes
  shared: z.boolean(),                                  // shared with or to the owner, published or subscribed
  isDefault: z.boolean(),
}).strict();
export const CalendarSettingsBase = z.object({          // every calendar connector's settings extend this
  writableShared: z.array(z.string().max(1500)).max(50).optional(),   // k2 ids the owner allows writes to (SEC-42)
}).strict();
export const EventQueryDto = z.object({
  calendar: LocalIdZ,                                   // one resolved calendar per call; the category merges (C§11)
  start: Instant, end: Instant,                         // ≤ 93 days apart
  text: RawText(200).optional(),                        // passed only with cal.search.text
  timeZone: TimeZoneZ,                                  // the account's zone, for server-side expansion
}).strict();
export const EventInstanceDto = z.object({
  local: LocalIdZ,                                      // the single event or the whole series, never an instance
  calendar: LocalIdZ,
  etag: EtagZ.nullable(),
  recurrenceId: RecurrenceIdZ.nullable(),               // set on an occurrence of a series
  isRecurring: z.boolean(),
  start: TimeOutDto, end: TimeOutDto,
  summary: RawText(2000), location: RawText(2000).nullable(),
  status: z.enum(['confirmed', 'tentative', 'cancelled']).nullable(),
  organizer: ParticipantDto.nullable(), attendees: z.array(ParticipantDto).max(200),
  myPartStat: PartStatZ.nullable(),
  recurrenceUnexpanded: z.literal(true).optional(),     // cal.list.clientExpand only
}).strict();
export const EventDetailDto = EventInstanceDto.extend({
  description: RawText(100_000).nullable(),
  rrule: z.string().max(300).nullable(),                // RRULE value without 'RRULE:'; null if not recurring
  exdates: z.array(RecurrenceIdZ).max(500),
  alarmsMinutesBefore: z.array(z.number().int().min(0).max(40_320)).max(10).nullable(),   // null without cal.alarms
  transparency: z.enum(['opaque', 'transparent']).nullable(),                             // null without cal.transparency
  url: RawText(2000).nullable(),
}).strict();

export const GatedAttendeeDto = z.object({ email: AddressZ, name: z.string().max(200).nullable() }).strict();
export const GatedEventFieldsDto = z.object({           // a patch: absent = unchanged, null = clear
  summary: z.string().min(1).max(500).optional(),
  location: z.string().max(500).nullable().optional(),
  description: z.string().max(20_000).nullable().optional(),
  start: TimeInDto.optional(), end: TimeInDto.optional(),   // the same kind (both date or both timed)
  rrule: z.string().max(300).nullable().optional(),     // already passed D-1 and the connector's subset
  attendees: z.array(GatedAttendeeDto).max(50).optional(),  // the complete new set, gate-approved; absent = keep
  alarmsMinutesBefore: z.array(z.number().int().min(0).max(40_320)).max(3).optional(),
  transparency: z.enum(['opaque', 'transparent']).optional(),
}).strict();
export const GatedNewEventDto = GatedEventFieldsDto.required({ summary: true, start: true, end: true });
export const CalWriteDto = z.object({
  local: LocalIdZ, calendar: LocalIdZ.nullable(), etag: EtagZ.nullable(), recurrenceId: RecurrenceIdZ.nullable(),
}).strict();
```

### C§7.2 The connector interface

```ts
export interface CalendarConnector {
  listCalendars(o?: { fresh?: boolean }): Promise<CalendarDto[]>;   // fresh: bypass any cache (write path, owners)
  listEvents(q: EventQueryDto, page: PageRequest): Promise<ConnectorPage<EventInstanceDto>>;   // start ascending
  getEvent(id: LocalId, recurrenceId: RecurrenceId | null): Promise<EventDetailDto>;
  snapshot(id: LocalId, recurrenceId: RecurrenceId | null): Promise<void>;   // one GET on a `snapshot` route
  createEvent?(calendar: LocalId, f: GatedNewEventDto, o: { clientEventId: string }): Promise<CalWriteDto>;
  updateEvent?(id: LocalId, etag: string, scope: 'this' | 'all', recurrenceId: RecurrenceId | null, f: GatedEventFieldsDto): Promise<CalWriteDto>;
  deleteEvent?(id: LocalId, etag: string, scope: 'this' | 'all', recurrenceId: RecurrenceId | null): Promise<CalWriteDto>;
  respond?(id: LocalId, etag: string, recurrenceId: RecurrenceId | null, r: 'accepted' | 'declined' | 'tentative'): Promise<CalWriteDto>;
}
```

| Method | Op | Output | Optional | Requires |
|---|---|---|---|---|
| `listCalendars`, `listEvents`, `getEvent` | read | `CalendarDto[]`, `ConnectorPage<EventInstanceDto>`, `EventDetailDto` | no | — |
| `snapshot` | read | `void` (the core records the route response) | no | — |
| `createEvent`, `updateEvent`, `deleteEvent` | write | `CalWriteDto` | yes | `scope:'this'` needs `cal.scope.instance` |
| `respond` | send | `CalWriteDto` | yes | `cal.respond` |

### C§7.3 Agent-facing tools and items

Inputs keep today's schemas (`src/mcp/schemas.ts:157-212`) with `calendarId`, `calendarIds[]` and `eventId` as
`GlobalIdZ('calendar')` / `GlobalIdZ('event')`. Outputs keep today's `CalendarInfo`, `EventInstance` and `EventDetail`
(`src/core/services.ts:61-81`) with global ids, `Sourced<…>`, `alarmsMinutesBefore` and `transparency` nullable, and
`writable` computed by the core (`!readOnly && (!shared || writableShared ∋ id)`). Write results are
`{account, eventId, calendarId, etag, recurrenceId, gate: AttendeeGate, backupId, outcome}`. `calendar_list_events`
returns `FanoutResult<EventInstance>` plus `skipped` (series shown unexpanded).

### C§7.4 Hard cases

- **All-day vs timed.** All-day is `{date}` with an exclusive end date; timed is `{dateTime, timeZone}`. Start and end
  are of the same kind; a mixed pair is `invalid_input{field:'end'}` before any connector runs.
- **Time zones.** Output: the category converts every timed value to the account's zone (ISO with offset) and keeps the
  event's own IANA zone in `timeZone` (or `null`). Input: an agent `dateTime` without offset is wall time in the given
  `timeZone`, else in the account's zone; with an offset it is converted to wall time in `timeZone` or the account's
  zone. The connector receives wall time, IANA zone and the instant, and picks what its provider needs (Google: wall
  time and zone; Graph: wall time and zone, its `Prefer: outlook.timezone` header asking for UTC on reads).
- **Recurrence.** `rrule` is the canonical RRULE value; `exdates` are recurrence ids. `hooks.validate` runs the D-1
  guard (`validateRrule`) on every write; then the category checks the binding's `cal.recurrence.full` or
  `cal.recurrence.subset:<name>` and refuses anything else with `unsupported{reason:'rrule_not_representable'}` before
  the connector is called. Subset checkers live in `protocols/ical/subsets.ts` (`graph`: Graph's six pattern types).
- **Series and instances.** `local` names a single event or a whole series; an occurrence is `(local, recurrenceId)`
  with the occurrence's *original* start. Connectors map that pair to provider ids (Google `<series>_<basic start>`,
  Graph an `instances` lookup, CalDAV `RECURRENCE-ID`) and never return instance ids. `scope:'this'` needs
  `recurrenceId`; without `cal.scope.instance` it is `unsupported{reason:'capability_missing'}`.
- **Concurrency.** `etag` is required on update, delete and respond. The core compares it with the recorded
  snapshot's `etag` before any write (`conflict` on mismatch) for every connector. `cal.concurrency.strong` means the
  connector also sends `If-Match` (CalDAV, Google); `cal.concurrency.weak` means only the pre-write comparison applies
  (Graph). `respond` on Graph takes no precondition and is weak whatever the binding declares. The etag belongs to
  what was snapshotted: for `scope:'this'` the occurrence's, for `scope:'all'` the series' (`calendar_get_event`
  without `recurrenceId`). CalDAV has one etag for both; Google and Graph do not, and a mismatch is `conflict`.
- **Participants and gated fields.** The category gates before the connector: rule 2 for new attendees (stripped ones
  are removed from `attendees` and never passed), rule 3 over the snapshot's participants for update and delete, rule 4
  for respond. For create, update and delete it records `ctx.outbound({kind:'attendee', mode:'write', allowed,
  notify})`, where `allowed` is the approved set (for update and delete including the snapshot's participants that
  passed rule 3) and `notify` is true when any attendee other than self remains; Google's `sendUpdates` is forced from
  `notify` (`all` or `none`).
- **Respond.** Rule 4 runs over the snapshot's organizer; an event whose organizer is self or absent, or whose
  attendees do not include self, is `gate_refused{reason:'not_invited'}`. The category records
  `ctx.outbound({kind:'attendee', mode:'respond', allowed: <the snapshot's organizer and attendees>, notify: <the
  organizer is not self>})`, and the inspectors apply the respond rule (C§5): the participant set is unchanged and only
  self's status differs, so a co-invitee outside the allowlist does not block a response. Graph's `sendResponse` must
  equal `notify`. Google's forced `sendUpdates` is `none` for a response: what `sendUpdates=all` does on an attendee's
  PATCH (notify only the organizer, or every attendee) is **[unverified]**, so `none` is forced until it is verified.
  `calendar_respond` has `hooks.backup` set to `'snapshot'` and calls `ctx.backup('update')` before the connector's
  `respond` is called, so the `overwrites` PATCH finds its snapshot backed up (a connector that re-reads the item on
  the snapshot route inherits that mark, C§3).
- **Idempotent create.** `clientEventId` is `ctx.clientId('base32hex')` (computed by the core before `run`), 26
  characters of `[0-9a-v]`. Google uses it as
  the event id, Graph as `transactionId`, CalDAV as the resource name and UID (`<id>.ics`, `<id>@pyramid`). A create
  that finds the id taken (Google 409, CalDAV 412 on `If-None-Match: *`) GETs that event and returns it as the result.
- **Shared and read-only calendars.** The connector reports `readOnly` and `shared`; the core decides `writable` with
  the binding's `writableShared` list, on the calendar given for create and on the recorded snapshot's `container`
  otherwise (`readonly_calendar`, `gate_refused{reason:'shared_calendar'}`). The write route's `owner` capture must
  equal that snapshot's `owner` (C§3), so the checked calendar is the one written. Graph's snapshot takes the owner
  from the body (`$expand=calendar`, `/calendar/id`) because whether Graph rejects a
  `/me/calendars/{id}/events/{id}` path whose calendar segment is not the event's calendar is **[unverified]**; the
  write's event id must equal the snapshotted one either way.
- **Expansion.** `cal.list.clientExpand` connectors expand with `protocols/ical` under `h.budget.expansionIterations`
  and return an unexpandable series once with `recurrenceUnexpanded: true`. `cal.list.serverExpand` connectors never
  set it.

## C§8 Contacts data model and connector interface

```ts
// src/categories/contacts/dto.ts
export const LabeledDto = z.object({ value: RawText(254), label: RawText(64).nullable() }).strict();
export const PostalAddressDto = z.object({ label: RawText(64).nullable(), street: RawText(200), city: RawText(200),
  region: RawText(200), postalCode: RawText(200), country: RawText(200) }).strict();
export const BirthdayZ = z.string().regex(/^(\d{4}-\d{2}-\d{2}|--\d{2}-\d{2})$/);   // '--MM-DD': no year
export const ContactFieldsDto = z.object({
  fullName: RawText(200), given: RawText(200), family: RawText(200), middle: RawText(200),
  prefix: RawText(200), suffix: RawText(200),
  nickname: RawText(200).nullable(), organization: RawText(200).nullable(),
  department: RawText(200).nullable(), title: RawText(200).nullable(),
  emails: z.array(LabeledDto).max(20), phones: z.array(LabeledDto).max(20),
  urls: z.array(LabeledDto).max(20), addresses: z.array(PostalAddressDto).max(20),
  birthday: BirthdayZ.nullable(), note: RawText(10_000).nullable(), groups: z.array(RawText(200)).max(50),
}).strict();

export const AddressBookDto = z.object({ local: LocalIdZ, name: RawText(200), isDefault: z.boolean(), readOnly: z.boolean() }).strict();
export const ContactSummaryRawDto = z.object({          // what the core index stores (card_index2)
  local: LocalIdZ, etag: EtagZ, fullName: RawText(200), organization: RawText(200).nullable(),
  emails: z.array(RawText(254)).max(20), phones: z.array(RawText(64)).max(20), isGroup: z.boolean(),
}).strict();
export const ContactSyncPageDto = z.object({
  upserts: z.array(ContactSummaryRawDto).max(500), deletes: z.array(LocalIdZ).max(500),
  state: PositionZ,                                     // resume point (sync token, etag listing offset)
  complete: z.boolean(),                                // false: call again with `state`
}).strict();
export const ContactRawDto = z.object({
  local: LocalIdZ, etag: EtagZ.nullable(), fields: ContactFieldsDto, isGroup: z.boolean(),
  provenance: z.boolean().nullable(),                   // created by the gateway (either marker); null without contacts.provenance.marker
}).strict();
export const ContactSnapshot = z.object({ provenance: z.boolean().nullable(), fields: ContactFieldsDto }).strict();   // vcard-contact parse

export const CheckedContactFieldsDto = ContactFieldsDto.omit({ groups: true }).partial()
  .required({ fullName: true });                        // create: validated, protection-checked, duplicates refused
export const CheckedContactPatchDto = z.object({
  replace: ContactFieldsDto.omit({ groups: true }).partial(),   // own cards: anything; foreign cards: empty identity fields only
  add: z.object({ emails: z.array(LabeledDto).max(20), phones: z.array(LabeledDto).max(20),
                  urls: z.array(LabeledDto).max(20), addresses: z.array(PostalAddressDto).max(20) }).partial().strict(),
}).strict();

export interface ContactsConnector {
  books(o?: { fresh?: boolean }): Promise<AddressBookDto[]>;
  sync(book: LocalId, state: Json | null): Promise<ContactSyncPageDto>;
  get(id: LocalId): Promise<ContactRawDto>;
  snapshot(id: LocalId): Promise<void>;                 // one GET on a `snapshot` route (parse: vcard-contact)
  create?(book: LocalId, f: CheckedContactFieldsDto, o: { clientContactId: string }): Promise<{ id: LocalId; etag: string | null }>;
  update?(id: LocalId, etag: string, patch: CheckedContactPatchDto): Promise<{ etag: string | null }>;
  delete?(id: LocalId, etag: string): Promise<void>;
}
```

`books`, `sync`, `get`, `snapshot` are read and required; `create`, `update`, `delete` are write and optional. Tools
keep today's inputs and outputs (`src/mcp/schemas.ts:217-261`, `src/core/services.ts:94-115`) with `c2.` ids,
`Sourced<…>`, and `createdByBridge: boolean | null` (`null` = unknown, treated as foreign). New contacts go to the
account's default address book; there is no address-book parameter.

**Hard cases.** Search never calls the provider: `contacts_search` reads the core index, which `sync` fills (D§10.3);
a source whose index is incomplete is `approximate` with `reason:'index_building'`. `clientContactId` is
`ctx.clientId('uuid')` (uppercase; computed before `run`), used as resource name and `UID`. CardDAV update and delete
routes declare `item` (the card) and `owner` (the address-book collection), matching the card GET that `snapshot`
issues on a snapshot route with `owner: 'path'`. Partial birthdays (`--MM-DD`) need
`contacts.birthday.partial`; labels other than `home`, `work`, `mobile`, `main`, `other` need `contacts.labels.free`;
either missing gives `unsupported{reason:'capability_missing'}` on write. `update` is strong-concurrency only (CardDAV
`If-Match`; Google People's etag): a provider without a token cannot implement it. Protection (SEC-46, SEC-61) runs in
the category on `ContactSnapshot`, and `vcard-contact` repeats it on the wire.

**Provenance (decision 28, D§10.3, SEC-113).** For CardDAV, `provenance` is `true` iff the card has an ungrouped
`X-ICLOUD-MCP-BRIDGE` or `X-PYRAMID-CREATED` line (property name case-insensitive) whose value is `1` after unescaping
and trimming. Both markers are recognized forever, by `protocols/vcard` (and before P4a by `src/contacts/vcard-map.ts`)
from D0 on. `create` writes `X-PYRAMID-CREATED:1` (from D4c-contacts) and never the old marker. `update` never adds,
removes or changes a provenance line, on any card: an old-marker card keeps `X-ICLOUD-MCP-BRIDGE:1`, and a card with no
marker never gains one. `vcard-contact` refuses an update body whose provenance lines differ from the snapshot's, with
`internal{inspector_refused}`.

## C§9 Capability vocabulary

Only capabilities that change behaviour are kept. Each has one of four effects: **tool** (a binding without it cannot
serve the tool; the tool is listed only if some visible binding can), **param** (a parameter is emulated by the
category, marking the source `approximate`, or refused with `unsupported{reason:'capability_missing'}`), **field** (a
result field changes), or **gate** (a safety decision changes). `manifest.capabilities()` returns them; a failed probe
falls back to `baseCapabilities` (D§14); `accounts_list` shows them per binding.

| Capability | Effect | Without it |
|---|---|---|
| `mail.containers.folders` / `mail.containers.labels` (exactly one) | field, gate | labels: `containerIds` may hold several; `moveTo` = add label, remove `INBOX`; label additions checked against protected roles |
| `mail.ids.stable` | field | `update` may return `newId`; old ids may answer `stale_id` |
| `mail.search.substring` | param | text, from, to and subject sources are `approximate` |
| `mail.search.unread`, `mail.search.flagged` | param (emulate) | the category filters on `flags`; short pages; `approximate` |
| `mail.search.ordered` | param (emulate) | the category sorts each page; the source is `approximate` across pages |
| `mail.update.move` | param (refuse) | `moveTo` is `unsupported` (`trash` still works) |
| `mail.draft` | tool, gate | `mail_draft` not served; a send that must become a draft is `gate_refused{reason:'draft_unavailable'}` |
| `mail.send` (set iff the manifest has `send`) | tool | `mail_send` not served; config `ops.send` raises `ops_unsupported` |
| `mail.sentCopy.client` / `mail.sentCopy.server` | field | `sentCopy` is `null` |
| `cal.list.clientExpand` / `cal.list.serverExpand` (exactly one) | field | serverExpand: no `skipped`, no `recurrenceUnexpanded`, no expansion budget used |
| `cal.search.text` | param (emulate) | the category matches summary, location and description of returned instances |
| `cal.recurrence.full` / `cal.recurrence.subset:<name>` (exactly one) | param (refuse) | an RRULE outside the subset is `unsupported{reason:'rrule_not_representable'}` |
| `cal.scope.instance` | param (refuse) | `scope:'this'` is `unsupported` |
| `cal.concurrency.strong` / `cal.concurrency.weak` (exactly one) | gate, field | weak: only the pre-write comparison; disclosed in `accounts_list` |
| `cal.respond` | tool | `calendar_respond` not served for that binding |
| `cal.alarms`, `cal.transparency` | param (refuse), field | the parameter is `unsupported`; the result field is `null` |
| `contacts.provenance.marker` (the connector reports provenance: for CardDAV, either `X-ICLOUD-MCP-BRIDGE:1` or `X-PYRAMID-CREATED:1`; for a REST provider, a `pyramid-created` field) | gate, field | `createdByBridge` is `null`; every card is treated as foreign (add-only) |
| `contacts.birthday.partial`, `contacts.labels.free` | param (refuse) | `--MM-DD` birthdays, or labels outside the fixed five, are `unsupported` |

Considered and dropped, with the reason: `mail.flags.*` and `mail.roles.*` (a `null` value says it);
`mail.attachments.readText` and `mail.reply.threaded` (every provider is re-parsed from MIME, and the core composes
threading headers); `mail.send.confirmed` (follows from the recipe); `cal.write.*`, `contacts.write` (ops);
`cal.invites.suppressible` (stripped attendees never reach any connector); `cal.create.idempotent` (required of every
connector); `contacts.books.multiple`, `contacts.search.*`, `contacts.sync.*` (the core index); `contacts.groups`
(read-only field).

## C§10 Errors, reasons and statuses

Codes are today's `ErrorCode` set (`src/core/errors.ts:3-5`); none is added. Reasons are a closed list per code.
"Raised by": **core** (gateway, handles, state), **cat** (category code), **conn** (connector, usually through
`statusToError`). Error messages lose "iCloud" in P10 and gain account-neutral hints.

| Code | Reasons | Raised by | Agent should |
|---|---|---|---|
| `invalid_input` | `unknown_field`, `unknown_account`, `no_matching_accounts`, `too_many_targets`, `cross_account_reference`, the zod refinements (`no_action`, `move_and_trash`, `duplicate_ids`, `recurrence_id_required`, `too_many_recipients`, `reply_and_forward`, `no_recipients`, `id_and_etag`, `no_fields`, `name_required`); `field:'cursor'` | core, cat | fix the input; call `accounts_list` for accounts; narrow with `accounts`/`tags` |
| `not_found` | — (`field` names the reference) | core (container resolution), conn | search or list again |
| `stale_id` | `legacy_format`; none (an IMAP id after UIDVALIDITY changed) | core, conn | search again for fresh ids |
| `conflict` | — | core (etag vs snapshot), conn (412, 409) | fetch again; retry with the new etag |
| `gate_refused` | `participants_not_allowlisted`, `organizer_not_allowlisted`, `shared_calendar`, `participant_mismatch`, `protected_folder`, `not_invited`, `draft_unavailable`, `draft_only`, `contact_point_protected`, `duplicate_contact_name` | cat, core (inspector) | do not retry; tell the owner |
| `readonly_calendar` | — | cat | choose a writable calendar |
| `daily_cap_reached` | the quota action (`send`, `mail-trash`, …); `limit` | cat (via `ctx.quota`) | stop until the next UTC day |
| `busy` | — | core (IMAP lease) | retry in a few seconds |
| `rate_limited` | `retryAfterSec` | core (login quota, `RL_MCP`), conn (429) | retry after the delay |
| `too_large` | `backup_too_large`; none | core (render, response caps), cat | lower `limit` or `maxChars` |
| `unsupported` | `capability_missing`, `rrule_not_representable`, `folder_role_missing` | cat | drop that parameter for that account |
| `upstream_unavailable` | `deadline`, `connector_output_invalid`, `redirect_rejected`, `forbidden`, `malformed`, `upstream_status`, `unexpected_status`, `connect_failed` | core, conn | retry later; other sources are unaffected |
| `upstream_auth_failed` | `linked_auth` (OAuth); none (password) | core, conn (401) | tell the owner to re-link or renew the password |
| `circuit_open` | — | core | tell the owner (reset on the owner page) |
| `disabled` | `read_only` (also raised at the P2 binding-policy accessor on write and send paths), `op_disabled`, `insufficient_scope`, `account_not_linked` | core | not possible for this account; tell the owner |
| `outcome_unknown` | — (hint names what to check) | core (send, IMAP writes), conn (a write sent, response lost) | check the current state before any retry |
| `in_progress` | — | core (idempotency) | retry with the same key shortly |
| `internal` | `route_refused`, `host_refused`, `gate_missing`, `inspector_refused`, `snapshot_missing`, `backup_missing`, `read_session`, `session_closed`, `secret_slot`, `cache_refused`, `backup_failed`, `state_unavailable`, `state_method_missing`, `policy_unavailable` (the effective policy cannot be computed on a write or send path; nothing is sent, saved or written) | core | report the `correlationId`; do not retry blindly |

`RecipientGate` (`src/core/gate.ts:7-9`) gains the draft reason `draft_only`; `AttendeeGate` is unchanged. Reason
precedence for recipients: invalid allowlist, then `draft_only`, then not allowlisted. With draft-only set, an
invitation response is refused with `gate_refused{reason:'draft_only'}` whenever an organizer other than self remains.

**Binding status** (per category in `accounts_list`; the account's `status` is the worst over its visible bindings, in
this order): `config_problem` › `circuit_open` › `relink_required` › `not_linked` › `insufficient_scope` › `ok`.
`not_linked`: an OAuth account with no link; `relink_required`: a link refused (excess scope, unseal failure, a legacy
row, D§8.6); `insufficient_scope`: the link lacks a scope some enabled op needs (that op gives
`disabled{reason:'insufficient_scope'}`, others work).

**Source status** in every fan-out result:

```ts
export interface SourceStatus extends SourceLabel {
  readonly label: string;
  readonly status: 'ok' | 'error' | 'timeout' | 'truncated';    // truncated: cut by its structural budget
  readonly code?: ErrorCode; readonly reason?: string; readonly hint?: string;   // status 'error' only
  readonly returned: number; readonly more: boolean;
  readonly approximate?: true;                                  // emulated parameter or index_building
}
export interface FanoutResult<T> {
  readonly items: readonly Sourced<T>[]; readonly sources: readonly SourceStatus[];
  readonly partial: boolean;                                    // some source not 'ok'; isError only if all failed
  readonly nextCursor: string | null;
}
```

**Config problem codes** are the D§7.3 table: `account_id_invalid`, `account_id_duplicate`, `tag_undeclared`,
`tags_invalid`, `connector_unknown`, `connector_category_mismatch`, `connector_settings_invalid`, `host_invalid`,
`host_forbidden`, `secret_name_invalid`, `secret_missing`, `secret_reserved`, `oauth_app_invalid`, `oauth_app_unknown`,
`auth_kind_mismatch`, `policy_invalid`, `ops_unsupported`, `fanout_cap_invalid`, `legacy_env_restricting` (info), and
`config_invalid` (the file's top level fails the schema: no accounts and no synthesis; also raised with `account` or
`category`, dropping only that account or binding, for a malformed part with no dedicated code: a bad label, an
unknown key, a bad address, alias or time zone, a malformed `auth` or `ops` shape). `oauth_app_invalid` is raised once
with no fields and once per account that uses the app; `fanout_cap_invalid` covers a fractional, out-of-range (not
1..12) or non-numeric global cap, uses 8, and leaves the rest of the file validated. Each is reported as a
`ConfigIssue`, `{ code, account?, category?, tag?, variable? }` (today's code already has a different type named
`ConfigProblem`). `variable` carries an environment variable **name**, for the legacy-variable checklist. An issue never
carries a configured value, and `account` appears only when the id itself is valid.

**Auth kinds** use one vocabulary, `password`, `oauth2`, `custom`, in `AuthDecl.kind`, `AccountSpec.auth.kind` and on
the owner page. `auth_kind_mismatch` fires when an account's kind differs from its connector's.

## C§11 Helpers

Connectors may import only `src/gateway/kit.ts` (values) and `src/gateway/contract.ts` (types) from the gateway
(SEC-75). Everything else here is core. `src/gateway/kit.ts` does not exist until the mail category step (P4c); this
section specifies it ahead of time.

```ts
// src/gateway/kit.ts (connector-importable; pure)
export type ConnectorOf<C extends CategoryId> =
  (typeof CATEGORIES)[C] extends CategoryModule<C, infer Conn, string> ? Conn : never;
export function defineConnector<C extends CategoryId, S>(
  m: ConnectorManifest<C, ConnectorOf<C>, CapabilityOf<C>, S>): ConnectorManifest<C, ConnectorOf<C>, CapabilityOf<C>, S> {
  return m;                                            // typing only; registry.test.ts validates the rest
}
/** Maps a non-2xx response to the shared error; null for 2xx and 304. Connectors map provider-specific bodies first. */
export function statusToError(res: HttpResponse, o: { notFound?: 'not_found' | 'stale_id' } = {}): BridgeError | null {
  const s = res.status;
  if ((s >= 200 && s < 300) || s === 304) return null;
  if (s === 401) return new BridgeError('upstream_auth_failed');      // the core adds reason linked_auth for OAuth
  if (s === 404 || s === 410) return new BridgeError(o.notFound ?? 'not_found');
  if (s === 409 || s === 412) return new BridgeError('conflict');
  if (s === 413) return new BridgeError('too_large');
  if (s === 429) return new BridgeError('rate_limited', { retryAfterSec: retryAfterSec(res.headers['retry-after']) });
  if (s === 403) return new BridgeError('upstream_unavailable', { reason: 'forbidden' });
  return new BridgeError('upstream_unavailable', { reason: s >= 500 ? 'upstream_status' : 'unexpected_status' });
}
/** Seconds from a Retry-After header: delta-seconds, or an HTTP date minus now; clamped to 1..3600; 60 when absent
 *  or unparseable. */
export function retryAfterSec(header: string | undefined): number;
export function json(res: HttpResponse): { readonly [k: string]: Json };   // non-object or bad UTF-8 → upstream_unavailable{malformed}
export function jsonBody(v: Json): string;                                 // JSON.stringify of plain data
export function asLocal(s: string): LocalId;                               // LOCAL_ID_RE or upstream_unavailable{malformed}
export function packLocal(...parts: readonly string[]): LocalId;           // encodeURIComponent each part, joined by '/'
export function unpackLocal(id: LocalId, n: number): string[] | null;      // the inverse; null if not exactly n parts
export function basicRecurrenceId(r: RecurrenceId): string;                // '2026-11-14T18:00:00Z' → '20261114T180000Z'
export function recurrenceIdOf(t: { date?: string; dateTime?: string }): RecurrenceId;   // an original start → UTC form
export { BridgeError } from '../core/errors';
// src/gateway/dto-common.ts (re-exported by each category's dto.ts)
export const ConnectorPageZ = <T extends z.ZodType>(item: T) => z.object({ items: z.array(item).max(500),
  next: PositionZ.nullable(), positions: z.array(PositionZ).optional() }).strict();
// src/protocols/ical/recurrence-lines.ts
export function splitRecurrence(lines: readonly string[]): { rrule: string | null; exdates: RecurrenceId[] };
```

```ts
// core helpers (not importable by connectors); src/gateway/category-kit.ts re-exports them for category code
export function untrusted(raw: string, maxChars: number): UntrustedText;   // src/core/content.ts:76, unchanged; SEC-111
export function defineCategory<C extends string, Conn, Cap extends string>(m: CategoryModule<C, Conn, Cap>) { return m; }
export function defineConfig<const T extends PyramidConfig>(c: T): T { return c; }       // src/config/schema.ts
export const GlobalIdZ = (kind: IdKindName) => z.string().regex(globalIdRegex(kind));  // gateway/ids.ts, from the registry
export function encodeGlobalId(letter: string, account: AccountId, local: LocalId): string;   // `${letter}2.${account}.${b64url(local)}`
export function decodeGlobalId(s: string): { letter: string; account: AccountId; local: LocalId } | null;
/** First 16 bytes of sha-256("pyramid-client-id\n" + tool + "\n" + account + "\n" + key) as base32hex (26 chars,
 *  lowercase) or as an uppercase UUID; 16 random bytes when key is null. Asynchronous (crypto.subtle.digest): the core
 *  awaits it for both formats before `run` and serves the results through the synchronous `ctx.clientId` (C§2.2). */
export function deriveClientId(tool: string, account: AccountId, key: string | null, f: 'base32hex' | 'uuid'): Promise<string>;
/** Calls a Durable Object method; a missing method (deploy skew) becomes internal{state_method_missing}, never a fallback.
 *  A real RPC stub reports typeof stub.anything === 'function' for every name, so the helper recognizes the runtime's
 *  rejection (TypeError: The RPC receiver does not implement "<name>".), and a non-function property on a plain object,
 *  and rethrows every other error unchanged. */
export async function stateCall<M extends keyof BridgeStateApi>(stub: BridgeStateApi, m: M,
  ...args: Parameters<BridgeStateApi[M]>): Promise<Awaited<ReturnType<BridgeStateApi[M]>>>;
/** src/state/state-keys.ts (pure; imported by the real object and by the test fake). Global → `<action>@g`, tag →
 *  `<action>@t:<tag>`, account → `<action>@a:<account>`, except the legacy account `icloud`, which keeps the bare
 *  `<action>` key (D§8.4). */
export function quotaKeyFor(scope: 'global' | `tag:${Tag}` | `account:${AccountId}`, action: QuotaAction): string;
/** Multi-scope quota method of the state API (frozen once shipped; ships in D2 with no caller). 1 to 32 items with
 *  distinct daily keys; a null limit counts without capping; all rows are read first and nothing is written if any
 *  capped item would exceed its limit. Shares rows with the single-key methods. */
export type ConsumeQuotasResult =
  | { readonly allowed: true; readonly used: number[] }
  | { readonly allowed: false; readonly index: number; readonly used: number[]; readonly limit: number };
// BridgeStateApi: consumeQuotas(items: readonly { key: string; amount: number; limit: number | null }[]): Promise<ConsumeQuotasResult>;
/** Per-account methods of the state API shipped in D3 (schema v4), each with no caller until P4b (D§13.1). Frozen once
 *  shipped. `icloud` is the legacy account: the circuit methods delegate to the breaker state in the `control` row (its
 *  `circuits` row holds only health columns); the contact-index methods delegate to the existing `card_index` table
 *  unchanged; the link methods refuse it; `recordAudit` and `putBackup` store NULL for it and their outputs carry
 *  `account` only when it is non-null. Bounds: at most 256 `circuits` rows, 64 `links` rows, and 64 DISTINCT accounts
 *  (not counting `icloud`) holding rows in the contact index `card_index2` (rows per account are unbounded, as in today's
 *  index; an account whose rows were all deleted frees its place). */
// BridgeStateApi (circuit and health):
//   checkCircuitFor(account: AccountId, fp: string): Promise<CircuitStatus>;
//   noteAuthFor(account: AccountId, outcome: 'ok' | 'failed', fp: string): Promise<CircuitStatus>;   // the circuit state
//                                                       // after this outcome (not void); health records only auth
//                                                       // outcomes: last_ok_at; last_error_code 'upstream_auth_failed' + time
//   resetCircuitFor(account: AccountId): Promise<void>;
//   healthFor(accounts: readonly AccountId[]): Promise<AccountHealth[]>;   // 1 to 32 distinct accounts, one consistent
//                                                       // snapshot, results in input order
// BridgeStateApi (links; `provider` is 'microsoft' | 'google', never a legacy account id; `scopes` are 1 to 32 tokens,
// stored sorted and de-duplicated):
//   linkGet(account: AccountId): Promise<StoredLink | null>;
//   linkPut(account: AccountId, provider: 'microsoft' | 'google', address: string, sealed: string,
//           scopes: readonly string[]): Promise<Omit<StoredLink, 'sealed'>>;   // the link's metadata record (account,
//                                                       // provider, address, linkId, scopes, linkedAt, updatedAt), not just a link id
//   linkRotate(account: AccountId, linkId: string, sealed: string): Promise<boolean>;   // compare-and-swap on the link id,
//                                                       // exactly like today's rotation; false when the link is no longer current
//   linkDelete(account: AccountId, linkId?: string): Promise<boolean>;   // with linkId: only if that link is still
//                                                       // current, so a late refusal never deletes a newer re-link
//   linkList(): Promise<Omit<StoredLink, 'sealed'>[]>;   // never returns sealed tokens
// BridgeStateApi (contact index; rows of `account`, same shape as today's card_index logic):
//   cardIndex2Get(account: AccountId, collection: string): Promise<IndexedCard[]>;
//   cardIndex2Apply(account: AccountId, collection: string, upserts: readonly IndexedCard[], deletes: readonly string[]): Promise<void>;
//                                                       // for an account other than icloud, clears only rows of the same
//                                                       // account in other collections; at most 64 distinct accounts
//                                                       // (icloud not counted) hold rows: the first apply of a further
//                                                       // account throws; rows per account are unbounded
// BridgeStateApi: `recordAudit` and `putBackup` keep their single entry-object argument; the optional `account?: AccountId`
// is a PROPERTY of that entry object, not an extra positional argument.
/** Shipping later (the tables exist from v4 and stay unused until then; D§13.1): `cursorPut` and `cursorTake` ship with
 *  D4c-contacts, one deploy before D6 calls them; `grantViewGet` and `grantViewPut` ship with D6, one deploy before D7a
 *  calls them; an account-purge method ships one deploy before the phase that first lets an account be removed. Their
 *  signatures are not part of this contract yet, because a shipped method's signature cannot change and two semantics are
 *  open (whether taking a cursor consumes it; how many grant views are kept per authorization and when they expire). */
/** The storage key for one account and concern: today's bare keys for 'icloud' (D§13.5), suffixed keys otherwise. */
export function storageKeyFor(account: AccountId, c: { quota: QuotaAction } | { lease: 'imap' | 'smtp' } | { cache: string }
  | { logins: true } | { idem: { tool: string; key: string } }): string;
export function translateStoredV1(id: string): string | null;   // m1./k1./e1./c1. → m2./k2./e2./c2.icloud.…; else null
export function parseIcsParticipants(body: Uint8Array): ParticipantSet | null;          // protocols/ical/participants.ts
export function parseGoogleEventParticipants(body: Uint8Array): ParticipantSet | null;  // categories/calendar/inspectors.ts
export function parseGraphEventParticipants(body: Uint8Array): ParticipantSet | null;
/** k-way merge of per-container pages inside one account (calendar_list_events over several calendars); the
 *  composite position is {[container LocalId]: position | 'done'} plus the skip count, as for accounts (D§9.5). */
export function mergePages<T>(pages: Readonly<Record<string, ConnectorPage<T>>>, m: MergeSpec<T>, limit: number): ConnectorPage<T>;
```

| Concern | `icloud` | any other account |
|---|---|---|
| quota | `<action>` (`send`, `drafts`, …); the validators reject its suffixed forms | `<action>@a:<account>` (plus `@g`, `@t:<tag>` scopes, D§8.4) |
| lease | `imap`, `smtp`; the validators reject `imap@icloud` and `smtp@icloud` | `imap@<account>`, `smtp@<account>` |
| IMAP logins | `imap-logins` | `imap-logins@a:<account>` |
| connector cache | `mail:folders`, `dav:caldav`, `dav:carddav` for those keys | `c:<account>:<connector>:<key>` |
| idempotency | `tool:key` | `tool:account:key` |

Test helpers (`test/kit/`): `FakeHttp` (C§15), `fakeHandles(manifest, o)` building `ConnectorHandles` around the
real route checker, `scriptedImap(steps)` over `test/fakes/scripted-transport.ts`, and `FakeClock`.

## C§12 Skeleton: a Google Calendar REST connector

Provider facts are from Google's Calendar API v3 reference (events, calendarList, version resources); the
`sendUpdates` values, client-chosen base32hex ids and `If-Match`/412 behaviour were checked against that reference
while preparing this design. What `sendUpdates` does on an attendee's own PATCH is not documented there and is
**[unverified]**, so the core forces `none` for responses (C§7.4).

```ts
// src/connectors/google-calendar/index.ts
import type { ConnectorHandles, HttpMethod, HttpRequest, Json, LocalId, RecurrenceId } from '../../gateway/contract';
import { asLocal, basicRecurrenceId, BridgeError, defineConnector, json, jsonBody, packLocal, recurrenceIdOf,
  statusToError, unpackLocal } from '../../gateway/kit';
import { splitRecurrence } from '../../protocols/ical/recurrence-lines';
import { CalendarSettingsBase, type CalendarConnector, type CalWriteDto, type EventInstanceDto,
  type GatedEventFieldsDto, type TimeInDto } from '../../categories/calendar/dto';

type GTime = { date?: string; dateTime?: string; timeZone?: string };
type GPerson = { email: string; displayName?: string; responseStatus?: string; self?: boolean; optional?: boolean };
type GEvent = { id: string; etag?: string; status?: string; summary?: string; location?: string; description?: string;
  htmlLink?: string; start: GTime; end: GTime; recurrence?: string[]; recurringEventId?: string; originalStartTime?: GTime;
  organizer?: GPerson; attendees?: GPerson[]; transparency?: string;
  reminders?: { useDefault?: boolean; overrides?: { method: string; minutes: number }[] } };
type GList<T> = { items?: T[]; nextPageToken?: string };   // provider JSON is cast; the DTO parse is the check

const CAPS = ['cal.list.serverExpand', 'cal.recurrence.full', 'cal.concurrency.strong', 'cal.scope.instance',
  'cal.respond', 'cal.search.text', 'cal.alarms', 'cal.transparency'] as const;
const EV = '/calendar/v3/calendars/(?<cal>[^/]{1,512})/events';
const ITEM = `${EV}/(?<item>[A-Za-z0-9_]{5,1100})`;            // base32hex ids; instances add _<basic start>
const SEND = { allowed: [], forced: { sendUpdates: 'calendar.sendUpdates' } } as const;
const PART: Record<string, EventInstanceDto['myPartStat']> =
  { needsAction: 'needs-action', accepted: 'accepted', declined: 'declined', tentative: 'tentative' };
const GPART = { accepted: 'accepted', declined: 'declined', tentative: 'tentative' } as const;

export const googleCalendar = defineConnector({
  id: 'google-calendar', category: 'calendar', label: 'Google Calendar', contract: 1,
  settings: CalendarSettingsBase,
  auth: { kind: 'oauth2', provider: 'google', scopes: {
    read: ['https://www.googleapis.com/auth/calendar.readonly'],
    write: ['https://www.googleapis.com/auth/calendar.events'] } },
  egress: { http: [{ name: 'api', host: { fixed: 'www.googleapis.com' }, auth: 'bearer', routes: [
    { name: 'calendars', method: 'GET', path: '/calendar/v3/users/me/calendarList', class: 'read',
      query: { allowed: ['pageToken', 'maxResults'] } },
    { name: 'list', method: 'GET', path: EV, class: 'read', query: { allowed:
      ['singleEvents', 'orderBy', 'timeMin', 'timeMax', 'timeZone', 'q', 'pageToken', 'maxResults'] } },
    { name: 'get', method: 'GET', path: ITEM, class: 'read', item: 'item', owner: 'cal', query: { allowed: ['timeZone'] },
      snapshot: { owner: 'path', etag: { json: '/etag' }, parse: 'google-event-json' } },
    { name: 'insert', method: 'POST', path: EV, class: 'write', query: SEND, inspect: 'google-event-json',
      headers: ['content-type'], maxBodyBytes: 65_536 },
    { name: 'patch', method: 'PATCH', path: ITEM, class: 'write', item: 'item', owner: 'cal', query: SEND,
      inspect: 'google-event-json', requiresSnapshot: true, overwrites: true, headers: ['content-type', 'if-match'],
      maxBodyBytes: 65_536 },
    { name: 'delete', method: 'DELETE', path: ITEM, class: 'write', item: 'item', owner: 'cal', query: SEND,
      requiresSnapshot: true, overwrites: true, headers: ['if-match'] },
  ] }] },
  limits: { concurrency: 3, requestMs: 20_000, maxResponseBytes: 2_097_152 },
  baseCapabilities: CAPS,
  capabilities: async () => CAPS,                                 // nothing to probe
  create: (h) => connector(h),
});

function connector(h: ConnectorHandles<unknown>): CalendarConnector {
  const call = async (route: string, method: HttpMethod, path: string, o: Partial<HttpRequest> = {}) => {
    const res = await h.http({ ...o, route, method, path });
    const err = statusToError(res);                             // 412 → conflict, 404/410 → not_found, 429 → rate_limited
    if (err !== null) throw err;
    return res;
  };
  const evPath = (cal: string, ev?: string) => `/calendar/v3/calendars/${encodeURIComponent(cal)}/events${ev ? `/${ev}` : ''}`;
  const target = (id: LocalId, rid: RecurrenceId | null) => {    // series id + recurrence id → Google instance id
    const p = unpackLocal(id, 2);
    if (p === null) throw new BridgeError('not_found');
    return { cal: p[0]!, ev: rid === null ? p[1]! : `${p[1]}_${basicRecurrenceId(rid)}` };
  };
  const time = (t: GTime) => (t.date !== undefined ? { date: t.date } : { dateTime: t.dateTime ?? '', timeZone: t.timeZone ?? null });
  const gTime = (t: TimeInDto): Json => ('date' in t ? { date: t.date } : { dateTime: t.dateTime, timeZone: t.timeZone });
  const person = (p: GPerson) => ({ email: p.email, name: p.displayName ?? null, partStat: PART[p.responseStatus ?? ''] ?? null,
    role: p.optional === true ? 'opt-participant' : 'req-participant' });
  const toDto = (cal: string, e: GEvent): EventInstanceDto => ({
    local: packLocal(cal, e.recurringEventId ?? e.id),            // never an instance id
    calendar: asLocal(cal), etag: e.etag ?? null,
    recurrenceId: e.originalStartTime ? recurrenceIdOf(e.originalStartTime) : null,
    isRecurring: e.recurringEventId !== undefined || e.recurrence !== undefined,
    start: time(e.start), end: time(e.end), summary: e.summary ?? '', location: e.location ?? null,
    status: e.status === 'confirmed' || e.status === 'tentative' || e.status === 'cancelled' ? e.status : null,
    organizer: e.organizer ? person(e.organizer) : null, attendees: (e.attendees ?? []).map(person),
    myPartStat: PART[e.attendees?.find((a) => a.self)?.responseStatus ?? ''] ?? null,
  });
  const result = (cal: string, e: GEvent): CalWriteDto => ({ local: packLocal(cal, e.recurringEventId ?? e.id),
    calendar: asLocal(cal), etag: e.etag ?? null, recurrenceId: e.originalStartTime ? recurrenceIdOf(e.originalStartTime) : null });
  const body = (f: GatedEventFieldsDto, extra: Record<string, Json> = {}): string => {
    const b: Record<string, Json> = { ...extra };
    if (f.summary !== undefined) b.summary = f.summary;
    if (f.location !== undefined) b.location = f.location;
    if (f.description !== undefined) b.description = f.description;
    if (f.start !== undefined) b.start = gTime(f.start);         // wall time + IANA zone: Google needs the zone for RRULEs
    if (f.end !== undefined) b.end = gTime(f.end);
    if (f.rrule !== undefined) b.recurrence = f.rrule === null ? [] : [`RRULE:${f.rrule}`];
    if (f.attendees !== undefined) b.attendees = f.attendees.map((a) => ({ email: a.email, ...(a.name ? { displayName: a.name } : {}) }));
    if (f.alarmsMinutesBefore !== undefined) b.reminders = { useDefault: false,
      overrides: f.alarmsMinutesBefore.map((m) => ({ method: 'popup', minutes: m })) };
    if (f.transparency !== undefined) b.transparency = f.transparency;
    return jsonBody(b);
  };
  const CT = { 'content-type': 'application/json' };

  return {
    async listCalendars() {
      const r = json(await call('calendars', 'GET', '/calendar/v3/users/me/calendarList', { query: { maxResults: '250' } })) as unknown as
        GList<{ id: string; summary?: string; summaryOverride?: string; backgroundColor?: string; accessRole?: string; primary?: boolean }>;
      return (r.items ?? []).map((c) => ({ local: asLocal(c.id), name: c.summaryOverride ?? c.summary ?? c.id,
        color: c.backgroundColor ?? null, readOnly: c.accessRole !== 'owner' && c.accessRole !== 'writer',
        shared: c.primary !== true,                              // unknown sharing: every non-primary calendar counts as shared
        isDefault: c.primary === true }));
    },
    async listEvents(q, page) {                                  // server-side expansion; start ascending
      const query: Record<string, string> = { singleEvents: 'true', orderBy: 'startTime', timeMin: q.start, timeMax: q.end,
        timeZone: q.timeZone, maxResults: String(page.limit) };
      if (q.text !== undefined) query.q = q.text;
      if (typeof page.position === 'string' && /^[\w-]{1,1024}$/.test(page.position)) query.pageToken = page.position;
      const r = json(await call('list', 'GET', evPath(q.calendar), { query })) as unknown as GList<GEvent>;
      return { items: (r.items ?? []).map((e) => toDto(q.calendar, e)), next: r.nextPageToken ?? null };
    },
    async getEvent(id, rid) {
      const t = target(id, rid);
      const e = json(await call('get', 'GET', evPath(t.cal, t.ev), { query: { timeZone: h.account.timeZone } })) as unknown as GEvent;
      const rec = splitRecurrence(e.recurrence ?? []);
      return { ...toDto(t.cal, e), description: e.description ?? null, rrule: rec.rrule, exdates: rec.exdates,
        alarmsMinutesBefore: e.reminders?.useDefault === false ? (e.reminders.overrides ?? []).map((o) => o.minutes) : null,
        transparency: e.transparency === 'transparent' ? 'transparent' : 'opaque', url: e.htmlLink ?? null };
    },
    async snapshot(id, rid) {                                     // recorded: item = t.ev, owner = t.cal, etag, participants
      const t = target(id, rid);                                  // 'this' snapshots the occurrence (ev_<start>), 'all' the series
      await call('get', 'GET', evPath(t.cal, t.ev));
    },
    async createEvent(cal, f, o) {                                // idempotent: the client-chosen id
      const res = await h.http({ route: 'insert', method: 'POST', path: evPath(cal), headers: CT, body: body(f, { id: o.clientEventId }) });
      if (res.status === 409) return result(cal, json(await call('get', 'GET', evPath(cal, o.clientEventId))) as unknown as GEvent);
      const err = statusToError(res);
      if (err !== null) throw err;
      return result(cal, json(res) as unknown as GEvent);
    },
    async updateEvent(id, etag, scope, rid, f) {                  // item and owner must equal the recorded snapshot's
      const t = target(id, scope === 'this' ? rid : null);
      const res = await call('patch', 'PATCH', evPath(t.cal, t.ev), { headers: { ...CT, 'if-match': etag }, body: body(f) });
      return result(t.cal, json(res) as unknown as GEvent);
    },
    async deleteEvent(id, etag, scope, rid) {
      const t = target(id, scope === 'this' ? rid : null);
      await call('delete', 'DELETE', evPath(t.cal, t.ev), { headers: { 'if-match': etag } });
      return { local: id, calendar: asLocal(t.cal), etag: null, recurrenceId: scope === 'this' ? rid : null };
    },
    async respond(id, etag, rid, r) {                             // PATCH every attendee unchanged except our own status
      const t = target(id, rid);
      // Re-reads the same item on the snapshot route (recorded again with the same item, owner and etag, so it inherits
      // the backed-up mark that the category's ctx.backup('update') set); the PATCH below must match it, the If-Match catches any change since the category's snapshot, and the inspector's respond
      // mode allows only self's responseStatus to differ (C§5). sendUpdates is forced to 'none' for responses.
      const e = json(await call('get', 'GET', evPath(t.cal, t.ev))) as unknown as GEvent;
      if (!e.attendees?.some((a) => a.self)) throw new BridgeError('gate_refused', { reason: 'not_invited' });
      const attendees = e.attendees.map((a) => (a.self ? { ...a, responseStatus: GPART[r] } : a));
      const res = await call('patch', 'PATCH', evPath(t.cal, t.ev), { headers: { ...CT, 'if-match': etag }, body: jsonBody({ attendees }) });
      return result(t.cal, json(res) as unknown as GEvent);
    },
  };
}
```

**Files created:** `src/connectors/google-calendar/index.ts`; `test/unit/connectors/google-calendar.test.ts` and its
wire script (C§15); one line in `CONNECTORS`. **Concepts touched:** `defineConnector` and the typed `CalendarConnector`;
`oauth2` auth with read and write scopes (the core requests the union and attaches the bearer, D§8.6); a fixed host;
routes with query allowlists; the forced `sendUpdates` query (never set by the connector; `none` for responses); a
`snapshot` route with `item`, `owner` from the path, a JSON-pointer etag and a parser; `requiresSnapshot` and
`overwrites` on writes that declare the same `item` and `owner` captures, so a write can only target the snapshotted
event in the snapshotted calendar; the `google-event-json` inspector in write and respond modes; server-side expansion; the series-plus-`recurrenceId` addressing with instance ids built only inside the
connector; IANA zones in and out; the idempotent create with `clientEventId` and 409 replay; `If-Match` with
`statusToError` mapping 412 to `conflict`; `not_invited` for a respond without an own attendee; static capabilities.

## C§13 Skeleton: the generic IMAP/SMTP connector (Fastmail and iCloud)

```ts
// src/connectors/imap/index.ts
import { z } from 'zod';
import type { ConnectorHandles, ImapFolder, ImapReadSession, ImapSummary, LocalId } from '../../gateway/contract';
import { BridgeError, defineConnector } from '../../gateway/kit';
import { MailRoleZ, type MailConnector, type MailEnvelopeRawDto, type MailRole,
  type MailUpdateResultDto } from '../../categories/mail/dto';
import { resolveRoles } from '../../protocols/imap/folders';    // overrides, then SPECIAL-USE, then names
import { imapLocal } from '../../protocols/imap/local-id';      // box(name) ↔ b64url; message(name, uv, uid) ↔ '<b64>.<uv>.<uid>'
import { flagsDto } from '../../protocols/imap/flags';
import { attachmentsHint, headerFields } from '../../protocols/mime/headers';

export const ImapSettings = z.object({
  imapHost: z.string().max(253), smtpHost: z.string().max(253),   // owner-host rules applied at config load
  smtpPort: z.union([z.literal(465), z.literal(587)]).optional(), // one of egress.smtp.ports; default the first
  maxConnections: z.number().int().min(1).max(3).optional(),      // 1–3, default 2; may only lower limits.imapLeases (3)
  mailboxOverrides: z.partialRecord(MailRoleZ, z.string().min(1).max(200)).optional(),
}).strict();
type S = { mailboxOverrides?: Partial<Record<MailRole, string>> };
const BASE = ['mail.containers.folders', 'mail.search.substring', 'mail.search.unread', 'mail.search.flagged',
  'mail.search.ordered', 'mail.draft', 'mail.send', 'mail.sentCopy.client'] as const;
const Pos = z.object({ uv: z.number().int().positive(), below: z.number().int().min(2) }).strict();

/** Shared by `imap` and its preset `icloud-mail` (CONNECTOR_BASES). */
export const imapCommon = {
  category: 'mail', contract: 1,
  auth: { kind: 'password', protocols: ['imap', 'smtp'] },
  // imapLeases is 3, not 2: today's IMAP_MAX_CONNECTIONS accepts 1..3 (default 2), and the carry-over must not change the live account
  limits: { concurrency: 1, imapLeases: 3, loginsPerMinute: 10, requestMs: 30_000, maxResponseBytes: 6_291_456 },
  send: 'smtp', sentCopy: 'client', baseCapabilities: BASE,
  capabilities: (h: ConnectorHandles<S>) => h.imap!('read', async (s) => {
    const caps = await s.capability();
    return caps.includes('MOVE') || caps.includes('UIDPLUS') ? [...BASE, 'mail.update.move' as const] : [...BASE];
  }),
  create: (h: ConnectorHandles<S>) => imapConnector(h),
} as const;

export const imap = defineConnector({
  ...imapCommon, id: 'imap', label: 'IMAP/SMTP server', settings: ImapSettings,
  egress: { imap: { host: { setting: 'imapHost' } },
            smtp: { host: { setting: 'smtpHost' }, ports: [465, 587], portSetting: 'smtpPort' } },
});

export function imapConnector(h: ConnectorHandles<S>): MailConnector {
  const roles = async (s: ImapReadSession, fresh: boolean) =>
    resolveRoles(await s.folders({ fresh }), h.settings.mailboxOverrides ?? {});
  const roleBox = async (s: ImapReadSession, r: MailRole) => {    // write paths only: always a fresh LIST
    const box = (await roles(s, true))[r];
    if (box === null) throw new BridgeError('unsupported', { reason: 'folder_role_missing' });
    return box;
  };
  const parse = (id: LocalId) => imapLocal.parseMessage(id) ?? (() => { throw new BridgeError('not_found'); })();
  const env = (box: string, uv: number, m: ImapSummary): MailEnvelopeRawDto => ({
    local: imapLocal.message(box, uv, m.uid), containers: [imapLocal.box(box)], receivedAt: m.internalDate,
    headers: headerFields(m.header), flags: flagsDto(m.flags), sizeBytes: m.size,
    hasAttachments: attachmentsHint(m.header), snippet: m.snippet === null ? null : { kind: 'mime', bytes: m.snippet },
  });
  const leaf = (f: ImapFolder) => (f.delimiter === null ? [f.name] : f.name.split(f.delimiter));

  return {
    listContainers: (o) => h.imap!('read', async (s) => {
      const folders = await s.folders({ fresh: o?.fresh === true });   // the core passes fresh: true on write paths
      const byRole = resolveRoles(folders, h.settings.mailboxOverrides ?? {});
      const out = [];
      for (const f of folders) {                                     // one session: commands are sequential
        const selectable = !f.flags.includes('\\noselect');
        const st = selectable ? await s.status(f.name) : null;
        const role = (Object.keys(byRole) as MailRole[]).find((r) => byRole[r] === f.name) ?? null;
        out.push({ local: imapLocal.box(f.name), name: leaf(f).at(-1)!, path: leaf(f), kind: 'folder' as const,
          role, selectable, messages: st?.messages ?? null, unseen: st?.unseen ?? null });
      }
      return out;
    }),
    search: (q, page) => h.imap!('read', async (s) => {
      const box = imapLocal.parseBox(q.container) ?? (() => { throw new BridgeError('not_found', { field: 'folder' }); })();
      const p = Pos.safeParse(page.position);
      if (page.position !== null && !p.success) throw new BridgeError('invalid_input', { field: 'cursor' });
      const pos = p.success ? p.data : null;
      const sel = await s.examine(box, pos === null ? {} : { expectUidValidity: pos.uv });   // changed → stale_id
      const r = await s.search({ from: q.from, to: q.to, subject: q.subject, text: q.text, since: q.since,
        before: q.before, unseen: q.unreadOnly, flagged: q.flaggedOnly, uidBelow: pos?.below }, page.limit);
      const sums = await s.fetchSummaries(r.uids, q.includeSnippets ? { snippetBytes: 16_384 } : {});
      const items = sums.map((m) => env(box, sel.uidValidity, m));
      return { items, positions: items.map((m, i) => ({ uv: sel.uidValidity, below: r.uids[i]! })),
               next: r.more ? { uv: sel.uidValidity, below: r.uids.at(-1)! } : null };
    }),
    fetch: (id, o) => h.imap!('read', async (s) => {
      const { mailbox, uidValidity, uid } = parse(id);
      await s.examine(mailbox, { expectUidValidity: uidValidity });
      const [m] = await s.fetchSummaries([uid]);
      if (m === undefined) throw new BridgeError('not_found');
      const size = m.size ?? (await s.fetchSize(uid));
      const bytes = await s.fetchBody(uid, size !== null && size > o.maxBytes ? { partialBytes: 2_097_152 } : {});
      if (bytes === null) throw new BridgeError('not_found');
      return { kind: 'raw', bytes, envelope: env(mailbox, uidValidity, m) };   // partial bytes: category marks it incomplete
    }),
    update: (ids, c) => h.imap!('write', async (s) => {
      const dest = c.trash ? await roleBox(s, 'trash') : c.moveTo ? imapLocal.parseBox(c.moveTo.local) : null;
      const out: MailUpdateResultDto[] = [];
      for (const id of ids) {                                       // one SELECT per message keeps the skeleton short
        const { mailbox, uidValidity, uid } = parse(id);
        await s.select(mailbox, { expectUidValidity: uidValidity });
        if (c.markRead !== undefined) await s.storeFlags([uid], c.markRead ? '+' : '-', ['\\Seen']);
        if (c.flagged !== undefined) await s.storeFlags([uid], c.flagged ? '+' : '-', ['\\Flagged']);
        const moved = dest === null || dest === mailbox ? null : await s.move([uid], dest);
        const nu = moved?.newUids.find(([from]) => from === uid)?.[1];
        out.push({ local: id, ok: true, error: null, newLocal: moved?.uidValidity && nu ? imapLocal.message(dest!, moved.uidValidity, nu) : null });
      }
      return out;
    }),
    saveDraft: (m) => h.imap!('write', async (s) => {
      const box = await roleBox(s, 'drafts');
      const a = await s.append(box, m.bytes, ['\\Draft', '\\Seen']);
      return { draftId: a === null ? null : imapLocal.message(box, a.uidValidity, a.uid) };
    }),
    saveSentCopy: (m) => h.imap!('write', async (s) => (await s.append(await roleBox(s, 'sent'), m.bytes, ['\\Seen'])) !== null)
      .catch(() => false),                                          // the category reports sentCopy 'failed'
  };
}
```

```ts
// src/connectors/icloud-mail/index.ts: the same code with pinned hosts (decision 18: iCloud is one connector)
import { z } from 'zod';
import { MailRoleZ } from '../../categories/mail/dto';
import { defineConnector } from '../../gateway/kit';
import { imapCommon } from '../imap';
export const icloudMail = defineConnector({
  ...imapCommon, id: 'icloud-mail', label: 'iCloud Mail',
  settings: z.object({ maxConnections: z.number().int().min(1).max(3).optional(),
    mailboxOverrides: z.partialRecord(MailRoleZ, z.string().min(1).max(200)).optional() }).strict(),
  egress: { imap: { host: { fixed: 'imap.mail.me.com' } }, smtp: { host: { fixed: 'smtp.mail.me.com' }, ports: [587] } },
});
```

The same `imap` manifest configured for Fastmail and for iCloud (C§16 types; the live account keeps `icloud-mail`):

```ts
{ id: 'fastmail', label: 'Fastmail', tags: ['personal'], address: 'me@fastmail.example',
  auth: { kind: 'password', username: 'me@fastmail.example', secret: 'FASTMAIL_MAIL_PASSWORD' },
  services: { mail: { connector: 'imap', ops: { read: true, write: true, send: true },
    settings: { imapHost: 'imap.fastmail.com', smtpHost: 'smtp.fastmail.com', smtpPort: 465 } } } },     // 993 + 465 TLS
{ id: 'icloud2', label: 'Second iCloud', tags: ['family'], address: 'kid@icloud.example',
  auth: { kind: 'password', username: 'kid@icloud.example', secret: 'ICLOUD2_APP_PASSWORD' },
  services: { mail: { connector: 'imap', ops: { read: true },
    settings: { imapHost: 'imap.mail.me.com', smtpHost: 'smtp.mail.me.com', smtpPort: 587 } } } },      // 587 STARTTLS
```

**Files created:** `src/connectors/imap/index.ts`, `src/connectors/icloud-mail/index.ts`,
`test/unit/connectors/imap.test.ts` (C§15, against `scriptedImap`). **Concepts touched:** `password` auth over IMAP
and SMTP performed by the core; egress hosts from settings with a constrained port setting; a base connector and a
preset (`CONNECTOR_BASES`); limits lowered by `maxConnections`; a probed capability (`MOVE`/`UIDPLUS`) with a base set;
read and write IMAP sessions and their typed methods; container LocalIds, roles and overrides; the cached folder
listing for reads and `fresh` listings on write paths; resume-after positions
with UIDVALIDITY (`stale_id`); `newLocal` after a move; raw MIME and partial fetches; drafts and the client Sent copy;
no send method (the `smtp` recipe sends).

## C§14 Skeleton: a new `tasks` category

A category is core code (D§16.2). This one has no outbound channel, so it needs no gate, recipe or new policy kind.

```ts
// src/categories/tasks/dto.ts
import { z } from 'zod';
import type { ConnectorPage, LocalId, PageRequest } from '../../gateway/contract';
import { DateZ, EtagZ, Instant, LocalIdZ, RawText } from '../../gateway/dto-common';

export const TaskListDto = z.object({ local: LocalIdZ, name: RawText(200), isDefault: z.boolean() }).strict();
export const TaskDueDto = z.union([z.object({ date: DateZ }).strict(), z.object({ dateTime: Instant }).strict()]);
export const TaskDto = z.object({
  local: LocalIdZ, list: LocalIdZ, etag: EtagZ.nullable(),
  parent: LocalIdZ.nullable(),                           // null without tasks.subtasks
  title: RawText(1024), notes: RawText(8192).nullable(),
  due: TaskDueDto.nullable(),                            // {dateTime} only with tasks.due.time
  completed: Instant.nullable(),
}).strict();
export const TaskQueryDto = z.object({ list: LocalIdZ, dueBefore: DateZ.optional(), includeCompleted: z.boolean() }).strict();
export const TaskFieldsDto = z.object({                  // a patch; checked by the category
  title: z.string().min(1).max(1024).optional(), notes: z.string().max(8192).nullable().optional(),
  due: TaskDueDto.nullable().optional(), completed: z.boolean().optional(),
}).strict();
export const TaskWriteDto = z.object({ local: LocalIdZ, etag: EtagZ.nullable() }).strict();
export type TaskCap = 'tasks.due.time' | 'tasks.subtasks';
export interface TasksConnector {
  lists(o?: { fresh?: boolean }): Promise<z.infer<typeof TaskListDto>[]>;
  search(q: z.infer<typeof TaskQueryDto>, page: PageRequest): Promise<ConnectorPage<z.infer<typeof TaskDto>>>;   // due ascending
  snapshot(id: LocalId): Promise<void>;
  create?(list: LocalId, f: z.infer<typeof TaskFieldsDto>, o: { clientTaskId: string }): Promise<z.infer<typeof TaskWriteDto>>;
  update?(id: LocalId, etag: string, f: z.infer<typeof TaskFieldsDto>): Promise<z.infer<typeof TaskWriteDto>>;
}
```

```ts
// src/categories/tasks/module.ts
import { z } from 'zod';
import { defineCategory, untrusted } from '../../gateway/category-kit';   // core-only helpers (C§11)
import { BridgeError } from '../../core/errors';
import { Line, Text } from '../../mcp/schemas';
import { ConnectorPageZ } from '../../gateway/dto-common';
import type { FanoutToolSpec, LocalId, ResolvedContainer, SingleToolSpec } from '../../gateway/contract';
import { TaskDto, TaskFieldsDto, TaskListDto, TaskQueryDto, TaskWriteDto, type TaskCap, type TasksConnector } from './dto';
import { tasksConformance } from './conformance';
import { googleTaskJson } from './inspectors';               // snapshot parser and body-key allowlist

const ListRef = Line(1500).min(1).describe('A task list id from tasks_list_lists, or "default".');
const SearchInput = z.object({ listId: ListRef.default('default'), dueBefore: z.string().optional(),
  includeCompleted: z.boolean().default(false), limit: z.number().int().min(1).max(100).default(25) }).strict();
const UpsertInput = z.object({ id: Line(1500).optional(), etag: Line(256).optional(), listId: ListRef.default('default'),
  fields: z.object({ title: Line(1024).min(1).optional(), notes: Text(8192).nullable().optional(),
    due: z.union([z.object({ date: z.string() }).strict(), z.object({ dateTime: z.string() }).strict()]).nullable().optional(),
    completed: z.boolean().optional() }).strict() }).strict();
type Task = z.infer<typeof TaskDto>;
const TaskItem = z.object({ id: z.string(), listId: z.string(), parentId: z.string().nullable(), etag: z.string().nullable(),
  title: z.unknown(), notes: z.unknown(), due: z.string().nullable(), completed: z.string().nullable() });

const searchTasks: FanoutToolSpec<TasksConnector, TaskCap, typeof SearchInput, Task, z.infer<typeof TaskItem>> = {
  name: 'tasks_search', title: 'Find tasks', op: 'read', targeting: 'fanout',
  description: 'List tasks of every visible account, soonest due first. Call accounts_list to see accounts.',
  annotations: { readOnlyHint: true, openWorldHint: false }, input: SearchInput,
  idFields: [{ path: 'listId', kind: 'list', accepts: ['id', 'role'], default: 'default' }], requires: [],
  item: TaskItem, merge: { key: 'due', dir: 'asc', compare: 'instant' },
  run: (conn, i, page) => conn.search({ list: (i.listId as ResolvedContainer).local, includeCompleted: i.includeCompleted,
    ...(i.dueBefore !== undefined ? { dueBefore: i.dueBefore } : {}) }, page),
  present: (t, ctx) => ({ id: ctx.ids.encode('task', t.local), listId: ctx.ids.encode('list', t.list),
    parentId: t.parent === null ? null : ctx.ids.encode('task', t.parent), etag: t.etag,
    title: untrusted(t.title, 1024), notes: t.notes === null ? null : untrusted(t.notes, 8192),
    due: t.due === null ? null : 'date' in t.due ? t.due.date : t.due.dateTime, completed: t.completed }),
};

const ListItem = z.object({ id: z.string(), name: z.string(), isDefault: z.boolean() });
const listLists: FanoutToolSpec<TasksConnector, TaskCap, z.ZodObject<{}>, z.infer<typeof TaskListDto>, z.infer<typeof ListItem>> = {
  name: 'tasks_list_lists', title: 'List task lists', op: 'read', targeting: 'fanout',
  description: 'List the task lists of every visible account.', annotations: { readOnlyHint: true, openWorldHint: false },
  input: z.object({}).strict(), idFields: [], requires: [], item: ListItem, merge: { key: 'name', dir: 'asc', compare: 'collated' },
  run: async (conn) => ({ items: await conn.lists(), next: null }),
  present: (l, ctx) => ({ id: ctx.ids.encode('list', l.local), name: l.name, isDefault: l.isDefault }),
};

const upsertTask: SingleToolSpec<TasksConnector, TaskCap, typeof UpsertInput, { id: string; etag: string | null; backupId: number | null }> = {
  name: 'tasks_upsert', title: 'Create or update a task', op: 'write', targeting: 'account',
  description: 'Create a task (omit id) or change one (id and etag from tasks_search). Needs account.',
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  input: UpsertInput, refine: (v, c) => { if ((v.id === undefined) !== (v.etag === undefined)) c.addIssue({ code: 'custom', path: ['etag'], message: 'id_and_etag' }); },
  idFields: [{ path: 'id', kind: 'task' }, { path: 'listId', kind: 'list', accepts: ['id', 'role'], default: 'default' }],
  requires: [], params: { 'fields.due.dateTime': { cap: 'tasks.due.time', missing: 'unsupported' } },
  output: z.object({ id: z.string(), etag: z.string().nullable(), backupId: z.number().nullable() }),
  async run(conn, i, ctx) {
    const fields = TaskFieldsDto.parse(i.fields);                    // dates validated again in the DTO
    if (i.id === undefined) {
      const q = await ctx.quota([{ action: 'task-writes', n: 1 }]);
      if (!q.ok) throw new BridgeError('daily_cap_reached', { reason: q.action, limit: q.limit });
      const r = await conn.create!((i.listId as ResolvedContainer).local, fields, { clientTaskId: ctx.clientId('base32hex') });
      return { id: ctx.ids.encode('task', r.local), etag: r.etag, backupId: null };
    }
    const id = i.id as LocalId;
    await conn.snapshot(id);                                         // the handle layer records it (item, owner = list)
    const snap = ctx.snapshotOf();                                   // the patch route must match its item and owner
    if (snap === null || snap.container === null) throw new BridgeError('not_found', { field: 'id' });
    if (snap.etag !== i.etag) throw new BridgeError('conflict');
    const q = await ctx.quota([{ action: 'task-writes', n: 1 }]);
    if (!q.ok) throw new BridgeError('daily_cap_reached', { reason: q.action, limit: q.limit });
    const backupId = await ctx.backup('update');                     // the recorded body: the task the patch must target
    const r = await conn.update!(id, i.etag!, fields);
    return { id: ctx.ids.encode('task', r.local), etag: r.etag, backupId };
  },
};

export const tasksModule = defineCategory({
  id: 'tasks', title: 'Tasks', ops: { read: true, write: true, send: false },
  capabilities: ['tasks.due.time', 'tasks.subtasks'] as const,
  idKinds: { task: { letter: 't' }, list: { letter: 'l', container: { list: 'lists', roleKeywords: ['default'],
    roleOf: (e) => ((e as { isDefault?: boolean }).isDefault === true ? 'default' : null), nameMatch: 'none' } } },
  quotaActions: [{ name: 'task-writes', maxDaily: 1000 }],
  dto: { TaskListDto, TaskDto, TaskQueryDto, TaskFieldsDto, TaskWriteDto },
  connectorMethods: {
    lists: { op: 'read', output: z.array(TaskListDto), optional: false },
    search: { op: 'read', output: ConnectorPageZ(TaskDto), optional: false },
    snapshot: { op: 'read', output: z.void(), optional: false },
    create: { op: 'write', output: TaskWriteDto, optional: true },
    update: { op: 'write', output: TaskWriteDto, optional: true },
  },
  tools: [listLists, searchTasks, upsertTask],
  hooks: { protectedRoles: {}, outbound: {}, backup: { tasks_upsert: 'snapshot' }, inspectors: { 'google-task-json': googleTaskJson } },
  instructions: 'tasks_search lists tasks from every visible account; tasks_upsert needs account.',
  conformance: tasksConformance,
});
```

```ts
// src/connectors/google-tasks/index.ts
import { z } from 'zod';
import type { ConnectorHandles, HttpMethod, HttpRequest, LocalId } from '../../gateway/contract';
import { asLocal, BridgeError, defineConnector, json, jsonBody, packLocal, statusToError, unpackLocal } from '../../gateway/kit';
import type { TaskFieldsDto, TasksConnector } from '../../categories/tasks/dto';

type GTask = { id: string; etag?: string; title?: string; notes?: string; due?: string; completed?: string; parent?: string };
const L = '/tasks/v1/lists/(?<list>[A-Za-z0-9_-]{1,200})/tasks';
const T = `${L}/(?<item>[A-Za-z0-9_-]{1,200})`;
export const googleTasks = defineConnector({
  id: 'google-tasks', category: 'tasks', label: 'Google Tasks', contract: 1, settings: z.object({}).strict(),
  auth: { kind: 'oauth2', provider: 'google', scopes: { read: ['https://www.googleapis.com/auth/tasks.readonly'],
    write: ['https://www.googleapis.com/auth/tasks'] } },
  egress: { http: [{ name: 'api', host: { fixed: 'tasks.googleapis.com' }, auth: 'bearer', routes: [
    { name: 'lists', method: 'GET', path: '/tasks/v1/users/@me/lists', class: 'read', query: { allowed: ['maxResults'] } },
    { name: 'tasks', method: 'GET', path: L, class: 'read', query: { allowed: ['showCompleted', 'showHidden', 'dueMax', 'pageToken', 'maxResults'] } },
    { name: 'get', method: 'GET', path: T, class: 'read', item: 'item', owner: 'list',
      snapshot: { owner: 'path', etag: { json: '/etag' } } },
    { name: 'insert', method: 'POST', path: L, class: 'write', inspect: 'google-task-json', headers: ['content-type'], maxBodyBytes: 16_384 },
    { name: 'patch', method: 'PATCH', path: T, class: 'write', item: 'item', owner: 'list', inspect: 'google-task-json',
      requiresSnapshot: true, overwrites: true, headers: ['content-type', 'if-match'], maxBodyBytes: 16_384 },
  ] }] },
  limits: { concurrency: 2, requestMs: 20_000, maxResponseBytes: 1_048_576 },
  baseCapabilities: ['tasks.subtasks'], capabilities: async () => ['tasks.subtasks'],   // Google keeps dates only
  create: (h) => tasks(h),
});

function tasks(h: ConnectorHandles<unknown>): TasksConnector {
  const call = async (route: string, method: HttpMethod, path: string, o: Partial<HttpRequest> = {}) => {
    const res = await h.http({ ...o, route, method, path });
    const err = statusToError(res);
    if (err !== null) throw err;
    return json(res);
  };
  const split = (id: LocalId) => unpackLocal(id, 2) ?? (() => { throw new BridgeError('not_found'); })();
  const dto = (list: string, t: GTask) => ({ local: packLocal(list, t.id), list: asLocal(list), etag: t.etag ?? null,
    parent: t.parent ? packLocal(list, t.parent) : null, title: t.title ?? '', notes: t.notes ?? null,
    due: t.due ? { date: t.due.slice(0, 10) } : null, completed: t.completed ?? null });
  const body = (f: TaskFieldsDto, extra = {}) => jsonBody({ ...extra, ...(f.title !== undefined ? { title: f.title } : {}),
    ...(f.notes !== undefined ? { notes: f.notes } : {}),
    ...(f.due !== undefined ? { due: f.due === null ? null : `${'date' in f.due ? f.due.date : f.due.dateTime.slice(0, 10)}T00:00:00.000Z` } : {}),
    ...(f.completed !== undefined ? { status: f.completed ? 'completed' : 'needsAction' } : {}) });
  const CT = { 'content-type': 'application/json' };
  return {
    async lists() {
      const r = (await call('lists', 'GET', '/tasks/v1/users/@me/lists', { query: { maxResults: '100' } })) as unknown as { items?: { id: string; title?: string }[] };
      return (r.items ?? []).map((l, i) => ({ local: asLocal(l.id), name: l.title ?? l.id, isDefault: i === 0 }));
    },
    async search(q, page) {
      const query: Record<string, string> = { showCompleted: String(q.includeCompleted), maxResults: String(page.limit) };
      if (q.dueBefore !== undefined) query.dueMax = `${q.dueBefore}T00:00:00.000Z`;
      if (typeof page.position === 'string') query.pageToken = page.position;
      const r = (await call('tasks', 'GET', `/tasks/v1/lists/${q.list}/tasks`, { query })) as unknown as { items?: GTask[]; nextPageToken?: string };
      const items = (r.items ?? []).map((t) => dto(q.list, t)).sort((a, b) => (a.due?.date ?? '9999').localeCompare(b.due?.date ?? '9999'));
      return { items, next: r.nextPageToken ?? null };      // Google does not sort by due: the category marks it approximate
    },
    async snapshot(id) { const [l, t] = split(id); await call('get', 'GET', `/tasks/v1/lists/${l}/tasks/${t}`); },
    async create(list, f, o) {
      const r = (await call('insert', 'POST', `/tasks/v1/lists/${list}/tasks`, { headers: CT, body: body(f) })) as unknown as GTask;
      return { local: packLocal(list, r.id), etag: r.etag ?? null };   // Google Tasks has no client-chosen id: see below
    },
    async update(id, etag, f) {
      const [l, t] = split(id);
      const r = (await call('patch', 'PATCH', `/tasks/v1/lists/${l}/tasks/${t}`, { headers: { ...CT, 'if-match': etag }, body: body(f) })) as unknown as GTask;
      return { local: id, etag: r.etag ?? null };
    },
  };
}
```

**Files created:** `src/categories/tasks/{dto,module,inspectors,conformance}.ts`, `src/connectors/google-tasks/index.ts`,
`test/unit/categories/tasks.test.ts`, `test/unit/connectors/google-tasks.test.ts` and its wire script.

**Every registry or union touched:**

1. `CATEGORIES` in `src/gateway/registry.ts` (one line). From it follow, with no further edit: `CategoryId`,
   `CapabilityOf`, `QuotaAction`, the id regex (letters `t`, `l`), `ConnectorIdOf`, the config's `services` keys and
   `dailyCaps` keys, the tool list, and `SERVER_INSTRUCTIONS` (from `instructions`).
2. `CONNECTORS` (one line) for `google-tasks`.
3. `src/state/state-keys.ts`: add `task-writes` to `QUOTA_ACTIONS`. `registry.test.ts` fails until it is added, and it
   ships one deploy before the first `tasks_upsert` (D§13.4).
4. `test/fakes/fake-connectors.ts` (a fake `TasksConnector`), the scope-matrix fixture config, and one combination in
   `test/unit/mcp/server.test.ts`.
5. Owner-side: the Google app registration gains the Tasks scopes (DEPLOY.md); docs: `TOOLS.md`, `CONNECTORS.md`.

Nothing else changes: `ErrorCode`, `AuthDecl`, `PolicySpec`, `OutboundKind`, send recipes, the DO schema (quota keys are
TEXT) and `BridgeState` methods stay as they are.

**Concepts touched:** a category's DTOs and connector interface; id kinds with a container and a role keyword; a quota
action with `maxDaily`; a capability with `param` effect and one with `field` effect; a fan-out tool with merge and
`present` (untrusted text, id encoding); an account tool with the fixed write order (snapshot, etag check, quota,
backup, connector); `hooks.backup`; a snapshot route with no parser (backup only) and an inspector used as a body-key
allowlist; `ConnectorPageZ`; the conformance suite.

**What the paper test found.** Google Tasks has no client-chosen id, so a retried `tasks_upsert` create without the
core's idempotency replay could duplicate a task; the core's idempotency store (D§5.2) is the only guard, as for
Graph and Gmail sends. A connector whose provider offers neither must say so in its guide entry. Google Tasks also
returns tasks in its own order, so the source is marked `approximate` for the `due` merge.

## C§15 The conformance kit

```ts
// src/gateway/contract.ts (types)
export interface ConformanceSuite<Conn> {
  readonly category: string;
  readonly fixtures: FixtureWorldSeed;                  // canonical containers and items, ≥ 3 pages of each list
  cases(t: ConformanceTarget<Conn>): readonly ConformanceCase[];
}
export interface ConformanceCase { readonly name: string; readonly sec?: string; readonly needs?: string; run(): Promise<void> }
export interface ConformanceTarget<Conn> {
  readonly manifest: AnyConnectorManifest;
  readonly settings: Json;
  /** Fresh handles over the author's wire script and the real route checker; `calls` records every request. */
  handles(o?: { mode?: 'read' | 'write'; now?: number; deadlineMs?: number; outbound?: OutboundDecision }):
    ConnectorHandles<unknown> & { readonly calls: readonly RecordedCall[]; readonly world: FixtureWorld };
}
// test/kit/conformance.ts (runner)
export interface WireScript {                           // written by the connector author
  http?(req: HttpRequest, world: FixtureWorld): HttpResponse;          // serve the world in the provider's format
  imap?(world: FixtureWorld): ScriptedImapServer;                      // IMAP: an in-memory server over the world
}
export function runConformance(m: AnyConnectorManifest, o: { settings: Json; wire: WireScript;
  notApplicable?: Readonly<Record<string, string>> }): void;          // case name → reason, printed in the report
```

`FixtureWorld` is a mutable in-memory model of the category's fixtures (containers, items, etags, participants), so a
write can be checked by reading the world afterwards. `FakeHttp` routes each request through the same `checkRoute`,
inspector and snapshot code as `gateway/handles.ts`, so a request that production would refuse is refused in the test.
A case may be skipped only through `notApplicable` with a reason (for example `'cal.respond'` on a provider without
responses), and only when the case's `needs` capability is absent from the manifest.

**Every category asserts:** the manifest parses and passes the manifest scan; `create()` makes no request; every
request matches a declared route, including query keys and headers; a request to an undeclared host, an unknown route
or query key, dot segments, or a connector-set `authorization` is refused; in read mode no write route is called and
no IMAP write session opens; outputs pass the DTO schemas, and a deliberately malformed upstream response gives
`connector_output_invalid` rather than a crash; LocalIds match `LOCAL_ID_RE` and round-trip through the core codec; a
3-page fixture yields every item exactly once across pages, and a position from page 2 resumes correctly; 404, 412,
401 and 429 map to `not_found`, `conflict`, `upstream_auth_failed` and `rate_limited`; canary strings planted in
upstream error bodies never appear in errors or logs; a passed deadline stops further requests.

| Category | Negative and specific cases |
|---|---|
| mail | containers carry a role or `null` and a `path`; the fixture's well-known folders (Sent, Drafts, Outbox, Trash, and for Graph the hidden recoverable-items folder as `system` if listed) come back with exactly their roles, whatever their display names (Graph through the well-known-folder routes, C§6.4); `listContainers({fresh: true})` re-lists instead of reading the cache; `fetch` returns MIME that parses; an IMAP read session refuses `select`→`store` and `append` (`internal{read_session}`); `update` with a container LocalId the world does not list is never sent (the core refuses it first; the kit calls the connector directly to check it does not crash or write); Graph and Gmail bodies pass `graph-message-patch`, `graph-move`, `gmail-modify`, `composed-mime`; `saveSentCopy` only with `sentCopy:'client'`; with `mail.ids.stable`, `newLocal` is `null` |
| calendar | `snapshot` issues exactly one request on a `snapshot` route whose owner key matches a listed calendar; update, delete and respond without a prior snapshot are refused; a write whose `item` or `owner` capture differs from the recorded snapshot's (the same event id under another calendar, or the series after an occurrence snapshot) is refused with `snapshot_missing`; a response whose body changes the participant set or any status other than self's is refused, and a response to an event with a co-invitee outside the allowlist passes; a body with an attendee outside `outbound.allowed` is refused before the wire; a connector-set `sendUpdates` is refused; a retried `createEvent` with the same `clientEventId` returns the same event; `etag` mismatch gives `conflict`; with `cal.list.clientExpand`, an over-budget series comes back with `recurrenceUnexpanded` |
| contacts | `sync` from `null` to `complete` yields the world's cards once, resumes from any intermediate `state`, and reports deletions; an update to a card with `provenance:false` that drops a contact point is refused by `vcard-contact`; `create` writes `X-PYRAMID-CREATED:1` (with `contacts.provenance.marker`); fixture cards carrying `X-ICLOUD-MCP-BRIDGE:1` and cards carrying `X-PYRAMID-CREATED:1` both come back `provenance:true`, while grouped or wrong-value marker lines come back `false`; an update of an old-marker card leaves `X-ICLOUD-MCP-BRIDGE:1` byte-identical and adds no new marker; an update body that adds a marker to a foreign card is refused by `vcard-contact` |
| any write | a write against a LocalId encoding another account's item is not reachable (asserted in core tests, SEC-80); every `requiresSnapshot` or `overwrites` route declares `item` and `owner`; `overwrites` without a backup of the recorded snapshot is refused |

A connector author runs `pnpm test test/unit/connectors/<id>.test.ts`:

```ts
// test/unit/connectors/google-calendar.test.ts
import { runConformance } from '../../kit/conformance';
import { googleCalendar } from '../../../src/connectors/google-calendar';
import { googleCalendarWire } from './wire/google-calendar';    // ~150 lines: the world as Google JSON
runConformance(googleCalendar, { settings: {}, wire: googleCalendarWire });
```

Category authors write `conformance.ts` with `cases()` over the shared helpers (`expectRefused`, `pages`,
`withCanary`, `withMalformed`), and a category's own unit tests use `test/fakes/fake-connectors.ts`.

## C§16 The typed config file

The TypeScript shape is D§7.1. `getGatewayConfig` (`src/config/load.ts`, D§7.3) validates the imported literal with
these schemas lazily, memoized per isolate, **item by item**: a bad account, binding or policy item is dropped or fails closed with its problem code (D§7.3); the
rest of the config still loads. Cross-field checks (declared tags, connector category, auth kind, secret names, owner
hosts, settings against the manifest) run after the shape pass. Before the connector manifests exist (they arrive in P4),
the schema takes the category ids, the connector table (category, auth kind, OAuth provider, supported operations,
settings schema) and the quota actions from provisional tables in `src/config/connectors.ts`, which the manifests
replace in P4. A file whose top level fails `PyramidConfigZ` raises `config_invalid`, with no accounts and no synthesis.

`PyramidConfigZ` is deliberately not strict about the values of `policy` and `oauthApps` (they are `z.unknown()` at the
top level): each policy is parsed key by key (`PolicySpecZ` documents its shape, the loader applies per-key schemas) and
each OAuth app separately, so one bad policy or app does not fail the whole file. A config-supplied key is only ever
looked up as an own property (`Object.hasOwn`), so `constructor` or `__proto__` is an ordinary unknown name, and a value
that is not a plain object (a `Map`, a class instance, an object with a custom prototype) is not accepted where an
object is expected and fails closed for that position. `AccountSpecZ` likewise leaves `tags`, `policy`, `auth` and each
`services` value as `z.unknown()`, parsed afterwards; a binding's `ops` default to read on, write off, send off. Owner-host
settings must be lowercase; `extraHosts` hold at most 8 entries.

```ts
// src/config/schema.ts
const AccountIdZ = z.string().regex(/^[a-z][a-z0-9-]{1,30}$/);
const TagZ = z.string().regex(/^[a-z][a-z0-9-]{0,23}$/);
const TagsZ = z.array(TagZ).min(1).max(8);
const SecretNameZ = z.string().regex(/^[A-Z][A-Z0-9_]{2,63}$/);
export const PolicySpecZ = z.object({
  readOnly: z.boolean().optional(), draftOnly: z.boolean().optional(),
  outboundAllowlist: z.array(z.string().max(254)).max(500).optional(),            // normalized; invalid → empty+invalid
  dailyCaps: z.partialRecord(z.enum(QUOTA_ACTIONS), z.number().int().min(0)).optional(),   // ≤ maxDaily, else 0
}).strict();
const OAuthAppZ = z.discriminatedUnion('provider', [
  z.object({ provider: z.literal('microsoft'), tenant: z.string(), clientId: z.string(), clientSecret: SecretNameZ }).strict(),
  z.object({ provider: z.literal('google'), clientId: z.string(), clientSecret: SecretNameZ }).strict(),
]);
const AuthZ = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('password'), username: z.string().min(1).max(254), secret: SecretNameZ }).strict(),
  z.object({ kind: z.literal('oauth2'), app: AccountIdZ }).strict(),
  z.object({ kind: z.literal('custom'), secrets: z.record(z.string().regex(/^[a-z][a-z0-9-]{1,30}$/), SecretNameZ) }).strict(),
]);
const BindingZ = z.object({
  connector: z.string().regex(/^[a-z][a-z0-9-]{1,30}$/),                          // ∈ ConnectorIdOf<category>
  ops: z.object({ read: z.boolean(), write: z.boolean(), send: z.boolean() }).partial().strict().optional(),
  tags: TagsZ.optional(),                                                         // replaces the account's tags
  auth: z.object({ username: z.string().min(1).max(254), secret: SecretNameZ }).partial().strict().optional(),
  settings: z.unknown().optional(),                                               // parsed with manifest.settings
}).strict();
export const AccountSpecZ = z.object({
  id: AccountIdZ, label: z.string().min(1).max(60), tags: TagsZ,
  address: z.string().max(254).optional(), selfAliases: z.array(z.string().max(254)).max(20).optional(),
  timeZone: TimeZoneZ.optional(), policy: PolicySpecZ.optional(), auth: AuthZ,
  services: z.partialRecord(z.enum(CATEGORY_IDS), BindingZ),
}).strict();
export const PyramidConfigZ = z.object({
  version: z.literal(1),
  legacyEnv: z.enum(['synthesize', 'off']).optional(),
  global: z.object({ policy: z.unknown().optional(),                              // parsed key by key (PolicySpecZ shape)
    fanout: z.object({ maxAccounts: z.unknown() }).partial().strict().optional() }).strict().optional(),  // 1..12 integer, checked by the loader (`fanout_cap_invalid`)
  tags: z.record(TagZ, z.object({ description: z.string().max(200).optional(), policy: z.unknown().optional() }).strict()),
  oauthApps: z.record(z.string(), z.unknown()).optional(),                        // each parsed with OAuthAppZ
  accounts: z.array(z.unknown()).max(32),                                         // each parsed with AccountSpecZ
}).strict();
```

Per-connector settings (each manifest's `settings`):

| Connector | Settings |
|---|---|
| `icloud-mail` | `maxConnections?` (1–3, default 2; may lower the lease limit of 3, never raise it), `mailboxOverrides?` |
| `imap` | `imapHost`, `smtpHost` (owner-host rules: lowercase, no IP literal), `smtpPort?` (465 or 587), `maxConnections?` (1–3, default 2; lease limit 3), `mailboxOverrides?` |
| `graph-mail`, `gmail-mail`, `icloud-contacts` | none (`{}`) |
| `icloud-calendar`, `google-calendar`, `graph-calendar` | `writableShared?` (`CalendarSettingsBase`) |
| `caldav` | `root` (an `https://` URL; its host passes the owner-host rules), `extraHosts?` (at most 8 entries, each passing the owner-host rules), `writableShared?` |
| `carddav` | `root`, `extraHosts?` (at most 8 entries) |

**The complete example is D§7.2**; it parses with these schemas and is the fixture of the scope matrix (D§17.3).
It is not repeated here, so there is one copy to keep current. The optional fields it does not use
look like this:

```ts
legacyEnv: 'off', global: { policy: { outboundAllowlist: [/* … */] }, fanout: { maxAccounts: 6 } },
{ id: 'icloud', /* … as D§7.2 … */ selfAliases: ['me@me.com', 'me@mac.com'], timeZone: 'Europe/Paris',
  policy: { dailyCaps: { 'mail-trash': 50, deletes: 5 } },
  services: {
    mail: { connector: 'icloud-mail', ops: { read: true, write: true, send: true },
            settings: { maxConnections: 2, mailboxOverrides: { archive: 'Archive 2026' } } },
    calendar: { connector: 'icloud-calendar', ops: { read: true, write: true }, tags: ['personal', 'family'],
                auth: { username: 'me@icloud.example' },                         // DAV_USERNAME differs from IMAP
                settings: { writableShared: ['k2.icloud.L2NhbGVuZGFycy9mYW1pbHk'] } } } },
```

## C§17 How the pieces fit

**A fan-out read: `mail_search {"from":"alice@example.org","limit":10}`** with the D§7.2 config and grant `'*'`.

1. `registerBridgeTool` parses the input with `MailSearchInput.extend(FanoutSelectors)`; `folder` defaults to
   `'inbox'`.
2. `gateway/resolve.ts` picks the visible mail bindings with the read op (`icloud`, `m365`, `gmail`, `school`,
   `fastmail`): five ≤ `maxAccounts`. For each, it resolves `folder` through the `folder` id kind's `ContainerSpec`:
   the cached `listContainers()` listing (validated as `MailContainerDto[]`), the entry whose `roleOf` is `inbox`, giving
   a `ResolvedContainer`.
3. `gateway/fanout.ts` runs at most four bindings at once, each with `ConnectorHandles` built for that binding and its
   deadline. For each, the tool's `run` builds a `MailQueryDto` (`container`, `from`, `timeZone`; `unreadOnly` omitted)
   and calls `conn.search(q, {limit: 10, position: null})` on the `Checked<MailConnector>`.
4. Inside, `imap` uses `h.imap('read', …)`: the core checks the circuit, takes a login and a lease, connects to the
   settings host on 993, logs in, and hands over an `ImapReadSession`. `graph-mail` uses `h.http` on its `search` route;
   the handle checks the route, path and query keys and attaches the bearer token.
5. Each `ConnectorPage<MailEnvelopeRawDto>` is parsed with `ConnectorPageZ(MailEnvelopeRawDto)`. One that fails becomes
   that source's `upstream_unavailable{connector_output_invalid}`.
6. `present` turns each raw envelope into a `MailEnvelope`: addresses parsed and normalized by `protocols/mime`,
   `subject` and `snippet` through `untrusted()`, ids through `ctx.ids.encode('message', local)` →
   `m2.<account>.<b64url>`. `graph-mail` lacks `mail.search.substring`, so its source is `approximate`.
7. The core adds `account` and `tags` (`Sourced<MailEnvelope>`), applies each source's structural budget, merges on
   `received` descending, takes 10, and stores per-source positions (`positions[i]` for IMAP, page position plus skip
   for Graph) in a `cursors` row; it returns `FanoutResult<MailEnvelope>` with `nextCursor: 'p2.…'`.
8. `render` wraps the result in the ⟦untrusted⟧ envelope under the 120k budget.

**A write: `calendar_update_event {"account":"gmail","eventId":"e2.gmail.…","etag":"\"3181…\"","scope":"all",
"changes":{"attendees":[{"email":"boss@corp.example"},{"email":"x@else.example"}]}}`.**

1. Zod, then W1–W5: `eventId` decodes to account `gmail`, matching `account`; the binding is visible and writable.
2. Idempotency begins under `calendar_update_event:gmail:<key>`.
3. The calendar `hooks.validate` runs (no `rrule` here). `run` calls `conn.snapshot(id, null)`. The connector issues
   `GET /calendar/v3/calendars/me%40gmail.example/events/abc123` on the `get` route (the account's primary calendar,
   whose Google calendar id is the account address); the handle layer records status, body and the etag from
   `/etag`, takes `item` = `abc123` and `owner` = `me@gmail.example` from the decoded captures, and resolves the owner
   against a fresh `listCalendars({fresh: true})`, where the primary calendar is listed under that id.
4. `ctx.snapshotOf()` returns that `RecordedSnapshot`, with `container` set and `parsed` from `google-event-json`
   (organizer = self, attendees ∅). The etag matches; the owning calendar is writable (`checkCalendarWrite`).
5. The gate (rule 2 over `PolicySpec`s resolved for `gmail`/`calendar`): `boss@corp.example` is allowlisted,
   `x@else.example` is not → `stripped`. The category records `ctx.outbound({kind:'attendee', mode:'write',
   allowed:['boss@corp.example'], notify:true})`.
6. `ctx.quota([{action:'calendar-writes', n:1}])` consumes the global, `personal`-tag and `gmail` counters in one DO
   transaction. `ctx.backup('update')` stores the recorded body and marks that snapshot backed up.
7. `conn.updateEvent(id, etag, 'all', null, {attendees:[{email:'boss@corp.example', name:null}]})`. The connector
   PATCHes `/calendar/v3/calendars/me%40gmail.example/events/abc123` on the `patch` route; the handle checks
   `requiresSnapshot` (its `item` `abc123` and `owner` `me@gmail.example` equal the recorded snapshot's), `overwrites`
   (that snapshot was backed up),
   runs `google-event-json` (attendees ⊆ allowed ∪ self), adds `sendUpdates=all` from the recorded decision, attaches
   the bearer token and sends. A 412 would come back as `conflict` through `statusToError`.
8. The `CalWriteDto` is validated; the category returns `{account, eventId, etag, gate:{decision:'stripped', removed:
   ['x@else.example']}, backupId, outcome:"Updated in Personal Gmail without x@else.example (not allowlisted) …"}`;
   the audit row records `gmail` and the target; idempotency stores the result.

## Appendix: the paper tests, and what is still open

Three authoring paper tests, run against this text:

- **A. A REST connector (Google Calendar, C§12).** Every type, route field, handle and helper it uses is defined
  here. Remaining friction: writing the conformance wire script (~150 lines of provider JSON) is the largest single
  piece of work, and C§15 says so.
- **B. A standards connector configured, not written (Fastmail over `imap`, `caldav`, `carddav`).** No code; C§13 and
  C§16 give the settings, ports and per-service secrets. Remaining gap: if Fastmail's role folders are non-standard the
  owner learns it only from `folder_role_missing`; `mailboxOverrides` fixes it.
- **C. A new category (`tasks`, C§14).** Every closed set is either derived or listed as a step. Remaining gaps:
  `Decoded<I>` is loose, so `run` casts
  `ResolvedContainer` and `LocalId`; `inspectors.ts` and `conformance.ts` of the category are named but not shown;
  and a provider without client-chosen ids leaves creates guarded only by the core idempotency store.

**Unverified here:** Google Tasks API paths and query names (from memory); Google Calendar's 409 on a duplicate
client-chosen id (documented as "already exists" in the insert reference, not re-checked); what Google's
`sendUpdates` does on an attendee's own PATCH (the core forces `none` for responses, C§7.4); whether Graph checks the
calendar segment of `/me/calendars/{id}/events/{id}` against the event's calendar, and the `$expand=calendar` form of
its snapshot GET (the owner is taken from the body, so the design does not depend on the former); zod 4.6's
`partialRecord` and `.required({…})` on object schemas (present in zod 4 docs, not compiled here). `fetchSummaries`
returns items in request order, which the skeleton relies on (`src/protocols/imap/client.ts:551-555`).

