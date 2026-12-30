// The body-inspector framework and the per-call state the connector handles read and record (GATEWAY-CONTRACTS C§2.2,
// C§4, C§5; GATEWAY-P4c plan §5(d), §5(e) steps 7-8, §7 W4; C§23.5 (D4c-calendar); SEC-76, SEC-86,
// SEC-108). Core only: nothing under src/connectors may import this module. On the live path src/gateway/handles.ts
// imports it (every mail call's handles), and from D4c-calendar the calendar call entry builds its call state here.
//
// What it holds:
//  - the registry of inspectors by id, built once from InspectorSpec values (createInspectorRegistry). The production
//    registry INSPECTORS holds the calendar category's `ics-participants` (src/categories/calendar/inspect.ts, from
//    D4c-calendar), the contacts category's `vcard-contact` (src/categories/contacts/inspect.ts, from D4c-contacts) and,
//    from S2, the six REST mail write inspectors (src/gateway/inspectors/rest-mail.ts). A route that names an
//    inspector the registry does not hold is refused (fail closed), which is what every other declared `inspect` route
//    gets until its inspector ships.
//  - runInspector: runs one inspector over the CHECKED request (the route match's pathname, decoded query and private
//    body copy, never the connector's own values), under a body-size bound and a time bound, and maps the outcome to the
//    closed C§10 refusals. Fail closed on: an unknown id, `needsOutbound` without a recorded decision, a body over the
//    bound, a throwing inspector, a verdict that is not exactly one of the two contract shapes (a Promise included), and
//    an inspector that ran past its time budget (its verdict is discarded, even an approval).
//  - runParser: an inspector's snapshot parser over a recorded body, for the handle's snapshot recording (fail soft:
//    null).
//  - CallStateView: the READ side of the call state the handles consult (outbound decision, recorded snapshot and its
//    backed-up mark, resolved containers, composed-message hashes, and from S2 the draft-mode messages, thread
//    references and write targets of the call: a REST mail call records the destination the category resolved in
//    `resolved` and the messages it asked to change in `targets`). NO_CALL_STATE (no decision, no snapshot, nothing resolved or composed) stays the view of
//    every iCloud mail call, so there every forced-query route is refused with gate_missing, every snapshot-bound route
//    with snapshot_missing and every REST draft route by its inspector (body_mismatch).
//  - CallStateWriter and createCallState (D4c-calendar): the generic writer one calendar call (later a contacts call)
//    builds: the outbound decision its category records, the snapshot the HANDLE records from a snapshot route's
//    response (with the exact body text the transport returned), and the backed-up mark ONLY the call context's backup
//    sets, after the backup write resolved (see createCallState for the exact rules).
//  - forcedValuesFor: the values the core supplies for forced query keys, from the recorded decision (SEC-86).
import type {
  HttpMethod, InspectedRequest, InspectionContext, InspectorRefusal, InspectorSpec, Json, OutboundDecision, RecordedSnapshot,
} from './contract';
import { copyBytes, type ForcedValues, genuineByteLength } from './routes';
import { BridgeError } from '../core/errors';
import { icsParticipantsInspector } from '../categories/calendar/inspect';
import { vcardContactInspector } from '../categories/contacts/inspect';
import { REST_MAIL_INSPECTORS } from './inspectors/rest-mail';
// D4c-mail-1 (plan §2.9 item 3): the framework's decisions (the registry lookup, the spec checks, the body size, the
// verdict shape) use the CAPTURED built-ins, so a connector that replaced a live global cannot change them. Left live,
// deliberately: Array/String prototype methods on the core's own values (`map`, `trim`, `toLowerCase`, `includes`) and
// iteration (intrinsics.ts "NOT COVERED"; a connector cannot name a prototype, rule C4).
import {
  freeze, hasOwn, isArray, isFiniteNumber, isInteger, keys, mapGet, mapHas, mapSet, newMap, newSet, newWeakMap, nullObject,
  objectPrototype, ownDescriptor, ownNames, ownSymbols, protoOf, regExpTest, setAdd, setHas, weakMapGet, weakMapSet,
} from '../core/intrinsics';

/** Inspector ids: the route checker's dialect for `inspect` and `snapshot.parse`. */
export const INSPECTOR_ID_RE = /^[a-z][a-z0-9-]{1,40}$/;
/** Largest body an inspector is shown (the largest body a route may declare); anything larger is refused unread. */
export const MAX_INSPECTED_BODY = 8 * 1024 * 1024;
/** An inspector is pure and synchronous; one that takes longer than this (measured on the injected clock) is refused. */
export const INSPECTOR_BUDGET_MS = 250;
/** Most inspectors one registry holds. */
export const MAX_INSPECTORS = 32;

const REFUSALS: ReadonlySet<string> = new Set<InspectorRefusal>([
  'participant_mismatch', 'forbidden_field', 'forbidden_destination', 'body_mismatch', 'unparseable',
]);
const FORMATS: ReadonlySet<string> = new Set(['ics', 'vcard', 'json', 'mime']);

// =====================================================================================================================
// The registry

/** Opaque handle of a registry; the specs are held privately. */
export interface InspectorRegistry {
  readonly ids: readonly string[];
}
const REGISTRIES = newWeakMap<InspectorRegistry, Map<string, InspectorSpec>>();

/**
 * Builds a frozen registry from inspector specs. A malformed spec (bad id, unknown format, `needsOutbound` not a
 * boolean, `check` not a function, `parse` present but not a function) or a duplicate id is a programming error: it
 * throws internal, so a registry is never built half-valid. The spec objects are captured as they are at build time:
 * `check` and `parse` are read once here, so a later change to a spec object changes nothing.
 */
export function createInspectorRegistry(specs: readonly InspectorSpec[]): InspectorRegistry {
  if (!isArray(specs) || specs.length > MAX_INSPECTORS) throw new BridgeError('internal');
  const map = newMap<string, InspectorSpec>();
  const ids: string[] = [];
  for (const s of specs as readonly unknown[]) {
    if (s === null || typeof s !== 'object') throw new BridgeError('internal');
    const { id, format, needsOutbound, check, parse } = s as Record<string, unknown>;
    if (typeof id !== 'string' || !regExpTest(INSPECTOR_ID_RE, id) || mapHas(map, id)) throw new BridgeError('internal');
    if (typeof format !== 'string' || !setHas(FORMATS, format) || typeof needsOutbound !== 'boolean') throw new BridgeError('internal');
    if (typeof check !== 'function' || (parse !== undefined && typeof parse !== 'function')) throw new BridgeError('internal');
    const spec: InspectorSpec = freeze({
      id, format: format as InspectorSpec['format'], needsOutbound,
      check: check as InspectorSpec['check'],
      ...(parse !== undefined ? { parse: parse as NonNullable<InspectorSpec['parse']> } : {}),
    });
    mapSet(map, id, spec);
    ids.push(id);
  }
  const registry: InspectorRegistry = freeze({ ids: freeze(ids) });
  weakMapSet(REGISTRIES, registry, map);
  return registry;
}

/** The production registry: the calendar category's `ics-participants` (D4c-calendar), the contacts category's
 *  `vcard-contact` (D4c-contacts), and (S2) the six REST mail write inspectors of src/gateway/inspectors/rest-mail.ts
 *  (graph-flags-patch, graph-move, graph-draft-mime, gmail-modify, gmail-draft-create, gmail-empty-body). A route naming
 *  any other inspector is refused until it ships (see the header). */
export const INSPECTORS: InspectorRegistry = createInspectorRegistry([icsParticipantsInspector, vcardContactInspector, ...REST_MAIL_INSPECTORS]);

// =====================================================================================================================
// The call state the handles read

/** A recorded snapshot and whether ctx.backup stored it in this call (the `overwrites` condition, SEC-108). */
export interface SnapshotState {
  readonly recorded: RecordedSnapshot;
  readonly backedUp: boolean;
}

/**
 * The read side of one call's state for one binding, as the handle layer consults it. Supplied by the core, never by
 * a connector: NO_CALL_STATE for mail; a CallStateWriter (createCallState) for a calendar call, whose snapshot the
 * handle records itself. Container resolution and ctx.compose do not record here (no category uses them through it yet).
 */
export interface CallStateView {
  outbound(): OutboundDecision | null;
  snapshot(): SnapshotState | null;
  /** Container LocalIds the core resolved in this call. */
  resolved(): readonly string[];
  /** sha-256 (hex) of every message ctx.compose produced in this call. */
  composed(): readonly string[];
  /**
   * S2: the bytes of every DRAFT-mode message ctx.compose produced in this call (the call context's private copies; the
   * inspection context's composedDraft compares a draft body with them byte for byte). Optional: a view without it (as
   * NO_CALL_STATE) makes every draft route refuse (fail closed). A REST mail call's call state supplies it.
   */
  composedDrafts?(): readonly Uint8Array[];
  /**
   * S2: every thread reference the checked connector's `threadRef` returned in this call (Gmail thread ids). Optional: a
   * view without it makes every draft carrying a threadId refuse.
   */
  threadRefs?(): readonly string[];
  /**
   * S2: the message LocalIds the category recorded as write targets in this call (CallContext.recordWriteTargets); the
   * destinations it recorded are in `resolved`. The inspectors apply the write-target rules (a move, label change, flag
   * change or trash of a recorded message only, into a recorded destination only); a REST mail call's call state always
   * has it (RestCallStateView). A view without it (NO_CALL_STATE, the iCloud and DAV calls) records no targets, and the
   * four REST update inspectors then refuse every request (fail closed).
   */
  targets?(): readonly string[];
}

/** S2 (finding C-4, ruling 1): the call state of a REST mail call (call-context.ts restCallState): the draft-mode
 *  messages, thread references and write targets are always present, never optional. */
export interface RestCallStateView extends CallStateView {
  composedDrafts(): readonly Uint8Array[];
  threadRefs(): readonly string[];
  targets(): readonly string[];
}

/** D4c-0's call state: no decision, no snapshot, nothing resolved or composed. Still the view of every mail call. */
export const NO_CALL_STATE: CallStateView = Object.freeze({
  outbound: (): OutboundDecision | null => null,
  snapshot: (): SnapshotState | null => null,
  resolved: (): readonly string[] => freeze([]),
  composed: (): readonly string[] => freeze([]),
});

/**
 * The writer of one call's state (D4c-calendar, C§23.5): the read side plus the three recordings. Core only:
 * a connector never holds it (the handle and the call context close over it).
 */
export interface CallStateWriter extends CallStateView {
  /** The category's gate decision (a frozen copy; the last one counts). A malformed decision → internal{gate_mismatch}. */
  recordOutbound(d: OutboundDecision): void;
  /** THE HANDLE ONLY: the snapshot a snapshot route's 2xx response gave, with the EXACT body text the transport returned
   *  ('' for an empty body). A malformed snapshot → internal. */
  recordSnapshot(s: RecordedSnapshot, bodyText: string): void;
  /** That body text, or null without a snapshot. Reading it also names the snapshot markBackedUp will mark. */
  snapshotText(): string | null;
  /** THE CALL CONTEXT'S BACKUP ONLY, after its backup write resolved: marks the snapshot whose text was last read through
   *  snapshotText(), if it is still the recorded one; otherwise (none recorded, or another recorded since) nothing. */
  markBackedUp(): void;
}

/** Most entries one recorded decision list may hold (recipients, allowed participants). */
const MAX_DECISION_LIST = 10_000;
const gateMismatch = (): BridgeError => new BridgeError('internal', { reason: 'gate_mismatch' });

/** A dense array of at most MAX_DECISION_LIST own data strings, as a fresh frozen array; else null. */
function stringListCopy(v: unknown): readonly string[] | null {
  if (!isArray(v)) return null;
  const n = ownValue(v, 'length', null);
  if (typeof n !== 'number' || n > MAX_DECISION_LIST) return null;
  const out: string[] = [];
  for (let i = 0; i < n; i++) {
    const x = ownValue(v, `${i}`, null);
    if (typeof x !== 'string') return null;
    out.push(x);
  }
  return freeze(out);
}

/** A frozen copy of a well-formed OutboundDecision (own data properties only), else null. */
function decisionCopy(d: unknown): OutboundDecision | null {
  if (d === null || typeof d !== 'object' || isArray(d)) return null;
  const kind = ownValue(d, 'kind', null);
  if (kind === 'email') {
    const recipients = stringListCopy(ownValue(d, 'recipients', null));
    return recipients === null ? null : freeze({ kind: 'email' as const, recipients });
  }
  if (kind !== 'attendee') return null;
  const mode = ownValue(d, 'mode', null);
  const notify = ownValue(d, 'notify', null);
  const allowed = stringListCopy(ownValue(d, 'allowed', null));
  if ((mode !== 'write' && mode !== 'respond') || typeof notify !== 'boolean' || allowed === null) return null;
  return freeze({ kind: 'attendee' as const, mode, allowed, notify });
}

/** A deep-frozen copy of plain JSON (null, booleans, finite numbers, strings, arrays, plain objects), else undefined. */
function jsonCopy(v: unknown, depth = 0): Json | undefined {
  if (depth > 32) return undefined;
  if (v === null || typeof v === 'boolean' || typeof v === 'string') return v;
  if (typeof v === 'number') return isFiniteNumber(v) ? v : undefined;
  if (typeof v !== 'object') return undefined;
  if (isArray(v)) {
    const n = ownValue(v, 'length', null);
    if (typeof n !== 'number') return undefined;
    const out: Json[] = [];
    for (let i = 0; i < n; i++) {
      const x = jsonCopy(ownValue(v, `${i}`, undefined), depth + 1);
      if (x === undefined) return undefined;
      out.push(x);
    }
    return freeze(out);
  }
  const proto = protoOf(v) as unknown;
  if ((proto !== objectPrototype && proto !== null) || ownSymbols(v).length > 0) return undefined;
  const out = nullObject<Record<string, Json>>();
  for (const k of ownNames(v)) {
    const x = jsonCopy(ownValue(v, k, undefined), depth + 1);
    if (x === undefined) return undefined;
    out[k] = x;
  }
  return freeze(out);
}

/** A frozen copy of a well-formed RecordedSnapshot (own data properties only, the contract's key order), else null. */
function snapshotCopy(s: unknown): RecordedSnapshot | null {
  if (s === null || typeof s !== 'object' || isArray(s)) return null;
  const str = (k: string): string | null => {
    const v = ownValue(s, k, null);
    return typeof v === 'string' ? v : null;
  };
  const route = str('route');
  const item = str('item');
  const owner = str('owner');
  const host = str('host');
  const collection = str('collection');
  const path = str('path');
  const status = ownValue(s, 'status', null);
  const etag = ownValue(s, 'etag', undefined);
  const container = ownValue(s, 'container', undefined);
  const parsed = jsonCopy(ownValue(s, 'parsed', undefined));
  if (route === null || item === null || owner === null || host === null || collection === null || path === null) return null;
  if (typeof status !== 'number' || !isInteger(status) || status < 100 || status > 599) return null;
  if (etag !== null && typeof etag !== 'string') return null;
  if (container !== null || parsed === undefined) return null;
  return freeze({ route, item, owner, host, collection, path, container: null, status, etag, parsed });
}

/** True when `b` is a fresh reading of the very version `a` recorded: the same item, owner, host and collection, and the
 *  same entity tag, which must be present (two readings without a tag are never taken for the same version). */
function sameReading(a: RecordedSnapshot, b: RecordedSnapshot): boolean {
  return a.item === b.item && a.owner === b.owner && a.host === b.host && a.collection === b.collection && a.etag !== null && a.etag === b.etag;
}

/**
 * A fresh call state: no decision, no snapshot, nothing resolved or composed (the calendar call resolves no container and
 * composes nothing). Rules (SEC-86, SEC-108):
 *  - recordOutbound keeps a frozen copy of the last well-formed decision; outbound() answers it.
 *  - recordSnapshot keeps a frozen copy of the snapshot and its body text. The new snapshot INHERITS the backed-up mark
 *    only when the snapshot it replaces was backed up and the new one is the same reading (same item, owner, host,
 *    collection and present entity tag); any other recording CLEARS the mark. Recording never sets the mark.
 *  - markBackedUp marks the current snapshot only when it is the one whose text snapshotText() answered last, so a
 *    snapshot recorded while the backup write was pending (a request that was still in flight) is never marked by that
 *    backup: the call context must read snapshotText(), await its backup write, then call markBackedUp().
 * Every member is a frozen function without `this`; snapshot() answers a fresh frozen SnapshotState.
 */
export function createCallState(): CallStateWriter {
  let decision: OutboundDecision | null = null;
  let current: { readonly recorded: RecordedSnapshot; readonly text: string; readonly backedUp: boolean; readonly generation: number } | null = null;
  let generation = 0;
  let textRead = -1;
  return freeze({
    outbound: freeze((): OutboundDecision | null => decision),
    snapshot: freeze((): SnapshotState | null => (current === null ? null : freeze({ recorded: current.recorded, backedUp: current.backedUp }))),
    resolved: freeze((): readonly string[] => freeze([])),
    composed: freeze((): readonly string[] => freeze([])),
    recordOutbound: freeze((d: OutboundDecision): void => {
      const copy = decisionCopy(d);
      if (copy === null) throw gateMismatch();
      decision = copy;
    }),
    recordSnapshot: freeze((s: RecordedSnapshot, bodyText: string): void => {
      const recorded = snapshotCopy(s);
      if (recorded === null || typeof bodyText !== 'string') throw new BridgeError('internal');
      const inherits = current !== null && current.backedUp && sameReading(current.recorded, recorded);
      generation++;
      current = freeze({ recorded, text: bodyText, backedUp: inherits, generation });
    }),
    snapshotText: freeze((): string | null => {
      if (current === null) return null;
      textRead = current.generation;
      return current.text;
    }),
    markBackedUp: freeze((): void => {
      if (current === null || textRead !== current.generation) return;
      current = freeze({ ...current, backedUp: true });
    }),
  });
}

/**
 * The values of forced query keys, from the recorded decision (SEC-86): `calendar.sendUpdates` is `all` for a write
 * decision that notifies, else `none`; always `none` for a response. No decision, or an email decision, supplies
 * nothing, so the checker refuses a forced-query route with gate_missing.
 */
export function forcedValuesFor(outbound: OutboundDecision | null): ForcedValues {
  if (outbound === null || typeof outbound !== 'object' || outbound.kind !== 'attendee') return freeze({});
  return freeze({ 'calendar.sendUpdates': outbound.mode === 'write' && outbound.notify === true ? 'all' : 'none' });
}

// =====================================================================================================================
// Running one inspector

/** Closed rules a refusal by the inspector step is logged with (never a value). */
export const INSPECT_RULES = [
  'inspector_unknown', 'inspector_gate_missing', 'inspector_body_too_large', 'inspector_body_malformed', 'inspector_threw', 'inspector_verdict',
  'inspector_slow', 'participant_mismatch', 'forbidden_field', 'forbidden_destination', 'body_mismatch', 'unparseable',
] as const;
export type InspectRule = (typeof INSPECT_RULES)[number];

/** The checked request an inspector sees (from the route match, never the connector's request object). */
export interface CheckedForInspection {
  readonly route: string;
  readonly method: HttpMethod;
  /** The match's pathname (no query). */
  readonly pathname: string;
  /** The match's decoded query, forced pairs included. */
  readonly query: Readonly<Record<string, readonly string[]>>;
  /** The match's private body copy (copied again for the inspector), or null. */
  readonly body: Uint8Array | null;
}

/** What the core supplies for the inspection context. `snapshot` is the parsed snapshot only when the request was
 *  checked to match it (else null). */
export interface InspectionInputs {
  readonly outbound: OutboundDecision | null;
  readonly self: readonly string[];
  readonly snapshot: Json | null;
  readonly resolved: readonly string[];
  readonly composed: readonly string[];
  /** S2: the draft-mode messages composed in this call (CallStateView.composedDrafts); absent = none. */
  readonly composedDrafts?: readonly Uint8Array[];
  /** S2: the thread references recorded in this call (CallStateView.threadRefs); absent = none. */
  readonly threadRefs?: readonly string[];
  /** S2: the write targets recorded in this call (CallStateView.targets); absent = the call state records none, and the
   *  inspection context then has no `targetOk` (the REST update inspectors refuse). */
  readonly targets?: readonly string[];
}

export type InspectOutcome =
  | { readonly ok: true }
  | { readonly ok: false; readonly error: BridgeError; readonly rule: InspectRule };

const refusedWith = (rule: InspectRule, error: BridgeError): InspectOutcome => freeze({ ok: false, error, rule });
const inspectorRefused = (rule: InspectRule): InspectOutcome =>
  refusedWith(rule, new BridgeError('internal', { reason: 'inspector_refused' }));

/** A deep-frozen copy of a decoded query view. */
function frozenQuery(q: Readonly<Record<string, readonly string[]>>): Readonly<Record<string, readonly string[]>> {
  const out = nullObject<Record<string, readonly string[]>>();
  for (const k of keys(q)) out[k] = freeze([...(q[k] ?? [])]);
  return freeze(out);
}

/** Most draft-mode messages and thread references one call state may hand an inspection (a call composes one message). */
const MAX_CALL_DRAFTS = 16;

/** Private copies of the call's draft-mode messages (genuine Uint8Arrays only, at most MAX_CALL_DRAFTS; anything else is
 *  dropped, so it can never match). */
function draftCopies(v: unknown): readonly Uint8Array[] {
  if (!isArray(v)) return freeze([]);
  const n = ownValue(v, 'length', 0);
  const out: Uint8Array[] = [];
  for (let i = 0; typeof n === 'number' && i < n && i < MAX_CALL_DRAFTS; i++) {
    const c = copyBytes(ownValue(v, `${i}`, null));
    if (c !== null) out.push(c);
  }
  return freeze(out);
}

/** The call's thread references (own data strings only, at most MAX_CALL_DRAFTS). */
function threadList(v: unknown): readonly string[] {
  return stringsUpTo(v, MAX_CALL_DRAFTS);
}

/** Most write targets one call state may hand an inspection (a call changes at most LIMITS.mailUpdateMaxIds messages;
 *  the core's own record is bounded below this). */
const MAX_CALL_TARGETS = 256;

/** Own data strings of an array, at most `max` of them (anything else is skipped). */
function stringsUpTo(v: unknown, max: number): readonly string[] {
  if (!isArray(v)) return freeze([]);
  const n = ownValue(v, 'length', 0);
  const out: string[] = [];
  for (let i = 0; typeof n === 'number' && i < n && i < max; i++) {
    const t = ownValue(v, `${i}`, null);
    if (typeof t === 'string') out.push(t);
  }
  return freeze(out);
}

/** Byte equality of a private copy `a` and a value `b` that must be a genuine Uint8Array (anything else: false). */
function sameBytes(a: Uint8Array, b: unknown): boolean {
  const n = genuineByteLength(b);
  if (n === null || n !== genuineByteLength(a)) return false;
  const c = copyBytes(b);
  if (c === null) return false;
  for (let i = 0; i < n; i++) if (a[i] !== c[i]) return false;
  return true;
}

/** An own DATA property's value; an accessor (never run) or an absent key → `absent`. */
function ownValue(v: object, key: string, absent: unknown): unknown {
  const d = ownDescriptor(v, key);
  return d !== undefined && hasOwn(d, 'value') ? d.value as unknown : absent;
}

/** The verdict, if it is exactly one of the two contract shapes (own data properties only); else null. */
function verdictOf(v: unknown): { ok: true } | { ok: false; reason: InspectorRefusal } | null {
  if (v === null || typeof v !== 'object' || isArray(v)) return null;
  const names = keys(v);
  const NONE = verdictOf;   // a sentinel no verdict property can hold
  const ok: unknown = ownValue(v, 'ok', NONE);
  if (ok === true) return names.length === 1 && names[0] === 'ok' ? { ok: true } : null;
  if (ok !== false || names.length !== 2 || !names.includes('reason')) return null;
  const reason: unknown = ownValue(v, 'reason', NONE);
  return typeof reason === 'string' && setHas(REFUSALS, reason) ? { ok: false, reason: reason as InspectorRefusal } : null;
}

/**
 * Runs inspector `id` of `registry` over the checked request. Never throws. The outcome's error is the C§10 refusal:
 * a participant mismatch is gate_refused{participant_mismatch}; a decision the inspector needs but the call has not
 * recorded is internal{gate_missing}; every other refusal (including the fail-closed cases) is
 * internal{inspector_refused}.
 */
export function runInspector(registry: InspectorRegistry, id: string, req: CheckedForInspection, inputs: InspectionInputs,
  now: () => number): InspectOutcome {
  try {
    const map = registry !== null && typeof registry === 'object' ? weakMapGet(REGISTRIES, registry) : undefined;
    const spec = map === undefined || typeof id !== 'string' ? undefined : mapGet(map, id);
    if (spec === undefined) return inspectorRefused('inspector_unknown');
    if (spec.needsOutbound && inputs.outbound === null) {
      return refusedWith('inspector_gate_missing', new BridgeError('internal', { reason: 'gate_missing' }));
    }
    // The body (review finding B-F2): the checker's private copy, examined with intrinsics only (no method or accessor
    // of the object is used), and copied again for the inspector, so nothing it does to its copy reaches the wire.
    let body: Uint8Array | null = null;
    if (req.body !== null) {
      const n = genuineByteLength(req.body);
      if (n === null) return inspectorRefused('inspector_body_malformed');
      if (n > MAX_INSPECTED_BODY) return inspectorRefused('inspector_body_too_large');
      body = copyBytes(req.body);
      if (body === null) return inspectorRefused('inspector_body_malformed');
    }
    const inspected: InspectedRequest = freeze({
      route: req.route, method: req.method, path: req.pathname, query: frozenQuery(req.query), body,
    });
    // Fresh sets per run: a Set cannot be frozen, so nothing an inspector does to one outlives this run.
    const setOf = (xs: readonly string[]): Set<string> => {
      const out = newSet<string>();
      for (const x of xs) setAdd(out, x);
      return out;
    };
    // S2: the draft-mode messages and thread references of this call, as private copies the inspector cannot reach: the
    // two members only ever answer true or false.
    const drafts = draftCopies(inputs.composedDrafts);
    const threads = setOf(threadList(inputs.threadRefs));
    // S2: the write targets, only when the call state records them (`targetOk` present); without them the flag, move,
    // modify and trash inspectors refuse (fail closed; see InspectionContext.targetOk).
    const recordsTargets = isArray(inputs.targets);
    const targets = setOf(stringsUpTo(inputs.targets, MAX_CALL_TARGETS));
    const cx: InspectionContext = freeze({
      outbound: inputs.outbound,
      self: setOf(inputs.self.map((a) => a.trim().toLowerCase())),
      snapshot: inputs.snapshot,
      resolved: setOf(inputs.resolved),
      composed: setOf(inputs.composed),
      composedDraft: freeze((bytes: Uint8Array): boolean => {
        for (const d of drafts) if (sameBytes(d, bytes)) return true;
        return false;
      }),
      threadRefOk: freeze((id: string): boolean => typeof id === 'string' && setHas(threads, id)),
      ...(recordsTargets ? { targetOk: freeze((id: string): boolean => typeof id === 'string' && setHas(targets, id)) } : {}),
    });
    const started = now();
    let raw: unknown;
    try {
      raw = spec.check(inspected, cx);
    } catch {
      return inspectorRefused('inspector_threw');
    }
    const elapsed = now() - started;
    if (!(elapsed >= 0 && elapsed <= INSPECTOR_BUDGET_MS)) return inspectorRefused('inspector_slow');
    const v = verdictOf(raw);
    if (v === null) return inspectorRefused('inspector_verdict');
    if (v.ok) return freeze({ ok: true as const });
    if (v.reason === 'participant_mismatch') {
      return refusedWith('participant_mismatch', new BridgeError('gate_refused', { reason: 'participant_mismatch' }));
    }
    return inspectorRefused(v.reason);
  } catch {
    return inspectorRefused('inspector_threw');
  }
}

/**
 * The parsed value of a recorded snapshot body (C§5 InspectorSpec.parse), for the handle's snapshot recording: the parser
 * of inspector `id` of `registry`, shown a private copy of `body`. Fail soft, never throws: an unknown id, an inspector
 * without a parser, a body that is not a genuine Uint8Array, a parser that throws, answers anything but plain JSON, or
 * runs past INSPECTOR_BUDGET_MS (measured on `now`) gives null, the value a snapshot without a parser records (an
 * inspector that needs the participants then refuses). The value is a deep-frozen copy.
 */
export function runParser(registry: InspectorRegistry, id: string, body: Uint8Array, now: () => number): Json {
  try {
    const map = registry !== null && typeof registry === 'object' ? weakMapGet(REGISTRIES, registry) : undefined;
    const spec = map === undefined || typeof id !== 'string' ? undefined : mapGet(map, id);
    if (spec === undefined || spec.parse === undefined) return null;
    const copy = copyBytes(body);
    if (copy === null) return null;
    const started = now();
    let raw: unknown;
    try {
      raw = spec.parse(copy);
    } catch {
      return null;
    }
    const elapsed = now() - started;
    if (!(elapsed >= 0 && elapsed <= INSPECTOR_BUDGET_MS)) return null;
    const v = jsonCopy(raw);
    return v === undefined ? null : v;
  } catch {
    return null;
  }
}
