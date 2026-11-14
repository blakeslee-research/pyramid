// The body-inspector framework and the per-call state the connector handles read (GATEWAY-CONTRACTS C§2.2, C§4, C§5;
// GATEWAY-P4c plan §5(d), §5(e) steps 7-8, §7 W4; SEC-76, SEC-86, SEC-108). Core only: nothing under src/connectors may
// import this module, and in D4c-0 nothing on the live path does (only src/gateway/handles.ts and tests).
//
// What ships in D4c-0:
//  - the registry of inspectors by id, built once from InspectorSpec values (createInspectorRegistry); the production
//    registry INSPECTORS is EMPTY: `ics-participants` arrives with D4c-calendar, `vcard-contact` with D4c-contacts, the
//    JSON and MIME inspectors with P9 (plan §5(d), §6, §8). A route that names an inspector the registry does not hold is
//    therefore refused (fail closed), which is what every declared `inspect` route gets until its inspector ships.
//  - runInspector: runs one inspector over the CHECKED request (the route match's pathname, decoded query and private
//    body copy, never the connector's own values), under a body-size bound and a time bound, and maps the outcome to the
//    closed C§10 refusals. Fail closed on: an unknown id, `needsOutbound` without a recorded decision, a body over the
//    bound, a throwing inspector, a verdict that is not exactly one of the two contract shapes (a Promise included), and
//    an inspector that ran past its time budget (its verdict is discarded, even an approval).
//  - CallStateView: the READ side of the call state the handles consult (outbound decision, recorded snapshot and its
//    backed-up mark, resolved containers, composed-message hashes). D4c-0 has no writer: no category records an outbound
//    decision, and snapshot RECORDING (the handle storing a snapshot route's response) and ctx.backup's mark arrive with
//    D4c-calendar (plan §6 "snapshot recording live"). NO_CALL_STATE, the view D4c-0 wires, therefore has no decision and
//    no snapshot, so every forced-query route is refused with gate_missing and every snapshot-bound route with
//    snapshot_missing; the comparison code in handles.ts is complete and tested through injected views.
//  - forcedValuesFor: the values the core supplies for forced query keys, from the recorded decision (SEC-86).
import type {
  HttpMethod, InspectedRequest, InspectionContext, InspectorRefusal, InspectorSpec, Json, OutboundDecision, RecordedSnapshot,
} from './contract';
import { copyBytes, type ForcedValues, genuineByteLength } from './routes';
import { BridgeError } from '../core/errors';
// D4c-mail-1 (plan §2.9 item 3): the framework's decisions (the registry lookup, the spec checks, the body size, the
// verdict shape) use the CAPTURED built-ins, so a connector that replaced a live global cannot change them. Left live,
// deliberately: Array/String prototype methods on the core's own values (`map`, `trim`, `toLowerCase`, `includes`) and
// iteration (intrinsics.ts "NOT COVERED"; a connector cannot name a prototype, rule C4).
import {
  freeze, hasOwn, isArray, keys, mapGet, mapHas, mapSet, newMap, newSet, newWeakMap, nullObject, ownDescriptor,
  regExpTest, setAdd, setHas, weakMapGet, weakMapSet,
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

/** The production registry. EMPTY in D4c-0 (see the header); a route naming any inspector is refused until it ships. */
export const INSPECTORS: InspectorRegistry = createInspectorRegistry([]);

// =====================================================================================================================
// The call state the handles read

/** A recorded snapshot and whether ctx.backup stored it in this call (the `overwrites` condition, SEC-108). */
export interface SnapshotState {
  readonly recorded: RecordedSnapshot;
  readonly backedUp: boolean;
}

/**
 * The read side of one call's state for one binding, as the handle layer consults it. Supplied by the core, never by
 * a connector. In D4c-0 only NO_CALL_STATE exists; the writers (ctx.outbound, snapshot recording, ctx.backup,
 * ctx.compose, container resolution) arrive with the category deploys.
 */
export interface CallStateView {
  outbound(): OutboundDecision | null;
  snapshot(): SnapshotState | null;
  /** Container LocalIds the core resolved in this call. */
  resolved(): readonly string[];
  /** sha-256 (hex) of every message ctx.compose produced in this call. */
  composed(): readonly string[];
}

/** D4c-0's call state: no decision, no snapshot, nothing resolved or composed. */
export const NO_CALL_STATE: CallStateView = Object.freeze({
  outbound: (): OutboundDecision | null => null,
  snapshot: (): SnapshotState | null => null,
  resolved: (): readonly string[] => freeze([]),
  composed: (): readonly string[] => freeze([]),
});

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
    const cx: InspectionContext = freeze({
      outbound: inputs.outbound,
      self: setOf(inputs.self.map((a) => a.trim().toLowerCase())),
      snapshot: inputs.snapshot,
      resolved: setOf(inputs.resolved),
      composed: setOf(inputs.composed),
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
