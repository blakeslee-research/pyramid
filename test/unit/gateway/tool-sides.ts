// The comparison "new side" over the TOOL CORE (D6b stage 1, test code). The four randomized comparisons (mail, linked
// mail, calendar, contacts: test/unit/<c>/differential-harness.ts against the frozen oracles) build their new side through
// one small factory each. By default that is the service facade (src/<c>/service.ts, from stage 1 a re-export shim of the
// moved entry). With VITE_DIFF_SIDE=tool the factory returns the services built HERE instead: objects with the facade's
// method names whose every method does what a client's tool call does, through `runToolCore(name, args, toolDeps)` of
// src/gateway/tools.ts, and maps the tool's result back to what the facade method returns. The harnesses then compare
// exactly as before, against the same frozen oracle, with the same pinned numbers.
//
//   VITE_DIFF_SIDE=tool VITE_MAIL_DIFF_BUDGET=... node_modules/.bin/vitest run --no-fsModuleCache test/unit/mail/facade-differential.test.ts
//
// (--no-fsModuleCache is required, as for the budget variables: the variable is read through import.meta.env, which vitest
// inlines when it transforms this file, and caches the transformed file.)
//
// WHAT A TOOL-SIDE CALL DOES, in order (class Side.run):
//  1. FAMILY. The tool is listed only while a family of its category is effective (today's rule; the harnesses' random
//     environments switch families off, CAP_*=false). When none of the families the operation needs is effective, the real
//     server would not list the tool, so there is nothing to call: the call goes to the facade ('family').
//  2. SAME INPUT. The harness feeds the facade the service's own input, which may be something no client can send (a value
//     the tool schema refuses; a key the schema would default or the tool normalize). The call is made through the tool core
//     only when the tool layer would hand the service exactly what the facade got: the lifted arguments pass the tool's own
//     schema and its parsed output equals them (no default added, no key dropped), and the few tool-layer rewrites outside
//     the schema change nothing (addresses already normalized, no folder id form, cursor and id of the account the
//     operation targets, labels present). Otherwise the call goes to the facade ('refused' / 'differs'): the facade's own
//     re-check is the defence in depth and the case is still compared on that call. Every such call is counted
//     (toolSideStats) and the counts are printed by describeToolSide; the guard test of each comparison file asserts that
//     calls DO go through the tool core.
//  3. CORE. `runToolCore(name, lifted, toolDeps, { sctx })`: the tool deps are built the way the server builds them, from
//     the harness's own world objects: the SAME deps (state, egress, clock) and the SAME ServiceContext (deadline, signal,
//     correlation id), so every Durable Object call, wire request and log line is recorded by the harness exactly as for
//     the facade side. Two things differ from the facade side and are declared:
//       - the core's per-call deps view (observe-mode checked egress, as in the server) sits on the egress; on the
//         calendar and contacts sides (whose facade side has no decorator) its observation lines are taken out, counted;
//       - the tool's own `gate` log line (mail_send, calendar_create/update/delete/respond) is taken out of the log here,
//         and checked: exactly one line, with the decision (and reason) of the result the tool returned, and none for a
//         call that threw. A line that does not match is written to the real log as `internal_error` reason
//         `tool_side_gate_mismatch`, so the comparison shows it.
//  4. UNWRAP. The tool's result is today's TOOL result (wrapped: `{account, ...}`, `{folders}`, `{calendars}`, `note`,
//     `outcome`); the facade method returns the service result. The tool's own additions are removed (and only when they
//     are the ones the tool adds: `account` first, `outcome`/`note` last; anything else stays in and shows as a difference).
//
// THE PROJECTION PARAMETER. Every side takes a `Projection` { lift, project }: `lift(tool, args)` turns the arguments of
// today's tool call into what the tool core is sent; `project(tool, result)` turns the tool core's result back into today's
// tool result (before step 4). Stage 1: the identity. Stage 2's projection (test/unit/gateway/projection-sides.ts,
// projectToLegacy) will lift v1 ids to v2 and add `account` on writes, and project away `account`, `tags`, `sources` and
// `partial`, map v2 ids back and turn FanoutResult back into today's shape. Step 2 judges the LIFTED arguments, so in stage
// 2 it needs the same schema the core uses (`specInput` is the one place to change).
import type { z } from 'zod';
import { CALENDAR_TOOLS } from '../../../src/categories/calendar/tools';
import { CONTACTS_TOOLS } from '../../../src/categories/contacts/tools';
import { MAIL_TOOLS } from '../../../src/categories/mail/tools';
import type { Family } from '../../../src/core/config';
import type { AppDeps, RequestScope, ServiceContext } from '../../../src/core/context';
import type { LogEvent, LogFields, Logger } from '../../../src/core/log';
import type {
  CalendarService, ContactsService, MailService, ReadMailService,
} from '../../../src/core/services';
import { OBSERVATION_CODES } from '../../../src/gateway/checked-egress';
import { runToolCore, toolInputSchema, type AnyToolSpec } from '../../../src/gateway/tools';
import { BridgeError } from '../../../src/core/errors';
import type { BridgeStateApi } from '../../../src/core/state';
import { createLegacyProjection, PROJECT_TO_LEGACY, v1CursorKind, v1MessageAccount } from './projection-sides';
import { normEmail } from '../../../src/mcp/schemas';

// =====================================================================================================================
// Which side runs

/** `VITE_DIFF_SIDE=tool` selects the tool side in every comparison; anything else (the default) is the facade side. */
export const DIFF_SIDE: 'facade' | 'tool' = (import.meta as { env?: Record<string, string | undefined> }).env?.VITE_DIFF_SIDE === 'tool'
  ? 'tool' : 'facade';
export const TOOL_SIDE: boolean = DIFF_SIDE === 'tool';

// =====================================================================================================================
// The projection parameter

export interface Projection {
  readonly name: string;
  /** Today's tool arguments (of a call in `account`) → what the tool core is sent. */
  lift(tool: string, args: Readonly<Record<string, unknown>>, account: string): Record<string, unknown>;
  /** What the tool core returned → today's tool result (the shape registerBridgeTool's `run` returned before D6b). */
  project(tool: string, result: unknown, account: string): unknown;
  /** Stage 2: the state the core sees (the projection serves cursorPut / cursorTake itself). Absent: the harness's own. */
  wrapState?(state: BridgeStateApi): BridgeStateApi;
}
/** Stage 1: nothing to lift or project (the tool core spoke today's language). Stage 2's core cannot be driven with it. */
export const IDENTITY_PROJECTION: Projection = Object.freeze({
  name: 'identity',
  lift: (_tool: string, args: Readonly<Record<string, unknown>>) => ({ ...args }),
  project: (_tool: string, result: unknown) => result,
});
/** Stage 2 (the default of every side below): test/unit/gateway/projection-sides.ts `projectToLegacy`. */
export const STAGE2_PROJECTION: Projection = PROJECT_TO_LEGACY;

// =====================================================================================================================
// Counts

/** Stage 2: only 'differs' still goes to the facade; a family that is off ('disabled') and an input the schema refuses
 *  ('schema') are ROUTED (and recorded per call, see toolSideCalls). */
type FallbackReason = 'differs';
type Route = 'core' | 'schema' | 'disabled' | 'facade';
const routed = new Map<string, number>();
const fellBack = new Map<string, number>();
const bump = (m: Map<string, number>, k: string): void => { m.set(k, (m.get(k) ?? 0) + 1); };
/** Every tool-side call since the last resetToolSideCalls, in order: the tool and how it was made ('schema': the tool's
 *  schema refuses the lifted input, D-SCHEMA's trigger; 'disabled': no family of the tool is effective, the tool is not
 *  listed). The harnesses read it after a new-side run. */
export interface ToolSideCall { readonly tool: string; readonly route: Route; readonly lifted: Readonly<Rec>; readonly legacy: Readonly<Rec> }
const calls: ToolSideCall[] = [];
export function toolSideCalls(): readonly ToolSideCall[] { return [...calls]; }
export function resetToolSideCalls(): void { calls.length = 0; }
/** The projection's cursor store counts (rows the core put, handles minted for a generator's own p1 cursor, takes). */
export function toolSideCursorStats(): Readonly<Record<string, number>> { return { ...PROJECT_TO_LEGACY.store.stats }; }
/** The deps view's observation lines taken out of the log (calendar and contacts sides only; see gateTaker). */
let observed = 0;
/** Calls whose `disabled{op_disabled}` was projected back to today's bare `disabled` (see Side.run). */
let opDisabledStripped = 0;

export interface ToolSideStats {
  readonly routed: ReadonlyMap<string, number>; readonly fellBack: ReadonlyMap<string, number>; readonly routedTotal: number; readonly fellBackTotal: number;
  readonly observe: number;
}
/** What the tool side did since the last reset: calls through the tool core per tool, and calls given to the facade per
 *  `tool:reason`. */
export function toolSideStats(): ToolSideStats {
  const sum = (m: Map<string, number>): number => [...m.values()].reduce((a, b) => a + b, 0);
  return { routed: new Map(routed), fellBack: new Map(fellBack), routedTotal: sum(routed), fellBackTotal: sum(fellBack), observe: observed };
}
export function resetToolSideStats(): void { routed.clear(); fellBack.clear(); observed = 0; }
export function describeToolSide(name: string): string {
  const fmt = (m: ReadonlyMap<string, number>): string => [...m].sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, v]) => `${k}=${v}`).join(' ');
  const s = toolSideStats();
  const c = toolSideCursorStats();
  return `TOOL SIDE ${name}: through the tool core ${s.routedTotal} (${fmt(s.routed)}); given to the facade ${s.fellBackTotal} (${fmt(s.fellBack)}); deps-view observation lines taken out ${s.observe}; `
    + `p2 cursors: put ${c.put}, minted ${c.minted}, taken ${c.taken}, refused ${c.refused}; disabled{op_disabled} -> disabled: ${opDisabledStripped}`;
}

// =====================================================================================================================
// Small helpers

type Rec = Record<string, unknown>;
const isRec = (v: unknown): v is Rec => v !== null && typeof v === 'object' && !Array.isArray(v);

/** Canonical JSON with sorted keys (the comparison of a schema's output with its input). */
function stable(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(stable).join(',')}]`;
  if (isRec(v)) return `{${Object.keys(v).sort().filter((k) => v[k] !== undefined).map((k) => `${JSON.stringify(k)}:${stable(v[k])}`).join(',')}}`;
  return v === undefined ? 'null' : JSON.stringify(v);
}

/** A shallow copy without `drop`, keeping the prototype and the order of the other keys. */
function without(o: Rec, drop: ReadonlySet<string>): Rec {
  const out = Object.create(Object.getPrototypeOf(o) as object | null) as Rec;
  for (const k of Object.keys(o)) if (!drop.has(k)) out[k] = o[k];
  return out;
}

/** The result without its FIRST key `account` (the tool wraps a service result as `{account, ...result}`), when that key
 *  is there with the expected value; otherwise unchanged, so a different wrapper shows as a difference. */
function unAccount(account: string): (r: unknown) => unknown {
  return (r) => (isRec(r) && Object.keys(r)[0] === 'account' && r.account === account ? without(r, new Set(['account'])) : r);
}
/** The result without its LAST key `key` (a string the tool appends: `outcome`, `note`), when it is the last key. */
function unLast(key: string): (r: unknown) => unknown {
  return (r) => {
    if (!isRec(r)) return r;
    const keys = Object.keys(r);
    return keys[keys.length - 1] === key && typeof r[key] === 'string' ? without(r, new Set([key])) : r;
  };
}
/** `{ [key]: value }` → value, when that is the only key. */
function unKey(key: string): (r: unknown) => unknown {
  return (r) => (isRec(r) && Object.keys(r).length === 1 && key in r ? r[key] : r);
}
/** `note` is optional: removed when it is last, the result itself otherwise (no note: the tool returned the page as is). */
const unNote = unLast('note');
const unOutcome = unLast('outcome');
const identity = (r: unknown): unknown => r;

/** True when the address survives the tool layer's normalization unchanged (so the service gets what the facade got). */
function addressSame(v: unknown): boolean {
  if (typeof v !== 'string') return false;
  try { return normEmail(v) === v; } catch { return false; }
}
const mailListSame = (a: unknown): boolean => a === undefined || (Array.isArray(a) && a.every(addressSame));
/** mail_draft / mail_send: to, cc, bcc normalized already. */
function composeSame(a: Rec): boolean {
  return mailListSame(a.to) && mailListSame(a.cc) && mailListSame(a.bcc);
}
function attendeesSame(a: unknown): boolean {
  return a === undefined || (Array.isArray(a) && a.every((x) => isRec(x) && addressSame(x.email)));
}
/** calendar create / update: attendees (of the input, or of `changes`) normalized already. */
function calendarSame(a: Rec): boolean {
  return attendeesSame(a.attendees) && (!isRec(a.changes) || attendeesSame(a.changes.attendees));
}
/** contacts_upsert: every labeled entry and address names its label (the tool writes `label ?? null`). */
function contactSame(a: Rec): boolean {
  const f = isRec(a.fields) ? a.fields : null;
  if (f === null) return true;
  for (const k of ['emails', 'phones', 'urls', 'addresses']) {
    const list = f[k];
    if (list === undefined) continue;
    if (!Array.isArray(list) || !list.every((x) => isRec(x) && Object.hasOwn(x, 'label'))) return false;
  }
  return true;
}

// =====================================================================================================================
// The tool specs (for the schema check only)

const SPECS: ReadonlyMap<string, AnyToolSpec> = new Map(
  [...MAIL_TOOLS, ...CALENDAR_TOOLS, ...CONTACTS_TOOLS].map((s) => [s.name, s] as const));

/** The schema the tool core validates a call's arguments with: stage 2, the spec input plus the core's selectors
 *  (`toolInputSchema`, the one the wrapper validates with). */
function specInput(tool: string): z.ZodType | null {
  const spec = SPECS.get(tool);
  return spec === undefined ? null : toolInputSchema(spec);
}

/**
 * D-SCHEMA's trigger, from the INPUT: the lifted arguments of today's call `args` of `tool` in `account` are refused by the
 * tool's schema (the facade took the service input as it is). Lifted with a scratch projection (no store is touched).
 */
export function toolSchemaRefuses(tool: string, args: Readonly<Record<string, unknown>>, account = 'icloud'): boolean {
  const schema = specInput(tool);
  if (schema === null) return false;
  return !schema.safeParse(SCRATCH.lift(tool, args, account)).success;
}
const SCRATCH = createLegacyProjection();

// =====================================================================================================================
// The `gate` line the tool writes

/** The tools whose own `run` writes an info `gate` line through the call's deps.log (today's registerXTools did). */
const GATE_TOOLS: ReadonlySet<string> = new Set(['mail_send', 'calendar_create_event', 'calendar_update_event', 'calendar_delete_event', 'calendar_respond']);

interface GateLine { readonly fields: LogFields }

/**
 * The observe-mode decorator's lines (src/gateway/checked-egress.ts, the only emitter of these closed observation codes):
 * an `upstream` warn line whose `reason` is an observation code and which names a connector. The tool core's per-call
 * deps view puts that decorator on the egress, as createServices did in the server; the calendar and contacts harnesses
 * build their facade side over the raw egress (their headers leave the decorator to the tool layer, outside the
 * comparison), so on THOSE sides the view's lines are taken out here, and counted (`observe` in toolSideStats).
 */
const OBS_CODES: ReadonlySet<string> = new Set(OBSERVATION_CODES);
const isObservation = (e: LogEvent, f?: LogFields): boolean =>
  e === 'upstream' && f !== undefined && typeof f.reason === 'string' && OBS_CODES.has(f.reason) && typeof f.connector === 'string';

/** A logger that forwards everything except the tools' `gate` info lines, which it keeps for checking (and, with
 *  `dropObservations`, the deps view's observation lines, which it counts). */
function gateTaker(inner: Logger, taken: GateLine[], dropObservations: boolean): Logger {
  return {
    info(e: LogEvent, f?: LogFields): void {
      if (e === 'gate' && f !== undefined && typeof f.tool === 'string' && GATE_TOOLS.has(f.tool)) { taken.push({ fields: f }); return; }
      inner.info(e, f);
    },
    warn: (e, f) => {
      if (dropObservations && isObservation(e, f)) { observed += 1; return; }
      inner.warn(e, f);
    },
    error: (e, f) => inner.error(e, f),
  };
}

/** The `gate` line a result implies (mail_send and the calendar writes build it from `result.gate`). */
function expectedGate(cid: string, tool: string, result: unknown): LogFields | null {
  if (!isRec(result) || !isRec(result.gate) || typeof result.gate.decision !== 'string') return null;
  const g = result.gate;
  const withReason = (g.decision === 'draft' || g.decision === 'refused') && typeof g.reason === 'string';
  return { cid, tool, decision: String(g.decision), ...(withReason ? { reason: String(g.reason) } : {}) };
}

// =====================================================================================================================
// One side: the tool core behind a service's methods

interface Op<R> {
  readonly tool: string;
  readonly args: Rec;
  /** The families the operation needs; none effective → the tool is not listed → facade. */
  readonly families: readonly Family[];
  /** False → the tool layer would hand the service something other than the facade got → facade. */
  readonly same?: () => boolean;
  /** The tool's (today's) result → the facade method's result. */
  readonly unwrap: (r: unknown) => unknown;
  /** The facade's own method, for the calls that do not go through the core. */
  readonly viaFacade: () => Promise<R>;
}

/** The tool deps type as runToolCore declares it (its `services` member, if the final type still has one, is not used here). */
type CoreToolDeps = Parameters<typeof runToolCore>[2];

/**
 * The ONE place that builds the tool deps and calls the tool core. The shape the build plan (section 5) and the supervisor
 * agreed is `runToolCore(name, args, { deps, scope, nonce }, { sctx })`: a given sctx is used as is, no tool_call or audit
 * line, no idempotency, no rendering, the per-call deps view applied. With `{ sctx }` the core builds a fresh call state
 * (its own deps view and service group) over that context for EACH call, so a service's second call (the linked
 * comparison makes several per run) runs over a new service object where the facade side reuses one; the services keep no
 * state of their own across calls (their state is the world's). If the final shapes differ, `makeCoreDeps` and `callCore`
 * are the only places to edit.
 */
function makeCoreDeps(deps: AppDeps, sctx: ServiceContext): CoreToolDeps {
  const scope: RequestScope = { correlationId: sctx.correlationId, startedAt: 0, clientIp: null };
  return { deps, scope, nonce: 'tool-side-nonce' } as unknown as CoreToolDeps;
}
function callCore(name: string, args: Rec, t: CoreToolDeps, sctx: ServiceContext): Promise<unknown> {
  return runToolCore(name, args, t, { sctx });
}

class Side {
  private readonly taken: GateLine[] = [];
  private readonly core: CoreToolDeps;
  private readonly toolCtx: ServiceContext;
  constructor(private readonly deps: AppDeps, private readonly sctx: ServiceContext, private readonly projection: Projection, dropObservations = false,
    private readonly account = 'icloud') {
    const log = gateTaker(deps.log, this.taken, dropObservations);
    // The harness's deps and context with ONLY the logger replaced (and, stage 2, the state's cursorPut / cursorTake served by
    // the projection's store); every other property is the harness's own.
    this.toolCtx = { ...sctx, log };
    const state = projection.wrapState !== undefined ? projection.wrapState(deps.state) : deps.state;
    this.core = makeCoreDeps({ ...deps, log, state }, this.toolCtx);
  }

  /** 'differs' → the facade; otherwise how the call goes through the core. */
  private verdict(op: Op<unknown>, lifted: Rec): FallbackReason | Route {
    const eff = this.deps.cfg.effective;
    // The schema first: an input it refuses is D-SCHEMA's trigger whatever the configuration (the core answers it at its
    // step 3, or at step 1 when the tool is not listed at all).
    const schema = specInput(op.tool);
    if (schema === null) return 'schema';
    const parsed = schema.safeParse(lifted);
    if (!parsed.success) return 'schema';
    if (!op.families.some((f) => eff[f] === true)) return 'disabled';
    if (stable(parsed.data) !== stable(lifted)) return 'differs';
    if (op.same !== undefined && !op.same()) return 'differs';
    return 'core';
  }

  async run<R>(op: Op<R>): Promise<R> {
    const lifted = this.projection.lift(op.tool, op.args, this.account);
    const why = this.verdict(op, lifted);
    if (why === 'differs') {
      bump(fellBack, `${op.tool}:${why}`);
      calls.push({ tool: op.tool, route: 'facade', lifted, legacy: op.args });
      return op.viaFacade();
    }
    bump(routed, why === 'core' ? op.tool : `${op.tool}:${why}`);
    calls.push({ tool: op.tool, route: why, lifted, legacy: op.args });
    this.taken.length = 0;
    let out: unknown;
    let threw = false;
    try {
      out = await callCore(op.tool, lifted, this.core, this.toolCtx);
    } catch (e) {
      threw = true;
      this.checkGate(op.tool, null, true);
      // The account's op is off (route 'disabled': no family of the operation is effective): the old services answered bare
      // `disabled`; the core adds W3's reason (owner decision 2026-11-17, the same refinement as for writes). Only exactly
      // disabled{op_disabled} is projected back to bare disabled, and counted (opDisabledStripped).
      if (why === 'disabled' && e instanceof BridgeError && e.code === 'disabled' && stable(e.detail ?? {}) === stable({ reason: 'op_disabled' })) {
        opDisabledStripped += 1;
        throw new BridgeError('disabled');
      }
      throw e;
    } finally {
      if (!threw) this.checkGate(op.tool, out, false);
    }
    return op.unwrap(this.projection.project(op.tool, out, this.account)) as R;
  }

  /** The tool's `gate` line is taken out of the log; it must be there exactly when the result implies it, with its fields. */
  private checkGate(tool: string, result: unknown, threw: boolean): void {
    if (!GATE_TOOLS.has(tool)) return;
    const want = threw ? null : expectedGate(this.sctx.correlationId, tool, result);
    const got = this.taken.map((l) => stable(l.fields));
    const ok = want === null ? got.length === 0 : got.length === 1 && got[0] === stable(want);
    if (!ok) this.deps.log.error('internal_error', { cid: this.sctx.correlationId, tool, reason: 'tool_side_gate_mismatch' });
    this.taken.length = 0;
  }
}

/** A facade built on first use (the calls that never need it leave the world as the tool side alone would). */
function lazy<T>(make: () => T): () => T {
  let v: T | undefined;
  return () => (v ??= make());
}

// =====================================================================================================================
// Mail (iCloud): MailService over mail_* tools

const REQUIRES_READ: readonly Family[] = ['mail.read'];

/**
 * A MailService (the iCloud account) whose methods call mail_list_folders, mail_search, mail_get, mail_get_attachment,
 * mail_update, mail_draft and mail_send. `facade` builds the facade over the same deps and context (for the calls the tool
 * side cannot make, see the header).
 */
export function toolMailService(deps: AppDeps, sctx: ServiceContext, facade: () => MailService, projection: Projection = STAGE2_PROJECTION): MailService {
  const side = new Side(deps, sctx, projection);
  const f = lazy(facade);
  // Stage 2: a first-format id of ANOTHER account would be routed by the tool to that account (or refused as an unknown or
  // cross-account reference, plan section 2), where the iCloud service refuses it as malformed: such calls go to the facade
  // ('differs'). Malformed ids (no account) are routed (the schema refuses them: D-SCHEMA).
  const own = (id: unknown): boolean => { const a = v1MessageAccount(id); return a === null || a === 'icloud'; };
  const ownAll = (r: Rec): boolean => (!Array.isArray(r.ids) || r.ids.every(own)) && own(r.replyToId) && own(r.forwardId);
  return {
    listFolders: () => side.run({
      tool: 'mail_list_folders', args: {}, families: REQUIRES_READ, unwrap: (r) => unKey('folders')(unAccount('icloud')(r)), viaFacade: () => f().listFolders(),
    }),
    search: (q) => side.run({
      tool: 'mail_search', args: { ...q }, families: REQUIRES_READ, unwrap: unAccount('icloud'),
      // the tool translates an `f2.icloud.…` folder id and takes the account from the cursor; the facade gets the string as is
      same: () => !(typeof q.folder === 'string' && q.folder.startsWith('f2.')) && (q.cursor === undefined || v1CursorKind(q.cursor) === 'mail'),
      viaFacade: () => f().search(q),
    }),
    get: (id, o) => side.run({
      tool: 'mail_get', args: { id, ...o }, families: REQUIRES_READ, unwrap: unAccount('icloud'), same: () => own(id), viaFacade: () => f().get(id, o),
    }),
    getAttachment: (id, index, o) => side.run({
      tool: 'mail_get_attachment', args: { id, index, ...o }, families: REQUIRES_READ, unwrap: unAccount('icloud'), same: () => own(id),
      viaFacade: () => f().getAttachment(id, index, o),
    }),
    update: (r) => side.run({
      tool: 'mail_update', args: { ...r }, families: ['mail.write'],
      // explainRemove adds `outcome` to a `remove` call's result only
      unwrap: r.remove === true ? unOutcome : identity, same: () => ownAll(r as unknown as Rec), viaFacade: () => f().update(r),
    }),
    saveDraft: (r) => side.run({
      tool: 'mail_draft', args: { ...r }, families: ['mail.write'], unwrap: identity,
      same: () => composeSame(r as unknown as Rec) && ownAll(r as unknown as Rec), viaFacade: () => f().saveDraft(r),
    }),
    send: (r) => side.run({
      tool: 'mail_send', args: { ...r }, families: ['mail.send'], unwrap: unOutcome,
      same: () => composeSame(r as unknown as Rec) && ownAll(r as unknown as Rec), viaFacade: () => f().send(r),
    }),
  };
}

// =====================================================================================================================
// Linked work mail (Microsoft 365, Gmail): ReadMailService over the same read tools

const LINKED_READ: Readonly<Record<'m365' | 'gmail', Family>> = { m365: 'm365.mail.read', gmail: 'gmail.mail.read' };
const LINKED_CURSOR: Readonly<Record<'m365' | 'gmail', string>> = { m365: 'graph', gmail: 'gmail' };

/** A ReadMailService of one linked account: the read tools with `account` set (list and search) or taken from the id. */
export function toolLinkedService(provider: 'm365' | 'gmail', deps: AppDeps, sctx: ServiceContext, facade: () => ReadMailService,
  projection: Projection = STAGE2_PROJECTION): ReadMailService {
  const side = new Side(deps, sctx, projection, false, provider);
  const f = lazy(facade);
  const families = [LINKED_READ[provider]];
  const own = (id: unknown): boolean => { const a = v1MessageAccount(id); return a === null || a === provider; };
  return {
    listFolders: () => side.run({
      tool: 'mail_list_folders', args: { account: provider }, families, unwrap: (r) => unKey('folders')(unAccount(provider)(r)), viaFacade: () => f().listFolders(),
    }),
    search: (q) => side.run({
      tool: 'mail_search', args: { account: provider, ...q }, families, unwrap: unAccount(provider),
      same: () => !(typeof q.folder === 'string' && q.folder.startsWith('f2.')) && (q.cursor === undefined || v1CursorKind(q.cursor) === LINKED_CURSOR[provider]),
      viaFacade: () => f().search(q),
    }),
    get: (id, o) => side.run({ tool: 'mail_get', args: { id, ...o }, families, unwrap: unAccount(provider), same: () => own(id), viaFacade: () => f().get(id, o) }),
    getAttachment: (id, index, o) => side.run({
      tool: 'mail_get_attachment', args: { id, index, ...o }, families, unwrap: unAccount(provider), same: () => own(id), viaFacade: () => f().getAttachment(id, index, o),
    }),
  };
}

// =====================================================================================================================
// Calendar

/** A CalendarService over the calendar_* tools. */
export function toolCalendarService(deps: AppDeps, sctx: ServiceContext, facade: () => CalendarService, projection: Projection = STAGE2_PROJECTION): CalendarService {
  const side = new Side(deps, sctx, projection, true);
  const f = lazy(facade);
  return {
    listCalendars: () => side.run({ tool: 'calendar_list_calendars', args: {}, families: ['calendar.read'], unwrap: unKey('calendars'), viaFacade: () => f().listCalendars() }),
    listEvents: (q) => side.run({ tool: 'calendar_list_events', args: { ...q }, families: ['calendar.read'], unwrap: unNote, viaFacade: () => f().listEvents(q) }),
    getEvent: (id, recurrenceId) => side.run({
      tool: 'calendar_get_event', args: { eventId: id, ...(recurrenceId !== undefined ? { recurrenceId } : {}) }, families: ['calendar.read'], unwrap: unNote,
      viaFacade: () => (recurrenceId === undefined ? f().getEvent(id) : f().getEvent(id, recurrenceId)),
    }),
    createEvent: (i) => side.run({
      tool: 'calendar_create_event', args: { ...i }, families: ['calendar.write'], unwrap: unOutcome, same: () => calendarSame(i as unknown as Rec), viaFacade: () => f().createEvent(i),
    }),
    updateEvent: (i) => side.run({
      tool: 'calendar_update_event', args: { ...i }, families: ['calendar.write'], unwrap: unOutcome, same: () => calendarSame(i as unknown as Rec), viaFacade: () => f().updateEvent(i),
    }),
    deleteEvent: (i) => side.run({ tool: 'calendar_delete_event', args: { ...i }, families: ['calendar.write'], unwrap: unOutcome, viaFacade: () => f().deleteEvent(i) }),
    respond: (i) => side.run({ tool: 'calendar_respond', args: { ...i }, families: ['calendar.write'], unwrap: unOutcome, viaFacade: () => f().respond(i) }),
  };
}

// =====================================================================================================================
// Contacts

// =====================================================================================================================
// D6b stage 2: triggers of the declared classes shared by the comparisons (each recognised from the INPUT alone)

/** The old services' etag bound (256) and the new one (512, plan section 2 rows 14-16, 19, 20). */
export const OLD_ETAG_MAX = 256;
export const NEW_ETAG_MAX = 512;
/** An etag no world's server ever hands out (the worlds' tags are `"e<n>"`-like): the D-ETAG512 control run's argument. */
export const SHORT_NONMATCHING_ETAG = '"zz-no-such-tag"';
/**
 * D-ETAG512's trigger: an etag argument the new bound admits and the old one refused for its length only (a string of
 * 257 to 512 characters with no C0, DEL or C1 control character).
 */
export function etagWidened(etag: unknown): boolean {
  return typeof etag === 'string' && etag.length > OLD_ETAG_MAX && etag.length <= NEW_ETAG_MAX && !/[\u0000-\u001f\u007f-\u009f]/.test(etag);
}

/**
 * D-SCHEMA (stage 2, every comparison; recognised from the INPUT): the case made exactly ONE tool-side call, its lifted
 * input was refused by the tool's schema (route 'schema'), and the new side's error is invalid_input naming a field of that
 * input (`errText` is the new side's recorded error: the first `"code":"invalid_input","detail":{"field":"<f>"` in it, `<f>`
 * a dotted path whose first segment is a key of the lifted input). The caller checks "no storage or network effect" on its
 * own record. Returns the field, or null.
 */
export function schemaRefusal(calls: readonly ToolSideCall[], errText: string): string | null {
  if (calls.length !== 1 || calls[0]!.route !== 'schema') return null;
  const m = /"code":"invalid_input","detail":\{"field":"([^"]+)"/.exec(errText);
  if (m === null) return null;
  const top = m[1]!.split('.')[0]!;
  return Object.hasOwn(calls[0]!.lifted, top) ? m[1]! : null;
}

/**
 * D-SCHEMA(root) (the mail and linked harnesses; from the INPUT): the case made exactly ONE tool-side call, its lifted input
 * was refused by the tool's schema (route 'schema'), the new side's error names field `arguments` (the whole input), and the
 * product schema's FIRST issue for that input really has an empty path (a rule over the input as a whole, or a key that is no
 * plain name), re-derived here by parsing the lifted input afresh. Returns 'arguments', or null.
 */
export function schemaRootRefusal(calls: readonly ToolSideCall[], errText: string): string | null {
  if (calls.length !== 1 || calls[0]!.route !== 'schema') return null;
  if (!/"code":"invalid_input","detail":\{"field":"arguments"[,}]/.test(errText)) return null;
  const r = specInput(calls[0]!.tool)?.safeParse(calls[0]!.lifted);
  return r !== undefined && !r.success && r.error.issues[0]?.path.length === 0 ? 'arguments' : null;
}

/** The longest position a `p2.` cursor row can hold (plan section 3, src/gateway/cursors.ts: 4,096 characters), written here
 *  independently of the product's constant. */
export const P2_POSITION_MAX = 4_096;
const CURSOR_REFUSED = 'err BridgeError:{"code":"invalid_input","detail":{"field":"cursor"},"name":"BridgeError"}';

/**
 * D-CURSOR-LONG (the mail and linked harnesses; from the INPUT): the case made exactly ONE tool-side call, through the core, whose
 * `cursor` in TODAY's form (the generator's own p1 cursor, `legacy`) is longer than P2_POSITION_MAX. The old code takes a p1 cursor
 * up to 8,192 characters; a `p2.` row never holds a position over 4,096 (putCursor refuses to store one, the fan-out ends such a
 * source truncated instead), so no handle can stand for it: the projection mints one for it, and the core, reading a stored state
 * that is not exactly the documented shape, answers invalid_input{field:'cursor'} before any source is asked. The new side's
 * first error line must be exactly that (`errText`). The caller checks "no effect" on its own record. Returns the legacy
 * cursor's length, or null.
 */
export function longCursorRefusal(calls: readonly ToolSideCall[], errText: string): number | null {
  if (calls.length !== 1 || calls[0]!.route !== 'core' || errText !== CURSOR_REFUSED) return null;
  const c = calls[0]!.legacy.cursor;
  return typeof c === 'string' && c.length > P2_POSITION_MAX ? c.length : null;
}

/**
 * D-SCHEMA(id) (stage 2; from the INPUT): the case made exactly ONE tool-side call, through the core ('core': its schema
 * accepted the lifted input), and the new side's error is invalid_input naming a DECLARED ID FIELD of the tool (its
 * `idFields`) present in the lifted input: the tool layer's id decoding (step 4, before any effect) refused a lifted id the
 * old side's own decoder had to judge. The caller checks no effect and that the old side refused too. Returns the field.
 */
export function idRefusal(calls: readonly ToolSideCall[], errText: string): string | null {
  if (calls.length !== 1 || calls[0]!.route !== 'core') return null;
  const spec = SPECS.get(calls[0]!.tool);
  const m = /"code":"invalid_input","detail":\{"field":"([^"]+)"/.exec(errText);
  if (spec === undefined || m === null) return null;
  const top = m[1]!.split('.')[0]!;
  const declared = spec.idFields.some((f) => (f.path.split('.')[0] ?? '').replace(/\[\]$/, '') === top);
  return declared && Object.hasOwn(calls[0]!.lifted, top) ? m[1]! : null;
}

/** A ContactsService over the contacts_* tools. */
export function toolContactsService(deps: AppDeps, sctx: ServiceContext, facade: () => ContactsService, projection: Projection = STAGE2_PROJECTION): ContactsService {
  const side = new Side(deps, sctx, projection, true);
  const f = lazy(facade);
  return {
    search: (q) => side.run({ tool: 'contacts_search', args: { ...q }, families: ['contacts.read'], unwrap: identity, viaFacade: () => f().search(q) }),
    get: (id) => side.run({ tool: 'contacts_get', args: { id }, families: ['contacts.read'], unwrap: identity, viaFacade: () => f().get(id) }),
    upsert: (i) => side.run({
      tool: 'contacts_upsert', args: { ...i }, families: ['contacts.write'], unwrap: unOutcome, same: () => contactSame(i as unknown as Rec), viaFacade: () => f().upsert(i),
    }),
    delete: (i) => side.run({ tool: 'contacts_delete', args: { ...i }, families: ['contacts.write'], unwrap: unOutcome, viaFacade: () => f().delete(i) }),
  };
}
