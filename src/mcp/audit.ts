// Audit record builder (DESIGN §6.13, SEC-48). Ids and decisions only: never addresses, subjects or other content.
import { BridgeError, ERROR_MESSAGES, type ErrorCode } from '../core/errors';
import { ID_PATTERNS } from '../core/ids';
import type { AuditEntry } from '../core/state';
import type { AccountId } from '../gateway/contract';
import { accountArg } from '../gateway/category-kit';

/** Most targets per row (the DO accepts ≤ 50). */
export const MAX_TARGETS = 50;
/**
 * Most characters of targets per row (review D-6: one row must stay small whatever the caller sends). Targets that do
 * not fit are dropped and counted in a final `+<n> more` marker.
 */
export const MAX_TARGET_CHARS = 8_192;
const MAX_DECISION = 64;
/** The §9.3 Message-ID syntax; only bridge-generated Message-IDs reach results. */
const MESSAGE_ID_HEADER = /^<[!-;=?-~]{1,250}@[!-;=?-~]{1,250}>$/;

type IdKind = keyof Pick<typeof ID_PATTERNS, 'message' | 'calendar' | 'event' | 'contact'>;

/**
 * Input keys that carry ids, each with the ONE id type it may hold (review D-6). `id` is a contact id: the only write
 * tools with an `id` input are contacts_upsert and contacts_delete.
 */
const INPUT_ID_KEYS: readonly (readonly [string, IdKind])[] = [
  ['id', 'contact'], ['ids', 'message'], ['eventId', 'event'], ['calendarId', 'calendar'], ['replyToId', 'message'], ['forwardId', 'message'],
];
/** Result keys that carry ids, likewise typed. */
const RESULT_ID_KEYS: readonly (readonly [string, IdKind])[] = [['draftId', 'message'], ['eventId', 'event'], ['id', 'contact']];

function isIdOf(kind: IdKind, v: unknown): v is string {
  return typeof v === 'string' && ID_PATTERNS[kind].test(v);
}

function obj(v: unknown): Record<string, unknown> | null {
  return v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}

/** Ids from VALIDATED tool input only (the caller passes undefined when validation failed). */
function inputTargets(input: unknown): string[] {
  const o = obj(input);
  if (o === null) return [];
  const out: string[] = [];
  for (const [k, kind] of INPUT_ID_KEYS) {
    const v = o[k];
    if (Array.isArray(v)) {
      for (const x of v.slice(0, MAX_TARGETS)) if (isIdOf(kind, x)) out.push(x);
    } else if (isIdOf(kind, v)) {
      out.push(v);
    }
  }
  return out;
}

function resultTargets(result: unknown): string[] {
  const o = obj(result);
  if (o === null) return [];
  const out: string[] = [];
  // mail_update: per-item newId (the input ids are already listed).
  if (Array.isArray(o.results)) {
    for (const r of o.results.slice(0, MAX_TARGETS)) {
      const ro = obj(r);
      if (ro !== null && isIdOf('message', ro.newId)) out.push(ro.newId);
    }
  }
  for (const [k, kind] of RESULT_ID_KEYS) {
    const v = o[k];
    if (isIdOf(kind, v)) out.push(v);
  }
  if (typeof o.messageIdHeader === 'string' && MESSAGE_ID_HEADER.test(o.messageIdHeader)) out.push(o.messageIdHeader);
  if (typeof o.backupId === 'number' && Number.isInteger(o.backupId) && o.backupId > 0) out.push(`b${o.backupId}`);
  return out;
}

function errorCode(e: unknown): ErrorCode {
  return e instanceof BridgeError && Object.prototype.hasOwnProperty.call(ERROR_MESSAGES, e.code) ? e.code : 'internal';
}

const MAIL_DRAFT_REASONS: ReadonlySet<string> = new Set(['not_allowlisted', 'allowlist_invalid', 'draft_only', 'daily_send_cap']);
const ATTENDEE_DECISIONS: ReadonlySet<string> = new Set(['none', 'allow', 'stripped']);
const REFUSE_REASONS: ReadonlySet<string> = new Set([
  'participants_not_allowlisted', 'organizer_not_allowlisted', 'draft_only', 'shared_calendar', 'participant_mismatch',
]);

/**
 * `send` | `draft:<reason>` for mail_send; `remove:archive` | `remove:trash` for a mail_update `remove`; `none` | `allow` |
 * `stripped` | `refused:<reason>` for calendar writes; else null.
 */
function decisionOf(tool: string, outcome: { result?: unknown; error?: unknown }): string | null {
  if (outcome.error !== undefined) {
    if (tool.startsWith('calendar_') && outcome.error instanceof BridgeError && outcome.error.code === 'gate_refused') {
      const reason = outcome.error.detail.reason;
      return typeof reason === 'string' && REFUSE_REASONS.has(reason) ? `refused:${reason}` : 'refused';
    }
    return null;
  }
  if (tool === 'mail_update') {
    // Only a `remove` result carries removeTo (owner decision 43); every other mail_update records no decision.
    const to = obj(outcome.result)?.removeTo;
    return to === 'archive' || to === 'trash' ? `remove:${to}` : null;
  }
  const gate = obj(obj(outcome.result)?.gate);
  if (gate === null) return null;
  if (tool === 'mail_send') {
    if (gate.decision === 'send') return 'send';
    if (gate.decision === 'draft') return typeof gate.reason === 'string' && MAIL_DRAFT_REASONS.has(gate.reason) ? `draft:${gate.reason}` : 'draft';
    return null;
  }
  if (tool.startsWith('calendar_')) {
    if (typeof gate.decision === 'string' && ATTENDEE_DECISIONS.has(gate.decision)) return gate.decision;
    if (gate.decision === 'refused') {
      return typeof gate.reason === 'string' && REFUSE_REASONS.has(gate.reason) ? `refused:${gate.reason}` : 'refused';
    }
  }
  return null;
}

/** S3: the audit `tool` column of a call of base `tool` under the published name `called` (see auditRecord). */
export function auditToolColumn(tool: string, called?: string): string {
  return called === undefined || called === tool ? tool : `${tool}/${called}`;
}

/** Deduplicated targets within MAX_TARGETS and MAX_TARGET_CHARS; what does not fit is counted in a `+<n> more` marker. */
function boundTargets(all: readonly string[]): string[] {
  const unique = [...new Set(all)].filter((t) => t.length <= 2048);
  const total = unique.reduce((n, t) => n + t.length, 0);
  if (unique.length <= MAX_TARGETS && total <= MAX_TARGET_CHARS) return unique;
  // Over a bound: keep what fits, leaving one slot and a few characters for the marker.
  const out: string[] = [];
  let chars = 0;
  for (const t of unique) {
    if (out.length >= MAX_TARGETS - 1 || chars + t.length > MAX_TARGET_CHARS - 16) break;
    out.push(t);
    chars += t.length;
  }
  out.push(`+${unique.length - out.length} more`);
  return out;
}

/**
 * The audit row for one write-tool call. `input` must be the VALIDATED input, or undefined when validation failed:
 * such a call then leaves a fixed, small row (tool, outcome, no targets), whatever its raw arguments were.
 *
 * `account` (SEC-96): the account the call acted for. Omitted, null or `icloud` (the legacy account, every write today)
 * adds NO property, so the row is exactly the pre-SEC-96 one; any other valid account id adds `account`. An invalid id
 * throws BridgeError('internal') (accountArg; the value is never echoed), so nothing is recorded for it.
 *
 * `called` (S3): the published name the call used. Omitted, or equal to `tool` (the base's default name), the `tool`
 * column is `tool`, exactly the S2 row; otherwise it is `<tool>/<called>` (a renamed tool or a preset; at most 23 + 1 + 41
 * = 65 characters: the longest built-in name, calendar_list_calendars, then an owner-chosen name of at most 41, well within
 * the state's 512 bound). The decision is always the base's (`decisionOf(tool)`).
 */
export function auditRecord(
  tool: string,
  input: unknown,
  outcome: { result?: unknown; error?: unknown },
  cid: string,
  account?: AccountId | null,
  called?: string,
): Omit<AuditEntry, 'at'> {
  const acct = accountArg(account);
  const all = [...inputTargets(input), ...(outcome.error === undefined ? resultTargets(outcome.result) : [])];
  const targets = boundTargets(all);
  const decision = decisionOf(tool, outcome);
  return {
    cid,
    tool: auditToolColumn(tool, called),
    outcome: outcome.error === undefined ? 'ok' : errorCode(outcome.error),
    targets,
    decision: decision === null ? null : decision.slice(0, MAX_DECISION),
    ...acct,
  };
}

/** What `webAuditRecord` reads of a web tool's stored definition (a WebTool fits it). */
export interface AuditedWebTool {
  readonly name: string;
  readonly host: string;
  readonly args: readonly { readonly key: string }[];
}

/**
 * `<name>:<length>` for each declared argument the call passed, never the value (R11, SEC-48). The length is that of the
 * value as text; a boolean has its name only, since the length of "true" or "false" would be the value. A key the
 * definition does not declare (the idempotencyKey) is not listed.
 */
function webArgTargets(tool: AuditedWebTool, input: unknown): string[] {
  const o = obj(input);
  if (o === null) return [];
  const out: string[] = [];
  for (const { key } of tool.args) {
    if (!Object.prototype.hasOwnProperty.call(o, key)) continue;
    const v = o[key];
    if (typeof v === 'boolean') out.push(key);
    else if (typeof v === 'string' || typeof v === 'number') out.push(`${key}:${String(v).length}`);
  }
  return out;
}

/** The entry of `targets` that marks a run from the panel's test button: no host (no dot) and no argument name (the dash). */
const WEB_PANEL_MARK = 'owner-test';

/** `http_<status>` when the service answered (a 4xx or 5xx is a result too), else null. */
function webDecision(outcome: { result?: unknown; error?: unknown }): string | null {
  if (outcome.error !== undefined) return null;
  const status = obj(outcome.result)?.status;
  return typeof status === 'number' && Number.isInteger(status) && status >= 100 && status <= 599 ? `http_${status}` : null;
}

/**
 * S4: the audit row for one call of a web tool, reads included (R11): tool `web/<name>`, targets the host and each
 * argument's name and length, decision `http_<status>`. Never an argument value, the key or anything of the answer. `input`
 * must be the VALIDATED input, or undefined when validation failed (the row then names the host only). No account: a web
 * tool takes none. A run from the panel (`source`) is marked, so Activity does not show it as a call of Claude's.
 */
export function webAuditRecord(
  tool: AuditedWebTool,
  input: unknown,
  outcome: { result?: unknown; error?: unknown },
  cid: string,
  source: 'mcp' | 'panel',
): Omit<AuditEntry, 'at'> {
  return {
    cid,
    tool: `web/${tool.name}`,
    outcome: outcome.error === undefined ? 'ok' : errorCode(outcome.error),
    targets: boundTargets([tool.host, ...webArgTargets(tool, input), ...(source === 'panel' ? [WEB_PANEL_MARK] : [])]),
    decision: webDecision(outcome),
  };
}
