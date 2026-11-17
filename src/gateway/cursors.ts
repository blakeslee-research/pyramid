// D6b `p2.` cursors over the Durable Object's cursor rows (GATEWAY-DESIGN §9.5; plan §3 "Stage 2 modules"; SEC-89). The
// first callers of cursorPut / cursorTake (shipped in D6a with no caller).
//
// A fan-out page with more results stores its paging state in the Durable Object and hands the caller `p2.<handle>`, the
// 22-character handle cursorPut returns. The row is bound to the grant (the request scope's grant id; `g:none` when there
// is none: tests without the auth front), the tool name and a query hash over the tool, the input WITHOUT the paging
// options (cursor, limit, includeSnippets, maxChars) and the SORTED target accounts, so a handle replayed by another
// grant, on another tool, for another query or after the target set changed reads as absent. The object answers null for
// every such case without telling them apart; so does takeCursor here: absent, expired, mismatched, or a stored state
// that is not exactly the shape below → invalid_input{field:'cursor'}. Taking does not consume: the same handle reads the
// same state until it expires (1 hour, fixed in the object) or is evicted.
//
// THE STATE (JSON text, at most the object's 65,536 characters):
//   {"v":2,"tool":<tool>,"parts":{<account>:{"pos":<legacy cursor>|null,"skip":<int ≥ 0>,"done":<bool>[,"lastError":<code>]}}}
// `pos` is the category's own legacy (p1) cursor at the source's page start, at most MAX_POSITION_CHARS (4,096).
import { queryHash } from '../core/ids';
import { BridgeError, ERROR_MESSAGES, type ErrorCode } from '../core/errors';
import { freeze, hasOwn, isArray, isSafeInteger, jsonParse, jsonStringify, keys, regExpExec, regExpTest } from '../core/intrinsics';
import { stateCall, type BridgeStateApi } from '../core/state';
import type { AccountId } from './contract';
import { MAX_POSITION_CHARS, type CursorPart } from './fanout';

/** The input keys a query hash leaves out (paging and presentation options). */
export const CURSOR_HASH_OMIT: readonly string[] = freeze(['cursor', 'limit', 'includeSnippets', 'maxChars']);
/** The grant key of a request without a grant id. */
export const NO_GRANT = 'g:none';

const CURSOR_RE = /^p2\.([A-Za-z0-9_-]{22})$/;
const HANDLE_RE = /^[A-Za-z0-9_-]{22}$/;
const ACCOUNT_RE = /^[a-z][a-z0-9-]{1,30}$/;
/** A skip larger than any page (the tools' page sizes are far below it). */
const MAX_SKIP = 100_000;
/** At most this many parts (the largest fan-out cap, FANOUT_MAX in src/config/schema.ts). */
const MAX_PARTS = 12;

const badCursor = (): BridgeError => new BridgeError('invalid_input', { field: 'cursor' });

/** The grant key a cursor is bound to: the scope's grant id, `g:none` when null or absent (tests without a front). */
export function cursorGrant(grantId: string | null | undefined): string {
  return typeof grantId === 'string' && grantId.length > 0 ? grantId : NO_GRANT;
}

/**
 * queryHash({tool, input minus cursor/limit/includeSnippets/maxChars, targets sorted}): 16 hex characters. The input is
 * the one the caller gave (selectors included, ids as given), so the same question gives the same hash on every page.
 */
export async function cursorQueryHash(tool: string, input: Readonly<Record<string, unknown>>, targets: readonly AccountId[]): Promise<string> {
  const rest: Record<string, unknown> = {};
  if (input !== null && typeof input === 'object') {
    for (const k of keys(input)) if (!CURSOR_HASH_OMIT.includes(k)) rest[k] = input[k];
  }
  const sorted = [...targets].sort();
  return queryHash({ tool, input: rest, targets: sorted });
}

function validErrorCode(v: unknown): v is ErrorCode {
  return typeof v === 'string' && hasOwn(ERROR_MESSAGES, v);
}

/** One stored part, exactly the documented shape, or null. */
function parsePart(v: unknown): CursorPart | null {
  if (v === null || typeof v !== 'object' || isArray(v)) return null;
  const r = v as Record<string, unknown>;
  for (const k of keys(r)) if (k !== 'pos' && k !== 'skip' && k !== 'done' && k !== 'lastError') return null;
  const pos = r.pos;
  if (!(pos === null || (typeof pos === 'string' && pos.length > 0 && pos.length <= MAX_POSITION_CHARS))) return null;
  if (typeof r.skip !== 'number' || !isSafeInteger(r.skip) || r.skip < 0 || r.skip > MAX_SKIP) return null;
  if (typeof r.done !== 'boolean') return null;
  if (hasOwn(r, 'lastError') && !validErrorCode(r.lastError)) return null;
  return freeze({ pos: pos as string | null, skip: r.skip, done: r.done, ...(hasOwn(r, 'lastError') ? { lastError: r.lastError as ErrorCode } : {}) });
}

function validParts(parts: unknown): parts is Record<AccountId, CursorPart> {
  if (parts === null || typeof parts !== 'object' || isArray(parts)) return false;
  const ks = keys(parts);
  if (ks.length === 0 || ks.length > MAX_PARTS) return false;
  for (const k of ks) {
    if (!regExpTest(ACCOUNT_RE, k) || parsePart((parts as Record<string, unknown>)[k]) === null) return false;
  }
  return true;
}

/**
 * Stores `{v:2, tool, parts}` (JSON text) bound to (grant, tool, q) and returns `p2.<handle>`. Parts not of the
 * documented shape (a `pos` over 4,096 characters included) → internal (the fan-out never produces them). A state failure
 * propagates (stateCall: a missing method is internal{state_method_missing}).
 */
export async function putCursor(state: BridgeStateApi, grant: string, tool: string, q: string, parts: Record<AccountId, CursorPart>): Promise<string> {
  if (!validParts(parts)) throw new BridgeError('internal');
  const clean: Record<AccountId, CursorPart> = {};
  for (const k of keys(parts).sort()) clean[k] = parsePart(parts[k])!;
  const text = jsonStringify({ v: 2, tool, parts: clean });
  if (typeof text !== 'string') throw new BridgeError('internal');
  const handle = await stateCall(state, 'cursorPut', grant, tool, q, text);
  if (typeof handle !== 'string' || !regExpTest(HANDLE_RE, handle)) throw new BridgeError('internal');
  return `p2.${handle}`;
}

/**
 * The parts of `cursor` (`p2.<22>`), bound to grant, tool and q. Absent, expired, another grant/tool/query, a stored
 * state not exactly of the documented shape, or (when `targets` is given) a part set other than exactly `targets` →
 * invalid_input{field:'cursor'}. Does not consume (the same handle reads the same parts until it expires). A state
 * failure propagates.
 */
export async function takeCursor(state: BridgeStateApi, grant: string, tool: string, q: string, cursor: string,
  targets?: readonly AccountId[]): Promise<Record<AccountId, CursorPart>> {
  const m = typeof cursor === 'string' ? regExpExec(CURSOR_RE, cursor) : null;
  if (m === null) throw badCursor();
  const text = await stateCall(state, 'cursorTake', m[1] ?? '', grant, tool, q);
  if (typeof text !== 'string') throw badCursor();
  let parsed: unknown;
  try {
    parsed = jsonParse(text);
  } catch {
    throw badCursor();
  }
  if (parsed === null || typeof parsed !== 'object' || isArray(parsed)) throw badCursor();
  const s = parsed as Record<string, unknown>;
  const ks = keys(s).sort().join(',');
  if (ks !== 'parts,tool,v' || s.v !== 2 || s.tool !== tool || !validParts(s.parts)) throw badCursor();
  const out: Record<AccountId, CursorPart> = {};
  for (const k of keys(s.parts as object)) out[k] = parsePart((s.parts as Record<string, unknown>)[k])!;
  if (targets !== undefined) {
    const want = [...targets].sort().join(',');
    if (keys(out).sort().join(',') !== want) throw badCursor();
  }
  return out;
}
