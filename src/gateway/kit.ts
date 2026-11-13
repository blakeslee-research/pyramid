// The connector kit (GATEWAY-CONTRACTS C§11; GATEWAY-P4c plan §5(f), §7 W1). Connectors may import only this module
// (values) and gateway/contract (types) from the gateway (SEC-75), so it value-imports nothing but src/core/errors,
// which a connector may import itself, and holds pure functions and constants only: no I/O, no state, nothing evaluated
// at module load beyond the constants below. No error raised here carries a value it was given (BridgeError messages are
// the code only, and no detail here repeats the input).
//
// What ships in D4c-0 (no caller on the live path yet): defineConnectorDecl, statusToError, retryAfterSec, json,
// jsonBody, isPlainJson, LOCAL_ID_RE, asLocal, packLocal, unpackLocal, basicRecurrenceId, recurrenceIdOf, BridgeError.
// Deferred to the first category deploy (D4c-mail): `ConnectorOf` and the full `defineConnector` (they need the category
// registry's CATEGORIES), and the frozen subset of core/limits the Graph and Gmail connectors read (plan §5(j)).
import type { ConnectorDeclProblems, ConnectorManifestDecl, HttpResponse, Json, LocalId, RecurrenceId } from './contract';
import { BridgeError } from '../core/errors';

export { BridgeError } from '../core/errors';
export type { ErrorCode } from '../core/errors';

// ---------------------------------------------------------------------------------------------------------------------
// Declarations

/** unknown when the declaration passes the literal-level checks; otherwise a property no literal has, so the call
 *  fails to typecheck and the message names the problem (contract `ConnectorDeclProblems`). */
export type DeclCheck<D> = [ConnectorDeclProblems<D>] extends [never] ? unknown : { readonly declProblem: ConnectorDeclProblems<D> };

/**
 * Types a connector declaration (C§3 minus `capabilities`/`create`) and returns it deep-frozen, except `settings`, the
 * schema object, which is left as it is (a schema caches state on itself). Never throws: the route and host checker
 * validates the declaration when it is compiled at registration, and the registry and manifest-scan tests check it.
 */
export function defineConnectorDecl<const D extends ConnectorManifestDecl>(decl: D & DeclCheck<D>): D {
  const seen = new WeakSet<object>();
  for (const [k, v] of Object.entries(decl)) if (k !== 'settings') deepFreeze(v, seen);
  Object.freeze(decl);
  return decl;
}

function deepFreeze(v: unknown, seen: WeakSet<object>): void {
  // A typed array cannot be frozen (TypeError); a declaration never holds one, but this must not throw.
  if (v === null || typeof v !== 'object' || seen.has(v) || ArrayBuffer.isView(v)) return;
  seen.add(v);
  Object.freeze(v);
  for (const x of Object.values(v)) deepFreeze(x, seen);
}

// ---------------------------------------------------------------------------------------------------------------------
// HTTP status and bodies

/** Maps a non-2xx response to the shared error; null for 2xx and 304. Connectors map provider-specific bodies first.
 *  `nowMs` is the clock for an HTTP-date Retry-After (pass h.now()). */
export function statusToError(res: HttpResponse, o: { readonly notFound?: 'not_found' | 'stale_id'; readonly nowMs?: number } = {}): BridgeError | null {
  const s = res.status;
  if ((s >= 200 && s < 300) || s === 304) return null;
  // The core adds reason linked_auth for OAuth bindings.
  if (s === 401) return new BridgeError('upstream_auth_failed');
  if (s === 404 || s === 410) return new BridgeError(o.notFound === 'stale_id' ? 'stale_id' : 'not_found');
  if (s === 409 || s === 412) return new BridgeError('conflict');
  if (s === 413) return new BridgeError('too_large');
  if (s === 429) return new BridgeError('rate_limited', { retryAfterSec: retryAfterSec(res.headers['retry-after'], o.nowMs) });
  if (s === 403) return new BridgeError('upstream_unavailable', { reason: 'forbidden' });
  return new BridgeError('upstream_unavailable', { reason: s >= 500 ? 'upstream_status' : 'unexpected_status' });
}

const RETRY_AFTER_DEFAULT_SEC = 60;
const RETRY_AFTER_MAX_SEC = 3600;
const IMF_FIXDATE = /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), (\d{2}) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) (\d{4}) (\d{2}):(\d{2}):(\d{2}) GMT$/;
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'] as const;

/** Seconds from a Retry-After header: delta-seconds, or an IMF-fixdate HTTP date minus `nowMs` (default the clock);
 *  clamped to 1..3600; 60 when absent or unparseable. */
export function retryAfterSec(header: string | undefined, nowMs?: number): number {
  if (typeof header !== 'string' || header.length > 64) return RETRY_AFTER_DEFAULT_SEC;
  const h = header.trim();
  let sec: number;
  if (/^\d{1,10}$/.test(h)) {
    sec = Number(h);
  } else {
    const m = IMF_FIXDATE.exec(h);
    if (m === null) return RETRY_AFTER_DEFAULT_SEC;
    const at = utcMs(Number(m[3]), MONTHS.indexOf(m[2] as (typeof MONTHS)[number]) + 1, Number(m[1]), Number(m[4]), Number(m[5]), Number(m[6]));
    const now = typeof nowMs === 'number' && Number.isFinite(nowMs) ? nowMs : Date.now();
    if (at === null) return RETRY_AFTER_DEFAULT_SEC;
    sec = Math.ceil((at - now) / 1000);
  }
  return Math.min(RETRY_AFTER_MAX_SEC, Math.max(1, sec));
}

const malformed = (): BridgeError => new BridgeError('upstream_unavailable', { reason: 'malformed' });

/** The response body as a JSON object. Bad UTF-8, invalid JSON, or a top-level value that is not an object (an array,
 *  null, a scalar) → upstream_unavailable{malformed}. The error never carries the body or the parser's message. */
export function json(res: HttpResponse): { readonly [k: string]: Json } {
  let v: unknown;
  try {
    v = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(res.body));
  } catch {
    throw malformed();
  }
  if (v === null || typeof v !== 'object' || Array.isArray(v)) throw malformed();
  return v as { readonly [k: string]: Json };
}

const MAX_JSON_DEPTH = 64;

/**
 * True when `v` is plain JSON data: null, a boolean, a finite number, a string, an array without holes, or an object
 * whose prototype is Object.prototype or null, all the way down (at most 64 levels, no cycles, no toJSON-bearing
 * functions since functions are refused). undefined, functions, symbols, bigints, non-finite numbers, Map, Set, Date,
 * Uint8Array and class instances are not.
 */
export function isPlainJson(v: unknown): v is Json {
  return plain(v, 0, new Set<object>());
}

function plain(v: unknown, depth: number, ancestors: Set<object>): boolean {
  if (v === null || typeof v === 'boolean' || typeof v === 'string') return true;
  if (typeof v === 'number') return Number.isFinite(v);
  if (typeof v !== 'object' || depth >= MAX_JSON_DEPTH || ancestors.has(v)) return false;
  ancestors.add(v);
  let ok: boolean;
  if (Array.isArray(v)) {
    ok = true;
    for (let i = 0; i < v.length && ok; i++) ok = Object.hasOwn(v, i) && plain(v.at(i), depth + 1, ancestors);
  } else {
    const proto: unknown = Object.getPrototypeOf(v);
    ok = (proto === Object.prototype || proto === null) && Object.getOwnPropertySymbols(v).length === 0
      && Object.values(v).every((x) => plain(x, depth + 1, ancestors));
  }
  ancestors.delete(v);
  return ok;
}

/** JSON.stringify of plain data (isPlainJson); anything else is a connector bug → internal (the value is not echoed). */
export function jsonBody(v: Json): string {
  if (!isPlainJson(v)) throw new BridgeError('internal');
  return JSON.stringify(v);
}

// ---------------------------------------------------------------------------------------------------------------------
// LocalIds (C§1 rules: printable ASCII without space, 1–1000 characters, deterministic, self-contained)

export const LOCAL_ID_RE = /^[\x21-\x7e]{1,1000}$/;

/** A provider value as a LocalId: LOCAL_ID_RE, else upstream_unavailable{malformed}. */
export function asLocal(s: string): LocalId {
  if (typeof s !== 'string' || !LOCAL_ID_RE.test(s)) throw malformed();
  return s as LocalId;
}

/** encodeURIComponent of each part, joined by '/' (so a part may hold any text, '/' included). The result must be a
 *  valid LocalId: no parts, a lone surrogate, or more than 1000 characters → upstream_unavailable{malformed}. */
export function packLocal(...parts: readonly string[]): LocalId {
  if (parts.length === 0) throw malformed();
  const enc: string[] = [];
  for (const p of parts) {
    if (typeof p !== 'string') throw malformed();
    try {
      enc.push(encodeURIComponent(p));
    } catch {
      throw malformed();
    }
  }
  return asLocal(enc.join('/'));
}

/** The inverse of packLocal: exactly `n` parts, each in the canonical encoding packLocal produces (so one item has one
 *  LocalId); null otherwise. Never throws. */
export function unpackLocal(id: LocalId, n: number): string[] | null {
  if (typeof id !== 'string' || !LOCAL_ID_RE.test(id) || !Number.isInteger(n) || n < 1) return null;
  const enc = id.split('/');
  if (enc.length !== n) return null;
  const out: string[] = [];
  for (const e of enc) {
    let d: string;
    try {
      d = decodeURIComponent(e);
    } catch {
      return null;
    }
    if (encodeURIComponent(d) !== e) return null;
    out.push(d);
  }
  return out;
}

// ---------------------------------------------------------------------------------------------------------------------
// Recurrence ids (C§1: 'YYYY-MM-DDTHH:MM:SSZ' timed, UTC; 'YYYY-MM-DD' all-day)

const RECURRENCE_ID = /^(\d{4})-(\d{2})-(\d{2})(?:T(\d{2}):(\d{2}):(\d{2})Z)?$/;
const DATE_ONLY = /^(\d{4})-(\d{2})-(\d{2})$/;
const DATE_TIME = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(?:(Z)|([+-])(\d{2}):(\d{2}))$/;

/** Epoch ms of a valid UTC calendar time, or null (month 13, February 30, hour 24, …). Years 0000..9999. */
function utcMs(y: number, mo: number, d: number, h: number, mi: number, s: number): number | null {
  if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 59) return null;
  const t = new Date(Date.UTC(2000, 0, 1, h, mi, s));
  t.setUTCFullYear(y, mo - 1, d);
  return t.getUTCFullYear() === y && t.getUTCMonth() === mo - 1 && t.getUTCDate() === d ? t.getTime() : null;
}

/** The iCalendar basic form of a RecurrenceId: '2026-11-14T18:00:00Z' → '20261114T180000Z', '2026-11-14' → '20261114'.
 *  Anything else (including an impossible date) → invalid_input{field:'recurrenceId'}. */
export function basicRecurrenceId(r: RecurrenceId): string {
  const m = typeof r === 'string' ? RECURRENCE_ID.exec(r) : null;
  if (m === null) throw new BridgeError('invalid_input', { field: 'recurrenceId' });
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  const timed = m[4] !== undefined;
  if (utcMs(y, mo, d, timed ? Number(m[4]) : 0, timed ? Number(m[5]) : 0, timed ? Number(m[6]) : 0) === null) {
    throw new BridgeError('invalid_input', { field: 'recurrenceId' });
  }
  return timed ? `${m[1]}${m[2]}${m[3]}T${m[4]}${m[5]}${m[6]}Z` : `${m[1]}${m[2]}${m[3]}`;
}

/** A provider's original start as a RecurrenceId: exactly one of `date` ('YYYY-MM-DD', kept) or `dateTime` (with 'Z'
 *  or an offset; converted to UTC, fractional seconds dropped). A floating dateTime (no offset), both or neither, an
 *  impossible date, or a UTC result outside years 0000..9999 → upstream_unavailable{malformed}. */
export function recurrenceIdOf(t: { readonly date?: string; readonly dateTime?: string }): RecurrenceId {
  if (t === null || typeof t !== 'object') throw malformed();
  const { date, dateTime } = t;
  if ((date === undefined) === (dateTime === undefined)) throw malformed();
  if (date !== undefined) {
    const m = typeof date === 'string' ? DATE_ONLY.exec(date) : null;
    if (m === null || utcMs(Number(m[1]), Number(m[2]), Number(m[3]), 0, 0, 0) === null) throw malformed();
    return date;
  }
  const m = typeof dateTime === 'string' ? DATE_TIME.exec(dateTime) : null;
  if (m === null) throw malformed();
  const local = utcMs(Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]));
  if (local === null) throw malformed();
  let offsetMin = 0;
  if (m[7] === undefined) {
    const oh = Number(m[9]);
    const om = Number(m[10]);
    if (oh > 18 || om > 59) throw malformed();
    offsetMin = (m[8] === '-' ? -1 : 1) * (oh * 60 + om);
  }
  const utc = new Date(local - offsetMin * 60_000);
  const year = utc.getUTCFullYear();
  if (year < 0 || year > 9999) throw malformed();
  return `${utc.toISOString().slice(0, 19)}Z`;
}
