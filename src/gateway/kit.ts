// The connector kit (GATEWAY-CONTRACTS C§11; GATEWAY-P4c plan §5(f), §7 W1). Connectors may import only this module
// (values) and gateway/contract (types) from the gateway (SEC-75), so it value-imports nothing but src/core/errors,
// which a connector may import itself, and holds pure functions and constants only: no I/O, no state, nothing evaluated
// at module load beyond the constants below. No error raised here carries a value it was given (BridgeError messages are
// the code only, and no detail here repeats the input).
//
// What ships in D4c-0: defineConnectorDecl (on the live path: every manifest calls it at load), statusToError,
// retryAfterSec, json, jsonBody, isPlainJson, asLocal, packLocal, unpackLocal, basicRecurrenceId, recurrenceIdOf,
// BridgeError. D4c-mail-1 "realm" (plan §1.4, §2.9; no caller on the live path yet): defineConnector, ConnectorOf,
// KIT_LIMITS, linkedStatusError, LINKED_HINTS, isLinkedHint, isLocalId. The LocalId expression is no longer exported:
// an exported RegExp object can be altered in place by any importer (`.compile(…)`), so nothing validates with a shared
// one. It also value-imports src/core/intrinsics (no imports of its own; connectors cannot import it, rule C1, and the kit
// re-exports nothing from it): every security decision here (freezing, descriptor and prototype reads, UTF-8 and percent
// decoding, JSON, regular-expression tests) calls the built-ins captured before any connector module was evaluated.
import type {
  CapabilityFor, CapabilityOfModule, CategoryName, ConnectorDeclProblems, ConnectorImpl, ConnectorManifest,
  ConnectorManifestDecl, ConnectorOfModule, HttpResponse, Json, LocalId, RecurrenceId, SettingsSchema,
} from './contract';
import { BridgeError } from '../core/errors';
import {
  entries, freeze, hasOwn, isArray, isFiniteNumber, isFrozen, isInteger, isView, jsonParse, jsonStringify, max, min,
  newWeakSet, objectPrototype, ownDescriptor, ownNames, ownSymbols, parseIntRadix, percentDecodeOrNull, percentEncode,
  protoOf, regExpTest, utf8Decode, values, weakSetAdd, weakSetHas,
} from '../core/intrinsics';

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
  const seen = newWeakSet<object>();
  for (const [k, v] of entries(decl)) if (k !== 'settings') deepFreeze(v, seen);
  freeze(decl);
  return decl;
}

function deepFreeze(v: unknown, seen: WeakSet<object>): void {
  // A typed array cannot be frozen (TypeError); a declaration never holds one, but this must not throw.
  if (v === null || typeof v !== 'object' || weakSetHas(seen, v) || isView(v)) return;
  weakSetAdd(seen, v);
  freeze(v);
  for (const x of values(v)) deepFreeze(x, seen);
}

/** The settings type a declaration's schema parses to. */
export type SettingsOfDecl<D> = D extends { readonly settings: SettingsSchema<infer S> } ? S : never;
/** The capability vocabulary of a declaration's category. */
export type CapabilitiesOfDecl<D> = D extends { readonly category: infer C extends CategoryName } ? CapabilityFor<C> : never;
/** The connector interface of a category module type (`ConnectorOf<typeof mailModule>`; the category registry of
 *  D4c-mail-2 derives the per-id form from it). A connector names its interface directly from its category's dto. */
export type ConnectorOf<M> = ConnectorOfModule<M>;
/** The capability vocabulary of a category module type. */
export type CapabilityOf<M> = CapabilityOfModule<M>;

/**
 * The full connector (C§3, contract amendment B1): the declaration written with defineConnectorDecl, kept BY IDENTITY,
 * and the code half `{capabilities, create}`. Returns a frozen `{decl, capabilities, create}`; the registry test checks
 * that `decl` is the very object CONNECTOR_DECLS holds for the id, so a connector cannot present another declaration.
 * `impl` is read once, through its own data properties only (a getter or an inherited method is refused, and no code
 * of `impl` runs here); the two functions are called later with the definition as `this`, so they must not use `this`.
 * A declaration that is not frozen (not built by defineConnectorDecl) or a missing function → internal, at module load:
 * the Worker then fails to load and the deploy is refused, never a half-defined connector. D6a: the declaration's
 * per-method error fields (`errorFields`) are carried with it (by identity) and checked here (checkErrorFields): a
 * malformed one → internal at module load as well.
 */
export function defineConnector<const D extends ConnectorManifestDecl, Conn>(
  decl: D, impl: ConnectorImpl<Conn, CapabilitiesOfDecl<D>, SettingsOfDecl<D>>,
): ConnectorManifest<D['category'], Conn, CapabilitiesOfDecl<D>, SettingsOfDecl<D>, D> {
  if (typeof decl !== 'object' || decl === null || !isFrozen(decl)) throw new BridgeError('internal');
  checkErrorFields(decl);
  const capabilities = ownFunction(impl, 'capabilities') as ConnectorImpl<Conn, CapabilitiesOfDecl<D>, SettingsOfDecl<D>>['capabilities'];
  const create = ownFunction(impl, 'create') as ConnectorImpl<Conn, CapabilitiesOfDecl<D>, SettingsOfDecl<D>>['create'];
  return freeze({ decl, capabilities, create });
}

/** D6a: a method key of `errorFields` (a connector method's name, 'create' or 'capabilities') and a field name. */
const ERROR_FIELD_METHOD = /^[a-z][A-Za-z0-9]{0,39}$/;
const ERROR_FIELD_NAME = /^[a-z][A-Za-z0-9]{0,39}$/;
const MAX_ERROR_FIELD_METHODS = 64;
const MAX_ERROR_FIELDS = 64;

/**
 * D6a: the declaration's per-method error fields (contract ConnectorErrorFields), checked when the connector is defined:
 * absent, or a frozen object (Object.prototype or a null prototype, no symbol key) of at most 64 method keys, each
 * /^[a-z][A-Za-z0-9]{0,39}$/ and an own DATA property holding a frozen genuine array (prototype Array.prototype, own
 * properties exactly `length` and its indices) of at most 64 distinct field names, each /^[a-z][A-Za-z0-9]{0,39}$/.
 * Anything else → internal, at module load. Which names a category accepts is the type's (ErrorFieldFor) and the
 * category's error vocabulary's business: the checked connector parses `field` with that vocabulary first.
 */
function checkErrorFields(decl: object): void {
  const bad = (): never => { throw new BridgeError('internal'); };
  const d = ownDescriptor(decl, 'errorFields');
  if (d === undefined) return;
  if (!hasOwn(d, 'value')) bad();
  const spec: unknown = d.value;
  if (spec === undefined) return;
  if (typeof spec !== 'object' || spec === null || isArray(spec) || !isFrozen(spec) || ownSymbols(spec).length !== 0) bad();
  const proto = protoOf(spec as object);
  if (proto !== objectPrototype && proto !== null) bad();
  const methods = ownNames(spec as object);
  if (methods.length > MAX_ERROR_FIELD_METHODS) bad();
  for (let i = 0; i < methods.length; i++) {
    const m = methods[i] as string;
    if (!regExpTest(ERROR_FIELD_METHOD, m)) bad();
    const md = ownDescriptor(spec as object, m);
    if (md === undefined || !hasOwn(md, 'value')) bad();
    const list: unknown = (md as PropertyDescriptor).value;
    if (!isArray(list) || protoOf(list) !== ARRAY_PROTOTYPE || !isFrozen(list) || ownSymbols(list).length !== 0) bad();
    const len = ownDescriptor(list as object, 'length')?.value;
    if (typeof len !== 'number' || len > MAX_ERROR_FIELDS || ownNames(list as object).length !== len + 1) bad();
    const seen: string[] = [];
    for (let j = 0; j < (len as number); j++) {
      const fd = ownDescriptor(list as object, j);
      if (fd === undefined || !hasOwn(fd, 'value')) bad();
      const f: unknown = (fd as PropertyDescriptor).value;
      if (typeof f !== 'string' || !regExpTest(ERROR_FIELD_NAME, f)) bad();
      for (let k = 0; k < seen.length; k++) if (seen[k] === f) bad();
      seen[seen.length] = f as string;
    }
  }
}

function ownFunction(o: unknown, key: string): unknown {
  if (typeof o !== 'object' || o === null) throw new BridgeError('internal');
  const d = ownDescriptor(o, key);
  if (d === undefined || !hasOwn(d, 'value') || typeof d.value !== 'function') throw new BridgeError('internal');
  return d.value;
}

// ---------------------------------------------------------------------------------------------------------------------
// The core limits connectors read (plan §1.4, §5(j)): a frozen copy, because core/limits' LIMITS object is not frozen
// and a connector must not reach it. test/unit/gateway/constants-tied.test.ts ties every value to LIMITS.

export const KIT_LIMITS = freeze({
  /** Above this size a message is parsed partially (LIMITS.fullParseMaxBytes). */
  fullParseMaxBytes: 4 * 1024 * 1024,
  /** The partial fetch of a large message (LIMITS.partialFetchBytes). */
  partialFetchBytes: 2 * 1024 * 1024,
  /** The first bytes fetched for a snippet (LIMITS.snippetFetchBytes). */
  snippetFetchBytes: 16_384,
  /** One linked-mail JSON answer (LIMITS.linkedJsonMaxBytes). */
  linkedJsonMaxBytes: 2 * 1024 * 1024,
  /** One raw linked message, base64url inside JSON for Gmail (LIMITS.linkedRawMaxBytes). */
  linkedRawMaxBytes: 6 * 1024 * 1024,
  /** Folders whose counts are fetched one by one (LIMITS.linkedFolderCountsMax). */
  linkedFolderCountsMax: 50,
  /** The most messages one search returns (LIMITS.mailSearchMax). */
  mailSearchMax: 50,
  /** A-M18 (D4c-mail-3): the width of a linked connector's own fan-out (Gmail's label counts and per-hit metadata reads,
   *  mapLimit), today's LIMITS.linkedConcurrency; the handles' slot ceiling (limits.concurrency) still applies beneath it. */
  linkedConcurrency: 5,
} as const);

// ---------------------------------------------------------------------------------------------------------------------
// Linked mail statuses (plan §2.8 "Status mapping parity"): an EXACT restatement of the token vault's statusError
// (src/gateway/oauth/access.ts), which this deploy leaves unchanged; test/unit/gateway/constants-tied.test.ts proves the
// two equal for every status and Retry-After value. The hints are a closed list (LINKED_HINTS): the error sanitizer of
// the category deploys passes a connector's hint only if it is exactly one of them.

/** The linked work-mail providers (src/core/config.ts LinkedProvider). */
export type LinkedMailProvider = 'm365' | 'gmail';

const LINKED_HINT_TABLE = freeze({
  m365: freeze({
    relink: "The owner must link the Microsoft 365 account again on the bridge's owner page (Linked work accounts).",
    forbidden: "Microsoft 365 refused access. The work organization may have blocked this app or API access; the owner must check the app's permissions and link the account again.",
    rejected: 'Microsoft 365 rejected the request (for example an id or search it cannot handle).',
    unavailable: 'Microsoft 365 is temporarily unavailable; retry later.',
  } as const),
  gmail: freeze({
    relink: "The owner must link the Gmail account again on the bridge's owner page (Linked work accounts).",
    forbidden: "Gmail refused access. The work organization may have blocked this app or API access; the owner must check the app's permissions and link the account again.",
    rejected: 'Gmail rejected the request (for example an id or search it cannot handle).',
    unavailable: 'Gmail is temporarily unavailable; retry later.',
  } as const),
} as const);

/**
 * S2: the hint of a REST account's missing Archive folder (Graph's One-Click Archive well-known folder is absent: a move
 * to `archive` answers 400 or 404). Bound to unsupported{folder_role_missing} for Microsoft connectors only
 * (src/categories/mail/dto.ts MAIL_LINKED_HINTED, which reads it as the last entry of LINKED_HINTS and re-exports it as
 * MAIL_ARCHIVE_MISSING_HINT); the remove operation attaches it for every REST account. Not a kit export (the kit's
 * export list is pinned).
 */
// One literal (not a concatenation), so LinkedHint stays a union of literal types.
const LINKED_ARCHIVE_MISSING_HINT = "This account has no Archive folder that can be used, so nothing was moved or changed. Do not use trash instead unless the owner explicitly asks for Trash. Tell the owner: they can set the removal default to Trash on the bridge's owner page.";

/** Every hint linkedStatusError can give, in a fixed order (m365 then gmail: relink, forbidden, rejected, unavailable),
 *  then (S2) the missing-Archive hint. */
export const LINKED_HINTS = freeze([
  LINKED_HINT_TABLE.m365.relink, LINKED_HINT_TABLE.m365.forbidden, LINKED_HINT_TABLE.m365.rejected, LINKED_HINT_TABLE.m365.unavailable,
  LINKED_HINT_TABLE.gmail.relink, LINKED_HINT_TABLE.gmail.forbidden, LINKED_HINT_TABLE.gmail.rejected, LINKED_HINT_TABLE.gmail.unavailable,
  LINKED_ARCHIVE_MISSING_HINT,
] as const);
export type LinkedHint = (typeof LINKED_HINTS)[number];

/** True exactly when `s` is one of LINKED_HINTS (compared with ===; nothing of `s` runs). */
export function isLinkedHint(s: unknown): s is LinkedHint {
  if (typeof s !== 'string') return false;
  for (let i = 0; i < LINKED_HINTS.length; i++) if (LINKED_HINTS[i] === s) return true;
  return false;
}

const RETRY_AFTER_DELTA = /^\d{1,6}$/;

/** The vault's Retry-After rule: 1..6 digits after trimming, clamped to 1..3600; anything else → no retryAfterSec. */
function linkedRetryAfter(v: string | null | undefined): number | undefined {
  if (typeof v !== 'string') return undefined;
  const t = v.trim();
  if (!regExpTest(RETRY_AFTER_DELTA, t)) return undefined;
  return min(3600, max(1, parseIntRadix(t, 10)));
}

/**
 * The non-2xx answer of a linked mail API as a BridgeError, exactly as the vault's statusError maps it: 401 →
 * upstream_auth_failed{linked_auth, relink hint}; 403 → upstream_auth_failed{linked_forbidden}; 404/410 → not_found;
 * 429 → rate_limited{<p>_throttled, retryAfterSec when the header is 1..6 digits}; 400 → unsupported{<p>_rejected};
 * 413 → too_large; anything else (2xx included: call it for non-2xx only) → upstream_unavailable{<p>_status}.
 * `retryAfter` is the response's retry-after header value (absent: undefined or null). Never echoes a value; an unknown
 * provider (a connector bug) → internal.
 */
export function linkedStatusError(p: LinkedMailProvider, status: number, retryAfter?: string | null): BridgeError {
  if (p !== 'm365' && p !== 'gmail') return new BridgeError('internal');
  const hints = LINKED_HINT_TABLE[p];
  const s = status;
  if (s === 401) return new BridgeError('upstream_auth_failed', { reason: 'linked_auth', hint: hints.relink });
  if (s === 403) return new BridgeError('upstream_auth_failed', { reason: 'linked_forbidden', hint: hints.forbidden });
  if (s === 404 || s === 410) return new BridgeError('not_found');
  if (s === 429) {
    const r = linkedRetryAfter(retryAfter);
    return new BridgeError('rate_limited', { reason: `${p}_throttled`, ...(r !== undefined ? { retryAfterSec: r } : {}) });
  }
  if (s === 400) return new BridgeError('unsupported', { reason: `${p}_rejected`, hint: hints.rejected });
  if (s === 413) return new BridgeError('too_large');
  return new BridgeError('upstream_unavailable', { reason: `${p}_status`, hint: hints.unavailable });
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
    v = jsonParse(utf8Decode(res.body, { fatal: true, ignoreBOM: false }));
  } catch {
    throw malformed();
  }
  if (v === null || typeof v !== 'object' || isArray(v)) throw malformed();
  return v as { readonly [k: string]: Json };
}

const MAX_JSON_DEPTH = 64;
/** The realm's own Array.prototype (an array literal's prototype is the intrinsic, whatever the global `Array` holds). */
const ARRAY_PROTOTYPE: object = protoOf([]) as object;

/**
 * True when `v` is plain JSON data: null, a boolean, a finite number, a string, an array (prototype exactly
 * Array.prototype) whose own properties are exactly `length` and every index below it, or an object whose prototype is
 * Object.prototype or null and which has no symbol key, all the way down (at most 64 levels, no cycles). Every own
 * property (enumerable or not) must be a DATA property holding plain JSON, so no getter is ever run, and nothing
 * JSON.stringify would call (a `toJSON` function, even non-enumerable) can be present. undefined, functions, symbols,
 * bigints, non-finite numbers, Map, Set, Date, Uint8Array, boxed primitives and class instances are not plain.
 * Decided with the captured built-ins only.
 */
export function isPlainJson(v: unknown): v is Json {
  return plain(v, 0, []);
}

function plain(v: unknown, depth: number, ancestors: unknown[]): boolean {
  if (v === null || typeof v === 'boolean' || typeof v === 'string') return true;
  if (typeof v === 'number') return isFiniteNumber(v);
  if (typeof v !== 'object' || depth >= MAX_JSON_DEPTH) return false;
  for (let i = 0; i < depth; i++) if (ancestors[i] === v) return false;
  ancestors[depth] = v;
  const names = ownNames(v);
  if (ownSymbols(v).length !== 0) return false;
  if (isArray(v)) {
    if (protoOf(v) !== ARRAY_PROTOTYPE) return false;
    const len = ownDescriptor(v, 'length')?.value;
    if (typeof len !== 'number' || names.length !== len + 1) return false;
    for (let i = 0; i < len; i++) if (!plainData(v, i, depth, ancestors)) return false;
    return true;
  }
  const proto = protoOf(v);
  if (proto !== objectPrototype && proto !== null) return false;
  for (let i = 0; i < names.length; i++) if (!plainData(v, names[i] as string, depth, ancestors)) return false;
  return true;
}

/** Own data property `key` of `o` holding plain JSON (a missing index, an accessor or anything else → false). */
function plainData(o: object, key: string | number, depth: number, ancestors: unknown[]): boolean {
  const d = ownDescriptor(o, key);
  return d !== undefined && hasOwn(d, 'value') && plain(d.value, depth + 1, ancestors);
}

/** JSON.stringify of plain data (isPlainJson); anything else is a connector bug → internal (the value is not echoed). */
export function jsonBody(v: Json): string {
  if (!isPlainJson(v)) throw new BridgeError('internal');
  return jsonStringify(v) as string;
}

// ---------------------------------------------------------------------------------------------------------------------
// LocalIds (C§1 rules: printable ASCII without space, 1–1000 characters, deterministic, self-contained)

/** Private (plan §2.9): never exported, so no importer can alter it; tested through isLocalId with the captured exec. */
const LOCAL_ID = /^[\x21-\x7e]{1,1000}$/;

/** True exactly for a valid LocalId: a string of 1 to 1000 printable ASCII characters without space. Never throws. */
export function isLocalId(s: unknown): s is LocalId {
  return typeof s === 'string' && regExpTest(LOCAL_ID, s);
}

/** A provider value as a LocalId: isLocalId, else upstream_unavailable{malformed}. */
export function asLocal(s: string): LocalId {
  if (!isLocalId(s)) throw malformed();
  return s;
}

/** encodeURIComponent of each part, joined by '/' (so a part may hold any text, '/' included). The result must be a
 *  valid LocalId: no parts, a lone surrogate, or more than 1000 characters → upstream_unavailable{malformed}. */
export function packLocal(...parts: readonly string[]): LocalId {
  if (parts.length === 0) throw malformed();
  const enc: string[] = [];
  for (const p of parts) {
    if (typeof p !== 'string') throw malformed();
    try {
      enc.push(percentEncode(p));
    } catch {
      throw malformed();
    }
  }
  return asLocal(enc.join('/'));
}

/** The inverse of packLocal: exactly `n` parts, each in the canonical encoding packLocal produces (so one item has one
 *  LocalId); null otherwise. Never throws. */
export function unpackLocal(id: LocalId, n: number): string[] | null {
  if (!isLocalId(id) || !isInteger(n) || n < 1) return null;
  const enc = id.split('/');
  if (enc.length !== n) return null;
  const out: string[] = [];
  for (const e of enc) {
    const d = percentDecodeOrNull(e);
    if (d === null) return null;
    let again: string;
    try {
      again = percentEncode(d);
    } catch {
      return null;
    }
    if (again !== e) return null;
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
