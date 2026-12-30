// The mail data model and the mail connector interface (GATEWAY-CONTRACTS C§6, with the mail-model amendments A-M1 to
// A-M8 of the D4c-mail plan §2.11, recorded as built in C§20.2). CATEGORY code: a connector may import this module
// with `import type` only (rule C1), so everything a connector needs from it is a type; the value lists it holds
// (roles, capabilities, error codes and fields, caps) are deep-frozen plain data all the same.
//
// What the schemas guarantee (SEC-79, SEC-111). Every result a connector method returns is parsed by its schema in the
// category's method table before category code sees it, and category code only ever sees the PARSE OUTPUT:
//  - parsing runs no code of the value. Each exported schema first takes a snapshot that reads own property descriptors
//    only (the captured built-ins of src/core/intrinsics): the own, enumerable, string-keyed DATA properties of plain
//    objects (prototype Object.prototype or null) and the elements of genuine arrays. An accessor, a function, symbol or
//    bigint value, a non-finite number, a hole or `undefined` element, an object of any other kind (a class instance,
//    Map, Set, Date, typed array other than a genuine Uint8Array, …), a `__proto__` key, a cycle or nesting deeper than
//    16 is refused; symbol-keyed and non-enumerable properties are never read and never copied. So a getter, a `then`,
//    an iterator, a conversion hook (`valueOf`, `toString`, Symbol.toPrimitive) or a serialization hook (`toJSON`) is
//    never called: it is either refused or left behind, and the output carries none of them;
//  - the output is a fresh copy all the way down: fresh objects and arrays built by the snapshot and by zod, strings and
//    numbers by value, and every byte array copied once more by the Bytes primitive (src/gateway/dto-common.ts, which
//    measures a genuine Uint8Array from its internal length before copying). Positions are restated here as strict
//    schemas, because the shared PositionZ (dto-common) answers the value it was given rather than a copy;
//  - unknown keys are REFUSED on every object (C§1 rule 1: strict, no passthrough), with the fixed message
//    'unknown key' and the object's path only: no issue message, path or property ever repeats a value or a key the
//    connector chose. Optional fields are omitted, never undefined (an own property holding undefined counts as absent);
//  - no field can hold untrusted text: every text field is a string (RawText), so an UntrustedText object is refused,
//    and only category code builds untrusted text from these strings (SEC-111).
//
// Caps. Every cap is the bound the code already put on the value before this step (plan §2.1 rule 2), not C§6's
// illustrative default: a cap below what that code accepts would turn a working call into connector_output_invalid.
// MAIL_DTO_CAPS below lists them, and each schema cites where the code bounds the value. Values only the linked-mail
// providers produce (Graph, Gmail; their connectors arrive in the third mail step) are bounded only by the 2 MiB JSON
// answer they come from, and that is the cap used for them.
//
// "The old service" below is src/mail/service.ts as it was at commit 20dd784, before it became a facade over the mail
// category; line numbers cited for it are that commit's. That version is kept, byte for byte except its import
// specifiers, as the test oracle test/oracle/mail-service-head.ts (its line N + 16).
import { z } from 'zod';
import type { ErrorCode } from '../../core/errors';
import {
  defineProperty, freeze, hasOwn, isArray, isFiniteNumber, isGenuineUint8Array, keys, newSet, objectPrototype, ownDescriptor,
  protoOf, setAdd, setHas,
} from '../../core/intrinsics';
import { LIMITS } from '../../core/limits';
import type { ComposedMessage, LocalId, MailCapability } from '../../gateway/contract';
import { Bytes, LocalIdZ, MAX_PAGE_ITEMS, RawText } from '../../gateway/dto-common';
import { isLinkedHint, LINKED_HINTS, linkedStatusError } from '../../gateway/kit';
import { MAX_FOLDERS } from '../../protocols/imap/folders';

// =====================================================================================================================
// Value lists (deep-frozen plain data)

/** Container roles (C§6.1): the six of src/core/config.ts MailboxRole plus `outbox` and `system` (hidden or
 *  recoverable-items folders, Graph). */
export const MAIL_ROLES = freeze(['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive', 'outbox', 'system'] as const);
export type MailRole = (typeof MAIL_ROLES)[number];
/** The roles a container can be resolved by, as a keyword (MailboxRole; IMAP: the session's roleFolder). */
export const MAIL_FOLDER_ROLES = freeze(['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive'] as const);
export type MailFolderRole = (typeof MAIL_FOLDER_ROLES)[number];
/** The closed capability vocabulary of the mail category (C§9; the contract's MailCapability, every member once). */
export const MAIL_CAPABILITIES = freeze([
  'mail.containers.folders', 'mail.containers.labels', 'mail.ids.stable', 'mail.search.substring', 'mail.search.unread',
  'mail.search.flagged', 'mail.search.ordered', 'mail.update.move', 'mail.draft', 'mail.send', 'mail.sentCopy.client',
  'mail.sentCopy.server',
] as const satisfies readonly MailCapability[]);
/** Every error code (src/core/errors.ts ErrorCode, every member once): a per-message update result may carry any code a
 *  failed command raised, as the old service's result did. */
export const MAIL_ERROR_CODES = freeze([
  'invalid_input', 'not_found', 'stale_id', 'conflict', 'gate_refused', 'readonly_calendar', 'daily_cap_reached', 'busy',
  'rate_limited', 'too_large', 'unsupported', 'upstream_unavailable', 'upstream_auth_failed', 'circuit_open', 'disabled',
  'outcome_unknown', 'in_progress', 'internal',
] as const satisfies readonly ErrorCode[]);
/** The input fields an error a connector reports may name (the closed list of the connector error sanitizer, plan §2.1
 *  rule 4). */
export const MAIL_ERROR_FIELDS = freeze(['folder', 'moveTo', 'id', 'ids', 'replyToId', 'forwardId', 'cursor', 'remove', 'trash', 'index'] as const);
/** The codes an update never reports as the call's fatal error (the old service's runUpdate and runRemove: a
 *  per-message not_found, stale_id or outcome_unknown is the item's outcome, not the call's). */
const NOT_FATAL: readonly ErrorCode[] = freeze(['not_found', 'stale_id', 'outcome_unknown'] as const);

// ---------------------------------------------------------------------------------------------------------------------
// The closed vocabulary of errors a mail connector may raise (GATEWAY-CONTRACTS C§10; plan §2.1 rule 4). ONE vocabulary
// for both ways a connector reports an error: what it throws (the call context's sanitizer parses it with
// MailConnectorErrorDto below) and the first fatal error an `update` returns as data (MailUpdateOutcomeDto embeds the
// same shape). Then the call context applies, to both, the one rule that depends on the declaration (who may raise the
// OAuth-only codes and the linked-provider reasons and hints). Anything outside → the bare internal error (thrown) or
// connector_output_invalid (data).
//
// Codes: those C§10 lists as raised by a connector ("conn": not_found, stale_id, conflict, rate_limited,
// upstream_unavailable, upstream_auth_failed, outcome_unknown), plus the three a connector demonstrably raises or passes
// on although C§10 names only the core or the category: too_large (the IMAP connector's attachment refusal; the kit's
// 413), unsupported (the kit's 400; the IMAP session's move_unavailable inside `update`) and the bare internal error (a
// connector's own malformed-input refusal; the kit's unknown provider). Never a connector's: invalid_input, gate_refused,
// readonly_calendar, daily_cap_reached, busy, circuit_open, disabled, in_progress (the core and the category raise them).
// Errors the core SESSION raises inside a connector call do not need this list when thrown (the sanitizer passes them by
// identity); as `update` data they do, so every reason the IMAP session can raise there is listed.

/** The detail keys of a connector error (SafeDetail without `ids`, which only the category attaches). */
type ConnectorDetailKey = 'field' | 'reason' | 'limit' | 'retryAfterSec' | 'hint';

/** Every code a connector may raise, in ErrorCode order. */
export const MAIL_CONNECTOR_ERROR_CODES = freeze([
  'not_found', 'stale_id', 'conflict', 'rate_limited', 'too_large', 'unsupported', 'upstream_unavailable', 'upstream_auth_failed',
  'outcome_unknown', 'internal',
] as const satisfies readonly ErrorCode[]);
export type MailConnectorErrorCode = (typeof MAIL_CONNECTOR_ERROR_CODES)[number];

/** The IMAP client's per-command refusals (src/protocols/imap/client.ts `rejected`: `${what}_unavailable`, `${what}_rejected`). */
const IMAP_COMMAND_REASONS: readonly string[] = (() => {
  const out: string[] = [];
  for (const what of ['list', 'status', 'select', 'fetch', 'store', 'copy', 'move', 'append']) out.push(`${what}_unavailable`, `${what}_rejected`);
  return out;
})();

const errorRow = (keysAllowed: readonly ConnectorDetailKey[], reasons: readonly string[]) =>
  freeze({ keys: freeze([...keysAllowed]), reasons: freeze([...reasons]) });

/**
 * Per code: the detail keys it may carry and the closed list of its reasons (a reason is optional; when present it is one
 * of these). Each reason's origin: C§10's list for the code; "IMAP": what the IMAP connector constructs, or what the
 * core's IMAP session and client raise inside a connector call and the connector passes on (src/protocols/imap/client.ts,
 * parser.ts, utf7.ts, src/core/transport.ts); "kit": linkedStatusError and statusToError (src/gateway/kit.ts); "handles":
 * what the HTTP handle and the egress beneath it raise (src/gateway/handles.ts, src/core/egress.ts), which an HTTP
 * connector passes on. `field` is one of MAIL_ERROR_FIELDS; `hint` is only ever a linked hint, bound to its code and
 * reason (MAIL_LINKED_ERRORS).
 */
export const MAIL_CONNECTOR_ERRORS = freeze({
  /** C§10: none (`field` names the reference). IMAP: `mailbox`. */
  not_found: errorRow(['field', 'reason'], ['mailbox']),
  /** C§10: legacy_format; none. IMAP: none, or `field`. */
  stale_id: errorRow(['field', 'reason'], ['legacy_format']),
  /** C§10: none. kit: statusToError's 409/412. */
  conflict: errorRow([], []),
  /** C§10: retryAfterSec. kit: `m365_throttled`, `gmail_throttled`. */
  rate_limited: errorRow(['reason', 'retryAfterSec'], ['m365_throttled', 'gmail_throttled']),
  /** C§10: backup_too_large; none. IMAP: the attachment refusal's `limit`, and the session's line_too_long,
   *  literal_too_large, response_too_large, search_result, message_too_large, too_many_folders. */
  too_large: errorRow(['reason', 'limit'], [
    'backup_too_large', 'line_too_long', 'literal_too_large', 'response_too_large', 'search_result', 'message_too_large', 'too_many_folders',
  ]),
  /** C§10: capability_missing, rrule_not_representable, folder_role_missing. IMAP: move_unavailable, search_criteria.
   *  kit: m365_rejected, gmail_rejected (with their hints). */
  unsupported: errorRow(['reason', 'hint'], [
    'capability_missing', 'rrule_not_representable', 'folder_role_missing', 'move_unavailable', 'search_criteria', 'm365_rejected', 'gmail_rejected',
  ]),
  /** C§10: deadline, connector_output_invalid, redirect_rejected, forbidden, malformed, upstream_status, unexpected_status,
   *  connect_failed. handles: network, connect_timeout, too_many_redirects, timeout. kit: m365_status, gmail_status (with
   *  their hints). IMAP: the per-command refusals, connection_broken, unexpected_continuation, unexpected_tag, bye,
   *  io_error, eof, read_error, write_error, bad_chunk, unexpected_buffered_data, malformed_fetch, malformed_search,
   *  malformed_response, uidvalidity_missing, mailbox_name_invalid. A-M11 (D4c-mail-3): graph_malformed, gmail_malformed,
   *  the linked connectors' malformed answer (today's vault getJson and Gmail's base64 decode), each bound to its own
   *  provider by MAIL_LINKED_ERRORS (no hint). */
  upstream_unavailable: errorRow(['reason', 'hint'], [
    'deadline', 'connector_output_invalid', 'redirect_rejected', 'forbidden', 'malformed', 'upstream_status', 'unexpected_status', 'connect_failed',
    'network', 'connect_timeout', 'too_many_redirects', 'timeout', 'm365_status', 'gmail_status', ...IMAP_COMMAND_REASONS, 'connection_broken',
    'unexpected_continuation', 'unexpected_tag', 'bye', 'io_error', 'eof', 'read_error', 'write_error', 'bad_chunk', 'unexpected_buffered_data',
    'malformed_fetch', 'malformed_search', 'malformed_response', 'uidvalidity_missing', 'mailbox_name_invalid', 'graph_malformed', 'gmail_malformed',
  ]),
  /** C§10: linked_auth (OAuth); none. kit: linked_forbidden (with their hints). OAuth declarations only
   *  (MAIL_CONNECTOR_OAUTH_CODES). */
  upstream_auth_failed: errorRow(['reason', 'hint'], ['linked_auth', 'linked_forbidden']),
  /** C§10: none (the category adds the hint). IMAP: the session's move_incomplete, connection_lost, uidvalidity_changed. */
  outcome_unknown: errorRow(['reason'], ['move_incomplete', 'connection_lost', 'uidvalidity_changed']),
  /** Bare only (C§10 reserves every internal reason to the core). */
  internal: errorRow([], []),
} as const satisfies Readonly<Record<MailConnectorErrorCode, unknown>>);

/** Codes only a connector whose declaration authenticates with OAuth (auth.kind 'oauth2') may raise: an IMAP account's
 *  authentication failure is found by the core's login, before any connector exists (src/gateway/sessions/imap.ts). */
export const MAIL_CONNECTOR_OAUTH_CODES = freeze(['upstream_auth_failed'] as const satisfies readonly MailConnectorErrorCode[]);

/** One error the kit's linkedStatusError gives a linked provider: its code, reason and hint (null: none). */
export interface MailLinkedError { readonly code: ErrorCode; readonly reason: string; readonly hint: string | null }

/** Per OAuth provider of a declaration (auth.provider): every (code, reason, hint) linkedStatusError gives it, derived
 *  from the kit itself (one status per branch; the dto test proves those entries complete over every status), then
 *  (A-M11) the provider's malformed-answer reason, which does not come from the kit: upstream_unavailable with
 *  graph_malformed (microsoft) or gmail_malformed (google), no hint. A reason or a hint listed here is that provider's:
 *  another declaration may not raise it, and a hint comes only with its own code and reason. */
export const MAIL_LINKED_ERRORS = ((): Readonly<Record<'microsoft' | 'google', readonly MailLinkedError[]>> => {
  const of = (p: 'm365' | 'gmail', malformed: 'graph_malformed' | 'gmail_malformed'): readonly MailLinkedError[] => {
    const out: MailLinkedError[] = [];
    for (const status of [400, 401, 403, 404, 413, 429, 500]) {
      const e = linkedStatusError(p, status, '60');
      const reason = e.detail.reason;
      if (typeof reason !== 'string') continue;
      out.push(freeze({ code: e.code, reason, hint: typeof e.detail.hint === 'string' ? e.detail.hint : null }));
    }
    out.push(freeze({ code: 'upstream_unavailable', reason: malformed, hint: null }));
    return freeze(out);
  };
  return freeze({ microsoft: of('m365', 'graph_malformed'), google: of('gmail', 'gmail_malformed') });
})();

/** S2: the missing-Archive hint of a REST account (the last entry of src/gateway/kit.ts LINKED_HINTS): it tells the
 *  owner to set the removal default to Trash. */
export const MAIL_ARCHIVE_MISSING_HINT: string = LINKED_HINTS[LINKED_HINTS.length - 1] as string;

/**
 * S2: hints a provider's connector may attach to a (code, reason) pair that is NOT that provider's own: every declaration
 * may raise the pair bare (an IMAP or Gmail connector's unsupported{folder_role_missing} stays as it was), and only the
 * named provider may raise it with exactly this hint. Microsoft: a mailbox without the One-Click Archive folder.
 */
export const MAIL_LINKED_HINTED: Readonly<Record<'microsoft' | 'google', readonly MailLinkedError[]>> = freeze({
  microsoft: freeze([freeze({ code: 'unsupported', reason: 'folder_role_missing', hint: MAIL_ARCHIVE_MISSING_HINT } as const)]),
  google: freeze([] as MailLinkedError[]),
});

/** The vocabulary's rules that do not depend on the declaration (the union over every declaration): each present key
 *  allowed for the code, the reason in the code's list, a hint only with a linked (code, reason) of some provider. */
function withinConnectorVocabulary(e: { readonly code: string; readonly detail: Readonly<Partial<Record<ConnectorDetailKey, unknown>>> }): boolean {
  if (!hasOwn(MAIL_CONNECTOR_ERRORS, e.code)) return false;
  const row: { readonly keys: readonly string[]; readonly reasons: readonly string[] } = MAIL_CONNECTOR_ERRORS[e.code as MailConnectorErrorCode];
  const listed = (list: readonly string[], v: unknown): boolean => {
    for (let i = 0; i < list.length; i++) if (list[i] === v) return true;
    return false;
  };
  const present = keys(e.detail);
  for (let i = 0; i < present.length; i++) {
    const k = present[i] as ConnectorDetailKey;
    if (e.detail[k] !== undefined && !listed(row.keys, k)) return false;
  }
  const reason = e.detail.reason;
  if (reason !== undefined && !listed(row.reasons, reason)) return false;
  const hint = e.detail.hint;
  if (hint === undefined) return true;
  for (const list of [MAIL_LINKED_ERRORS.microsoft, MAIL_LINKED_ERRORS.google, MAIL_LINKED_HINTED.microsoft, MAIL_LINKED_HINTED.google]) {
    for (let i = 0; i < list.length; i++) {
      const x = list[i] as MailLinkedError;
      if (x.code === e.code && x.reason === reason && x.hint === hint) return true;
    }
  }
  return false;
}

/** The caps, each with where the code bounds the value. */
export const MAIL_DTO_CAPS = freeze({
  /** Containers in one listing: MAX_FOLDERS (src/protocols/imap/folders.ts; the IMAP client's LIST refuses more,
   *  decodeFolderCache refuses a longer cached list). Graph lists at most 1,000, Gmail at most 1,001. */
  containers: MAX_FOLDERS,
  /** A container's names (leaf, full name, path segments, and an envelope's container name), UTF-16 units. A-M13
   *  (D4c-mail-3): the linked JSON answer they are read from (LIMITS.linkedJsonMaxBytes), because today's Graph code
   *  accepts a display name of any length (src/linked/graph.ts folderOf) and joins up to 6 levels of them with '/' into
   *  a path, so no smaller bound is the code's (the earlier 6,005, "6 × 1,000 + 5", assumed a 1,000-unit display name
   *  that nothing enforces). IMAP is unaffected: its names are bounded far below by the IMAP client (at most 1,000
   *  units: cached names, folders.ts validName; names from LIST at most 525 UTF-8 bytes, client.ts decodeMailboxName). */
  containerName: LIMITS.linkedJsonMaxBytes,
  /** Path segments: a 1,000-unit IMAP name split at a one-character delimiter (Graph: at most 6 levels). */
  pathSegments: 1_001,
  /** Containers an envelope lists (C§6.1; IMAP: exactly one). */
  envelopeContainers: 50,
  /** A header block, bytes: one IMAP literal (LIMITS.imapMaxLiteralBytes, the client's maxLiteralBytes). */
  headerBlockBytes: LIMITS.imapMaxLiteralBytes,
  /** A snippet's first message bytes: LIMITS.snippetFetchBytes (the client cuts the literal to the requested length). */
  snippetBytes: LIMITS.snippetFetchBytes,
  /** A linked provider's text (preview, subject, display name, address): the JSON answer it is read from
   *  (LIMITS.linkedJsonMaxBytes); the code has no other bound. */
  linkedText: LIMITS.linkedJsonMaxBytes,
  /** Addresses per field of a decoded envelope: more than a 2 MiB JSON answer can hold (each needs at least 21 bytes). */
  addressesPerField: 100_000,
  /** Envelopes in one search page (MAX_PAGE_ITEMS, dto-common; mail searches return at most LIMITS.mailSearchMax). */
  pageItems: MAX_PAGE_ITEMS,
  /** A position's folder name: a mail cursor's `f` (src/core/ids.ts MAX_CURSOR_FOLDER_CHARS). */
  positionFolderChars: 1_000,
  /** A linked position's page token (src/core/ids.ts PAGE_TOKEN_RE). */
  pageTokenChars: 4_096,
  /** A fetched message, bytes: one IMAP literal (LIMITS.imapMaxLiteralBytes); Graph and Gmail raw messages are at most
   *  LIMITS.fullParseMaxBytes. */
  messageBytes: LIMITS.imapMaxLiteralBytes,
  /** Per-message results of one update, and the items of one describe (the same ids): LIMITS.mailUpdateMaxIds. */
  updateResults: LIMITS.mailUpdateMaxIds,
} as const);

// =====================================================================================================================
// The snapshot: plain data only, read through descriptors, so that no code of the value ever runs

const NOT_PLAIN = Symbol('not plain data');
/** The realm's own Array.prototype (an array literal's prototype is the intrinsic, whatever the global `Array` holds). */
const ARRAY_PROTOTYPE: object = protoOf([]) as object;
const MAX_COPY_DEPTH = 16;
/** No connector-facing object has more than 12 keys. */
const MAX_COPY_KEYS = 64;
/** At least every array cap above (the largest is addressesPerField). */
const MAX_COPY_ELEMENTS = 100_000;

function own(v: object, key: string | number, value: unknown): void {
  defineProperty(v, key, { value, writable: true, enumerable: true, configurable: true });
}

function copyValue(v: unknown, depth: number, ancestors: unknown[]): unknown {
  if (v === null || typeof v === 'string' || typeof v === 'boolean') return v;
  if (typeof v === 'number') return isFiniteNumber(v) ? v : NOT_PLAIN;
  if (typeof v !== 'object') return NOT_PLAIN;
  // A genuine byte array is checked and copied by the Bytes schema that reads it (internal slots only); anything else
  // that is a view of a buffer (another typed array, a subclass, a DataView) is not plain and is refused below.
  if (isGenuineUint8Array(v)) return v;
  if (depth >= MAX_COPY_DEPTH) return NOT_PLAIN;
  for (let i = 0; i < depth; i++) if (ancestors[i] === v) return NOT_PLAIN;
  ancestors[depth] = v;
  return isArray(v) ? copyArray(v, depth, ancestors) : copyObject(v, depth, ancestors);
}

function copyArray(v: readonly unknown[], depth: number, ancestors: unknown[]): unknown {
  if (protoOf(v) !== ARRAY_PROTOTYPE) return NOT_PLAIN;
  const lengthDescriptor = ownDescriptor(v, 'length');
  const length: unknown = lengthDescriptor === undefined ? undefined : lengthDescriptor.value;
  if (typeof length !== 'number' || length > MAX_COPY_ELEMENTS) return NOT_PLAIN;
  // Exactly the indices are enumerable own keys: a hole, or an extra enumerable key, is refused.
  if (keys(v).length !== length) return NOT_PLAIN;
  const out: unknown[] = [];
  for (let i = 0; i < length; i++) {
    const d = ownDescriptor(v, i);
    if (d === undefined || !hasOwn(d, 'value') || d.value === undefined) return NOT_PLAIN;
    const c = copyValue(d.value, depth + 1, ancestors);
    if (c === NOT_PLAIN) return NOT_PLAIN;
    own(out, i, c);
  }
  return out;
}

function copyObject(v: object, depth: number, ancestors: unknown[]): unknown {
  const proto = protoOf(v);
  if (proto !== objectPrototype && proto !== null) return NOT_PLAIN;
  // Own enumerable string keys only: symbol-keyed and non-enumerable properties are never read.
  const names = keys(v);
  if (names.length > MAX_COPY_KEYS) return NOT_PLAIN;
  const out = {};
  for (let i = 0; i < names.length; i++) {
    const k = names[i] as string;
    if (k === '__proto__') return NOT_PLAIN;
    const d = ownDescriptor(v, k);
    // An accessor is refused without being run; a key that vanished between two reads (only a proxy does that) too.
    if (d === undefined || !hasOwn(d, 'value')) return NOT_PLAIN;
    if (d.value === undefined) continue;
    const c = copyValue(d.value, depth + 1, ancestors);
    if (c === NOT_PLAIN) return NOT_PLAIN;
    own(out, k, c);
  }
  return out;
}

/** An exported schema: the snapshot, then `inner` on the snapshot (whose output is zod's fresh copy of it). */
function plain<T extends z.ZodType>(inner: T) {
  return z.preprocess((v: unknown, ctx) => {
    const c = copyValue(v, 0, []);
    if (c === NOT_PLAIN) {
      ctx.addIssue({ code: 'custom', message: 'not plain data' });
      return z.NEVER;
    }
    return c;
  }, inner);
}

/** A strict object: a key outside `shape` is refused with a fixed message and the object's path only (zod's own strict
 *  mode would name the key in its message). The output holds exactly the declared keys that were present. */
function strict<S extends z.core.$ZodLooseShape>(shape: S) {
  const declared = newSet<string>();
  const names = keys(shape);
  for (let i = 0; i < names.length; i++) setAdd(declared, names[i] as string);
  return z.preprocess((v: unknown, ctx) => {
    if (typeof v === 'object' && v !== null && protoOf(v) === objectPrototype) {
      const present = keys(v);
      for (let i = 0; i < present.length; i++) {
        if (!setHas(declared, present[i] as string)) {
          ctx.addIssue({ code: 'custom', message: 'unknown key' });
          return z.NEVER;
        }
      }
    }
    return v;
  }, z.object(shape));
}

function distinct(list: readonly string[]): boolean {
  const seen = newSet<string>();
  for (let i = 0; i < list.length; i++) {
    const x = list[i] as string;
    if (setHas(seen, x)) return false;
    setAdd(seen, x);
  }
  return true;
}

// =====================================================================================================================
// Primitives of this model

export const MailRoleZ = z.enum(MAIL_ROLES);
/** A non-negative count or size (the IMAP parser's tokenCount: a safe integer). */
const CountZ = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);
/** An IMAP UID or UIDVALIDITY (1..2^32-1). */
const Uint32Z = z.number().int().min(1).max(4_294_967_295);
/** Exactly the forms Date.prototype.toISOString produces (years 0000-9999, else a sign and six digits): the
 *  conversions of a received time (the IMAP client's internalDateToIso, Graph's and Gmail's) all produce one, so the
 *  presenters pass it through unchanged. */
const IsoTimestampZ = z.string().regex(/^(?:\d{4}|[+-]\d{6})-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
const ContainerNameZ = RawText(MAIL_DTO_CAPS.containerName);
const LinkedTextZ = RawText(MAIL_DTO_CAPS.linkedText);
const ErrorCodeZ = z.enum(MAIL_ERROR_CODES);

// =====================================================================================================================
// Containers (C§6.1 MailContainerDto; A-M1 listing options, A-M2 resolution, A-M3 fullName and roleHints)

const containerShape = strict({
  /** The container's LocalId. IMAP: packMailboxLocal (src/protocols/imap/local-id.ts) of the canonical name, so two names
   *  have one local exactly when sameFolder (src/protocols/imap/folders.ts) holds. */
  local: LocalIdZ,
  /** The leaf's display name (IMAP: the last segment of `path`). */
  name: ContainerNameZ,
  /** A-M3: the provider's full name, exactly as the mail tools' outputs show it (IMAP: the LIST name, or the name the session's
   *  resolveFolder or roleFolder answered, `INBOX` for any spelling of it; Graph: the '/'-joined path; Gmail: the label
   *  name). The tools' `folder` and `name` output fields. */
  fullName: ContainerNameZ,
  /** Segments from the root (IMAP: the name split at its LIST delimiter; one segment without a delimiter). */
  path: z.array(ContainerNameZ).min(1).max(MAIL_DTO_CAPS.pathSegments),
  /** 'virtual' (Gmail "All Mail") is never a move target. IMAP: 'folder'. */
  kind: z.enum(['folder', 'label', 'virtual']),
  /** The first role the container holds, in MAIL_ROLES order (IMAP: roleOf over the session's resolved roles,
   *  overrides first, then SPECIAL-USE, then names), or null. */
  role: MailRoleZ.nullable(),
  /** A-M3: every OTHER role the container holds, plus the roles its flags imply (\Sent \Drafts \Trash \Junk \Archive,
   *  compared case-insensitively) and the roles its full name implies (lower-cased: 'drafts' → drafts; 'sent' and
   *  'sent messages' → sent; 'trash' and 'deleted messages' → trash), without `role`, without duplicates, in MAIL_ROLES
   *  order. With `role` it is what the old service's protected-folder, Trash and Drafts tests read (its
   *  refuseProtectedDestination, isTrashDestination, isDraftsIn, isTrashIn): see hooks.ts. */
  roleHints: z.array(MailRoleZ).max(MAIL_ROLES.length).refine(distinct, { message: 'duplicate role' }),
  /** False for a listed \Noselect or \NonExistent folder; true for a container that is not listed (it is used as named). */
  selectable: z.boolean(),
  /** Counts, only when the listing asked for them (A-M1 `counts`), else null; null also when the provider gave none. */
  messages: CountZ.nullable(),
  unseen: CountZ.nullable(),
  /** Set only on a saved search over other folders (Graph's mailSearchFolder): a message listed from it is really in another
   *  folder, which the listing does not say. Only the core's mail filter reads it; `kind` stays 'folder', which the tools
   *  show, so no answer changes. */
  searchFolder: z.literal(true).optional(),
}).refine((c) => c.role === null || !c.roleHints.includes(c.role), { message: 'role repeated in roleHints' });

export const MailContainerDto = plain(containerShape);
export type MailContainerDto = z.output<typeof MailContainerDto>;
/** A listing, in the provider's order (IMAP: the folder view's entries). */
export const MailContainerListDto = plain(z.array(containerShape).max(MAIL_DTO_CAPS.containers));
export type MailContainerListDto = z.output<typeof MailContainerListDto>;

// =====================================================================================================================
// Envelopes (C§6.1 MailEnvelopeRawDto; A-M4 containerName and EXACTLY ONE of a header block or decoded headers)

const flagsShape = strict({
  /** null: the provider cannot report it. IMAP: the client's toMailFlags of FLAGS (never null; all false without FLAGS);
   *  Graph and Gmail: the linked providers' flag mapping (answered false). */
  seen: z.boolean().nullable(),
  flagged: z.boolean().nullable(),
  answered: z.boolean().nullable(),
  draft: z.boolean().nullable(),
});
export const MailFlagsDto = plain(flagsShape);
export type MailFlagsDto = z.output<typeof MailFlagsDto>;

const snippetShape = z.union([
  /** IMAP: the first bytes of the raw message (LIMITS.snippetFetchBytes), only when the query asked for snippets. */
  strict({ kind: z.literal('mime'), bytes: Bytes(MAIL_DTO_CAPS.snippetBytes) }),
  /** Graph's bodyPreview, Gmail's (HTML-escaped) snippet, as the provider sent them. */
  strict({ kind: z.literal('text'), text: LinkedTextZ }),
]);

const addressShape = strict({
  /** The display name as the provider sent it; null when it sent none or a non-string. */
  name: LinkedTextZ.nullable(),
  address: LinkedTextZ,
});
const addressListShape = z.array(addressShape).max(MAIL_DTO_CAPS.addressesPerField);

const envelopeCommon = {
  /** The message's LocalId. IMAP: packMessageLocal(examined name, its UIDVALIDITY, the UID): the mail tools' message id is `m1.`
   *  followed by it. */
  local: LocalIdZ,
  /** The local of every container holding it. IMAP: the examined mailbox's container local. Graph: the folder searched
   *  (describe: the parent folder). Gmail: the searched container first, then every other label it carries, listed or
   *  not (describe: every label); a list at the cap may have been cut. */
  containers: z.array(LocalIdZ).min(1).max(MAIL_DTO_CAPS.envelopeContainers),
  /** A-M4: the provider name of the container it was found in (IMAP: the examined mailbox's name, `INBOX` for any spelling
   *  of it): the tools' `folder` field. */
  containerName: ContainerNameZ,
  /** The server's received time in Date.prototype.toISOString form, or null (IMAP: internalDateToIso of INTERNALDATE). */
  receivedAt: IsoTimestampZ.nullable(),
  flags: flagsShape,
  /** IMAP: RFC822.SIZE, or null when absent or malformed (mail_search shows 0 for null). */
  sizeBytes: CountZ.nullable(),
  /** The provider's own attachment indication, or null. IMAP: always null (the presenter reads the header block, as the old
   *  service's parseHeaderFields call did); Graph: hasAttachments; Gmail: true for a multipart/mixed payload. */
  hasAttachments: z.boolean().nullable(),
  /** Null when no snippet was asked for or the provider returned none. */
  snippet: snippetShape.nullable(),
};

/** IMAP and Gmail: the raw header block, so the presenter runs parseHeaderFields on the bytes the old service parsed. IMAP: the
 *  listing FETCH's BODY[HEADER.FIELDS (FROM TO CC SUBJECT DATE MESSAGE-ID CONTENT-TYPE)], or null when the server sent
 *  none. */
const envelopeBlockShape = strict({ ...envelopeCommon, headerBlock: Bytes(MAIL_DTO_CAPS.headerBlockBytes).nullable() });
/** Graph: addresses and subject already decoded by the provider (no second RFC 2047 decode, which would alter a literal
 *  `=?…?=`), so the presenter runs the existing structuredAddress and subject sanitizing on identical input. */
const envelopeDecodedShape = strict({
  ...envelopeCommon,
  addresses: strict({ from: addressListShape, to: addressListShape, cc: addressListShape }),
  subject: LinkedTextZ.nullable(),
  headersDecoded: z.literal(true),
});
const envelopeShape = z.union([envelopeBlockShape, envelopeDecodedShape]);

export const MailEnvelopeDto = plain(envelopeShape);
export type MailEnvelopeDto = z.output<typeof MailEnvelopeDto>;

// =====================================================================================================================
// Search (C§6.2 search; A-M8 positions are the mail cursor's payload fields)

/** IMAP: the mail cursor fields (src/core/ids.ts validCursorFields 'mail'): the examined folder's name, its
 *  UIDVALIDITY, the UID the next page stays below. */
const imapPositionShape = strict({
  f: RawText(MAIL_DTO_CAPS.positionFolderChars).min(1).regex(/^[^\u0000\r\n]*$/),
  uv: Uint32Z,
  u: Uint32Z,
});
/** Graph and Gmail: the linked cursor fields (validCursorFields 'graph' / 'gmail'): a folder reference and the
 *  provider's page token. */
const restPositionShape = strict({
  f: RawText(MAIL_DTO_CAPS.positionFolderChars).min(1).regex(/^[^\u0000-\u001f\u007f]*$/),
  t: z.string().regex(/^[A-Za-z0-9._~%+/=:!*'(),-]{1,4096}$/),
});
const positionShape = z.union([imapPositionShape, restPositionShape]);
export const MailPositionDto = plain(positionShape);
export type MailPositionDto = z.output<typeof MailPositionDto>;
export type ImapPositionDto = z.output<typeof imapPositionShape>;
export type RestPositionDto = z.output<typeof restPositionShape>;

const searchPageShape = strict({
  /** In the order the provider returned them (IMAP: the listing FETCH, which follows the UIDs, newest first). */
  items: z.array(envelopeShape).max(MAIL_DTO_CAPS.pageItems),
  /** The position of the following page, or null when there is none. */
  next: positionShape.nullable(),
  /** Optional: positions[i] resumes right after items[i] (C§2.3); one per item. Not used by the current tools. */
  positions: z.array(positionShape).max(MAIL_DTO_CAPS.pageItems).optional(),
}).refine((p) => p.positions === undefined || p.positions.length === p.items.length, { message: 'one position per item' });
export const MailSearchPageDto = plain(searchPageShape);
export type MailSearchPageDto = z.output<typeof MailSearchPageDto>;

// =====================================================================================================================
// Fetch (C§6.1 RawMessageDto; A-M5 modes)

/** The message bytes: the whole message, or its first LIMITS.partialFetchBytes when larger than
 *  LIMITS.fullParseMaxBytes (the presenter's parseMessage tells the two apart by `sizeBytes`). */
const messageBytes = Bytes(MAIL_DTO_CAPS.messageBytes);
/** A-M9 (D4c-mail-3): a linked body's text (Graph's body.content, Gmail's decoded text/html or text/plain part), UTF-16
 *  units: the raw answer it comes from (LIMITS.linkedRawMaxBytes; Gmail's full form is read with that cap). It may exceed
 *  the 2 MiB JSON bound, and synthesizeAndParse needs its full length to set `truncated`. */
const LinkedLongTextZ = RawText(LIMITS.linkedRawMaxBytes);
/** Headers of a rebuilt message: synthesizeAndParse (src/protocols/mailrest/common.ts) keeps at most 200. */
const LINKED_REBUILT_HEADERS_MAX = 200;
/** Attachments of a rebuilt message: Gmail's walkParts visits at most 500 parts (src/linked/gmail.ts). */
const LINKED_REBUILT_ATTACHMENTS_MAX = 500;
/** What both linked forms carry besides the message itself (A-M9). */
const linkedSummaryShape = strict({
  /** Graph: the parent folder's raw displayName, or null (no parent id, or its folder read answered not_found); Gmail:
   *  the location label (the first of INBOX SENT DRAFT SPAM TRASH among its labels) or 'All Mail'. */
  containerName: LinkedTextZ.nullable(),
  /** Today's dateFallback: Graph's receivedDateTime, Gmail's internalDate, in Date.prototype.toISOString form, or null. */
  receivedAt: IsoTimestampZ.nullable(),
  flags: flagsShape,
});
/** A large linked message rebuilt from the provider's structured JSON: the inputs of today's synthesizeAndParse. */
const rebuiltShape = strict({
  /** Only names in synthesizeAndParse's keep-set (from, to, cc, bcc, reply-to, subject, date, message-id, in-reply-to,
   *  references, list-unsubscribe, list-unsubscribe-post), the first 200 of those, each value `str ?? ''` as today. */
  headers: z.array(strict({ name: LinkedTextZ, value: LinkedTextZ })).max(LINKED_REBUILT_HEADERS_MAX),
  /** Graph: the provider's header list (internetMessageHeaders) was non-empty; Gmail: true. */
  transportHeaders: z.boolean(),
  /** Graph only (null for Gmail): the inputs of today's "no transport headers" fallback, which the presenter runs. */
  structured: strict({
    from: addressListShape, to: addressListShape, cc: addressListShape, bcc: addressListShape, replyTo: addressListShape,
    subject: LinkedTextZ.nullable(), messageId: LinkedTextZ.nullable(), receivedAt: IsoTimestampZ.nullable(),
  }).nullable(),
  /** The one body part (HTML preferred, else plain text), or null when the provider gave none. */
  body: strict({ kind: z.enum(['html', 'text']), content: LinkedLongTextZ }).nullable(),
  /** The provider's attachment metadata, as today's code passes it to synthesizeAndParse. */
  attachments: z.array(strict({
    filename: LinkedTextZ.nullable(), mimeType: LinkedTextZ, sizeBytes: z.number().finite(), inline: z.boolean(),
  })).max(LINKED_REBUILT_ATTACHMENTS_MAX),
});
const fetchedShape = z.union([
  /** mail_get: the bytes, the size used to choose them, and the envelope of the message (from the listing FETCH). */
  strict({ mode: z.literal('get'), bytes: messageBytes, sizeBytes: CountZ, envelope: envelopeShape }),
  /** The original of a reply or forward: no listing FETCH. */
  strict({ mode: z.literal('original'), bytes: messageBytes, sizeBytes: CountZ }),
  /** mail_get_attachment: only a message of at most LIMITS.fullParseMaxBytes is read (no listing FETCH). */
  strict({ mode: z.literal('attachment'), bytes: messageBytes, sizeBytes: CountZ }),
  /** A-M9, a linked connector's mail_get (Graph, Gmail), raw form: the whole MIME message (Graph's /$value, read with a
   *  LIMITS.fullParseMaxBytes cap; Gmail's decoded raw form when it is at most that), the provider's own size (Graph's
   *  size property, Gmail's sizeEstimate; null when absent or malformed) and the summary. The presenter parses with
   *  `providerSize ?? bytes.length` (Graph) or `bytes.length` (Gmail) and shows `providerSize ?? bytes.length`. */
  strict({ mode: z.literal('linked'), form: z.literal('raw'), bytes: messageBytes, providerSize: CountZ.nullable(), summary: linkedSummaryShape }),
  /** A-M9, rebuilt form: a large message (or one whose raw read gave nothing) from the provider's structured JSON; the
   *  presenter shows `providerSize ?? 0`. */
  strict({ mode: z.literal('linked'), form: z.literal('rebuilt'), rebuilt: rebuiltShape, providerSize: CountZ.nullable(), summary: linkedSummaryShape }),
]);
export const MailFetchedDto = plain(fetchedShape);
export type MailFetchedDto = z.output<typeof MailFetchedDto>;
/** A-M9: the two linked members of MailFetchedDto (what a linked connector's fetchMessage(id, {mode:'get'}) returns). */
export type MailLinkedFetchedDto = Extract<MailFetchedDto, { readonly mode: 'linked' }>;
/** A-M9: the structured inputs of a rebuilt linked message. */
export type MailLinkedRebuiltDto = z.output<typeof rebuiltShape>;
/** A-M9: the summary both linked forms carry. */
export type MailLinkedSummaryDto = z.output<typeof linkedSummaryShape>;

// =====================================================================================================================
// Describe: the listing's envelope of messages named by id, for the owner's mail filter. A by-id access is judged by
// exactly what a search shows of the same message.

const describeItemShape = z.union([
  /** The message is there: its envelope, with the fields a listing gives it. */
  strict({ local: LocalIdZ, found: z.literal(true), envelope: envelopeShape }),
  /** It is not: what an update would say of the id; `reason: 'mailbox'` when its mailbox is gone (IMAP). */
  strict({ local: LocalIdZ, found: z.literal(false), error: z.enum(['not_found', 'stale_id']), reason: z.literal('mailbox').optional() }),
]);
const describeShape = strict({
  /** One item per id asked for, in the order asked. */
  items: z.array(describeItemShape).max(MAIL_DTO_CAPS.updateResults),
});
export const MailDescribeDto = plain(describeShape);
export type MailDescribeDto = z.output<typeof MailDescribeDto>;
export type MailDescribeItemDto = MailDescribeDto['items'][number];

// =====================================================================================================================
// Update (C§6.1 MailUpdateResultDto; A-M6 per-source destinations and the first fatal error as data)

const updateResultShape = strict({
  /** The id this result is for (one result per id; the category matches them by local). */
  local: LocalIdZ,
  ok: z.boolean(),
  /** The message's local after a move (IMAP: from COPYUID; null without one); always null with mail.ids.stable. */
  newLocal: LocalIdZ.nullable(),
  /** Why it failed (any code a failed command raised, as in the old service's result), null when ok. */
  error: ErrorCodeZ.nullable(),
}).refine((r) => (r.ok ? r.error === null : r.error !== null && r.newLocal === null), { message: 'inconsistent result' });
export const MailUpdateResultDto = plain(updateResultShape);
export type MailUpdateResultDto = z.output<typeof MailUpdateResultDto>;

/** The detail of a connector error (thrown, or passed as data): the fields of the closed vocabulary above, nothing else.
 *  `ids` is never a connector's (only the category attaches ids, to outcome_unknown). */
const errorDetailShape = strict({
  field: z.enum(MAIL_ERROR_FIELDS).optional(),
  reason: z.string().regex(/^[a-z][a-z0-9_]{0,40}$/).optional(),
  /** The limits the code reports are at most LIMITS.backupMaxTotalBytes. */
  limit: z.number().int().min(0).max(LIMITS.backupMaxTotalBytes).optional(),
  /** Retry-After values are clamped to 1..3600 (src/gateway/kit.ts). */
  retryAfterSec: z.number().int().min(1).max(3600).optional(),
  hint: z.string().refine(isLinkedHint, { message: 'hint outside the closed list' }).optional(),
});
/** A connector error: a code of MAIL_CONNECTOR_ERROR_CODES and a detail within that code's row (withinConnectorVocabulary,
 *  which refuses every other ErrorCode; the type stays ErrorCode so category code can build any error from it). */
const errorShape = strict({ code: ErrorCodeZ, detail: errorDetailShape })
  .refine(withinConnectorVocabulary, { message: 'outside the connector error vocabulary' });
/** One connector error, as the call context's sanitizer parses what a connector throws: the same shape as update's
 *  firstFatal, so a thrown error and an error passed as data are held to one vocabulary. */
export const MailConnectorErrorDto = plain(errorShape);

const updateOutcomeShape = strict({
  results: z.array(updateResultShape).max(MAIL_DTO_CAPS.updateResults)
    .refine((rs) => distinct(rs.map((r) => r.local)), { message: 'duplicate result' }),
  /** The first error a group of ids raised whose code is not not_found, stale_id or outcome_unknown (the old
   *  service's `firstFatal`), or null. The category rethrows it when no id succeeded and none is outcome_unknown. */
  firstFatal: errorShape.refine((e) => !NOT_FATAL.includes(e.code), { message: 'not a fatal code' }).nullable(),
});
export const MailUpdateOutcomeDto = plain(updateOutcomeShape);
export type MailUpdateOutcomeDto = z.output<typeof MailUpdateOutcomeDto>;
export type MailErrorDto = z.output<typeof errorShape>;

// =====================================================================================================================
// Appends (A-M7) and the Gmail thread reference (C§6.1)

/** The appended message's local (IMAP: from APPENDUID with the container's name; null without one or when it cannot form
 *  a message local, as the old service's draftId). */
export const MailAppendedDto = plain(strict({ local: LocalIdZ.nullable() }));
export type MailAppendedDto = z.output<typeof MailAppendedDto>;

/** Gmail's threadId for the gmail-send recipe (C§6.1); no connector of this step implements threadRef. */
export const ThreadRefDto = plain(z.string().regex(/^[0-9a-f]{6,32}$/).nullable());
export type ThreadRefDto = z.output<typeof ThreadRefDto>;

/** Every connector-facing schema, by name (the module's `dto`). */
export const MAIL_DTO = freeze({
  MailContainerDto, MailContainerListDto, MailFlagsDto, MailEnvelopeDto, MailPositionDto, MailSearchPageDto, MailFetchedDto,
  MailUpdateResultDto, MailUpdateOutcomeDto, MailAppendedDto, ThreadRefDto, MailDescribeDto,
});

// =====================================================================================================================
// What the category passes IN (plain data the category builds from validated tool input; types only, since a connector
// could not import a schema from this module anyway)

/** A-M1. */
export interface MailListOptions {
  /** Bypass any cache (IMAP: a fresh LIST, which rewrites the folder cache). Default: the session's folder view. */
  readonly fresh?: boolean;
  /** Ask the provider for message and unseen counts (IMAP: STATUS, see listContainers). Default false: no count request. */
  readonly counts?: boolean;
}

/** The input fields whose resolution errors name them (the session's resolveFolder(input, field)). */
export type MailRefField = 'folder' | 'moveTo';

/**
 * A-M2: what to resolve. `role`: the container holding a role keyword (IMAP: the session's roleFolder). `ref`: a
 * user-supplied reference, a role keyword in any case or an exact, selectable name (IMAP: resolveFolder), whose errors
 * name `field`. `local`: a container LocalId produced by packMailboxLocal (IMAP) or by an earlier resolution, described
 * from the session's current view with no refresh; a container that is not listed comes back too (role from the
 * session's roles, hints from its name only, `selectable` true).
 */
export type MailContainerRef =
  | { readonly role: MailFolderRole }
  | { readonly ref: string; readonly field: MailRefField }
  | { readonly local: LocalId };

/** A container the category resolved in this call, as a move, append or search target. */
export interface MailContainerTarget { readonly local: LocalId }

/** C§6.1 MailQueryDto, as passed (the category builds it from validated input; the connector maps it). */
export interface MailQuery {
  /** A container the category resolved in this call (resolveContainer). */
  readonly container: LocalId;
  /** At most 200 characters, no C0 or C1 control (the mail tools' lineArg); a blank term is sent as no criterion (the IMAP
   *  command builder omits it). Absent: no criterion. */
  readonly from?: string;
  readonly to?: string;
  readonly subject?: string;
  readonly text?: string;
  /** YYYY-MM-DD, a real date; SINCE inclusive, BEFORE exclusive (IMAP date semantics, as in the old service). */
  readonly since?: string;
  readonly before?: string;
  readonly unreadOnly?: true;
  readonly flaggedOnly?: true;
  /** Whether each envelope carries its snippet source. */
  readonly includeSnippets: boolean;
  /** The account's IANA time zone for date-only criteria (C§6.1). Not used by the current providers' date semantics: absent. */
  readonly timeZone?: string;
}

/** C§2.3 PageRequest with A-M8's typed position. */
export interface MailPageRequest {
  /** 1..LIMITS.mailSearchMax. */
  readonly limit: number;
  /** null for the first page; else the fields of the client's cursor, checked by the category to name the same container. */
  readonly position: MailPositionDto | null;
}

/** A-M5: which read, and the input field a reply's or forward's original came from (its not_found and stale_id name it). */
export type MailFetchOptions =
  | { readonly mode: 'get' }
  | { readonly mode: 'attachment' }
  | { readonly mode: 'original'; readonly field: 'replyToId' | 'forwardId' };

/** What `describe` is asked: whether each envelope carries its snippet source, and the by-id access it stands before
 *  (`field`: the input a reply's or forward's original came from). No connector answers differently by mode. */
export interface MailDescribeOptions {
  readonly snippets: boolean;
  readonly mode: 'get' | 'attachment' | 'original' | 'update' | 'thread';
  readonly field?: 'replyToId' | 'forwardId';
}

/** C§6.1 MailChangeDto, as passed: at least one of the three, or the per-source destinations of MailUpdateOptions. */
export interface MailChange {
  /** true: set \Seen; false: clear it. */
  readonly markRead?: boolean;
  /** true: set \Flagged; false: clear it. */
  readonly flagged?: boolean;
  /** The resolved destination of every id (the category resolved it, `trash` included, and checked protection,
   *  capability and quotas first). Exclusive with MailUpdateOptions.destinations. */
  readonly moveTo?: MailContainerTarget;
}

/** A-M6. */
export interface MailUpdateOptions {
  /**
   * `remove` only: the destination of each SOURCE container, keyed by its container LocalId (IMAP: packMailboxLocal of
   * the mailbox an id names, canonical, so every spelling of INBOX shares one entry); null = the group stays (it is
   * still selected, checked and flag-updated, never moved). Every source container of `ids` has an entry. Built by the
   * category with a null prototype, and read by the connector through own properties only, so no inherited member can
   * stand in for a missing entry. Exclusive with MailChange.moveTo.
   */
  readonly destinations?: Readonly<Record<string, MailContainerTarget | null>>;
}

/** A-M7: the container the category resolved (and charged the quota or claimed for) before the append. */
export interface MailAppendOptions {
  readonly container: MailContainerTarget;
  /** S2, saveDraft of a Gmail reply: the thread reference the checked connector's threadRef returned in this call (the
   *  core recorded it; the draft inspector refuses any other). Absent or null: no thread. */
  readonly threadRef?: string | null;
}

// =====================================================================================================================
// The connector interface (C§6.2 with A-M1 to A-M8). Every argument is plain data; every result is parsed by the schema
// of the module's method table (module.ts) before category code sees it. A connector never applies policy, quotas or
// gates, never resolves anything the category did not ask for, never builds untrusted text or presentation, never
// encodes an id beyond its own LocalIds, and never retries a write. Errors are thrown as BridgeError (from the kit) and
// pass the call context's sanitizer. "IMAP" below is what the `imap` and `icloud-mail` connectors do, moved from the old
// service (src/mail/service.ts; line numbers at commit 20dd784); its forms are in src/protocols/imap/local-id.ts.

/**
 * LocalId forms (A-M12, D4c-mail-3; pinned by test/unit/connectors/linked-ids.test.ts, because the next tool surface emits
 * them inside v2 ids):
 *  - IMAP (`imap`, `icloud-mail`): src/protocols/imap/local-id.ts (packMessageLocal, packMailboxLocal).
 *  - `graph-mail` message: the Graph message id exactly as Graph returned it (/^[!-~]{1,512}$/, src/core/ids.ts
 *    GRAPH_ID_RE), so today's `mo1.` id is `mo1.` + b64url(local) and the v2 id `m2.m365.<b64url(local)>` decodes to it.
 *    `graph-mail` container: exactly today's cursor folder reference, `wk:<well-known name>` for a role folder or
 *    `id:<Graph folder id>` (src/linked/graph.ts resolveFolder, FOLDER_REF_RE); a folder id outside /^[!-~]{1,512}$/
 *    (Graph produces none) is `ix:` + b64url(UTF-8 id) when that is a LocalId, else the folder is left out of listings.
 *  - `gmail-mail` message: the Gmail message id (lowercase hex, /^[0-9a-f]{6,32}$/): today's `mg1.` id is `mg1.` + local
 *    and `m2.gmail.<b64url(local)>` decodes to it. `gmail-mail` container: exactly today's cursor `f`, the label id
 *    (/^[A-Za-z0-9_-]{1,128}$/) or `*` for All Mail.
 * So for both linked connectors a search position's `f` is the container's local byte for byte.
 */
export interface MailConnector {
  /**
   * A-M1. Every container, in the provider's order (IMAP: the session's folder view, `fresh` → folders({fresh: true});
   * nothing else is read). With `counts`, IMAP sends STATUS for at most 200 selectable containers, in listing order, while
   * more than 5 s remain before the handles' deadline; a STATUS answered not_found leaves null counts and, after the
   * loop, drops the folder cache (forgetFolders); another BridgeError on a connection that is still usable leaves null
   * counts; anything else is thrown. Without `counts` no count is requested. The category, not the connector, refuses a
   * listing of more than 1,000 containers before it asks for counts.
   * Replaces old service.ts:744-765 (the read session's folders() and STATUS loop), :904 (mail_send's folders()) and the
   * remove view reads at :660, :665, :681 and :685.
   */
  listContainers(o?: MailListOptions): Promise<MailContainerListDto>;
  /**
   * A-M2. One container, resolved inside the call's session with the session's refresh on a miss against cached folders
   * (IMAP: `role` → roleFolder, unresolved → unsupported{reason:'folder_role_missing'} with no field; `ref` →
   * resolveFolder(ref, field): not_found{field}, invalid_input{field}, or a role keyword's folder_role_missing; `local` →
   * the current view, no refresh, a malformed local → internal). The DTO describes the container in the view as it is
   * after the resolution (roles, flags and name hints as for listContainers, counts null).
   * Replaces old service.ts:548 and :796 (resolveFolder), :547, :622, :889, :402 and :414 (roleFolder), and the per-source
   * view reads of remove's routing (:668-676).
   */
  resolveContainer(ref: MailContainerRef): Promise<MailContainerDto>;
  /**
   * C§6.2 search with A-M8 positions. IMAP: EXAMINE the query's container (UIDVALIDITY expected to equal position.uv when
   * a position is given: stale_id otherwise; a missing mailbox → forgetFolders, then the not_found), UID SEARCH with the
   * terms (a blank term omitted), SINCE, BEFORE, UNSEEN for unreadOnly, FLAGGED for flaggedOnly and `UID 1:<position.u-1>`,
   * keeping at most page.limit UIDs, newest first; then the listing FETCH of those UIDs (with the first
   * LIMITS.snippetFetchBytes bytes when the query asks for snippets; no command for no UIDs). Items: one envelope per
   * summary, snippet null unless asked for; `next`: `{f: examined name, uv: its UIDVALIDITY, u: last UID}` when more
   * matched and the last UID is above 1, else null.
   * Replaces old service.ts:798-813 (examineFolder :356-363, the criteria, search, fetchSummaries, the cursor's fields).
   */
  search(q: MailQuery, page: MailPageRequest): Promise<MailSearchPageDto>;
  /**
   * A-M5 (C§6.2's `fetch`, renamed: connector rule C2 refuses the name `fetch` in connector code, so a connector could not
   * define the method, and the R-NET source rule refuses `fetch(` outside the egress module).
   * IMAP, every mode: EXAMINE the id's mailbox expecting its UIDVALIDITY; a missing mailbox → forgetFolders, then
   * not_found{field} for `original` and not_found{reason:'mailbox'} otherwise; a changed UIDVALIDITY → stale_id{field}
   * for `original`, the bare stale_id otherwise. `get`: the listing FETCH of the UID (none → not_found), size = its
   * RFC822.SIZE, else the size FETCH (null → not_found), then the body (whole up to LIMITS.fullParseMaxBytes, else its
   * first LIMITS.partialFetchBytes; null → not_found); the envelope is built from the summary. `original`: no listing
   * FETCH; size FETCH (null → not_found{field}); body as for `get` (null → not_found{field}). `attachment`: size FETCH (null
   * → not_found); above LIMITS.fullParseMaxBytes → too_large{limit: LIMITS.fullParseMaxBytes} and nothing more is
   * fetched; the whole body (null → not_found). No MIME parsing.
   * Replaces old service.ts:342-353 (examineRef), :366-374 (loadOriginal before the parse), :823-830 (get), :863-869
   * (getAttachment).
   * Linked connectors (A-M9, D4c-mail-3; `graph-mail`, `gmail-mail`): `get` returns the `linked` result, raw form or
   * rebuilt form (never `get`); `attachment` returns `{mode:'attachment', bytes, sizeBytes}` with the size today's code
   * passes to extractAttachment (Graph: the provider size, else the byte length; Gmail: the byte length), after the same
   * LIMITS.fullParseMaxBytes refusal; `original` is never asked (linked accounts cannot compose) and is the bare internal
   * error.
   */
  fetchMessage(id: LocalId, o: MailFetchOptions): Promise<MailFetchedDto>;
  /**
   * C§6.2 update with A-M6. `ids`: at most LIMITS.mailUpdateMaxIds distinct message LocalIds, in input order. IMAP: the
   * ids are grouped by their mailbox AS SPELLED IN THE ID, in order of first appearance; each group's destination is
   * change.moveTo, or destinations[its container local], or none. Per group: SELECT (no UIDVALIDITY expectation), an id
   * with another UIDVALIDITY fails stale_id; the listing FETCH of the rest, an absent one fails not_found; UID STORE
   * +FLAGS.SILENT then -FLAGS.SILENT (\Seen before \Flagged); then, when the destination is not the selected mailbox
   * (sameFolder), MOVE (else the UIDPLUS COPY fallback), an id missing from a COPYUID map failing not_found and newLocal
   * coming from the destination name, the COPYUID UIDVALIDITY and the new UID (null when any is missing). A group that
   * throws a BridgeError: not_found{reason:'mailbox'} drops the folder cache; its ids without an outcome fail with that
   * code; the first error whose code is not not_found, stale_id or outcome_unknown becomes firstFatal; once the
   * connection is unusable every later group fails upstream_unavailable with no command. Anything else is thrown.
   * Not here: the "nothing succeeded" aggregation, protection, capability, quotas, resolution, removal labels.
   * Replaces old service.ts:472-510 (updateGroup) and the group loops :565-582 and :707-724.
   */
  update?(ids: readonly LocalId[], change: MailChange, o?: MailUpdateOptions): Promise<MailUpdateOutcomeDto>;
  /**
   * A-M7. IMAP: APPEND to the container with \Seen \Draft; not_found → forgetFolders, then rethrown; every other error
   * rethrown unchanged (the category adds the "check Drafts" hint to outcome_unknown). Result: the appended message's
   * local from APPENDUID, or null.
   * Replaces old service.ts:390-398 (appendWithHint without its hint) and :404-405.
   */
  saveDraft?(m: ComposedMessage, o: MailAppendOptions): Promise<MailAppendedDto>;
  /**
   * A-M7, sentCopy 'client' only. IMAP: APPEND to the container with \Seen; every error rethrown unchanged (no cache drop:
   * the old service's Sent copy appended directly). The category claims before and releases after a definite failure.
   * Replaces old service.ts:420.
   */
  saveSentCopy?(m: ComposedMessage, o: MailAppendOptions): Promise<MailAppendedDto>;
  /** C§6.2: the gmail-send recipe's thread. No connector of this step implements it. */
  threadRef?(id: LocalId): Promise<ThreadRefDto>;
  /**
   * The messages named by `ids` (at most LIMITS.mailUpdateMaxIds), one item per id in order, each with the envelope a
   * search listing gives that message, or why there is none. Optional and read-only; only the core's mail filter calls
   * it, and only when a filter applies, before a by-id read or write. A message that is not there is an item
   * (`not_found`, or `stale_id` for a changed UIDVALIDITY), never a thrown error; anything else (a refused request, a
   * broken connection, a malformed answer) is thrown, so the filter never judges a message it could not read.
   * IMAP: per mailbox and UIDVALIDITY of the ids, in order of first appearance, EXAMINE expecting it (a missing
   * mailbox → forgetFolders, then not_found{reason:'mailbox'} items; a changed UIDVALIDITY → stale_id items), then the
   * listing FETCH of those UIDs (with the snippet bytes only when `snippets`).
   * Graph: GET /v1.0/me/messages/{id} with the message list's fields and parentFolderId (route message-meta); containers
   * = the parent folder's local, containerName = its full name when this call listed it, else ''; 404 or 410 →
   * not_found.
   * Gmail: the listing's metadata read (route message); containers = every label id (at most
   * MAIL_DTO_CAPS.envelopeContainers; All Mail when it has none), containerName = the location label; 404 or 410 →
   * not_found.
   */
  describe?(ids: readonly LocalId[], o: MailDescribeOptions): Promise<MailDescribeDto>;
}
