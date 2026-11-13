// Shared zod primitives and data-model conventions for the category data models (GATEWAY-CONTRACTS C§1, C§11;
// GATEWAY-P4c plan §7 W1). Each categories/<c>/dto.ts re-exports what it uses; no category-specific model lives here
// (each arrives with its category deploy). Core and category code only: a connector may not import this module (SEC-75,
// C1), and nothing here is evaluated at module load beyond building the schemas. No caller on the live path in D4c-0.
//
// Conventions (C§1):
//  - LocalId: chosen by the connector, opaque to everyone else; printable ASCII without space, 1–1000 characters (the
//    kit's isLocalId; LocalIdZ uses its own private copy of the expression, tied to the kit by a test); deterministic;
//    self-contained; a container LocalId equals the owner key its snapshot route records; never a secret, token or
//    another account's data.
//
// D4c-mail-1 "realm" (plan §2.1 rule 3, §2.9): no shared RegExp object decides here (the validators use private
// literals and the captured exec), `Bytes` never uses `instanceof` or any method of a connector-supplied object (it
// validates and copies a genuine Uint8Array through internal slots, the route checker's rule A9, and its output is that
// private copy), and JSON size measurement uses the captured built-ins.
//  - Account ids /^[a-z][a-z0-9-]{1,30}$/ (no '.', so global ids parse) and tags /^[a-z][a-z0-9-]{0,23}$/, the same rules
//    as the typed config (src/config/schema.ts).
//  - The source label `{account, tags}` is set by the core only (SEC-88), never by a connector.
//  - Paging positions are opaque plain JSON a connector invents, at most 4 KiB serialized; the core stores them
//    server-side and hands them back unchanged; a connector re-validates the shape of every position it receives.
//  - Times: instants are ISO 8601 with 'Z' or an offset; dates are YYYY-MM-DD; time zones are IANA names; recurrence ids
//    are 'YYYY-MM-DDTHH:MM:SSZ' (timed, UTC) or 'YYYY-MM-DD' (all-day).
//  - Unknown is null, never a guess; optional fields are omitted, never undefined.
import { z } from 'zod';
import type { AccountId, Json, LocalId, SourceLabel, Tag } from './contract';
import { isPlainJson } from './kit';
import { copyGenuineBytes, genuineByteLength, jsonStringify, regExpTest, utf8ByteLength } from '../core/intrinsics';
import { DateTimeZ, DateZ, RecurrenceIdZ, TimeZoneZ } from '../mcp/schemas';

/** Today's validators (src/mcp/schemas.ts), unchanged. */
export { DateTimeZ, DateZ, RecurrenceIdZ, TimeZoneZ };

export const ACCOUNT_ID_RE = /^[a-z][a-z0-9-]{1,30}$/;
export const TAG_RE = /^[a-z][a-z0-9-]{0,23}$/;
/** The most effective tags a binding carries (src/config/schema.ts MAX_TAGS). */
export const MAX_SOURCE_TAGS = 8;
/** A paging position serializes to at most this many UTF-8 bytes. */
export const MAX_POSITION_BYTES = 4096;
/** The most items one connector page may carry. */
export const MAX_PAGE_ITEMS = 500;

// Private copies of the expressions the validators decide with (never exported, so no importer can alter them).
const LOCAL_ID = /^[\x21-\x7e]{1,1000}$/;
const ACCOUNT_ID = /^[a-z][a-z0-9-]{1,30}$/;
const TAG = /^[a-z][a-z0-9-]{0,23}$/;

export const LocalIdZ = z.custom<LocalId>((v) => typeof v === 'string' && regExpTest(LOCAL_ID, v));
export const AccountIdZ = z.custom<AccountId>((v) => typeof v === 'string' && regExpTest(ACCOUNT_ID, v));
export const TagZ = z.custom<Tag>((v) => typeof v === 'string' && regExpTest(TAG, v));
/** Set by the core only (SEC-88). Tags are distinct. */
export const SourceLabelZ: z.ZodType<SourceLabel> = z.object({
  account: AccountIdZ,
  tags: z.array(TagZ).max(MAX_SOURCE_TAGS).refine((t) => new Set(t).size === t.length),
}).strict();

/** Third-party text; the category sanitizes it. */
export const RawText = (max: number) => z.string().max(max);
/**
 * Raw bytes (MIME, ICS, vCard) of at most `max` bytes: a GENUINE Uint8Array (a real view whose internal tag is Uint8Array
 * and whose prototype is exactly Uint8Array.prototype; no subclass, Proxy, other view or look-alike), measured from its
 * internal length before any copy, then copied once through internal slots. The parse OUTPUT is that private copy (a
 * fresh, unshared buffer), never the connector's object; a detached or out-of-bounds view fails. Runs no code of the
 * value (no instanceof, getter or method), exactly the route checker's byte rule (A9), over the same captured primitives.
 */
export const Bytes = (max: number) => z.custom<Uint8Array>((v) => {
  const n = genuineByteLength(v);
  return n !== null && n <= max;
}).transform((v, ctx) => {
  const copy = copyGenuineBytes(v);
  if (copy === null || copy.byteLength > max) {
    ctx.addIssue({ code: 'custom', message: 'bytes' });
    return z.NEVER;
  }
  return copy;
});
/** An ISO 8601 instant with 'Z' or an offset, at most millisecond precision, and a real calendar time. */
export const Instant = z.string()
  .regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?(Z|[+-]\d{2}:\d{2})$/)
  .refine(validInstant);
export const EtagZ = z.string().min(1).max(256).regex(/^[\x20-\x7e]+$/);
/** Normalized by the category, not trusted. */
export const AddressZ = z.string().min(3).max(254);
/** An opaque paging position: plain JSON of at most 4 KiB serialized. */
export const PositionZ = z.custom<Json>((v) => jsonBytes(v) <= MAX_POSITION_BYTES);

/** One connector page (C§2.3 `ConnectorPage`): `positions`, when present, has one entry per item. */
export const ConnectorPageZ = <T extends z.ZodType>(item: T) => z.object({
  items: z.array(item).max(MAX_PAGE_ITEMS),
  next: PositionZ.nullable(),
  positions: z.array(PositionZ).optional(),
}).strict().refine((p) => p.positions === undefined || p.positions.length === p.items.length);

/** UTF-8 byte length of JSON.stringify(v); Infinity if v is not plain JSON data (undefined, a function, a cycle, a
 *  non-finite number, a Map, Set, Date or class instance), so such a value never passes a size check. */
export function jsonBytes(v: unknown): number {
  if (!isPlainJson(v)) return Infinity;
  const s = jsonStringify(v);
  return typeof s === 'string' ? utf8ByteLength(s) : Infinity;
}

function validInstant(s: string): boolean {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,3})?(?:Z|[+-](\d{2}):(\d{2}))$/.exec(s);
  if (m === null) return false;
  const [y, mo, d, h, mi, sec] = [1, 2, 3, 4, 5, 6].map((i) => Number(m.at(i)));
  if (mo! < 1 || mo! > 12 || d! < 1 || h! > 23 || mi! > 59 || sec! > 59) return false;
  if (m[7] !== undefined && (Number(m[7]) > 18 || Number(m[8]) > 59)) return false;
  const t = new Date(Date.UTC(2000, mo! - 1, d!));
  t.setUTCFullYear(y!, mo! - 1, d!);
  return t.getUTCMonth() === mo! - 1 && t.getUTCDate() === d!;
}
