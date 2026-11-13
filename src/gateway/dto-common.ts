// Shared zod primitives and data-model conventions for the category data models (GATEWAY-CONTRACTS C§1, C§11;
// GATEWAY-P4c plan §7 W1). Each categories/<c>/dto.ts re-exports what it uses; no category-specific model lives here
// (each arrives with its category deploy). Core and category code only: a connector may not import this module (SEC-75,
// C1), and nothing here is evaluated at module load beyond building the schemas. No caller on the live path in D4c-0.
//
// Conventions (C§1):
//  - LocalId: chosen by the connector, opaque to everyone else; printable ASCII without space, 1–1000 characters
//    (LOCAL_ID_RE, shared with the kit); deterministic; self-contained; a container LocalId equals the owner key its
//    snapshot route records; never a secret, token or another account's data.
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
import { isPlainJson, LOCAL_ID_RE } from './kit';
import { DateTimeZ, DateZ, RecurrenceIdZ, TimeZoneZ } from '../mcp/schemas';

export { LOCAL_ID_RE };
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

export const LocalIdZ = z.custom<LocalId>((v) => typeof v === 'string' && LOCAL_ID_RE.test(v));
export const AccountIdZ = z.custom<AccountId>((v) => typeof v === 'string' && ACCOUNT_ID_RE.test(v));
export const TagZ = z.custom<Tag>((v) => typeof v === 'string' && TAG_RE.test(v));
/** Set by the core only (SEC-88). Tags are distinct. */
export const SourceLabelZ: z.ZodType<SourceLabel> = z.object({
  account: AccountIdZ,
  tags: z.array(TagZ).max(MAX_SOURCE_TAGS).refine((t) => new Set(t).size === t.length),
}).strict();

/** Third-party text; the category sanitizes it. */
export const RawText = (max: number) => z.string().max(max);
/** Raw bytes (MIME, ICS, vCard) of at most `max` bytes. */
export const Bytes = (max: number) => z.instanceof(Uint8Array).refine((b) => b.byteLength <= max);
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
  return new TextEncoder().encode(JSON.stringify(v)).byteLength;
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
