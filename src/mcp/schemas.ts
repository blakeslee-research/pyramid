// Shared zod pieces and input validation for every tool (DESIGN §7). Every object schema is `.strict()`.
//
// Validation runs inside the tool handler (`parseToolInput`), not in the SDK: the SDK would echo zod's issue
// text into the result, while §6.3 requires `invalid_input` with only the path of the first issue. The SDK
// receives `forListing(schema)`, which advertises the zod-generated JSON Schema in `tools/list` but accepts any
// value, so the handler always gets the raw arguments and applies the real schema itself.
import { z } from 'zod';
import { normalizeAddress } from '../core/address';
import { isValidTimeZone } from '../core/config';
import { BridgeError } from '../core/errors';
import { ID_PATTERNS } from '../core/ids';
import { LIMITS } from '../core/limits';
import { legacyCalendarIdFromV2, legacyContactIdFromV2, legacyEventIdFromV2, legacyFolderFromV2, legacyMessageIdFromV2 } from '../gateway/ids';

// ---------------------------------------------------------------------------------------------
// Primitive pieces

/** Single-line text: no C0/C1 controls at all (so no CR, LF, NUL or TAB). */
export const Line = (max: number) => z.string().max(max).regex(/^[^\u0000-\u001f\u007f-\u009f]*$/);
/** Multi-line text: C0/C1 controls rejected except TAB and LF. */
export const Text = (max: number) => z.string().max(max).regex(/^[^\u0000-\u0008\u000b-\u001f\u007f-\u009f]*$/);

/** An email address; must pass normalizeAddress (tools pass the normalized form on). */
export const Email = z.string().min(3).max(254).refine((s) => normalizeAddress(s) !== null);

// ----- Message ids and folders: a VALIDATING schema (the legacy form, or a v2 form translated to it) and its LISTING twin --
// The v2 id decoder (src/gateway/ids.ts) runs here, at the tool boundary. A validating schema first replaces a string that
// is an accepted v2 id by today's legacy form, then applies today's schema unchanged: a legacy input therefore parses
// exactly as before (same value, same first issue), a v2 input parses exactly as its legacy form, and every other input
// reaches today's schema untouched and fails with today's issue. The output is always the legacy form, so the services,
// the idempotency fingerprint and the audit see only what they saw before. The LISTING twin is today's v1-only schema:
// it is what tools/list publishes (BridgeToolSpec.listing), so the published schemas stay byte-identical
// (test/unit/mcp/tools-list-pin.test.ts). Nothing here emits a v2 id.

/** Today's iCloud message id (`m1.`): the listing twin of MessageIdZ. */
export const MessageIdListingZ = z.string().regex(ID_PATTERNS.message);

/** Translates an accepted v2 string (null from `toLegacy`: left as it is) before `legacy` validates it. */
function acceptingV2<S extends z.ZodType<string>>(toLegacy: (v: string) => string | null, legacy: S) {
  return z.preprocess((v: unknown) => (typeof v === 'string' ? toLegacy(v) ?? v : v), legacy);
}

/** An iCloud message id: `m1.…`, or `m2.icloud.…` translated to it. */
export const MessageIdZ = acceptingV2((v) => legacyMessageIdFromV2(v, 'icloud'), MessageIdListingZ);
/** Today's event id (`e1.`): the listing twin of EventIdZ. */
export const EventIdListingZ = z.string().regex(ID_PATTERNS.event);
/** Today's calendar id (`k1.`): the listing twin of CalendarIdZ. */
export const CalendarIdListingZ = z.string().regex(ID_PATTERNS.calendar);
/**
 * An event id: `e1.…`, or `e2.icloud.…` translated to it; and a calendar id: `k1.…`, or `k2.icloud.…` translated to it
 * (src/gateway/ids.ts). The calendar tools name no listing schema, so tools/list publishes their validating schemas; the
 * JSON Schema zod gives a translating schema is exactly its twin's (a preprocessed value is described by the schema that
 * validates it), so every published calendar schema stays byte-identical (test/unit/mcp/tools-list-pin.test.ts, and
 * test/unit/mcp/schemas.test.ts against the schemas as they were before the translation).
 */
export const EventIdZ = acceptingV2(legacyEventIdFromV2, EventIdListingZ);
export const CalendarIdZ = acceptingV2(legacyCalendarIdFromV2, CalendarIdListingZ);
/** Today's contact id (`c1.`): the listing twin of ContactIdZ. */
export const ContactIdListingZ = z.string().regex(ID_PATTERNS.contact);
/** A contact id: `c1.…`, or `c2.icloud.…` translated to it (src/gateway/ids.ts); the published schema is its twin's. */
export const ContactIdZ = acceptingV2(legacyContactIdFromV2, ContactIdListingZ);
export const CursorZ = z.string().regex(ID_PATTERNS.cursor);
export const Etag = Line(256).min(1);
export const IdemKey = z.string().regex(/^[A-Za-z0-9_-]{8,64}$/).optional()
  .describe('Optional. Reuse the same key when retrying the same write so it is applied at most once.');

const DAYS_IN_MONTH = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31] as const;

/** True for a real calendar date (Gregorian, years 1–9999). */
export function isRealDate(y: number, m: number, d: number): boolean {
  if (!Number.isInteger(y) || !Number.isInteger(m) || !Number.isInteger(d) || y < 1 || m < 1 || m > 12 || d < 1) return false;
  const leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
  const max = m === 2 ? (leap ? 29 : 28) : DAYS_IN_MONTH[m - 1]!;
  return d <= max;
}

function validDatePrefix(s: string): boolean {
  return isRealDate(Number(s.slice(0, 4)), Number(s.slice(5, 7)), Number(s.slice(8, 10)));
}

const DATE_TIME_RE = /^\d{4}-\d{2}-\d{2}T(\d{2}):(\d{2})(?::(\d{2}))?(Z|[+-](\d{2}):(\d{2}))?$/;

function validDateTime(s: string): boolean {
  const m = DATE_TIME_RE.exec(s);
  if (m === null || !validDatePrefix(s)) return false;
  const [, hh, mm, ss, , oh, om] = m;
  if (Number(hh) > 23 || Number(mm) > 59 || (ss !== undefined && Number(ss) > 59)) return false;
  if (oh !== undefined && (Number(oh) > 18 || Number(om) > 59)) return false;
  return true;
}

export const DateZ = z.string().regex(/^\d{4}-\d{2}-\d{2}$/).refine(validDatePrefix);
export const DateTimeZ = z.string().regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2})?(Z|[+-]\d{2}:\d{2})?$/).refine(validDateTime);
/** IANA zone validated against the runtime's zone data (`isValidTimeZone`). */
export const TimeZoneZ = z.string().max(64).refine(isValidTimeZone);
export const TimeIn = z.union([
  z.object({ date: DateZ }).strict(),
  z.object({ dateTime: DateTimeZ, timeZone: TimeZoneZ.optional() }).strict(),
]).describe('Either {date: "YYYY-MM-DD"} for all-day, or {dateTime: "YYYY-MM-DDTHH:MM[:SS][Z|±HH:MM]", timeZone?: IANA zone}. A dateTime without offset uses timeZone, else the owner\'s time zone.');
export const RecurrenceIdZ = z.string().regex(/^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}:\d{2}Z)?$/)
  .refine((s) => validDatePrefix(s) && (s.length === 10 || validDateTime(s)));
/** Today's folder string (a role keyword or an exact name): the listing twin of Folder. */
export const FolderListing = Line(200).min(1).describe('Folder role (inbox, sent, drafts, trash, junk, archive) or exact folder name.');
/**
 * The mailbox name an `f2.icloud.…` folder id stands for, when today's folder schema accepts that name; otherwise null (a
 * string that is not an iCloud folder id, or one whose name that schema refuses, is a literal name exactly as today). The
 * one rule for what is translated: the schemas below and the mail tools share it.
 */
export function icloudFolderName(v: string): string | null {
  const name = legacyFolderFromV2(v);
  return name !== null && FolderListing.safeParse(name).success ? name : null;
}
/**
 * A folder string as today, or `f2.icloud.…` translated to its mailbox name. A string is translated only when it is an
 * iCloud folder id whose name today's folder schema accepts; any other string (also one shaped like a v2 id) stays a
 * literal name exactly as today. So a real folder whose NAME is itself a valid iCloud folder id would be shadowed: no
 * folder name the bridge has seen has that form, and the new tool surface replaces these strings with resolved ids.
 * Only for a field that can reach the iCloud account alone (mail_update's moveTo: the linked accounts are read-only).
 */
export const Folder = acceptingV2(icloudFolderName, FolderListing);
/**
 * mail_search's folder. It can reach a linked account, which an iCloud folder id must never be applied to, and the account
 * is picked after validation (explicit `account`, else the cursor's, else the first readable). So an accepted iCloud
 * folder id is kept AS GIVEN here (it is valid when the name it stands for is: its length is not today's 200 cap) and the
 * tool translates it with icloudFolderName only once the account is iCloud; on a linked account the literal string reaches
 * the service exactly as it did before ids existed. Every other value gets exactly today's folder schema issues.
 */
export const FolderSearch = z.unknown().superRefine((v, ctx) => {
  if (typeof v === 'string' && icloudFolderName(v) !== null) return;
  const r = FolderListing.safeParse(v);
  if (!r.success) for (const issue of r.error.issues) ctx.addIssue({ ...issue } as unknown as Parameters<typeof ctx.addIssue>[0]);
}) as unknown as z.ZodType<string>;
/**
 * The folder string mail_search sends to the service of its picked account (the second half of FolderSearch). On the iCloud
 * account an accepted iCloud folder id becomes its mailbox name and any other value stays as validated. On every other
 * account the string is the literal one, exactly as before ids existed, including today's cap: a string that today's folder
 * schema refuses (only an iCloud folder id longer than 200 characters can get here) is refused the way it was, with
 * invalid_input{field:'folder'}, before any service is reached. Nothing is echoed.
 */
export function searchFolderOn(folder: string, account: 'icloud' | 'm365' | 'gmail'): string {
  if (account === 'icloud') return icloudFolderName(folder) ?? folder;
  if (!FolderListing.safeParse(folder).success) throw new BridgeError('invalid_input', { field: 'folder' });
  return folder;
}

// ---------------------------------------------------------------------------------------------
// Mail

const Recipients = z.array(Email).max(LIMITS.maxRecipients);

/** The compose object over a message-id piece: MessageIdZ (validating) or MessageIdListingZ (the listing twin). */
function composeBase<M extends z.ZodType<string>>(messageId: M) {
  return z.object({
    to: Recipients.default([]).describe('Recipient addresses (bare addresses, no display names).'),
    cc: Recipients.optional(),
    bcc: Recipients.optional(),
    subject: Line(LIMITS.subjectMax),
    body: Text(LIMITS.composeBodyMax).describe('Plain-text body.'),
    replyToId: messageId.optional().describe('Reply to this message (sets In-Reply-To/References; default recipients come from it).'),
    forwardId: messageId.optional().describe('Forward this message\'s text (attachments are not forwarded).'),
    quoteOriginal: z.boolean().default(true),
    idempotencyKey: IdemKey,
  }).strict();
}

const ComposeBase = composeBase(MessageIdZ);
const ComposeBaseListing = composeBase(MessageIdListingZ);

type ComposeShape = z.output<typeof ComposeBase>;

function composeChecks(v: ComposeShape, ctx: z.RefinementCtx): void {
  if (v.to.length + (v.cc?.length ?? 0) + (v.bcc?.length ?? 0) > LIMITS.maxRecipients) {
    ctx.addIssue({ code: 'custom', path: ['to'], message: 'too_many_recipients' });
  }
  if (v.replyToId !== undefined && v.forwardId !== undefined) {
    ctx.addIssue({ code: 'custom', path: ['forwardId'], message: 'reply_and_forward' });
  }
}

export const Compose = ComposeBase.superRefine(composeChecks);
/** The listing twin of Compose (v1 ids only; published by mail_draft). */
export const ComposeListing = ComposeBaseListing.superRefine(composeChecks);

function composeSendChecks(v: ComposeShape, ctx: z.RefinementCtx): void {
  composeChecks(v, ctx);
  const n = v.to.length + (v.cc?.length ?? 0) + (v.bcc?.length ?? 0);
  if (n === 0 && v.replyToId === undefined) ctx.addIssue({ code: 'custom', path: ['to'], message: 'no_recipients' });
}

/** mail_send: Compose plus at least one recipient (a reply may take its default recipients from the original). */
export const ComposeSend = ComposeBase.superRefine(composeSendChecks);
/** The listing twin of ComposeSend (v1 ids only; published by mail_send). */
export const ComposeSendListing = ComposeBaseListing.superRefine(composeSendChecks);

/** Which mail account a read tool works on (DESIGN §14). Work accounts (m365, gmail) are read-only. */
export const MailAccountZ = z.enum(['icloud', 'm365', 'gmail'])
  .describe('Mail account: icloud (personal), m365 (work, Microsoft 365) or gmail (work, Gmail). Default: the first enabled of these. account_info lists the enabled accounts.');
/** Today's message id of any account (iCloud 'm1.', Microsoft 365 'mo1.', Gmail 'mg1.'): the listing twin of AnyMessageIdZ. */
export const AnyMessageIdListingZ = z.string().regex(ID_PATTERNS.anyMessage);
/** A message id of any account (iCloud 'm1.', Microsoft 365 'mo1.', Gmail 'mg1.', or `m2.<account>.…` translated to one of
 *  them): the id decides the account. */
export const AnyMessageIdZ = acceptingV2((v) => legacyMessageIdFromV2(v, 'any'), AnyMessageIdListingZ);

export const MailListFoldersInput = z.object({ account: MailAccountZ.optional() }).strict();

function mailSearchInput(folder: z.ZodType<string>) {
  return z.object({
    account: MailAccountZ.optional(),
    folder: folder.default('inbox'),
    from: Line(200).optional(), to: Line(200).optional(), subject: Line(200).optional(), text: Line(200).optional(),
    since: DateZ.optional().describe('On or after this date (YYYY-MM-DD).'),
    before: DateZ.optional().describe('Before this date (YYYY-MM-DD).'),
    unreadOnly: z.boolean().optional(), flaggedOnly: z.boolean().optional(),
    limit: z.number().int().min(1).max(LIMITS.mailSearchMax).default(LIMITS.mailSearchDefault),
    cursor: CursorZ.optional(),
    includeSnippets: z.boolean().default(true),
  }).strict();
}

export const MailSearchInput = mailSearchInput(FolderSearch);
/** The listing twin of MailSearchInput. */
export const MailSearchInputListing = mailSearchInput(FolderListing);

function mailGetInput<M extends z.ZodType<string>>(id: M) {
  return z.object({
    id,
    maxChars: z.number().int().min(1000).max(LIMITS.bodyCharsMax).default(LIMITS.bodyCharsDefault),
  }).strict();
}

export const MailGetInput = mailGetInput(AnyMessageIdZ);
/** The listing twin of MailGetInput. */
export const MailGetInputListing = mailGetInput(AnyMessageIdListingZ);

function mailGetAttachmentInput<M extends z.ZodType<string>>(id: M) {
  return z.object({
    id,
    index: z.number().int().min(0).max(99),
    maxChars: z.number().int().min(1000).max(LIMITS.bodyCharsMax).default(LIMITS.attachmentCharsDefault),
  }).strict();
}

export const MailGetAttachmentInput = mailGetAttachmentInput(AnyMessageIdZ);
/** The listing twin of MailGetAttachmentInput. */
export const MailGetAttachmentInputListing = mailGetAttachmentInput(AnyMessageIdListingZ);

/** mail_update parameter texts (owner decision 43: clients use `remove` to remove or delete, `trash` only when asked for Trash). */
export const MAIL_REMOVE_PARAM_TEXT = 'Remove the emails. Use this when asked to remove or delete emails. They go to Archive, or to Trash if the '
  + 'owner has chosen Trash for removed mail; drafts go to Trash. Never deletes permanently. Cannot be combined with trash or moveTo.';
export const MAIL_TRASH_PARAM_TEXT = 'Move to Trash specifically: use only when the owner explicitly asks for Trash; otherwise use remove. '
  + 'Never deletes permanently; limited per day only if the owner has set a limit.';

function mailUpdateInput<M extends z.ZodType<string>, F extends z.ZodType<string>>(messageId: M, folder: F) {
  return z.object({
    ids: z.array(messageId).min(1).max(LIMITS.mailUpdateMaxIds),
    markRead: z.boolean().optional(),
    flagged: z.boolean().optional(),
    trash: z.boolean().optional().describe(MAIL_TRASH_PARAM_TEXT),
    remove: z.boolean().optional().describe(MAIL_REMOVE_PARAM_TEXT),
    moveTo: folder.optional(),
    idempotencyKey: IdemKey,
  }).strict().superRefine((v, ctx) => {
    if (v.markRead === undefined && v.flagged === undefined && v.moveTo === undefined && v.trash !== true && v.remove !== true) {
      ctx.addIssue({ code: 'custom', path: [], message: 'no_action' });
    }
    if (v.moveTo !== undefined && v.trash === true) ctx.addIssue({ code: 'custom', path: ['moveTo'], message: 'move_and_trash' });
    if (v.remove === true && v.trash === true) ctx.addIssue({ code: 'custom', path: ['remove'], message: 'remove_and_trash' });
    if (v.remove === true && v.moveTo !== undefined) ctx.addIssue({ code: 'custom', path: ['remove'], message: 'remove_and_move' });
    if (new Set(v.ids).size !== v.ids.length) ctx.addIssue({ code: 'custom', path: ['ids'], message: 'duplicate_ids' });
  });
}

export const MailUpdateInput = mailUpdateInput(MessageIdZ, Folder);
/** The listing twin of MailUpdateInput. */
export const MailUpdateInputListing = mailUpdateInput(MessageIdListingZ, FolderListing);

// ---------------------------------------------------------------------------------------------
// Calendar

const Attendee = z.object({ email: Email, name: Line(200).optional() }).strict();
const Alarms = z.array(z.number().int().min(0).max(40_320)).max(3).describe('Display reminders, minutes before the start.');
const Transparency = z.enum(['opaque', 'transparent']);
const Scope = z.enum(['this', 'all']);

export const ListEventsInput = z.object({
  start: TimeIn, end: TimeIn,
  calendarIds: z.array(CalendarIdZ).max(20).optional(),
  text: Line(200).optional(),
  limit: z.number().int().min(1).max(LIMITS.eventsMax).default(LIMITS.eventsDefault),
  cursor: CursorZ.optional(),
}).strict();

export const GetEventInput = z.object({ eventId: EventIdZ, recurrenceId: RecurrenceIdZ.optional() }).strict();

export const CreateEventInput = z.object({
  calendarId: CalendarIdZ.optional().describe('Omit for the default calendar.'),
  summary: Line(500).min(1),
  start: TimeIn, end: TimeIn,
  location: Line(500).optional(),
  description: Text(20_000).optional(),
  rrule: Line(300).optional().describe('RRULE value, e.g. FREQ=WEEKLY;BYDAY=MO;COUNT=10.'),
  attendees: z.array(Attendee).max(50).optional(),
  alarmsMinutesBefore: Alarms.optional(),
  transparency: Transparency.optional(),
  idempotencyKey: IdemKey,
}).strict();

export const EventChanges = z.object({
  summary: Line(500).min(1).optional(),
  location: Line(500).nullable().optional(),
  description: Text(20_000).nullable().optional(),
  start: TimeIn.optional(), end: TimeIn.optional(),
  rrule: Line(300).nullable().optional(),
  attendees: z.array(Attendee).max(50).optional(),
  alarmsMinutesBefore: Alarms.optional(),
  transparency: Transparency.optional(),
}).strict().refine((v) => Object.keys(v).length > 0).describe('Fields to change; null clears a field. At least one key.');

function scopeChecks(v: { scope: 'this' | 'all'; recurrenceId?: string | undefined }, ctx: z.RefinementCtx): void {
  if (v.scope === 'this' && v.recurrenceId === undefined) ctx.addIssue({ code: 'custom', path: ['scope'], message: 'recurrence_id_required' });
}

export const UpdateEventInput = z.object({
  eventId: EventIdZ, etag: Etag, recurrenceId: RecurrenceIdZ.optional(), scope: Scope,
  changes: EventChanges, idempotencyKey: IdemKey,
}).strict().superRefine(scopeChecks);

export const DeleteEventInput = z.object({
  eventId: EventIdZ, etag: Etag, recurrenceId: RecurrenceIdZ.optional(), scope: Scope, idempotencyKey: IdemKey,
}).strict().superRefine(scopeChecks);

export const RespondInput = z.object({
  eventId: EventIdZ, etag: Etag, recurrenceId: RecurrenceIdZ.optional(),
  response: z.enum(['accepted', 'declined', 'tentative']), idempotencyKey: IdemKey,
}).strict();

// ---------------------------------------------------------------------------------------------
// Contacts

const LIST_MAX = 20;
const Label = Line(64).min(1).nullable().optional().describe('home, work, mobile, iphone, main, other, or a custom label.');
const LabeledValue = z.object({ value: Line(200).min(1), label: Label }).strict();
const LabeledEmail = z.object({ value: Line(254).min(1), label: Label }).strict();
const Address = z.object({
  label: Label,
  street: Line(200).default(''), city: Line(200).default(''), region: Line(200).default(''),
  postalCode: Line(200).default(''), country: Line(200).default(''),
}).strict();
const Birthday = z.string().regex(/^(\d{4}-\d{2}-\d{2}|--\d{2}-\d{2})$/).refine((s) =>
  s.startsWith('--') ? isRealDate(2000, Number(s.slice(2, 4)), Number(s.slice(5, 7))) : validDatePrefix(s));

export const ContactFieldsZ = z.object({
  fullName: Line(200).optional(), given: Line(200).optional(), family: Line(200).optional(), middle: Line(200).optional(),
  prefix: Line(200).optional(), suffix: Line(200).optional(),
  nickname: Line(200).nullable().optional(), organization: Line(200).nullable().optional(),
  department: Line(200).nullable().optional(), title: Line(200).nullable().optional(),
  emails: z.array(LabeledEmail).max(LIST_MAX).optional(),
  phones: z.array(LabeledValue).max(LIST_MAX).optional(),
  addresses: z.array(Address).max(LIST_MAX).optional(),
  urls: z.array(LabeledValue).max(LIST_MAX).optional(),
  birthday: Birthday.nullable().optional(),
  note: Text(10_000).nullable().optional(),
}).strict();

export const ContactsSearchInput = z.object({
  query: Line(200).optional(),
  limit: z.number().int().min(1).max(LIMITS.contactsMax).default(LIMITS.contactsDefault),
  cursor: CursorZ.optional(),
}).strict();

export const ContactsGetInput = z.object({ id: ContactIdZ }).strict();

export const ContactsUpsertInput = z.object({
  id: ContactIdZ.optional(), etag: Etag.optional(), fields: ContactFieldsZ, idempotencyKey: IdemKey,
}).strict().superRefine((v, ctx) => {
  if ((v.id === undefined) !== (v.etag === undefined)) ctx.addIssue({ code: 'custom', path: [v.id === undefined ? 'id' : 'etag'], message: 'id_and_etag' });
  if (Object.keys(v.fields).length === 0) ctx.addIssue({ code: 'custom', path: ['fields'], message: 'no_fields' });
  if (v.id === undefined) {
    const named = [v.fields.fullName, v.fields.given, v.fields.family].some((s) => typeof s === 'string' && s.trim() !== '');
    if (!named) ctx.addIssue({ code: 'custom', path: ['fields', 'fullName'], message: 'name_required' });
  }
});

export const ContactsDeleteInput = z.object({ id: ContactIdZ, etag: Etag, idempotencyKey: IdemKey }).strict();

export const EmptyInput = z.object({}).strict();

// ---------------------------------------------------------------------------------------------
// Validation plumbing

const SAFE_KEY = /^[A-Za-z0-9_]{1,64}$/;

/** The dotted path of the first issue (array indexes included); for an unknown key, the key when it is a plain name. */
export function issueField(issue: z.core.$ZodIssue): string {
  const parts = issue.path.map((p) => (typeof p === 'symbol' ? '?' : String(p)));
  if (issue.code === 'unrecognized_keys') {
    const k = issue.keys[0];
    if (typeof k === 'string' && SAFE_KEY.test(k)) parts.push(k);
  }
  const field = parts.join('.');
  return field === '' ? 'arguments' : field.slice(0, 200);
}

/** Parses tool arguments; failure → `invalid_input{field}` (the value and zod's message are never echoed). */
export function parseToolInput<S extends z.ZodType>(schema: S, args: unknown): z.output<S> {
  const r = schema.safeParse(args ?? {});
  if (r.success) return r.data;
  const first = r.error.issues[0];
  const reason = first !== undefined && first.code === 'unrecognized_keys' ? 'unknown_field' : undefined;
  throw new BridgeError('invalid_input', { field: first === undefined ? 'arguments' : issueField(first), ...(reason ? { reason } : {}) });
}

/** Standard Schema accepted by `registerTool`: lists the zod JSON Schema, validates nothing (see header). */
export interface ListingSchema {
  readonly '~standard': {
    readonly version: 1; readonly vendor: string;
    readonly validate: (value: unknown) => { value: unknown };
    readonly jsonSchema: {
      readonly input: (o: { readonly target: string }) => Record<string, unknown>;
      readonly output: (o: { readonly target: string }) => Record<string, unknown>;
    };
  };
}

export function forListing(schema: z.ZodType): ListingSchema {
  const json = schema['~standard'].jsonSchema;
  return {
    '~standard': {
      version: 1,
      vendor: 'icloud-mcp-bridge',
      validate: (value: unknown) => ({ value }),
      jsonSchema: {
        input: (o) => json.input(o as Parameters<typeof json.input>[0]),
        output: (o) => json.output(o as Parameters<typeof json.output>[0]),
      },
    },
  };
}

/** Normalized (lowercase, bare) form of an address that already passed `Email`. */
export function normEmail(s: string): string {
  const n = normalizeAddress(s);
  if (n === null) throw new BridgeError('invalid_input', { field: 'email' });
  return n;
}
