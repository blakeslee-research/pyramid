// Shared zod pieces and input validation for every tool (DESIGN §7; D6b: GATEWAY-DESIGN §9.2). Every object schema is
// `.strict()`.
//
// Validation runs inside the tool handler (`parseToolInput`), not in the SDK: the SDK would echo zod's issue
// text into the result, while §6.3 requires `invalid_input` with only the path of the first issue. The SDK
// receives `forListing(schema)`, which advertises the zod-generated JSON Schema in `tools/list` but accepts any
// value, so the handler always gets the raw arguments and applies the real schema itself.
//
// D6b (the tool surface). The tool inputs below hold the CATEGORY fields only; the tool layer (src/gateway/tools.ts)
// appends the selectors (FANOUT_SELECTORS on fan-out tools, WRITE_SELECTOR on write tools). Ids are the second format
// only (`<m|f|k|e|c>2.<account>.<payload>`, GlobalIdZ: one static pattern per kind) and paging cursors are `p2.` handles
// (CursorRefP2). No schema here is an enum of accounts or tags, and no text names an account, label or tag, so every
// published schema is the same for every configuration and grant (SEC-82). A first-format id or a `p1.` cursor never
// reaches these schemas: the tool layer answers it with stale_id before validation (Δ1).
import { z } from 'zod';
import { normalizeAddress } from '../core/address';
import { isValidTimeZone } from '../core/config';
import { BridgeError } from '../core/errors';
import { LIMITS } from '../core/limits';

// ---------------------------------------------------------------------------------------------
// Primitive pieces

/** Single-line text: no C0/C1 controls at all (so no CR, LF, NUL or TAB). */
export const Line = (max: number) => z.string().max(max).regex(/^[^\u0000-\u001f\u007f-\u009f]*$/);
/** Multi-line text: C0/C1 controls rejected except TAB and LF. */
export const Text = (max: number) => z.string().max(max).regex(/^[^\u0000-\u0008\u000b-\u001f\u007f-\u009f]*$/);

/** An email address; must pass normalizeAddress (tools pass the normalized form on). */
export const Email = z.string().min(3).max(254).refine((s) => normalizeAddress(s) !== null);

// ----- Selectors (GATEWAY-DESIGN §9.2): validated strings, never enums -----

/** An account id (the grammar of config account ids). Whether it is visible is checked at call time. */
export const AccountRef = z.string().regex(/^[a-z][a-z0-9-]{1,30}$/);
/** A tag (the grammar of config tags). */
export const TagRef = z.string().regex(/^[a-z][a-z0-9-]{0,23}$/);
/** A fan-out cursor: a short handle to the state the server keeps (GATEWAY-DESIGN §9.5). */
export const CursorRefP2 = z.string().regex(/^p2\.[A-Za-z0-9_-]{22}$/)
  .describe('Opaque; pass nextCursor from the previous page with the same arguments.');

/** What the tool layer appends to a fan-out tool's input (`accounts?`, `tags?`). */
export const FANOUT_SELECTORS = {
  accounts: z.array(AccountRef).min(1).max(12).optional()
    .describe('Only these accounts (ids from accounts_list). Default: every account you can use for this.'),
  tags: z.array(TagRef).min(1).max(8).optional()
    .describe('Only accounts with any of these tags (from accounts_list).'),
} as const;

/** What the tool layer appends to a write tool's input (`account`, required: there is no default). */
export const WRITE_SELECTOR = {
  account: AccountRef.describe('The account to act in (an id from accounts_list). Every id in the call must belong to it.'),
} as const;

// ----- Second-format ids (GATEWAY-DESIGN §9.4; the grammar of src/gateway/ids.ts) -----

/** The id kinds and their letters (`idKinds` of the category modules). */
export type GlobalIdKind = 'message' | 'folder' | 'calendar' | 'event' | 'contact';

/** One static pattern per kind: `<letter>2.<AccountRef>.<b64url payload of 2..1400>`. */
const GLOBAL_ID_RE: Readonly<Record<GlobalIdKind, RegExp>> = {
  message: /^m2\.[a-z][a-z0-9-]{1,30}\.[A-Za-z0-9_-]{2,1400}$/,
  folder: /^f2\.[a-z][a-z0-9-]{1,30}\.[A-Za-z0-9_-]{2,1400}$/,
  calendar: /^k2\.[a-z][a-z0-9-]{1,30}\.[A-Za-z0-9_-]{2,1400}$/,
  event: /^e2\.[a-z][a-z0-9-]{1,30}\.[A-Za-z0-9_-]{2,1400}$/,
  contact: /^c2\.[a-z][a-z0-9-]{1,30}\.[A-Za-z0-9_-]{2,1400}$/,
};

/** A second-format id of `kind` (shape only: the tool layer decodes it and checks its account). */
export function GlobalIdZ(kind: GlobalIdKind): z.ZodString {
  return z.string().regex(GLOBAL_ID_RE[kind]);
}

/** True when `v` has the shape of a second-format id of `kind`. */
export function isGlobalIdShape(kind: GlobalIdKind, v: unknown): v is string {
  return typeof v === 'string' && GLOBAL_ID_RE[kind].test(v);
}

/** Today's folder-name limit: a role keyword or an exact name is a single line of 1..200 characters. */
const FOLDER_NAME_MAX = 200;

/**
 * A mail container reference: a role keyword, a folder id (`f2.…`, from mail_list_folders) or an exact folder name.
 * Which one it is, and whether it exists, is decided against the account's listing (resolveContainerRef, SEC-97); an
 * exact name is accepted for a single target only.
 */
export const ContainerRef = Line(1500).min(1).refine((s) => s.length <= FOLDER_NAME_MAX || GLOBAL_ID_RE.folder.test(s))
  .describe('Folder role (inbox, sent, drafts, trash, junk, archive), a folder id from mail_list_folders, or an exact folder name.');

/** An entity tag as the server gave it (up to 512 characters). */
export const Etag = Line(512).min(1);
export const IdemKey = z.string().regex(/^[A-Za-z0-9_-]{8,64}$/).optional()
  .describe('Optional. Reuse the same key when retrying the same write so it is applied at most once.');

/**
 * A mail account: since Run 2 S2 any account id (an iCloud account, or a Google or Microsoft account declared on the
 * owner panel with its own id), i.e. the account reference itself. NOT an enum: an account enum would make tools/list
 * depend on the configuration (SEC-82). Which first id format an account's mail ids take is its KIND (MailAccountKindZ),
 * decided by its binding's provider, never by its name (src/gateway/ids.ts).
 */
export const MailAccountZ = AccountRef;
/** The mail account kinds of the first id format (`m1.` iCloud, `mo1.` Microsoft Graph, `mg1.` Gmail); the id-grammar test ties them. */
export const MailAccountKindZ = z.enum(['icloud', 'm365', 'gmail']);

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

// ---------------------------------------------------------------------------------------------
// Mail

const Recipients = z.array(Email).max(LIMITS.maxRecipients);

const ComposeBase = z.object({
  to: Recipients.default([]).describe('Recipient addresses (bare addresses, no display names).'),
  cc: Recipients.optional(),
  bcc: Recipients.optional(),
  subject: Line(LIMITS.subjectMax),
  body: Text(LIMITS.composeBodyMax).describe('Plain-text body.'),
  replyToId: GlobalIdZ('message').optional().describe('Reply to this message (sets In-Reply-To/References; default recipients come from it).'),
  forwardId: GlobalIdZ('message').optional().describe('Forward this message\'s text (attachments are not forwarded).'),
  quoteOriginal: z.boolean().default(true),
  idempotencyKey: IdemKey,
}).strict();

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

function composeSendChecks(v: ComposeShape, ctx: z.RefinementCtx): void {
  composeChecks(v, ctx);
  const n = v.to.length + (v.cc?.length ?? 0) + (v.bcc?.length ?? 0);
  if (n === 0 && v.replyToId === undefined) ctx.addIssue({ code: 'custom', path: ['to'], message: 'no_recipients' });
}

/** mail_send: Compose plus at least one recipient (a reply may take its default recipients from the original). */
export const ComposeSend = ComposeBase.superRefine(composeSendChecks);

export const MailListFoldersInput = z.object({}).strict();

export const MailSearchInput = z.object({
  folder: ContainerRef.default('inbox'),
  from: Line(200).optional(), to: Line(200).optional(), subject: Line(200).optional(), text: Line(200).optional(),
  since: DateZ.optional().describe('On or after this date (YYYY-MM-DD).'),
  before: DateZ.optional().describe('Before this date (YYYY-MM-DD).'),
  unreadOnly: z.boolean().optional(), flaggedOnly: z.boolean().optional(),
  limit: z.number().int().min(1).max(LIMITS.mailSearchMax).default(LIMITS.mailSearchDefault),
  cursor: CursorRefP2.optional(),
  includeSnippets: z.boolean().default(true),
}).strict();

export const MailGetInput = z.object({
  id: GlobalIdZ('message'),
  maxChars: z.number().int().min(1000).max(LIMITS.bodyCharsMax).default(LIMITS.bodyCharsDefault),
}).strict();

export const MailGetAttachmentInput = z.object({
  id: GlobalIdZ('message'),
  index: z.number().int().min(0).max(99),
  maxChars: z.number().int().min(1000).max(LIMITS.bodyCharsMax).default(LIMITS.attachmentCharsDefault),
}).strict();

/** mail_update parameter texts (owner decision 43: clients use `remove` to remove or delete, `trash` only when asked for Trash). */
export const MAIL_REMOVE_PARAM_TEXT = 'Remove the emails. Use this when asked to remove or delete emails. They go to Archive, or to Trash if the '
  + 'owner has chosen Trash for removed mail; drafts go to Trash. Never deletes permanently. Cannot be combined with trash or moveTo.';
export const MAIL_TRASH_PARAM_TEXT = 'Move to Trash specifically: use only when the owner explicitly asks for Trash; otherwise use remove. '
  + 'Never deletes permanently; limited per day only if the owner has set a limit.';

export const MailUpdateInput = z.object({
  ids: z.array(GlobalIdZ('message')).min(1).max(LIMITS.mailUpdateMaxIds),
  markRead: z.boolean().optional(),
  flagged: z.boolean().optional(),
  trash: z.boolean().optional().describe(MAIL_TRASH_PARAM_TEXT),
  remove: z.boolean().optional().describe(MAIL_REMOVE_PARAM_TEXT),
  moveTo: ContainerRef.optional(),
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

// ---------------------------------------------------------------------------------------------
// Calendar

const Attendee = z.object({ email: Email, name: Line(200).optional() }).strict();
const Alarms = z.array(z.number().int().min(0).max(40_320)).max(3).describe('Display reminders, minutes before the start.');
const Transparency = z.enum(['opaque', 'transparent']);
const Scope = z.enum(['this', 'all']);

export const ListEventsInput = z.object({
  start: TimeIn, end: TimeIn,
  calendarIds: z.array(GlobalIdZ('calendar')).max(20).optional(),
  text: Line(200).optional(),
  limit: z.number().int().min(1).max(LIMITS.eventsMax).default(LIMITS.eventsDefault),
  cursor: CursorRefP2.optional(),
}).strict();

export const GetEventInput = z.object({ eventId: GlobalIdZ('event'), recurrenceId: RecurrenceIdZ.optional() }).strict();

export const CreateEventInput = z.object({
  calendarId: GlobalIdZ('calendar').optional().describe('Omit for the default calendar.'),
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
  eventId: GlobalIdZ('event'), etag: Etag, recurrenceId: RecurrenceIdZ.optional(), scope: Scope,
  changes: EventChanges, idempotencyKey: IdemKey,
}).strict().superRefine(scopeChecks);

export const DeleteEventInput = z.object({
  eventId: GlobalIdZ('event'), etag: Etag, recurrenceId: RecurrenceIdZ.optional(), scope: Scope, idempotencyKey: IdemKey,
}).strict().superRefine(scopeChecks);

export const RespondInput = z.object({
  eventId: GlobalIdZ('event'), etag: Etag, recurrenceId: RecurrenceIdZ.optional(),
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
  cursor: CursorRefP2.optional(),
}).strict();

export const ContactsGetInput = z.object({ id: GlobalIdZ('contact') }).strict();

export const ContactsUpsertInput = z.object({
  id: GlobalIdZ('contact').optional(), etag: Etag.optional(), fields: ContactFieldsZ, idempotencyKey: IdemKey,
}).strict().superRefine((v, ctx) => {
  if ((v.id === undefined) !== (v.etag === undefined)) ctx.addIssue({ code: 'custom', path: [v.id === undefined ? 'id' : 'etag'], message: 'id_and_etag' });
  if (Object.keys(v.fields).length === 0) ctx.addIssue({ code: 'custom', path: ['fields'], message: 'no_fields' });
  if (v.id === undefined) {
    const named = [v.fields.fullName, v.fields.given, v.fields.family].some((s) => typeof s === 'string' && s.trim() !== '');
    if (!named) ctx.addIssue({ code: 'custom', path: ['fields', 'fullName'], message: 'name_required' });
  }
});

export const ContactsDeleteInput = z.object({ id: GlobalIdZ('contact'), etag: Etag, idempotencyKey: IdemKey }).strict();

export const EmptyInput = z.object({}).strict();

/** accounts_list: optionally one category (a fixed vocabulary, the same for every configuration). */
export const AccountsListInput = z.object({
  category: z.enum(['mail', 'calendar', 'contacts']).optional().describe('Only accounts with this category.'),
}).strict();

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
