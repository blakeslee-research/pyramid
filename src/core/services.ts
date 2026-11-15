// Service interfaces and DTOs (DESIGN §6.7). Services receive their ServiceContext at construction,
// respect deadlineAt and signal, throw only BridgeError, and enforce their own quotas, gates and backups.
import type { MailboxRole } from './config';
import type { UntrustedText } from './content';
import type { ErrorCode } from './errors';
import type { AttendeeGate, RecipientGate } from './gate';
import type { CalendarId, ContactId, EventId, MessageId, RecurrenceId } from './ids';
import type { MailUnsubscribe } from './list-unsubscribe';

export type { MailUnsubscribe } from './list-unsubscribe';

export interface Page<T> {
  items: T[]; nextCursor: string | null;
  /** Set by calendar listEvents only: recurring series not (fully) expanded (unsafe rule, exhausted budget, library error). */
  skipped?: number;
}
export interface EmailAddress { name: string | null; address: string }    // name sanitized, ≤ 200 chars
export interface MailFolder { name: string; role: MailboxRole | null; messages: number | null; unseen: number | null }
export interface MailFlags { seen: boolean; flagged: boolean; answered: boolean; draft: boolean }
export interface MailSearchQuery {
  folder: string; from?: string; to?: string; subject?: string; text?: string;
  since?: string; before?: string;           // 'YYYY-MM-DD', IMAP date semantics
  unreadOnly?: boolean; flaggedOnly?: boolean; limit: number; cursor?: string; includeSnippets: boolean;
}
export interface MailEnvelope {
  id: MessageId; folder: string; date: string | null; from: EmailAddress[]; to: EmailAddress[]; cc: EmailAddress[];
  subject: UntrustedText; snippet: UntrustedText | null; flags: MailFlags; sizeBytes: number; hasAttachments: boolean | null;
}
export interface AttachmentMeta { index: number; filename: UntrustedText | null; mimeType: string; sizeBytes: number; inline: boolean; readable: boolean }
export interface MailMessage extends MailEnvelope {
  replyTo: EmailAddress[]; bcc: EmailAddress[]; messageIdHeader: string | null; inReplyTo: string | null;
  body: UntrustedText; bodySource: 'text' | 'html' | 'none'; attachments: AttachmentMeta[];
  attachmentsComplete: boolean;              // false when the message exceeded LIMITS.fullParseMaxBytes (§9.1)
  /** The sender's List-Unsubscribe addresses, validated (src/core/list-unsubscribe.ts). Left out when none is usable; the last key when present. */
  unsubscribe?: MailUnsubscribe;
}
export interface AttachmentContent { index: number; mimeType: string; text: UntrustedText }
export interface MailUpdateRequest { ids: MessageId[]; markRead?: boolean; flagged?: boolean; moveTo?: string; trash?: boolean; remove?: boolean }
/** What `remove` did with one message (owner decisions 43-45). */
export type MailRemoval = 'archived' | 'trashed' | 'draft_trashed' | 'already_archived' | 'already_in_trash';
/** `removal` (null for a failed item) and `removeTo` are present only on the result of a `remove` call. */
export interface MailUpdateResult {
  results: { id: MessageId; ok: boolean; newId: MessageId | null; error: ErrorCode | null; removal?: MailRemoval | null }[];
  removeTo?: 'archive' | 'trash';
}
export interface ComposeRequest {
  to: string[]; cc?: string[]; bcc?: string[]; subject: string; body: string;
  replyToId?: MessageId; forwardId?: MessageId; quoteOriginal?: boolean;
}
export interface DraftResult { draftId: MessageId | null; messageIdHeader: string }
export interface SendResult { disposition: 'sent' | 'draft'; gate: RecipientGate; messageIdHeader: string; draftId: MessageId | null; sentCopySaved: boolean | null }
export interface MailService {
  listFolders(): Promise<MailFolder[]>;
  search(q: MailSearchQuery): Promise<Page<MailEnvelope>>;
  get(id: MessageId, o: { maxChars: number }): Promise<MailMessage>;
  getAttachment(id: MessageId, index: number, o: { maxChars: number }): Promise<AttachmentContent>;
  update(r: MailUpdateRequest): Promise<MailUpdateResult>;
  saveDraft(r: ComposeRequest): Promise<DraftResult>;
  send(r: ComposeRequest): Promise<SendResult>;     // gate + quotas enforced inside; T cannot bypass them
}

/** A linked work mail account (DESIGN §14): the read half of MailService only. Ids are 'mo1.' (M365) or 'mg1.' (Gmail). */
export type ReadMailService = Pick<MailService, 'listFolders' | 'search' | 'get' | 'getAttachment'>;

export type PartStat = 'needs-action' | 'accepted' | 'declined' | 'tentative' | 'delegated';
export interface Participant { email: string; name: string | null; partStat: PartStat | null; role: string | null }
export type EventTimeOut = { date: string } | { dateTime: string; timeZone: string | null };   // dateTime: ISO with offset
export type EventTimeIn = { date: string } | { dateTime: string; timeZone?: string };          // local, or with offset/Z
export interface CalendarInfo {
  id: CalendarId; name: string; color: string | null;
  readOnly: boolean;      // the server privilege set lacks write
  shared: boolean;        // shared with others, shared to the owner, published or subscribed (§9.4)
  writable: boolean;      // !readOnly && (!shared || cfg.calendarWriteShared.has(id))
  isDefault: boolean;
}
export interface EventInstance {
  eventId: EventId; calendarId: CalendarId; etag: string | null; recurrenceId: RecurrenceId | null; isRecurring: boolean;
  allDay: boolean; start: EventTimeOut; end: EventTimeOut; summary: UntrustedText; location: UntrustedText | null;
  status: 'confirmed' | 'tentative' | 'cancelled' | null; organizer: Participant | null; attendees: Participant[];
  myPartStat: PartStat | null; readOnly: boolean;   // readOnly = !calendar.writable
  /** True when this event's repeat rule could not be expanded safely: shown as stored, without its other occurrences. */
  recurrenceUnexpanded?: true;
}
export interface EventDetail extends EventInstance {
  description: UntrustedText | null; rrule: string | null; exdates: string[]; alarmsMinutesBefore: number[];
  transparency: 'opaque' | 'transparent'; url: string | null;
}
export interface ListEventsQuery { start: EventTimeIn; end: EventTimeIn; calendarIds?: CalendarId[]; text?: string; limit: number; cursor?: string }
export interface EventFields {
  summary?: string; location?: string | null; description?: string | null; start?: EventTimeIn; end?: EventTimeIn;
  rrule?: string | null; attendees?: { email: string; name?: string }[]; alarmsMinutesBefore?: number[];
  transparency?: 'opaque' | 'transparent';
}
export interface CalendarWriteResult { eventId: EventId; etag: string | null; recurrenceId: RecurrenceId | null; gate: AttendeeGate; backupId: number | null }
export interface CalendarService {
  listCalendars(): Promise<CalendarInfo[]>;
  listEvents(q: ListEventsQuery): Promise<Page<EventInstance>>;
  getEvent(id: EventId, recurrenceId?: RecurrenceId): Promise<EventDetail>;
  createEvent(i: EventFields & { calendarId?: CalendarId; summary: string; start: EventTimeIn; end: EventTimeIn }): Promise<CalendarWriteResult>;
  updateEvent(i: { eventId: EventId; etag: string; recurrenceId?: RecurrenceId; scope: 'this' | 'all'; changes: EventFields }): Promise<CalendarWriteResult>;
  deleteEvent(i: { eventId: EventId; etag: string; recurrenceId?: RecurrenceId; scope: 'this' | 'all' }): Promise<CalendarWriteResult>;
  respond(i: { eventId: EventId; etag: string; recurrenceId?: RecurrenceId; response: 'accepted' | 'declined' | 'tentative' }): Promise<CalendarWriteResult>;
}

export interface Labeled { value: string; label: string | null }   // 'home'|'work'|'mobile'|'iphone'|'main'|'other'|custom
export interface PostalAddress { label: string | null; street: string; city: string; region: string; postalCode: string; country: string }
export interface ContactSummary { id: ContactId; fullName: string; organization: string | null; emails: string[]; phones: string[] }
export interface Contact {
  id: ContactId; etag: string | null; fullName: string;
  name: { given: string; family: string; middle: string; prefix: string; suffix: string };
  nickname: string | null; organization: string | null; department: string | null; title: string | null;
  emails: Labeled[]; phones: Labeled[]; addresses: PostalAddress[]; urls: Labeled[];
  birthday: string | null; note: UntrustedText | null; groups: string[];
  createdByBridge: boolean;   // false → existing emails/phones/urls/addresses may only be added to (§9.8)
}
export interface ContactFields {
  fullName?: string; given?: string; family?: string; middle?: string; prefix?: string; suffix?: string;
  nickname?: string | null; organization?: string | null; department?: string | null; title?: string | null;
  emails?: Labeled[]; phones?: Labeled[]; addresses?: PostalAddress[]; urls?: Labeled[]; birthday?: string | null; note?: string | null;
}
export interface ContactsService {
  search(q: { query?: string; limit: number; cursor?: string }): Promise<Page<ContactSummary>>;
  get(id: ContactId): Promise<Contact>;
  upsert(i: { id?: ContactId; etag?: string; fields: ContactFields }): Promise<{ id: ContactId; etag: string | null; created: boolean; backupId: number | null }>;
  delete(i: { id: ContactId; etag: string }): Promise<{ deleted: true; backupId: number }>;
}
