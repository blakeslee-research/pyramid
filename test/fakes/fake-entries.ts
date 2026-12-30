// Fake mail / calendar / contacts entries for the tool layer's tests (DESIGN §10.1).
// Every method records its call (group, method, cloned args) and then runs an override from `impl`
// if one is set, otherwise returns realistic canned data built from the real DTO helpers.
//
//   const fake = createFakeEntries();
//   fake.mail.impl.send = async () => { throw new BridgeError('busy'); };
//   __setEntriesForTest(fake.factory());                  // src/gateway/tools.ts seam (test mode only)
//   // or build Entries directly: fake.entries()
//   expect(fake.callsTo('mail', 'send')).toHaveLength(1);
//   // Run 2 S2: one fake per Google or Microsoft account (else the provider's group fake serves every account of it)
//   const work = fake.restAccount('graph', 'work');
//   expect(fake.callsTo('m365', 'send', 'work')).toHaveLength(1);
import type { ServiceContext } from '../../src/core/context';
import { untrusted } from '../../src/core/content';
import { encodeMessageId, encodePathId } from '../../src/core/ids';
import type {
  AttachmentContent, CalendarInfo, CalendarService, CalendarWriteResult, ComposeRequest, Contact, ContactSummary, ContactsService,
  DraftResult, EventDetail, EventInstance, MailEnvelope, MailFolder, MailMessage, MailService, MailUpdateResult, Page, SendResult,
} from '../../src/core/services';
import type { EntryGroup, Entries, EntriesFactory, RestMailGroup } from '../../src/gateway/tools';

export type { EntryGroup };
/** One recorded call. `account`: the account of a per-account REST fake (restAccount); absent for the group fakes. */
export interface FakeCall { group: EntryGroup; method: string; args: unknown[]; account?: string }

// ----- canned identifiers -----
export const FAKE_IDS = {
  message: encodeMessageId('INBOX', 1700000000, 42),
  draft: encodeMessageId('Drafts', 1700000001, 7),
  calendar: encodePathId('k1', '/123/calendars/home/'),
  sharedCalendar: encodePathId('k1', '/123/calendars/shared/'),
  event: encodePathId('e1', '/123/calendars/home/0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0.ics'),
  contact: encodePathId('c1', '/123/carddavhome/card/ABCDEF01-2345-6789-ABCD-EF0123456789.vcf'),
} as const;

const T = (s: string, max = 10_000) => untrusted(s, max);

// ----- canned data (fresh copies on every call) -----
export function fakeEnvelope(over: Partial<MailEnvelope> = {}): MailEnvelope {
  return {
    id: FAKE_IDS.message, folder: 'INBOX', date: '2026-11-10T09:30:00.000Z',
    from: [{ name: 'Friend', address: 'friend@example.org' }], to: [{ name: null, address: 'owner@icloud.com' }], cc: [],
    subject: T('Lunch on Friday?'), snippet: T('Are you free for lunch on Friday at noon?'),
    flags: { seen: false, flagged: false, answered: false, draft: false }, sizeBytes: 2048, hasAttachments: null,
    ...over,
  };
}

export function fakeMessage(over: Partial<MailMessage> = {}): MailMessage {
  return {
    ...fakeEnvelope(), replyTo: [], bcc: [], messageIdHeader: '<A1B2C3@example.org>', inReplyTo: null,
    body: T('Are you free for lunch on Friday at noon?\n\nCheers'), bodySource: 'text', attachments: [], attachmentsComplete: true,
    ...over,
  };
}

export function fakeCalendar(over: Partial<CalendarInfo> = {}): CalendarInfo {
  return { id: FAKE_IDS.calendar, name: 'Home', color: '#1BADF8', readOnly: false, shared: false, writable: true, isDefault: true, ...over };
}

export function fakeEventInstance(over: Partial<EventInstance> = {}): EventInstance {
  return {
    eventId: FAKE_IDS.event, calendarId: FAKE_IDS.calendar, etag: '"e1"', recurrenceId: null, isRecurring: false, allDay: false,
    start: { dateTime: '2026-11-13T12:00:00+01:00', timeZone: 'Europe/Berlin' }, end: { dateTime: '2026-11-13T13:00:00+01:00', timeZone: 'Europe/Berlin' },
    summary: T('Lunch'), location: T('Café'), status: 'confirmed', organizer: null, attendees: [], myPartStat: null, readOnly: false,
    ...over,
  };
}

export function fakeEventDetail(over: Partial<EventDetail> = {}): EventDetail {
  return {
    ...fakeEventInstance(), description: T('Bring the book.'), rrule: null, exdates: [], alarmsMinutesBefore: [15], transparency: 'opaque', url: null,
    ...over,
  };
}

export function fakeContactSummary(over: Partial<ContactSummary> = {}): ContactSummary {
  return { id: FAKE_IDS.contact, fullName: 'Ada Lovelace', organization: 'Analytical Engines', emails: ['ada@example.org'], phones: ['+44 20 7946 0000'], ...over };
}

export function fakeContact(over: Partial<Contact> = {}): Contact {
  return {
    id: FAKE_IDS.contact, etag: '"c1"', fullName: 'Ada Lovelace',
    name: { given: 'Ada', family: 'Lovelace', middle: '', prefix: '', suffix: '' },
    nickname: null, organization: 'Analytical Engines', department: null, title: null,
    emails: [{ value: 'ada@example.org', label: 'work' }], phones: [{ value: '+44 20 7946 0000', label: 'mobile' }],
    addresses: [], urls: [], birthday: null, note: null, groups: [], createdByBridge: false,
    ...over,
  };
}

// ----- recorder base -----
class Recorder<S> {
  /** Per-method overrides; set any method to replace the canned behaviour. */
  impl: Partial<S> = {};
  constructor(protected readonly group: EntryGroup, protected readonly sink: FakeCall[], protected readonly account?: string) {}

  protected async run<R>(method: keyof S & string, args: unknown[], dflt: () => R | Promise<R>): Promise<R> {
    let copy: unknown[];
    try { copy = structuredClone(args); } catch { copy = args; }
    this.sink.push({ group: this.group, method, args: copy, ...(this.account !== undefined ? { account: this.account } : {}) });
    const o = this.impl[method] as unknown;
    if (typeof o === 'function') return (await (o as (...a: unknown[]) => unknown)(...args)) as R;
    return dflt();
  }
}

export class FakeMailService extends Recorder<MailService> implements MailService {
  listFolders(o?: { containers?: boolean }): Promise<MailFolder[]> {
    // D6b: the mail_list_folders spec asks for the container shape ({containers: true}); without it, the stage-1 shape.
    if (o !== undefined) {
      const local = (name: string, gmail: string, i: number): string => (this.group === 'm365' ? `AAMkAGF${i}AAA=` : this.group === 'gmail' ? gmail : name);
      const c = (name: string, gmail: string, i: number, role: string, messages: number, unseen: number) =>
        ({ id: local(name, gmail, i), name, path: [name], kind: this.group === 'gmail' ? 'label' : 'folder', role, messages, unseen });
      return this.run('listFolders', [o], () => [
        c('INBOX', 'INBOX', 1, 'inbox', 3, 1), c('Sent Messages', 'SENT', 2, 'sent', 10, 0),
        c('Drafts', 'DRAFT', 3, 'drafts', 1, 0), c('Deleted Messages', 'TRASH', 4, 'trash', 0, 0),
      ] as unknown as MailFolder[]);
    }
    return this.run('listFolders', [], () => [
      { name: 'INBOX', role: 'inbox', messages: 3, unseen: 1 },
      { name: 'Sent Messages', role: 'sent', messages: 10, unseen: 0 },
      { name: 'Drafts', role: 'drafts', messages: 1, unseen: 0 },
      { name: 'Deleted Messages', role: 'trash', messages: 0, unseen: 0 },
    ]);
  }
  search(q: Parameters<MailService['search']>[0]): Promise<Page<MailEnvelope>> {
    return this.run('search', [q], () => ({ items: [fakeEnvelope()], nextCursor: null }));
  }
  get(id: string, o: { maxChars: number }): Promise<MailMessage> {
    return this.run('get', [id, o], () => fakeMessage({ id }));
  }
  getAttachment(id: string, index: number, o: { maxChars: number }): Promise<AttachmentContent> {
    return this.run('getAttachment', [id, index, o], () => ({ index, mimeType: 'text/plain', text: T('attachment text') }));
  }
  update(r: Parameters<MailService['update']>[0]): Promise<MailUpdateResult> {
    return this.run('update', [r], () => ({ results: r.ids.map((id) => ({ id, ok: true, newId: null, error: null })) }));
  }
  saveDraft(r: ComposeRequest): Promise<DraftResult> {
    return this.run('saveDraft', [r], () => ({ draftId: FAKE_IDS.draft, messageIdHeader: '<11111111-2222-3333-4444-555555555555@icloud.com>' }));
  }
  send(r: ComposeRequest): Promise<SendResult> {
    return this.run('send', [r], () => {
      const recipients = [...r.to, ...(r.cc ?? []), ...(r.bcc ?? [])].map((a) => a.toLowerCase());
      return {
        disposition: 'sent', gate: { decision: 'send', recipients }, messageIdHeader: '<22222222-3333-4444-5555-666666666666@icloud.com>',
        draftId: null, sentCopySaved: true,
      } satisfies SendResult;
    });
  }
}

export class FakeCalendarService extends Recorder<CalendarService> implements CalendarService {
  listCalendars(): Promise<CalendarInfo[]> {
    return this.run('listCalendars', [], () => [
      fakeCalendar(),
      fakeCalendar({ id: FAKE_IDS.sharedCalendar, name: 'Family', shared: true, writable: false, isDefault: false }),
    ]);
  }
  listEvents(q: Parameters<CalendarService['listEvents']>[0]): Promise<Page<EventInstance>> {
    return this.run('listEvents', [q], () => ({ items: [fakeEventInstance()], nextCursor: null }));
  }
  getEvent(id: string, recurrenceId?: string): Promise<EventDetail> {
    return this.run('getEvent', recurrenceId === undefined ? [id] : [id, recurrenceId], () => fakeEventDetail({ eventId: id, recurrenceId: recurrenceId ?? null }));
  }
  createEvent(i: Parameters<CalendarService['createEvent']>[0]): Promise<CalendarWriteResult> {
    return this.run('createEvent', [i], () => ({ eventId: FAKE_IDS.event, etag: '"e2"', recurrenceId: null, gate: { decision: 'none' }, backupId: null } satisfies CalendarWriteResult));
  }
  updateEvent(i: Parameters<CalendarService['updateEvent']>[0]): Promise<CalendarWriteResult> {
    return this.run('updateEvent', [i], () => ({ eventId: i.eventId, etag: '"e3"', recurrenceId: i.recurrenceId ?? null, gate: { decision: 'none' }, backupId: 1 } satisfies CalendarWriteResult));
  }
  deleteEvent(i: Parameters<CalendarService['deleteEvent']>[0]): Promise<CalendarWriteResult> {
    return this.run('deleteEvent', [i], () => ({ eventId: i.eventId, etag: null, recurrenceId: i.recurrenceId ?? null, gate: { decision: 'none' }, backupId: 2 } satisfies CalendarWriteResult));
  }
  respond(i: Parameters<CalendarService['respond']>[0]): Promise<CalendarWriteResult> {
    return this.run('respond', [i], () => ({ eventId: i.eventId, etag: '"e4"', recurrenceId: i.recurrenceId ?? null, gate: { decision: 'none' }, backupId: 3 } satisfies CalendarWriteResult));
  }
}

export class FakeContactsService extends Recorder<ContactsService> implements ContactsService {
  search(q: Parameters<ContactsService['search']>[0]): Promise<Page<ContactSummary>> {
    return this.run('search', [q], () => ({ items: [fakeContactSummary()], nextCursor: null }));
  }
  get(id: string): Promise<Contact> {
    return this.run('get', [id], () => fakeContact({ id }));
  }
  upsert(i: Parameters<ContactsService['upsert']>[0]): ReturnType<ContactsService['upsert']> {
    return this.run('upsert', [i], () => ({ id: i.id ?? FAKE_IDS.contact, etag: '"c2"', created: i.id === undefined, backupId: i.id === undefined ? null : 4 }));
  }
  delete(i: Parameters<ContactsService['delete']>[0]): ReturnType<ContactsService['delete']> {
    return this.run('delete', [i], () => ({ deleted: true as const, backupId: 5 }));
  }
}

export interface FakeEntries {
  mail: FakeMailService; calendar: FakeCalendarService; contacts: FakeContactsService;
  /** The Microsoft and Google mail accounts' group fakes (every account of the provider unless restAccount made its own). */
  m365: FakeMailService; gmail: FakeMailService;
  /** All calls across the services, in order. */
  calls: FakeCall[];
  /** The calls of `group` to `method` (of `account` only, when given: a per-account REST fake). */
  callsTo(group: EntryGroup, method: string, account?: string): FakeCall[];
  /**
   * Run 2 S2: the fake of ONE Google or Microsoft account (made on first use, recorded under group 'm365' or 'gmail' with
   * the account): entries() and factory() hand it out under `rest['<group>:<account>']`, so a call of that account
   * reaches it and not the group fake.
   */
  restAccount(group: RestMailGroup, account: string): FakeMailService;
  /** An Entries object; groups listed in `disabled` are null. */
  entries(disabled?: EntryGroup[]): Entries;
  /**
   * A factory for `__setEntriesForTest`. With `respectConfig` (default true) a group is null when
   * none of its families is effective in `deps.cfg`, exactly as the real entries' availability does.
   */
  factory(o?: { respectConfig?: boolean }): EntriesFactory;
  /** The ServiceContexts the factory was called with. */
  contexts: ServiceContext[];
}

export function createFakeEntries(): FakeEntries {
  const calls: FakeCall[] = [];
  const mail = new FakeMailService('mail', calls);
  const calendar = new FakeCalendarService('calendar', calls);
  const contacts = new FakeContactsService('contacts', calls);
  const m365 = new FakeMailService('m365', calls);
  const gmail = new FakeMailService('gmail', calls);
  const contexts: ServiceContext[] = [];
  const perAccount = new Map<string, FakeMailService>();
  const seamGroup = (g: RestMailGroup): 'm365' | 'gmail' => (g === 'graph' ? 'm365' : 'gmail');
  /** The per-account fakes, `null` for those of a disabled group (or one whose family is off). */
  const restOf = (off: (g: 'm365' | 'gmail') => boolean): Record<string, FakeMailService | null> | undefined => {
    if (perAccount.size === 0) return undefined;
    const out: Record<string, FakeMailService | null> = {};
    for (const [key, svc] of perAccount) out[key] = off(key.startsWith('graph:') ? 'm365' : 'gmail') ? null : svc;
    return out;
  };
  return {
    mail, calendar, contacts, m365, gmail, calls, contexts,
    callsTo: (group, method, account) => calls.filter((c) => c.group === group && c.method === method && (account === undefined || c.account === account)),
    restAccount: (group, account) => {
      const key = `${group}:${account}`;
      let svc = perAccount.get(key);
      if (svc === undefined) {
        svc = new FakeMailService(seamGroup(group), calls, account);
        perAccount.set(key, svc);
      }
      return svc;
    },
    entries: (disabled = []) => {
      const rest = restOf((g) => disabled.includes(g));
      return {
        mail: disabled.includes('mail') ? null : mail,
        calendar: disabled.includes('calendar') ? null : calendar,
        contacts: disabled.includes('contacts') ? null : contacts,
        m365: disabled.includes('m365') ? null : m365,
        gmail: disabled.includes('gmail') ? null : gmail,
        ...(rest !== undefined ? { rest } : {}),
      };
    },
    factory: (o = {}) => (deps, sctx) => {
      contexts.push(sctx);
      if (o.respectConfig === false) {
        const rest = restOf(() => false);
        return { mail, calendar, contacts, m365, gmail, ...(rest !== undefined ? { rest } : {}) };
      }
      const e = deps.cfg.effective;
      const rest = restOf((g) => e[g === 'm365' ? 'm365.mail.read' : 'gmail.mail.read'] !== true);
      return {
        mail: e['mail.read'] || e['mail.write'] || e['mail.send'] ? mail : null,
        calendar: e['calendar.read'] || e['calendar.write'] ? calendar : null,
        contacts: e['contacts.read'] || e['contacts.write'] ? contacts : null,
        m365: e['m365.mail.read'] ? m365 : null,
        gmail: e['gmail.mail.read'] ? gmail : null,
        ...(rest !== undefined ? { rest } : {}),
      };
    },
  };
}
