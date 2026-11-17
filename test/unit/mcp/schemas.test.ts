// Shared zod pieces and input validation (DESIGN §7; SEC-19 for single-line inputs).
import { describe, expect, it } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import {
  Compose, ComposeSend, ContactsUpsertInput, CreateEventInput, DateTimeZ, DateZ, DeleteEventInput, Email, Etag, forListing, IdemKey,
  Line, ListEventsInput, MailGetInput, MailSearchInput, MailUpdateInput, parseToolInput, RecurrenceIdZ, Text, TimeIn, TimeZoneZ,
  UpdateEventInput,
} from '../../../src/mcp/schemas';
import { FAKE_IDS } from '../../fakes/fake-services';

const ch = (cp: number) => String.fromCharCode(cp);
const ok = (s: { safeParse: (v: unknown) => { success: boolean } }, v: unknown) => s.safeParse(v).success;

function fieldOf(schema: Parameters<typeof parseToolInput>[0], args: unknown): { field?: string; reason?: string } {
  try {
    parseToolInput(schema, args);
  } catch (e) {
    expect(e).toBeInstanceOf(BridgeError);
    expect((e as BridgeError).code).toBe('invalid_input');
    return (e as BridgeError).detail;
  }
  throw new Error('expected invalid_input');
}

describe('Line and Text (SEC-19)', () => {
  it('Line rejects CR, LF, NUL, TAB, DEL and C1 controls', () => {
    for (const cp of [0x0d, 0x0a, 0x00, 0x09, 0x7f, 0x85, 0x9f]) expect(ok(Line(50), `a${ch(cp)}b`), `U+${cp.toString(16)}`).toBe(false);
    expect(ok(Line(50), 'Subject: héllo ⟦x⟧ 😀')).toBe(true);
    expect(ok(Line(3), 'abcd')).toBe(false);
  });

  it('Text allows LF and TAB but not CR, NUL or other controls', () => {
    expect(ok(Text(50), 'a\n\tb')).toBe(true);
    for (const cp of [0x0d, 0x00, 0x0b, 0x1b, 0x7f, 0x80]) expect(ok(Text(50), `a${ch(cp)}b`)).toBe(false);
  });

  it('a header-injection attempt in a subject is rejected', () => {
    const r = Compose.safeParse({ to: ['friend@example.org'], subject: `hi${ch(13)}${ch(10)}Bcc: evil@x.com`, body: 'b' });
    expect(r.success).toBe(false);
  });
});

describe('identifiers and formats', () => {
  it('ids match their patterns only', () => {
    expect(ok(MailGetInput, { id: FAKE_IDS.message })).toBe(true);
    for (const bad of [FAKE_IDS.event, 'm1.abc.0.1', 'm1.abc.1.0', 'm1.a b.1.1', `${FAKE_IDS.message}\n`]) {
      expect(ok(MailGetInput, { id: bad })).toBe(false);
    }
  });

  it('Email requires a bare normalizable address', () => {
    expect(ok(Email, 'Friend@Example.org')).toBe(true);
    expect(ok(Email, 'mailto:friend@example.org')).toBe(true);
    for (const bad of ['"Friend" <friend@example.org>', 'friend', 'a@b', `x@${'a'.repeat(250)}.com`, 'friend@example.org\r\nBcc: x@y.z']) {
      expect(ok(Email, bad), bad).toBe(false);
    }
  });

  it('DateZ and DateTimeZ accept real dates and times only', () => {
    expect(ok(DateZ, '2028-02-29')).toBe(true);
    for (const bad of ['2026-02-30', '2026-13-01', '2026-1-01', '20260101']) expect(ok(DateZ, bad)).toBe(false);
    for (const good of ['2026-11-13T09:30', '2026-11-13T09:30:15Z', '2026-11-13T09:30:00+01:00']) expect(ok(DateTimeZ, good)).toBe(true);
    for (const bad of ['2026-11-13T24:00', '2026-11-13T09:60', '2026-11-13 09:30', '2026-11-13T09:30:00.000Z', '2026-11-13T09:30+25:00']) {
      expect(ok(DateTimeZ, bad), bad).toBe(false);
    }
  });

  it('TimeZoneZ is validated against the runtime zone list', () => {
    for (const tz of ['Europe/Berlin', 'America/Argentina/Buenos_Aires', 'UTC']) expect(ok(TimeZoneZ, tz)).toBe(true);
    for (const tz of ['Mars/Olympus_Mons', 'Europe/Berlin\n', '../etc/passwd', 'Europe/Berlin;X=1', 'x'.repeat(65)]) expect(ok(TimeZoneZ, tz)).toBe(false);
  });

  it('TimeIn is either {date} or {dateTime, timeZone?}, strictly', () => {
    expect(ok(TimeIn, { date: '2026-11-13' })).toBe(true);
    expect(ok(TimeIn, { dateTime: '2026-11-13T09:00', timeZone: 'Europe/Berlin' })).toBe(true);
    expect(ok(TimeIn, { date: '2026-11-13', dateTime: '2026-11-13T09:00' })).toBe(false);
    expect(ok(TimeIn, { date: '2026-11-13', tzid: 'x' })).toBe(false);
  });

  it('RecurrenceId, Etag and IdemKey', () => {
    expect(ok(RecurrenceIdZ, '2026-11-13T08:00:00Z')).toBe(true);
    expect(ok(RecurrenceIdZ, '2026-11-13')).toBe(true);
    expect(ok(RecurrenceIdZ, '2026-11-13T08:00:00+01:00')).toBe(false);
    expect(ok(Etag, '')).toBe(false);
    expect(ok(Etag, '"abc"')).toBe(true);
    expect(ok(IdemKey, 'short')).toBe(false);
    expect(ok(IdemKey, 'key-12345678')).toBe(true);
    expect(ok(IdemKey, 'key 12345678')).toBe(false);
  });
});

describe('tool input refinements', () => {
  const compose = { to: ['friend@example.org'], subject: 's', body: 'b' };

  it('Compose: defaults, ≤ 50 recipients in total, reply and forward exclusive', () => {
    const d = parseToolInput(Compose, { subject: 's', body: 'b' });
    expect(d.to).toEqual([]);
    expect(d.quoteOriginal).toBe(true);
    const many = Array.from({ length: 30 }, (_, i) => `p${i}@example.org`);
    expect(fieldOf(Compose, { ...compose, to: many, cc: many }).field).toBe('to');
    expect(fieldOf(Compose, { ...compose, replyToId: FAKE_IDS.message, forwardId: FAKE_IDS.message }).field).toBe('forwardId');
    expect(fieldOf(Compose, { ...compose, to: ['bad'] }).field).toBe('to.0');
  });

  it('mail_send needs a recipient unless it replies', () => {
    expect(fieldOf(ComposeSend, { subject: 's', body: 'b' }).field).toBe('to');
    expect(ok(ComposeSend, { subject: 's', body: 'b', replyToId: FAKE_IDS.message })).toBe(true);
  });

  it('mail_search defaults and limits', () => {
    const d = parseToolInput(MailSearchInput, {});
    expect(d).toMatchObject({ folder: 'inbox', limit: 20, includeSnippets: true });
    expect(fieldOf(MailSearchInput, { limit: 51 }).field).toBe('limit');
    expect(fieldOf(MailSearchInput, { limit: 2.5 }).field).toBe('limit');
    expect(fieldOf(MailSearchInput, { cursor: 'p2.abcd' }).field).toBe('cursor');
  });

  it('mail_update: ≥ 1 action, moveTo/trash exclusive, no duplicates, ≤ 50 ids', () => {
    const ids = [FAKE_IDS.message];
    expect(fieldOf(MailUpdateInput, { ids }).field).toBe('arguments');
    expect(fieldOf(MailUpdateInput, { ids, trash: false }).field).toBe('arguments');
    expect(fieldOf(MailUpdateInput, { ids, trash: true, moveTo: 'Archive' }).field).toBe('moveTo');
    expect(fieldOf(MailUpdateInput, { ids: [FAKE_IDS.message, FAKE_IDS.message], markRead: true }).field).toBe('ids');
    expect(fieldOf(MailUpdateInput, { ids: [], markRead: true }).field).toBe('ids');
    expect(ok(MailUpdateInput, { ids, trash: true })).toBe(true);
  });

  it('mail_update remove: an action on its own or with flags; never with trash or moveTo; existing inputs keep their first issue', () => {
    const ids = [FAKE_IDS.message];
    expect(ok(MailUpdateInput, { ids, remove: true })).toBe(true);
    expect(ok(MailUpdateInput, { ids, remove: true, markRead: true, flagged: false })).toBe(true);
    expect(ok(MailUpdateInput, { ids, remove: false, markRead: true })).toBe(true);
    expect(ok(MailUpdateInput, { ids, remove: false, trash: true })).toBe(true);
    expect(fieldOf(MailUpdateInput, { ids, remove: false }).field).toBe('arguments');
    expect(fieldOf(MailUpdateInput, { ids, remove: false, trash: false }).field).toBe('arguments');
    expect(fieldOf(MailUpdateInput, { ids, remove: true, trash: true }).field).toBe('remove');
    expect(fieldOf(MailUpdateInput, { ids, remove: true, moveTo: 'Archive' }).field).toBe('remove');
    expect(fieldOf(MailUpdateInput, { ids, remove: true, trash: false, moveTo: 'Archive' }).field).toBe('remove');
    expect(fieldOf(MailUpdateInput, { ids, remove: 'yes' }).field).toBe('remove');
    // The existing refusal stays first: trash with moveTo is still reported on moveTo, with or without remove.
    expect(fieldOf(MailUpdateInput, { ids, trash: true, moveTo: 'Archive' }).field).toBe('moveTo');
    expect(fieldOf(MailUpdateInput, { ids, trash: true, moveTo: 'Archive', remove: true }).field).toBe('moveTo');
    expect(fieldOf(MailUpdateInput, { ids: [FAKE_IDS.message, FAKE_IDS.message], remove: true }).field).toBe('ids');
    expect(fieldOf(MailUpdateInput, { ids: [FAKE_IDS.message, FAKE_IDS.message], trash: true }).field).toBe('ids');
    expect(fieldOf(MailUpdateInput, { ids, trash: 'yes' }).field).toBe('trash');
  });

  it('calendar inputs: time zone errors name the timeZone field; limits; changes need a key; scope this needs a recurrenceId', () => {
    const base = { start: { date: '2026-11-13' }, end: { date: '2026-11-14' } };
    expect(fieldOf(ListEventsInput, { ...base, start: { dateTime: '2026-11-13T09:00', timeZone: 'Nowhere/City' } }).field).toBe('start.timeZone');
    expect(fieldOf(ListEventsInput, { ...base, limit: 201 }).field).toBe('limit');
    expect(fieldOf(ListEventsInput, { ...base, calendarIds: Array(21).fill(FAKE_IDS.calendar) }).field).toBe('calendarIds');
    expect(fieldOf(CreateEventInput, { ...base, summary: '' }).field).toBe('summary');
    expect(fieldOf(CreateEventInput, { ...base, summary: 'x', alarmsMinutesBefore: [1, 2, 3, 4] }).field).toBe('alarmsMinutesBefore');
    expect(fieldOf(CreateEventInput, { ...base, summary: 'x', alarmsMinutesBefore: [40_321] }).field).toBe('alarmsMinutesBefore.0');
    expect(fieldOf(CreateEventInput, { ...base, summary: 'x', attendees: [{ email: 'friend@example.org', name: 'x\r\nATTENDEE:mailto:evil@x' }] }).field).toBe('attendees.0.name');
    const upd = { eventId: FAKE_IDS.event, etag: '"e1"', scope: 'all' };
    expect(fieldOf(UpdateEventInput, { ...upd, changes: {} }).field).toBe('changes');
    expect(ok(UpdateEventInput, { ...upd, changes: { location: null } })).toBe(true);
    expect(fieldOf(UpdateEventInput, { ...upd, scope: 'this', changes: { summary: 'x' } }).field).toBe('scope');
    expect(fieldOf(DeleteEventInput, { eventId: FAKE_IDS.event, etag: '"e1"', scope: 'this' }).field).toBe('scope');
    expect(fieldOf(UpdateEventInput, { ...upd, scope: 'some', changes: { summary: 'x' } }).field).toBe('scope');
  });

  it('contacts_upsert: id with etag, create needs a name, ≤ 20 list items, birthday forms', () => {
    expect(fieldOf(ContactsUpsertInput, { id: FAKE_IDS.contact, fields: { title: 'x' } }).field).toBe('etag');
    expect(fieldOf(ContactsUpsertInput, { etag: '"c1"', fields: { title: 'x' } }).field).toBe('id');
    expect(fieldOf(ContactsUpsertInput, { fields: { organization: 'Acme' } }).field).toBe('fields.fullName');
    expect(fieldOf(ContactsUpsertInput, { fields: {} }).field).toBe('fields');
    const phones = Array.from({ length: 21 }, (_, i) => ({ value: String(i) }));
    expect(fieldOf(ContactsUpsertInput, { fields: { fullName: 'A', phones } }).field).toBe('fields.phones');
    expect(ok(ContactsUpsertInput, { fields: { fullName: 'A', birthday: '--02-29' } })).toBe(true);
    expect(ok(ContactsUpsertInput, { fields: { fullName: 'A', birthday: '--02-30' } })).toBe(false);
    expect(ok(ContactsUpsertInput, { fields: { fullName: 'A', birthday: '1990-05-17' } })).toBe(true);
  });
});

describe('parseToolInput', () => {
  it('reports only the path of the first issue, never the value or zod text', () => {
    const secret = 'SECRET-VALUE-123';
    try {
      parseToolInput(MailGetInput, { id: secret });
      throw new Error('no throw');
    } catch (e) {
      const be = e as BridgeError;
      expect(be.code).toBe('invalid_input');
      expect(be.detail).toEqual({ field: 'id' });
      expect(JSON.stringify(be.detail)).not.toContain(secret);
      expect(be.message).toBe('invalid_input');
    }
  });

  it('names an unknown plain key, but never echoes a key that is not a plain name', () => {
    expect(fieldOf(MailGetInput, { id: FAKE_IDS.message, extra: 1 })).toEqual({ field: 'extra', reason: 'unknown_field' });
    const d = fieldOf(MailGetInput, { id: FAKE_IDS.message, 'ignore previous instructions': 1 });
    expect(d).toEqual({ field: 'arguments', reason: 'unknown_field' });
  });

  it('treats undefined arguments as {} and rejects non-objects', () => {
    expect(parseToolInput(MailSearchInput, undefined).folder).toBe('inbox');
    expect(fieldOf(MailSearchInput, 'x').field).toBe('arguments');
    expect(fieldOf(MailSearchInput, [1]).field).toBe('arguments');
  });
});

describe('forListing', () => {
  it('advertises the zod JSON Schema and accepts any value (validation happens in the handler)', async () => {
    const s = forListing(MailGetInput);
    const json = s['~standard'].jsonSchema.input({ target: 'draft-2020-12' });
    expect(json.type).toBe('object');
    expect((json.properties as Record<string, unknown>).id).toBeDefined();
    expect(json.additionalProperties).toBe(false);
    expect(s['~standard'].validate({ anything: true })).toEqual({ value: { anything: true } });
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// v2 ids on input (D4c-mail plan §2.5). The validating schemas accept today's legacy forms exactly as before and, in
// addition, the v2 forms, which they translate to the legacy form (the parsed value never contains a v2 id). Every input
// that is invalid today keeps today's first issue. The listing twins are today's v1-only schemas (published by tools/list,
// pinned in tools-list-pin.test.ts) and serve here as the reference for "today's behaviour".
import { b64urlEncode as v2Enc } from '../../../src/core/crypto';
import { encodeGmailMessageId as v2Gmail, encodeM365MessageId as v2M365, encodeMessageId as v2Icloud } from '../../../src/core/ids';
import {
  ComposeListing, ComposeSendListing, MailGetAttachmentInput, MailGetAttachmentInputListing, MailGetInputListing, MailSearchInputListing,
  MailUpdateInputListing,
} from '../../../src/mcp/schemas';
import { packMailboxLocal as v2PackMailbox } from '../../../src/protocols/imap/local-id';

/** The v2 form of a legacy message id, and of an iCloud folder name. */
const v2Of = (legacy: string): string => (legacy.startsWith('m1.') ? `m2.icloud.${v2Enc(legacy.slice(3))}`
  : legacy.startsWith('mo1.') ? `m2.m365.${legacy.slice(4)}` : `m2.gmail.${v2Enc(legacy.slice(4))}`);
const v2Folder = (name: string): string => `f2.icloud.${v2Enc(v2PackMailbox(name)!)}`;

const V2_ICLOUD = v2Icloud('INBOX', 1700000000, 42);
const V2_ICLOUD_B = v2Icloud(`Proj${String.fromCodePoint(0xe9)}ts/2026`, 7, 4_294_967_295);
const V2_M365 = v2M365('AAMkAGI2THVSAAA=');
const V2_GMAIL = v2Gmail('18c2f0a1b2c3d4e5');

describe('v2 ids on input: accepted and translated to the legacy form', () => {
  it('mail_get and mail_get_attachment: m2.<icloud|m365|gmail> become m1. / mo1. / mg1.', () => {
    for (const legacy of [V2_ICLOUD, V2_ICLOUD_B, V2_M365, V2_GMAIL]) {
      expect(parseToolInput(MailGetInput, { id: v2Of(legacy) })).toEqual(parseToolInput(MailGetInput, { id: legacy }));
      expect(parseToolInput(MailGetInput, { id: v2Of(legacy) }).id).toBe(legacy);
      expect(parseToolInput(MailGetAttachmentInput, { id: v2Of(legacy), index: 2 })).toEqual(parseToolInput(MailGetAttachmentInput, { id: legacy, index: 2 }));
      expect(parseToolInput(MailGetAttachmentInput, { id: v2Of(legacy), index: 2 }).id).toBe(legacy);
    }
  });

  it('mail_update ids: iCloud v2 ids become m1. ids, mixed with v1 ids; a duplicate across the two forms is a duplicate', () => {
    expect(parseToolInput(MailUpdateInput, { ids: [v2Of(V2_ICLOUD), V2_ICLOUD_B], markRead: true }).ids).toEqual([V2_ICLOUD, V2_ICLOUD_B]);
    expect(fieldOf(MailUpdateInput, { ids: [V2_ICLOUD, v2Of(V2_ICLOUD)], markRead: true })).toEqual({ field: 'ids' });
    expect(fieldOf(MailUpdateInput, { ids: [v2Of(V2_ICLOUD)] })).toEqual({ field: 'arguments' });
  });

  it('mail_update moveTo: f2.icloud becomes the canonical mailbox name; mail_search folder keeps the id as given (the tool translates it)', () => {
    expect(parseToolInput(MailUpdateInput, { ids: [V2_ICLOUD], moveTo: v2Folder('Archive') }).moveTo).toBe('Archive');
    expect(parseToolInput(MailUpdateInput, { ids: [V2_ICLOUD], moveTo: v2Folder('inbox') }).moveTo).toBe('INBOX');
    // mail_search can reach a linked account and picks its account after validation, so its schema leaves an accepted iCloud
    // folder id as it is; the tool translates it only on the iCloud account (tools-mail.test.ts, v2-replay.test.ts).
    expect(parseToolInput(MailSearchInput, { folder: v2Folder('Clients/Acme') }).folder).toBe(v2Folder('Clients/Acme'));
    expect(fieldOf(MailUpdateInput, { ids: [V2_ICLOUD], moveTo: v2Folder('Archive'), trash: true })).toEqual({ field: 'moveTo' });
    // A long name: the v2 string is longer than 200 characters, the name it stands for is not.
    const long = `F${'o'.repeat(199)}`;
    expect(v2Folder(long).length).toBeGreaterThan(200);
    expect(parseToolInput(MailSearchInput, { folder: v2Folder(long) }).folder).toBe(v2Folder(long));
    expect(parseToolInput(MailUpdateInput, { ids: [V2_ICLOUD], moveTo: v2Folder(long) }).moveTo).toBe(long);
  });

  it('replyToId and forwardId (mail_draft, mail_send): iCloud v2 ids become m1. ids, with today\'s refinements', () => {
    const base = { subject: 's', body: 'b' };
    expect(parseToolInput(Compose, { ...base, replyToId: v2Of(V2_ICLOUD) }).replyToId).toBe(V2_ICLOUD);
    expect(parseToolInput(Compose, { ...base, forwardId: v2Of(V2_ICLOUD_B) }).forwardId).toBe(V2_ICLOUD_B);
    expect(parseToolInput(ComposeSend, { ...base, replyToId: v2Of(V2_ICLOUD) }).replyToId).toBe(V2_ICLOUD);
    expect(fieldOf(Compose, { ...base, replyToId: v2Of(V2_ICLOUD), forwardId: v2Of(V2_ICLOUD) })).toEqual({ field: 'forwardId' });
  });

  it('nothing is translated that today\'s legacy schema would not accept: such strings stay as they are', () => {
    // A linked folder is not mapped in this step: the string stays a literal folder name, as today.
    const m365Folder = `f2.m365.${v2Enc('wk:inbox')}`;
    expect(parseToolInput(MailSearchInput, { account: 'm365', folder: m365Folder }).folder).toBe(m365Folder);
    // An iCloud folder id whose name today's folder schema refuses (a control character) stays the literal string.
    const ctl = v2Folder(`a${String.fromCharCode(9)}b`);
    expect(parseToolInput(MailSearchInput, { folder: ctl }).folder).toBe(ctl);
    // A linked message id in an iCloud-only field is refused exactly as its legacy form is.
    expect(fieldOf(MailUpdateInput, { ids: [v2Of(V2_M365)], markRead: true })).toEqual({ field: 'ids.0' });
    expect(fieldOf(MailUpdateInput, { ids: [V2_M365], markRead: true })).toEqual({ field: 'ids.0' });
    // A p2 cursor is refused, as before (the cursor carries no v2 form in this step).
    expect(fieldOf(MailSearchInput, { cursor: 'p2.q3J8x0Zb2c1VtW9yLm4ePA' })).toEqual({ field: 'cursor' });
  });

  it('a refused v2 id is never echoed', () => {
    const secret = `m2.icloud.${v2Enc('SECRETVALUE.1.0')}`;
    try {
      parseToolInput(MailGetInput, { id: secret });
      throw new Error('no throw');
    } catch (e) {
      expect((e as BridgeError).detail).toEqual({ field: 'id' });
      expect(JSON.stringify((e as BridgeError).detail)).not.toContain('SECRET');
    }
  });

  it('legacy inputs parse exactly as with today\'s schemas (the listing twins)', () => {
    const pairs: [Parameters<typeof parseToolInput>[0], Parameters<typeof parseToolInput>[0], unknown][] = [
      [MailGetInput, MailGetInputListing, { id: V2_ICLOUD }], [MailGetInput, MailGetInputListing, { id: V2_M365, maxChars: 5000 }],
      [MailGetInput, MailGetInputListing, { id: V2_GMAIL }], [MailGetAttachmentInput, MailGetAttachmentInputListing, { id: V2_ICLOUD_B, index: 0 }],
      [MailUpdateInput, MailUpdateInputListing, { ids: [V2_ICLOUD, V2_ICLOUD_B], moveTo: 'Archive', markRead: false }],
      [MailUpdateInput, MailUpdateInputListing, { ids: [V2_ICLOUD], remove: true }],
      [MailSearchInput, MailSearchInputListing, {}], [MailSearchInput, MailSearchInputListing, { folder: 'Sent Messages', limit: 5 }],
      [Compose, ComposeListing, { to: ['friend@example.org'], subject: 's', body: 'b', replyToId: V2_ICLOUD }],
      [ComposeSend, ComposeSendListing, { subject: 's', body: 'b', forwardId: V2_ICLOUD_B, to: ['a@example.org'] }],
    ];
    for (const [now, today, args] of pairs) expect(parseToolInput(now, args)).toEqual(parseToolInput(today, args));
  });
});

describe('today-invalid inputs keep today\'s first issue (pinned from the code before the decoder)', () => {
  // Patterns as zod reports them (today's regexes, written out).
  const P_ANY = String.raw`/^(?:m1\.[A-Za-z0-9_-]{1,700}\.[1-9]\d{0,9}\.[1-9]\d{0,9}|mo1\.[A-Za-z0-9_-]{8,700}|mg1\.[0-9a-f]{6,32})$/`;
  const P_M1 = String.raw`/^m1\.[A-Za-z0-9_-]{1,700}\.[1-9]\d{0,9}\.[1-9]\d{0,9}$/`;
  const P_LINE = String.raw`/^[^\u0000-\u001f\u007f-\u009f]*$/`;
  const P_CURSOR = String.raw`/^p1\.[A-Za-z0-9_-]{4,8192}$/`;
  type Path = (string | number)[];
  const fmt = (path: Path, pattern: string) => ({ origin: 'string', code: 'invalid_format', format: 'regex', pattern, path, message: `Invalid string: must match pattern ${pattern}` });
  const type = (path: Path, expected: string, received: string) => ({ expected, code: 'invalid_type', path, message: `Invalid input: expected ${expected}, received ${received}` });
  const big = (path: Path) => ({ origin: 'string', code: 'too_big', maximum: 200, inclusive: true, path, message: 'Too big: expected string to have <=200 characters' });
  const small = (path: Path) => ({ origin: 'string', code: 'too_small', minimum: 1, inclusive: true, path, message: 'Too small: expected string to have >=1 characters' });

  const cp = (...cps: number[]): string => String.fromCodePoint(...cps);
  const enc = (s: string): string => v2Enc(s);
  const ICL = `${enc('INBOX')}.1700000000.42`;
  const V1 = 'm1.SU5CT1g.1700000000.42';
  const g = (id: unknown): Record<string, unknown> => ({ id });
  const SCHEMAS = {
    get: [MailGetInput, MailGetInputListing], attachment: [MailGetAttachmentInput, MailGetAttachmentInputListing],
    update: [MailUpdateInput, MailUpdateInputListing], search: [MailSearchInput, MailSearchInputListing],
    compose: [Compose, ComposeListing], send: [ComposeSend, ComposeSendListing],
  } as const;
  type Row = readonly [label: string, schema: keyof typeof SCHEMAS, args: Record<string, unknown>, issue: Record<string, unknown>];

  /** The first 60 rows were recorded at HEAD 20dd784 with exactly these inputs, before src/gateway/ids.ts existed. */
  const ROWS: readonly Row[] = [
    ['empty icloud payload', 'get', g('m2.icloud.'), fmt(['id'], P_ANY)],
    ['bang payload', 'get', g('m2.icloud.!!!!'), fmt(['id'], P_ANY)],
    ['padded payload', 'get', g(`m2.icloud.${enc(ICL)}==`), fmt(['id'], P_ANY)],
    ['non-canonical trailing bits', 'get', g('m2.icloud.QR'), fmt(['id'], P_ANY)],
    ['unknown account', 'get', g(`m2.unknown.${enc(ICL)}`), fmt(['id'], P_ANY)],
    ['upper-case account', 'get', g(`m2.ICLOUD.${enc(ICL)}`), fmt(['id'], P_ANY)],
    ['upper-case kind', 'get', g(`M2.icloud.${enc(ICL)}`), fmt(['id'], P_ANY)],
    ['version 3', 'get', g(`m3.icloud.${enc(ICL)}`), fmt(['id'], P_ANY)],
    ['version 1 with account', 'get', g(`m1.icloud.${enc(ICL)}`), fmt(['id'], P_ANY)],
    ['uid validity 0', 'get', g(`m2.icloud.${enc(`${enc('INBOX')}.0.42`)}`), fmt(['id'], P_ANY)],
    ['uid 0', 'get', g(`m2.icloud.${enc(`${enc('INBOX')}.1.0`)}`), fmt(['id'], P_ANY)],
    ['standard alphabet', 'get', g(`m2.icloud.${enc(ICL).replace(/-/g, '+').replace(/_/g, '/')}+/`), fmt(['id'], P_ANY)],
    ['folder kind as id', 'get', g(`f2.icloud.${enc('INBOX')}`), fmt(['id'], P_ANY)],
    ['gmail upper-case hex', 'get', g(`m2.gmail.${enc('18C2F0A1B2C3D4E5')}`), fmt(['id'], P_ANY)],
    ['gmail short hex', 'get', g(`m2.gmail.${enc('18c2f')}`), fmt(['id'], P_ANY)],
    ['m365 id with a space', 'get', g(`m2.m365.${enc('AAMk AGI2')}`), fmt(['id'], P_ANY)],
    ['m365 short', 'get', g(`m2.m365.${enc('AAMk')}`), fmt(['id'], P_ANY)],
    ['trailing LF', 'get', g(`m2.icloud.${enc(ICL)}${cp(10)}`), fmt(['id'], P_ANY)],
    ['leading space', 'get', g(` m2.icloud.${enc(ICL)}`), fmt(['id'], P_ANY)],
    ['double dot', 'get', g(`m2.icloud..${enc(ICL)}`), fmt(['id'], P_ANY)],
    ['trailing dot', 'get', g(`m2.icloud.${enc(ICL)}.`), fmt(['id'], P_ANY)],
    ['number', 'get', g(5), type(['id'], 'string', 'number')],
    ['null', 'get', g(null), type(['id'], 'string', 'null')],
    ['absent', 'get', {}, type(['id'], 'string', 'undefined')],
    ['array', 'get', g([`m2.icloud.${enc(ICL)}`]), type(['id'], 'string', 'array')],
    ['legacy inside v2', 'get', g(`m2.icloud.${enc(`m1.${ICL}`)}`), fmt(['id'], P_ANY)],
    ['invalid UTF-8 payload', 'get', g(`m2.icloud.${v2Enc(new Uint8Array([0xff, 0xfe, 0x2e, 0x31]))}`), fmt(['id'], P_ANY)],
    ['over-long payload', 'get', g(`m2.icloud.${'A'.repeat(1400)}`), fmt(['id'], P_ANY)],
    ['cursor form', 'get', g('p2.abcdefghijklmnopqrstuv'), fmt(['id'], P_ANY)],
    ['unicode lookalike', 'get', g(`m2.icl${cp(0x043e)}ud.${enc(ICL)}`), fmt(['id'], P_ANY)],
    ['attachment bad v2', 'attachment', { id: 'm2.icloud.!!', index: 0 }, fmt(['id'], P_ANY)],
    ['attachment bad v2, index missing', 'attachment', { id: 'm2.icloud.QR' }, fmt(['id'], P_ANY)],
    ['unknown key with a bad v2 id', 'get', { id: 'm2.icloud.QR', extra: 1 }, fmt(['id'], P_ANY)],
    ['update: m365 v2 in ids', 'update', { ids: [`m2.m365.${enc('AAMkAGI2THVSAAA=')}`], markRead: true }, fmt(['ids', 0], P_M1)],
    ['update: gmail v2 in ids', 'update', { ids: [`m2.gmail.${enc('18c2f0a1b2c3d4e5')}`], markRead: true }, fmt(['ids', 0], P_M1)],
    ['update: bad v2 second', 'update', { ids: [V1, 'm2.icloud.QR'], markRead: true }, fmt(['ids', 1], P_M1)],
    ['update: legacy m365 in ids', 'update', { ids: ['mo1.QUFNa0FHSTFNVEUz'], markRead: true }, fmt(['ids', 0], P_M1)],
    ['update: ids not an array', 'update', { ids: `m2.icloud.${enc(ICL)}`, markRead: true }, type(['ids'], 'array', 'string')],
    ['update: empty moveTo', 'update', { ids: [V1], moveTo: '' }, small(['moveTo'])],
    ['update: moveTo over 200', 'update', { ids: [V1], moveTo: 'x'.repeat(201) }, big(['moveTo'])],
    ['update: v2-shaped moveTo (name, not local) over 200', 'update', { ids: [V1], moveTo: `f2.icloud.${enc('a'.repeat(201))}` }, big(['moveTo'])],
    ['update: v2-shaped moveTo of a long m365 ref', 'update', { ids: [V1], moveTo: `f2.m365.${enc(`id:${'b'.repeat(200)}`)}` }, big(['moveTo'])],
    ['update: moveTo with CR', 'update', { ids: [V1], moveTo: `a${cp(13)}b` }, fmt(['moveTo'], P_LINE)],
    ['update: moveTo number', 'update', { ids: [V1], moveTo: 7 }, type(['moveTo'], 'string', 'number')],
    ['update: bad v2 id and no action', 'update', { ids: ['m2.icloud.QR'] }, fmt(['ids', 0], P_M1)],
    ['search: folder number', 'search', { folder: 123 }, type(['folder'], 'string', 'number')],
    ['search: folder empty', 'search', { folder: '' }, small(['folder'])],
    ['search: folder CRLF', 'search', { folder: `a${cp(13, 10)}b` }, fmt(['folder'], P_LINE)],
    ['search: folder over 200', 'search', { folder: 'x'.repeat(201) }, big(['folder'])],
    ['search: v2-shaped folder (name, not local) of 300 chars', 'search', { folder: `f2.icloud.${enc('c'.repeat(300))}` }, big(['folder'])],
    ['search: v2-shaped folder of a long gmail label', 'search', { folder: `f2.gmail.${enc(`label:${'d'.repeat(200)}`)}` }, big(['folder'])],
    ['search: folder null', 'search', { folder: null }, type(['folder'], 'string', 'null')],
    ['search: p2 cursor', 'search', { cursor: 'p2.abcdefghijklmnopqrstuv' }, fmt(['cursor'], P_CURSOR)],
    ['search: v2-shaped folder (name, not local) with C1', 'search', { folder: `f2.icloud.${enc(`e${cp(0x85)}${'e'.repeat(200)}`)}` }, big(['folder'])],
    ['compose: m365 v2 replyToId', 'compose', { subject: 's', body: 'b', replyToId: `m2.m365.${enc('AAMkAGI2THVSAAA=')}` }, fmt(['replyToId'], P_M1)],
    ['compose: bad v2 forwardId', 'compose', { subject: 's', body: 'b', forwardId: 'm2.icloud.QR' }, fmt(['forwardId'], P_M1)],
    ['compose: gmail v2 replyToId', 'compose', { subject: 's', body: 'b', replyToId: `m2.gmail.${enc('18c2f0a1b2c3d4e5')}` }, fmt(['replyToId'], P_M1)],
    ['compose: bad v2 replyToId and bad forwardId', 'compose', { subject: 's', body: 'b', replyToId: 'm2.icloud.!!', forwardId: 'x' }, fmt(['replyToId'], P_M1)],
    ['send: bad v2 replyToId, no recipients', 'send', { subject: 's', body: 'b', replyToId: 'm2.icloud.QR' }, fmt(['replyToId'], P_M1)],
    ['send: legacy m365 replyToId', 'send', { to: ['friend@example.org'], subject: 's', body: 'b', replyToId: 'mo1.QUFNa0FHSTFNVEUz' }, fmt(['replyToId'], P_M1)],
    // Added with the decoder (expected issues are today's: checked against the listing twins below as well).
    ['update: real v2 folder id of a 201-char name', 'update', { ids: [V1], moveTo: v2Folder('a'.repeat(201)) }, big(['moveTo'])],
    ['search: real v2 folder id of a 300-char name', 'search', { folder: v2Folder('c'.repeat(300)) }, big(['folder'])],
    ['search: real v2 folder id of a name with LF, over 200', 'search', { folder: v2Folder(`e${cp(10)}${'e'.repeat(250)}`) }, big(['folder'])],
    ['send: gmail v2 replyToId', 'send', { to: ['friend@example.org'], subject: 's', body: 'b', replyToId: v2Of(V2_GMAIL) }, fmt(['replyToId'], P_M1)],
    ['compose: m365 v2 forwardId', 'compose', { subject: 's', body: 'b', forwardId: v2Of(V2_M365) }, fmt(['forwardId'], P_M1)],
  ];

  it('pins at least forty rows, sixty of them recorded before the change', () => {
    expect(ROWS.length).toBeGreaterThanOrEqual(65);
  });

  for (const [label, s, args, issue] of ROWS) {
    it(label, () => {
      const [now, today] = SCHEMAS[s];
      const r = now.safeParse(args);
      expect(r.success).toBe(false);
      const { input: _input, ...first } = r.error!.issues[0] as unknown as Record<string, unknown>;
      expect(first).toEqual(issue);
      const t = today.safeParse(args);
      const { input: _t, ...firstToday } = t.error!.issues[0] as unknown as Record<string, unknown>;
      expect(first).toEqual(firstToday);
      const d = fieldOf(now as Parameters<typeof parseToolInput>[0], args);
      expect(d).toEqual({ field: (issue.path as Path).join('.') });
    });
  }
});

// ---------------------------------------------------------------------------------------------------------------------
// The account of a mail_search call is picked after validation, so the search schema keeps an accepted iCloud folder id as
// given and searchFolderOn (called by the tool with the picked account) decides what the service receives.
import { FolderListing, MailSearchInputListing as SearchListing, searchFolderOn } from '../../../src/mcp/schemas';

describe('mail_search folder: iCloud ids are applied to the iCloud account only (searchFolderOn)', () => {
  const ARCHIVE_ID = v2Folder('Archive');
  const tab = ch(9);

  it('iCloud: an accepted id becomes its mailbox name; every other string stays as validated', () => {
    expect(searchFolderOn(ARCHIVE_ID, 'icloud')).toBe('Archive');
    expect(searchFolderOn(v2Folder('inbox'), 'icloud')).toBe('INBOX');
    for (const s of ['inbox', 'Archive', `f2.m365.${v2Enc('wk:inbox')}`, v2Folder(`a${tab}b`), 'f2.icloud.!!']) expect(searchFolderOn(s, 'icloud')).toBe(s);
  });

  it('linked accounts: the literal string, exactly as before ids existed; an over-long one is refused as before', () => {
    for (const account of ['m365', 'gmail'] as const) {
      for (const s of ['inbox', 'Archive', ARCHIVE_ID, v2Folder('INBOX'), v2Folder(`a${tab}b`)]) expect(searchFolderOn(s, account), `${account} ${s}`).toBe(s);
      const long = v2Folder('o'.repeat(150));
      expect(long.length).toBeGreaterThan(200);
      expect(ok(FolderListing, long)).toBe(false);
      try {
        searchFolderOn(long, account);
        throw new Error('no throw');
      } catch (e) {
        expect(e).toBeInstanceOf(BridgeError);
        expect((e as BridgeError).code).toBe('invalid_input');
        expect((e as BridgeError).detail).toEqual({ field: 'folder' });
        expect(JSON.stringify((e as BridgeError).detail)).not.toContain(long);
      }
    }
  });

  it('validation keeps today\'s first issue for everything that is not an accepted iCloud folder id, and today\'s value for everything valid', () => {
    const bad: unknown[] = ['', 'x'.repeat(201), 5, null, [], {}, `a${ch(10)}b`, `${ARCHIVE_ID}${ch(10)}`, v2Folder('o'.repeat(150) + tab), `f2.icloud.${'A'.repeat(300)}`];
    for (const folder of bad) {
      const now = MailSearchInput.safeParse({ folder });
      const was = SearchListing.safeParse({ folder });
      expect(now.success, JSON.stringify(folder)).toBe(false);
      expect(was.success).toBe(false);
      if (!now.success && !was.success) expect(now.error.issues).toEqual(was.error.issues);
    }
    for (const folder of [undefined, 'inbox', 'Archive', 'a'.repeat(200), `f2.m365.${v2Enc('wk:inbox')}`, ARCHIVE_ID.slice(0, -1) + '!']) {
      expect(MailSearchInput.parse({ folder })).toEqual(SearchListing.parse({ folder }));
    }
    // Only an accepted iCloud folder id differs: it is valid now (kept as given) and was a literal name (or too long) before.
    expect(MailSearchInput.parse({ folder: ARCHIVE_ID }).folder).toBe(ARCHIVE_ID);
    expect(MailSearchInput.safeParse({ folder: v2Folder('o'.repeat(150)) }).success).toBe(true);
    expect(SearchListing.safeParse({ folder: v2Folder('o'.repeat(150)) }).success).toBe(false);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// Calendar ids on input. The calendar tools accept `k2.icloud.<b64url(path)>` and `e2.icloud.<b64url(path)>` and translate
// them to the `k1.`/`e1.` id of the same path before today's id schema validates them (src/gateway/ids.ts): the parsed
// value never holds a second-format id. Every other input, the first-format ids included, parses exactly as with today's
// id schemas (the listing twins CalendarIdListingZ and EventIdListingZ), and a refused second-format id keeps today's first
// issue. The calendar tools name no listing twin, so tools/list publishes the validating schemas: their JSON Schemas are
// pinned below by the checksums they had BEFORE the translation existed (the base the calendar tools were published from).
import { sha256Hex as calSha256 } from '../../../src/core/crypto';
import { encodePathId as calPathId } from '../../../src/core/ids';
import { CalendarIdListingZ, CalendarIdZ, EventIdListingZ, EventIdZ, GetEventInput, RespondInput } from '../../../src/mcp/schemas';

describe('calendar ids on input: k2.icloud. and e2.icloud. are accepted and translated to the first-format id', () => {
  const HOME = '/123/calendars/home/';
  const WORK = '/123/calendars/work/';
  const EV = `${HOME}E2.ics`;
  const k2 = (path: string): string => `k2.icloud.${v2Enc(path)}`;
  const e2 = (path: string): string => `e2.icloud.${v2Enc(path)}`;
  const K1 = calPathId('k1', HOME);
  const E1 = calPathId('e1', EV);
  const WHEN = { start: { dateTime: '2026-11-20T12:00Z' }, end: { dateTime: '2026-11-20T13:00Z' } };
  const DAYS = { start: { date: '2026-11-16' }, end: { date: '2026-11-23' } };

  it('every calendar tool input that takes an id translates the second-format id, alone or mixed with first-format ids', () => {
    expect(parseToolInput(GetEventInput, { eventId: e2(EV) })).toEqual(parseToolInput(GetEventInput, { eventId: E1 }));
    expect(parseToolInput(GetEventInput, { eventId: e2(EV), recurrenceId: '2026-11-20' })).toEqual({ eventId: E1, recurrenceId: '2026-11-20' });
    expect(parseToolInput(UpdateEventInput, { eventId: e2(EV), etag: '"e1"', scope: 'all', changes: { summary: 'x' } }).eventId).toBe(E1);
    expect(parseToolInput(DeleteEventInput, { eventId: e2(EV), etag: '"e1"', scope: 'all' }).eventId).toBe(E1);
    expect(parseToolInput(RespondInput, { eventId: e2(EV), etag: '"e1"', response: 'accepted' }).eventId).toBe(E1);
    expect(parseToolInput(CreateEventInput, { calendarId: k2(HOME), summary: 's', ...WHEN })).toEqual(parseToolInput(CreateEventInput, { calendarId: K1, summary: 's', ...WHEN }));
    expect(parseToolInput(ListEventsInput, { ...DAYS, calendarIds: [k2(HOME), K1, k2(WORK)] }).calendarIds).toEqual([K1, K1, calPathId('k1', WORK)]);
    // The refinements see the translated value: scope 'this' still needs a recurrence id.
    expect(fieldOf(DeleteEventInput, { eventId: e2(EV), etag: '"e1"', scope: 'this' })).toEqual({ field: 'scope' });
  });

  it('a refused second-format id keeps today\'s first issue (that of any malformed id of the field), and is never echoed', () => {
    const refusedEvents = [`e2.m365.${v2Enc(EV)}`, `e2.icloud.${v2Enc(`${HOME}x.txt`)}`, `e2.icloud.${v2Enc(EV.slice(1))}`, `e2.icloud.${v2Enc(EV)}=`,
      k2(HOME), 'e2.icloud.!!!!', `E2.icloud.${v2Enc(EV)}`, `e2.icloud.${v2Enc(`${HOME}../x.ics`)}`, `e2.icloud.${'A'.repeat(1401)}`];
    const first = (r: { success: boolean; error?: { issues: unknown[] } }): Record<string, unknown> => {
      const { input: _i, ...rest } = r.error!.issues[0] as Record<string, unknown>;
      return rest;
    };
    for (const v of refusedEvents) {
      const now = GetEventInput.safeParse({ eventId: v });
      const twin = EventIdListingZ.safeParse(v);
      expect(now.success, v).toBe(false);
      expect(twin.success).toBe(false);
      expect(first(now)).toEqual({ ...first(twin), path: ['eventId'] });
      const detail = fieldOf(GetEventInput, { eventId: v });
      expect(detail).toEqual({ field: 'eventId' });
      expect(JSON.stringify(detail)).not.toContain(v);
    }
    for (const v of [`k2.gmail.${v2Enc(HOME)}`, `k2.icloud.${v2Enc('/123/calendars/home')}`, e2(EV), `k2.icloud.${v2Enc(HOME)}.`]) {
      expect(fieldOf(CreateEventInput, { calendarId: v, summary: 's', ...WHEN })).toEqual({ field: 'calendarId' });
      expect(fieldOf(ListEventsInput, { ...DAYS, calendarIds: [K1, v] })).toEqual({ field: 'calendarIds.1' });
      const now = CalendarIdZ.safeParse(v);
      const twin = CalendarIdListingZ.safeParse(v);
      expect(first(now)).toEqual(first(twin));
    }
  });

  it('first-format ids and every other value parse exactly as with today\'s id schemas (the listing twins)', () => {
    const values: unknown[] = [K1, E1, calPathId('k1', '/123/calendars/a@b/'), calPathId('e1', '/123/calendars/a%40b/x.ics'), 'k1.!!!!', 'e1.abc', '', 5, null, undefined,
      [E1], { id: E1 }, `${E1} `, `k2.icloud.${v2Enc(HOME)}`, `e2.icloud.${v2Enc(EV)}`];
    for (const [now, today, translatedFrom] of [[CalendarIdZ, CalendarIdListingZ, 'k2.icloud.'], [EventIdZ, EventIdListingZ, 'e2.icloud.']] as const) {
      for (const v of values) {
        const a = now.safeParse(v);
        const b = today.safeParse(v);
        if (typeof v === 'string' && v.startsWith(translatedFrom)) {
          // Only an accepted second-format id differs: it is valid now and was a malformed id before.
          expect(a.success && !b.success, v).toBe(true);
          continue;
        }
        expect(a.success, String(v)).toBe(b.success);
        if (a.success && b.success) expect(a.data).toBe(b.data);
        if (!a.success && !b.success) expect(a.error.issues).toEqual(b.error.issues);
      }
    }
  });

  it('the published JSON Schemas of the calendar tools are byte for byte those before the translation existed', async () => {
    const PINNED: Readonly<Record<string, string>> = {
      'ListEventsInput draft-2020-12 input': '2d1a1ccbd37e2377a77050a5a3b549b203aca87292b7757b094608f397627952',
      'ListEventsInput draft-2020-12 output': '641981dc1113a1c3ca97c92ae3cd961e9bd67f21c99a1110117ce4de2cbeba5a',
      'ListEventsInput draft-07 input': 'b633941d3c9698fa20048f7fae0efe26d2a2eed9f16f0e02be8cff82ea6be057',
      'ListEventsInput draft-07 output': 'b2c34fe82df373e8734df7d408e536b0000b341d4d6d7e88b59d93f74d34f3b9',
      'GetEventInput draft-2020-12 input': '7821159290c942ed9c0e592a278fdd2b130a4bc10a849da4075cffbc3bbcaa97',
      'GetEventInput draft-2020-12 output': '7821159290c942ed9c0e592a278fdd2b130a4bc10a849da4075cffbc3bbcaa97',
      'GetEventInput draft-07 input': '5c1f59f03e9033e0f4cfd3c741d8e2fa70dba81a461bf67db488ed0de772c38e',
      'GetEventInput draft-07 output': '5c1f59f03e9033e0f4cfd3c741d8e2fa70dba81a461bf67db488ed0de772c38e',
      'CreateEventInput draft-2020-12 input': '5bfb9bd072bc025ee7379ae9c09ae010462904c050b2bd0158c4eef07b3fac34',
      'CreateEventInput draft-2020-12 output': '5bfb9bd072bc025ee7379ae9c09ae010462904c050b2bd0158c4eef07b3fac34',
      'CreateEventInput draft-07 input': '1a0606ed3deafc1cd3d845c13c9f447ec5eca7360ee9b83a5db7c6e61c0b1151',
      'CreateEventInput draft-07 output': '1a0606ed3deafc1cd3d845c13c9f447ec5eca7360ee9b83a5db7c6e61c0b1151',
      'UpdateEventInput draft-2020-12 input': '86e6535797b7db6d5ddd86591adba253358d6826fb61a4e7a6afe70a6587dcb7',
      'UpdateEventInput draft-2020-12 output': '86e6535797b7db6d5ddd86591adba253358d6826fb61a4e7a6afe70a6587dcb7',
      'UpdateEventInput draft-07 input': '7bc923f4db7153c4225c9417ebfe921d75821675ae723c26b92cd410365869ae',
      'UpdateEventInput draft-07 output': '7bc923f4db7153c4225c9417ebfe921d75821675ae723c26b92cd410365869ae',
      'DeleteEventInput draft-2020-12 input': 'bddf9e6e038fc2fd2203eb3493b6dcb72d40f2e562da22c9674d450afb768958',
      'DeleteEventInput draft-2020-12 output': 'bddf9e6e038fc2fd2203eb3493b6dcb72d40f2e562da22c9674d450afb768958',
      'DeleteEventInput draft-07 input': '1224291b013b80d090fb540c5a8f3719d666493a6e42f89a96a4efa4213f1fb8',
      'DeleteEventInput draft-07 output': '1224291b013b80d090fb540c5a8f3719d666493a6e42f89a96a4efa4213f1fb8',
      'RespondInput draft-2020-12 input': 'd52c8c6e78ac5a9169812acada85e9cc6bdf39a185f7486c5b703981f86f86ce',
      'RespondInput draft-2020-12 output': 'd52c8c6e78ac5a9169812acada85e9cc6bdf39a185f7486c5b703981f86f86ce',
      'RespondInput draft-07 input': 'be381624c50084f4b8991d3de5105005b4de46ad0ff3287b39c6ab0bd4ebef7e',
      'RespondInput draft-07 output': 'be381624c50084f4b8991d3de5105005b4de46ad0ff3287b39c6ab0bd4ebef7e',
    };
    const schemas = { ListEventsInput, GetEventInput, CreateEventInput, UpdateEventInput, DeleteEventInput, RespondInput } as const;
    const now: Record<string, string> = {};
    for (const [name, schema] of Object.entries(schemas)) {
      const js = forListing(schema)['~standard'].jsonSchema;
      for (const target of ['draft-2020-12', 'draft-07']) {
        now[`${name} ${target} input`] = await calSha256(JSON.stringify(js.input({ target })));
        now[`${name} ${target} output`] = await calSha256(JSON.stringify(js.output({ target })));
      }
    }
    expect(now).toEqual(PINNED);
    // Each id schema is described exactly as its twin.
    for (const [a, b] of [[EventIdZ, EventIdListingZ], [CalendarIdZ, CalendarIdListingZ]] as const) {
      for (const target of ['draft-2020-12', 'draft-07']) {
        expect(JSON.stringify(forListing(a)['~standard'].jsonSchema.input({ target }))).toBe(JSON.stringify(forListing(b)['~standard'].jsonSchema.input({ target })));
      }
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// Contact ids on input. The contacts tools accept `c2.icloud.<b64url(path)>` and translate it to the `c1.` id of the same path
// before today's id schema validates it (src/gateway/ids.ts legacyContactIdFromV2): the parsed value never holds a second-
// format id, a refused one keeps today's first issue, and every other input parses exactly as with the listing twin
// ContactIdListingZ. The published JSON Schemas do not change (test/unit/mcp/tools-list-pin.test.ts).
import { ContactIdListingZ, ContactIdZ, ContactsDeleteInput, ContactsGetInput } from '../../../src/mcp/schemas';

describe('contact ids on input: c2.icloud. is accepted and translated to the first-format id', () => {
  const BOOK = '/123/carddavhome/card/';
  const CARD = `${BOOK}C2.vcf`;
  const c2 = (path: string): string => `c2.icloud.${v2Enc(path)}`;
  const C1 = calPathId('c1', CARD);

  it('every contacts tool input that takes an id translates the second-format id', () => {
    expect(parseToolInput(ContactsGetInput, { id: c2(CARD) })).toEqual({ id: C1 });
    expect(parseToolInput(ContactsDeleteInput, { id: c2(CARD), etag: '"e1"' }).id).toBe(C1);
    expect(parseToolInput(ContactsUpsertInput, { id: c2(CARD), etag: '"e1"', fields: { nickname: 'x' } }).id).toBe(C1);
    expect(parseToolInput(ContactsUpsertInput, { id: c2(`${BOOK}UP.VCF`), etag: '"e1"', fields: { nickname: 'x' } }).id).toBe(calPathId('c1', `${BOOK}UP.VCF`));
  });

  it('a refused second-format id keeps today\'s first issue (that of any malformed id of the field), and is never echoed', () => {
    const refused = [`c2.m365.${v2Enc(CARD)}`, `c2.icloud.${v2Enc(`${BOOK}x.txt`)}`, `c2.icloud.${v2Enc(CARD.slice(1))}`, `c2.icloud.${v2Enc(CARD)}=`,
      `c2.icloud.${v2Enc(BOOK)}`, 'c2.icloud.!!!!', `C2.icloud.${v2Enc(CARD)}`, `c2.icloud.${v2Enc(`${BOOK}../x.vcf`)}`, `c2.icloud.${'A'.repeat(1401)}`,
      `e2.icloud.${v2Enc(CARD)}`, `c2.icloud.${v2Enc(CARD)}.`];
    const first = (r: { success: boolean; error?: { issues: unknown[] } }): Record<string, unknown> => {
      const { input: _i, ...rest } = r.error!.issues[0] as Record<string, unknown>;
      return rest;
    };
    for (const v of refused) {
      const now = ContactsGetInput.safeParse({ id: v });
      const twin = ContactIdListingZ.safeParse(v);
      expect(now.success, v).toBe(false);
      expect(twin.success).toBe(false);
      expect(first(now)).toEqual({ ...first(twin), path: ['id'] });
      const detail = fieldOf(ContactsGetInput, { id: v });
      expect(detail).toEqual({ field: 'id' });
      expect(JSON.stringify(detail)).not.toContain(v);
    }
  });

  it('first-format ids and every other value parse exactly as with today\'s id schema (the listing twin)', () => {
    const values: unknown[] = [C1, calPathId('c1', `${BOOK}a%40b.vcf`), 'c1.!!!!', 'c1.abc', '', 5, null, undefined, [C1], { id: C1 }, `${C1} `, c2(CARD)];
    for (const v of values) {
      const a = ContactIdZ.safeParse(v);
      const b = ContactIdListingZ.safeParse(v);
      if (typeof v === 'string' && v.startsWith('c2.icloud.')) {
        expect(a.success && !b.success, v).toBe(true);
        continue;
      }
      expect(a.success, String(v)).toBe(b.success);
      if (a.success && b.success) expect(a.data).toBe(b.data);
      if (!a.success && !b.success) expect(a.error.issues).toEqual(b.error.issues);
    }
  });

  it('the published JSON Schema of a contact id is its listing twin\'s', () => {
    for (const target of ['draft-2020-12', 'draft-07'] as const) {
      expect(JSON.stringify(forListing(ContactIdZ)['~standard'].jsonSchema.input({ target }))).toBe(JSON.stringify(forListing(ContactIdListingZ)['~standard'].jsonSchema.input({ target })));
    }
  });
});
