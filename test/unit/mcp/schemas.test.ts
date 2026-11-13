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
