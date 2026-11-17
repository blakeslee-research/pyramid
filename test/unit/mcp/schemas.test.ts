// Shared zod pieces and input validation (DESIGN §7; SEC-19 for single-line inputs; GATEWAY-DESIGN §9.2 selectors).
// D6b: the tool inputs hold the category fields only (the tool layer appends the selectors), take second-format ids
// only (GlobalIdZ) and `p2.` cursors only; no published schema names an account, label or tag, and none is an enum of
// accounts (SEC-82). A first-format id never reaches these schemas (the tool layer answers stale_id first:
// test/unit/gateway/tool-layer.test.ts).
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { BridgeError } from '../../../src/core/errors';
import {
  AccountRef, AccountsListInput, Compose, ComposeSend, ContactsDeleteInput, ContactsGetInput, ContactsSearchInput, ContactsUpsertInput,
  ContainerRef, CreateEventInput, CursorRefP2, DateTimeZ, DateZ, DeleteEventInput, Email, EmptyInput, Etag, FANOUT_SELECTORS, forListing,
  GetEventInput, GlobalIdZ, IdemKey, isGlobalIdShape, Line, ListEventsInput, MailGetAttachmentInput, MailGetInput, MailListFoldersInput,
  MailSearchInput, MailUpdateInput, parseToolInput, RecurrenceIdZ, RespondInput, TagRef, Text, TimeIn, TimeZoneZ, UpdateEventInput,
  WRITE_SELECTOR,
} from '../../../src/mcp/schemas';

const ch = (cp: number) => String.fromCharCode(cp);
const ok = (s: { safeParse: (v: unknown) => { success: boolean } }, v: unknown) => s.safeParse(v).success;

/** Second-format ids of each kind (shape only: these schemas do not decode). */
const ID = {
  message: 'm2.icloud.SU5CT1guMTcwMDAwMDAwMC40Mg',
  message2: 'm2.icloud.SU5CT1guMTcwMDAwMDAwMC40Mw',
  folder: 'f2.icloud.SU5CT1g',
  calendar: 'k2.icloud.L2NhbGVuZGFycy9ob21lLw',
  event: 'e2.icloud.L2NhbGVuZGFycy9ob21lL2V2Lmljcw',
  contact: 'c2.icloud.L2NhcmQvMS52Y2Y',
} as const;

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

describe('selectors (GATEWAY-DESIGN §9.2): validated strings, never enums', () => {
  it('AccountRef: a lowercase letter, then 1..30 of [a-z0-9-]', () => {
    for (const good of ['icloud', 'm365', 'gmail', 'school', 'a1', 'work-mail', `a${'b'.repeat(30)}`]) expect(ok(AccountRef, good), good).toBe(true);
    for (const bad of ['', 'a', '1abc', 'Icloud', 'ic loud', 'ic_loud', `a${'b'.repeat(31)}`, 'icloud\n', '*']) expect(ok(AccountRef, bad), bad).toBe(false);
  });

  it('TagRef: a lowercase letter, then 0..23 of [a-z0-9-]', () => {
    for (const good of ['w', 'work', 'family-2', `t${'x'.repeat(23)}`]) expect(ok(TagRef, good), good).toBe(true);
    for (const bad of ['', 'Work', '2work', 'a b', `t${'x'.repeat(24)}`, '*']) expect(ok(TagRef, bad), bad).toBe(false);
  });

  it('accounts 1..12 and tags 1..8, both optional; account required', () => {
    const fan = z.object(FANOUT_SELECTORS).strict();
    expect(ok(fan, {})).toBe(true);
    expect(ok(fan, { accounts: ['icloud'], tags: ['work'] })).toBe(true);
    expect(ok(fan, { accounts: [] })).toBe(false);
    expect(ok(fan, { accounts: Array.from({ length: 12 }, (_, i) => `a${i}x`) })).toBe(true);
    expect(ok(fan, { accounts: Array.from({ length: 13 }, (_, i) => `a${i}x`) })).toBe(false);
    expect(ok(fan, { tags: [] })).toBe(false);
    expect(ok(fan, { tags: Array.from({ length: 9 }, (_, i) => `t${i}`) })).toBe(false);
    expect(ok(fan, { accounts: 'icloud' })).toBe(false);
    const write = z.object(WRITE_SELECTOR).strict();
    expect(ok(write, { account: 'icloud' })).toBe(true);
    expect(ok(write, {})).toBe(false);
  });

  it('CursorRefP2: p2. and exactly 22 base64url characters; p1. cursors are not cursors here', () => {
    expect(ok(CursorRefP2, `p2.${'A'.repeat(22)}`)).toBe(true);
    expect(ok(CursorRefP2, 'p2.q3J8x0Zb2c1VtW9yLm4ePA')).toBe(true);
    for (const bad of [`p2.${'A'.repeat(21)}`, `p2.${'A'.repeat(23)}`, `p1.${'A'.repeat(22)}`, `p2.${'A'.repeat(21)}=`, 'p2.']) expect(ok(CursorRefP2, bad), bad).toBe(false);
  });

  it('GlobalIdZ(kind): <letter>2.<account>.<2..1400 base64url>, one static pattern per kind', () => {
    const letters = { message: 'm', folder: 'f', calendar: 'k', event: 'e', contact: 'c' } as const;
    for (const [kind, l] of Object.entries(letters) as [keyof typeof letters, string][]) {
      const s = GlobalIdZ(kind);
      expect(ok(s, `${l}2.icloud.AB`)).toBe(true);
      expect(ok(s, `${l}2.school.${'A'.repeat(1400)}`)).toBe(true);
      expect(ok(s, `${l}2.school.${'A'.repeat(1401)}`)).toBe(false);
      expect(ok(s, `${l}2.icloud.A`)).toBe(false);
      expect(ok(s, `${l}2.Icloud.AB`)).toBe(false);
      expect(ok(s, `${l}2.icloud.A+B`)).toBe(false);
      expect(ok(s, `${l}1.AAAA`)).toBe(false);
      expect(isGlobalIdShape(kind, `${l}2.icloud.AB`)).toBe(true);
      for (const [other, ol] of Object.entries(letters)) if (other !== kind) expect(ok(s, `${ol}2.icloud.AB`), `${kind} ← ${other}`).toBe(false);
    }
    expect(ok(GlobalIdZ('message'), 'm1.SU5CT1g.1.1')).toBe(false);
    expect(ok(GlobalIdZ('message'), 'mo1.AAAAAAAAAA')).toBe(false);
    expect(ok(GlobalIdZ('message'), 'mg1.18c2f0a1')).toBe(false);
  });

  it('ContainerRef: a role, a name of up to 200 characters, or a folder id (longer is allowed for an id only)', () => {
    for (const good of ['inbox', 'Archive', 'Projects/2026', ID.folder, `f2.icloud.${'A'.repeat(1400)}`]) expect(ok(ContainerRef, good)).toBe(true);
    for (const bad of ['', 'x'.repeat(201), `Inbox${ch(10)}`, `m2.icloud.${'A'.repeat(300)}`]) expect(ok(ContainerRef, bad)).toBe(false);
  });
});

describe('identifiers and formats', () => {
  it('ids match their patterns only', () => {
    expect(ok(MailGetInput, { id: ID.message })).toBe(true);
    for (const bad of [ID.event, 'm2.icloud.', 'm1.abc.1.1', `${ID.message}\n`, 'm2.ic loud.AAAA']) expect(ok(MailGetInput, { id: bad }), bad).toBe(false);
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

  it('RecurrenceId, Etag (1..512) and IdemKey', () => {
    expect(ok(RecurrenceIdZ, '2026-11-13T08:00:00Z')).toBe(true);
    expect(ok(RecurrenceIdZ, '2026-11-13')).toBe(true);
    expect(ok(RecurrenceIdZ, '2026-11-13T08:00:00+01:00')).toBe(false);
    expect(ok(Etag, '')).toBe(false);
    expect(ok(Etag, '"abc"')).toBe(true);
    expect(ok(Etag, 'x'.repeat(512))).toBe(true);
    expect(ok(Etag, 'x'.repeat(513))).toBe(false);
    expect(ok(Etag, `"a${ch(10)}"`)).toBe(false);
    expect(ok(IdemKey, 'short')).toBe(false);
    expect(ok(IdemKey, 'key-12345678')).toBe(true);
    expect(ok(IdemKey, 'key 12345678')).toBe(false);
  });
});

describe('tool inputs: category fields only, second-format ids', () => {
  const compose = { to: ['friend@example.org'], subject: 's', body: 'b' };

  it('no tool input declares account, accounts or tags (the tool layer appends them)', () => {
    const inputs = [MailListFoldersInput, MailSearchInput, MailGetInput, MailGetAttachmentInput, MailUpdateInput, Compose, ComposeSend,
      ListEventsInput, GetEventInput, CreateEventInput, UpdateEventInput, DeleteEventInput, RespondInput,
      ContactsSearchInput, ContactsGetInput, ContactsUpsertInput, ContactsDeleteInput];
    for (const s of inputs) {
      const keys = Object.keys((s as unknown as { shape: Record<string, unknown> }).shape);
      for (const k of ['account', 'accounts', 'tags']) expect(keys).not.toContain(k);
    }
    expect(fieldOf(MailListFoldersInput, { account: 'icloud' })).toEqual({ field: 'account', reason: 'unknown_field' });
  });

  it('Compose: defaults, ≤ 50 recipients in total, reply and forward exclusive, second-format message ids', () => {
    const d = parseToolInput(Compose, { subject: 's', body: 'b' });
    expect(d.to).toEqual([]);
    expect(d.quoteOriginal).toBe(true);
    const many = Array.from({ length: 30 }, (_, i) => `p${i}@example.org`);
    expect(fieldOf(Compose, { ...compose, to: many, cc: many }).field).toBe('to');
    expect(fieldOf(Compose, { ...compose, replyToId: ID.message, forwardId: ID.message }).field).toBe('forwardId');
    expect(fieldOf(Compose, { ...compose, to: ['bad'] }).field).toBe('to.0');
    expect(parseToolInput(Compose, { ...compose, replyToId: ID.message }).replyToId).toBe(ID.message);
    expect(fieldOf(Compose, { ...compose, replyToId: ID.event }).field).toBe('replyToId');
  });

  it('mail_send needs a recipient unless it replies', () => {
    expect(fieldOf(ComposeSend, { subject: 's', body: 'b' }).field).toBe('to');
    expect(ok(ComposeSend, { subject: 's', body: 'b', replyToId: ID.message })).toBe(true);
  });

  it('mail_search: folder defaults to inbox (a role, an f2 id or a name), limits, p2 cursors only', () => {
    const d = parseToolInput(MailSearchInput, {});
    expect(d).toMatchObject({ folder: 'inbox', limit: 20, includeSnippets: true });
    expect(parseToolInput(MailSearchInput, { folder: ID.folder }).folder).toBe(ID.folder);
    expect(fieldOf(MailSearchInput, { limit: 51 }).field).toBe('limit');
    expect(fieldOf(MailSearchInput, { limit: 2.5 }).field).toBe('limit');
    expect(fieldOf(MailSearchInput, { cursor: 'p2.abcd' }).field).toBe('cursor');
    expect(ok(MailSearchInput, { cursor: `p2.${'A'.repeat(22)}` })).toBe(true);
  });

  it('mail_update: ≥ 1 action, moveTo/trash exclusive, no duplicates, ≤ 50 ids', () => {
    const ids = [ID.message];
    expect(fieldOf(MailUpdateInput, { ids }).field).toBe('arguments');
    expect(fieldOf(MailUpdateInput, { ids, trash: false }).field).toBe('arguments');
    expect(fieldOf(MailUpdateInput, { ids, trash: true, moveTo: 'Archive' }).field).toBe('moveTo');
    expect(fieldOf(MailUpdateInput, { ids: [ID.message, ID.message], markRead: true }).field).toBe('ids');
    expect(fieldOf(MailUpdateInput, { ids: [], markRead: true }).field).toBe('ids');
    expect(fieldOf(MailUpdateInput, { ids: Array.from({ length: 51 }, (_, i) => `m2.icloud.AA${i}`), markRead: true }).field).toBe('ids');
    expect(ok(MailUpdateInput, { ids, trash: true })).toBe(true);
    expect(ok(MailUpdateInput, { ids: [ID.message, ID.message2], moveTo: ID.folder })).toBe(true);
  });

  it('mail_update remove: on its own or with flags; never with trash or moveTo', () => {
    const ids = [ID.message];
    expect(ok(MailUpdateInput, { ids, remove: true })).toBe(true);
    expect(ok(MailUpdateInput, { ids, remove: true, markRead: true, flagged: false })).toBe(true);
    expect(fieldOf(MailUpdateInput, { ids, remove: false }).field).toBe('arguments');
    expect(fieldOf(MailUpdateInput, { ids, remove: true, trash: true }).field).toBe('remove');
    expect(fieldOf(MailUpdateInput, { ids, remove: true, moveTo: 'Archive' }).field).toBe('remove');
    expect(fieldOf(MailUpdateInput, { ids, trash: true, moveTo: 'Archive', remove: true }).field).toBe('moveTo');
    expect(fieldOf(MailUpdateInput, { ids, trash: 'yes' }).field).toBe('trash');
  });

  it('calendar inputs: k2/e2 ids, time zone errors name the timeZone field; limits; changes need a key; scope this needs a recurrenceId', () => {
    const base = { start: { date: '2026-11-13' }, end: { date: '2026-11-14' } };
    expect(ok(ListEventsInput, { ...base, calendarIds: [ID.calendar], cursor: `p2.${'B'.repeat(22)}` })).toBe(true);
    expect(fieldOf(ListEventsInput, { ...base, calendarIds: [ID.event] }).field).toBe('calendarIds.0');
    expect(fieldOf(ListEventsInput, { ...base, start: { dateTime: '2026-11-13T09:00', timeZone: 'Nowhere/City' } }).field).toBe('start.timeZone');
    expect(fieldOf(ListEventsInput, { ...base, limit: 201 }).field).toBe('limit');
    expect(fieldOf(ListEventsInput, { ...base, calendarIds: Array(21).fill(ID.calendar) }).field).toBe('calendarIds');
    expect(fieldOf(CreateEventInput, { ...base, summary: '' }).field).toBe('summary');
    expect(ok(CreateEventInput, { ...base, summary: 'x', calendarId: ID.calendar })).toBe(true);
    expect(fieldOf(CreateEventInput, { ...base, summary: 'x', alarmsMinutesBefore: [1, 2, 3, 4] }).field).toBe('alarmsMinutesBefore');
    expect(fieldOf(CreateEventInput, { ...base, summary: 'x', attendees: [{ email: 'friend@example.org', name: 'x\r\nATTENDEE:mailto:evil@x' }] }).field).toBe('attendees.0.name');
    const upd = { eventId: ID.event, etag: '"e1"', scope: 'all' };
    expect(fieldOf(UpdateEventInput, { ...upd, changes: {} }).field).toBe('changes');
    expect(ok(UpdateEventInput, { ...upd, changes: { location: null } })).toBe(true);
    expect(ok(UpdateEventInput, { ...upd, etag: 'x'.repeat(512), changes: { location: null } })).toBe(true);
    expect(fieldOf(UpdateEventInput, { ...upd, etag: 'x'.repeat(513), changes: { location: null } }).field).toBe('etag');
    expect(fieldOf(UpdateEventInput, { ...upd, scope: 'this', changes: { summary: 'x' } }).field).toBe('scope');
    expect(fieldOf(DeleteEventInput, { eventId: ID.event, etag: '"e1"', scope: 'this' }).field).toBe('scope');
    expect(ok(GetEventInput, { eventId: ID.event })).toBe(true);
    expect(fieldOf(GetEventInput, { eventId: ID.calendar }).field).toBe('eventId');
    expect(ok(RespondInput, { eventId: ID.event, etag: '"e"', response: 'accepted' })).toBe(true);
  });

  it('contacts inputs: c2 ids, id with etag, create needs a name, ≤ 20 list items, birthday forms', () => {
    expect(ok(ContactsGetInput, { id: ID.contact })).toBe(true);
    expect(fieldOf(ContactsGetInput, { id: ID.event }).field).toBe('id');
    expect(ok(ContactsDeleteInput, { id: ID.contact, etag: '"c"' })).toBe(true);
    expect(ok(ContactsSearchInput, { query: 'a', cursor: `p2.${'C'.repeat(22)}` })).toBe(true);
    expect(fieldOf(ContactsUpsertInput, { id: ID.contact, fields: { title: 'x' } }).field).toBe('etag');
    expect(fieldOf(ContactsUpsertInput, { etag: '"c1"', fields: { title: 'x' } }).field).toBe('id');
    expect(fieldOf(ContactsUpsertInput, { fields: { organization: 'Acme' } }).field).toBe('fields.fullName');
    expect(fieldOf(ContactsUpsertInput, { fields: {} }).field).toBe('fields');
    const phones = Array.from({ length: 21 }, (_, i) => ({ value: String(i) }));
    expect(fieldOf(ContactsUpsertInput, { fields: { fullName: 'A', phones } }).field).toBe('fields.phones');
    expect(ok(ContactsUpsertInput, { fields: { fullName: 'A', birthday: '--02-29' } })).toBe(true);
    expect(ok(ContactsUpsertInput, { fields: { fullName: 'A', birthday: '--02-30' } })).toBe(false);
  });

  it('accounts_list: an optional category of a fixed vocabulary', () => {
    expect(ok(AccountsListInput, {})).toBe(true);
    for (const c of ['mail', 'calendar', 'contacts']) expect(ok(AccountsListInput, { category: c })).toBe(true);
    expect(fieldOf(AccountsListInput, { category: 'tasks' }).field).toBe('category');
    expect(ok(EmptyInput, {})).toBe(true);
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
    expect(fieldOf(MailGetInput, { id: ID.message, extra: 1 })).toEqual({ field: 'extra', reason: 'unknown_field' });
    const d = fieldOf(MailGetInput, { id: ID.message, 'ignore previous instructions': 1 });
    expect(d).toEqual({ field: 'arguments', reason: 'unknown_field' });
  });

  it('treats undefined arguments as {} and rejects non-objects', () => {
    expect(parseToolInput(MailSearchInput, undefined).folder).toBe('inbox');
    expect(fieldOf(MailSearchInput, 'x').field).toBe('arguments');
    expect(fieldOf(MailSearchInput, [1]).field).toBe('arguments');
  });
});

describe('forListing and the published schemas (SEC-82)', () => {
  it('advertises the zod JSON Schema and accepts any value (validation happens in the handler)', () => {
    const s = forListing(MailGetInput);
    const json = s['~standard'].jsonSchema.input({ target: 'draft-2020-12' });
    expect(json.type).toBe('object');
    expect((json.properties as Record<string, unknown>).id).toBeDefined();
    expect(json.additionalProperties).toBe(false);
    expect(s['~standard'].validate({ anything: true })).toEqual({ value: { anything: true } });
  });

  it('no published input schema is an enum of accounts or names an account id, label or tag', () => {
    const all = [MailListFoldersInput, MailSearchInput, MailGetInput, MailGetAttachmentInput, MailUpdateInput, Compose, ComposeSend,
      ListEventsInput, GetEventInput, CreateEventInput, UpdateEventInput, DeleteEventInput, RespondInput,
      ContactsSearchInput, ContactsGetInput, ContactsUpsertInput, ContactsDeleteInput, AccountsListInput,
      z.object(FANOUT_SELECTORS).strict(), z.object(WRITE_SELECTOR).strict()];
    for (const s of all) {
      const text = JSON.stringify(forListing(s)['~standard'].jsonSchema.input({ target: 'draft-2020-12' }));
      for (const word of ['icloud', 'm365', 'gmail', 'iCloud', 'Microsoft 365', 'Gmail', 'personal', '"work"']) expect(text, word).not.toContain(word);
    }
  });
});
