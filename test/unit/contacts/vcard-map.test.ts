// vCard ↔ DTO mapping, Apple labels, validation and injection (DESIGN §9.8; SEC-24, SEC-28).
import { afterEach, describe, expect, it, vi } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import type { ContactFields } from '../../../src/core/services';
import { unescapeText, VCardDoc } from '../../../src/protocols/vcard/vcard';
import {
  applyFields, flat, hasName, isBridgeCreated, isGroupCard, nameKey, newCardText, readAbLabel, readCard, toContact, validateFields,
} from '../../../src/protocols/vcard/vcard-map';
import { APPLE_CARD, APPLE_UID, BRIDGE_CARD, GROUP_CARD, withInlinePhoto } from '../../fixtures/vcard/cards';

const NOW = Date.UTC(2026, 10, 11, 12, 0, 0);
const UID = 'A0B1C2D3-E4F5-4607-8899-AABBCCDDEEFF';
const utf8 = new TextEncoder();

function code(f: () => unknown): { code: string; field?: string; reason?: string } {
  try {
    f();
  } catch (e) {
    expect(e).toBeInstanceOf(BridgeError);
    const b = e as BridgeError;
    return { code: b.code, ...(b.detail.field !== undefined ? { field: b.detail.field } : {}), ...(b.detail.reason !== undefined ? { reason: b.detail.reason } : {}) };
  }
  throw new Error('expected a BridgeError');
}

afterEach(() => vi.restoreAllMocks());

describe('reading Apple cards', () => {
  it('maps names, organization, labels, addresses, urls, birthday and note', () => {
    const d = readCard(VCardDoc.parse(APPLE_CARD));
    expect(d.uid).toBe(APPLE_UID);
    expect(d.fn).toBe('Dr. Zoë Anne-Marie Müller-Lüdenscheidt PhD');
    expect(d.n).toEqual({ family: 'Müller-Lüdenscheidt', given: 'Zoë', middle: 'Anne-Marie', prefix: 'Dr.', suffix: 'PhD' });
    expect(d.organization).toBe('Acme, Inc.');
    expect(d.department).toBe('Research ; Development');
    expect(d.nickname).toBe('Zo');
    expect(d.emails).toEqual([
      { value: 'zoe@example.com', label: 'home' },
      { value: 'Zoe.Mueller@Acme.example', label: 'work' },
      { value: 'zoe.private@example.net', label: 'Private, secret' },
    ]);
    expect(d.phones).toEqual([
      { value: '+49 (170) 555-0101', label: 'iphone' },
      { value: '030 555 0102', label: 'home' },
      { value: '+1-555-0103', label: 'other' },
    ]);
    // Contact points are returned single-line so they can be sent back unchanged (protection check).
    expect(d.addresses).toEqual([{ label: 'home', street: 'Hauptstraße 1, Hinterhaus', city: 'Berlin', region: '', postalCode: '10115', country: 'Deutschland' }]);
    expect(d.urls).toEqual([{ value: 'https://zoe.example.com/a,b', label: 'homepage' }]);
    expect(d.birthday).toBe('1985-04-12');
    expect(d.note).toContain('backslash \\ in it. This note');
    expect(d.createdByBridge).toBe(false);
    expect(d.isGroup).toBe(false);
  });

  it('reads Apple label forms, year-less birthdays and TYPE fallbacks', () => {
    expect(readAbLabel('_$!<HomePage>!$_')).toBe('homepage');
    expect(readAbLabel('My label')).toBe('My label');
    const doc = VCardDoc.parse('BEGIN:VCARD\r\nVERSION:3.0\r\nBDAY;X-APPLE-OMIT-YEAR=1604:1604-02-29\r\nTEL;type=MAIN:1\r\nTEL;type=FAX;type=WORK:2\r\nTEL;type=PAGER:3\r\nEMAIL;type=INTERNET;type=pref:x@y.z\r\nEND:VCARD\r\n');
    const d = readCard(doc);
    expect(d.birthday).toBe('--02-29');
    expect(d.phones.map((p) => p.label)).toEqual(['main', 'work', 'pager']);
    expect(d.emails[0]!.label).toBeNull();
    expect(readCard(VCardDoc.parse('BEGIN:VCARD\r\nBDAY:19900501\r\nEND:VCARD\r\n')).birthday).toBe('1990-05-01');
  });

  it('recognizes groups and the bridge marker (ungrouped, value 1 only)', () => {
    const g = readCard(VCardDoc.parse(GROUP_CARD));
    expect(g.isGroup).toBe(true);
    expect(g.members).toEqual([APPLE_UID, '11111111-2222-3333-4444-555555555555']);
    expect(isGroupCard(VCardDoc.parse(APPLE_CARD))).toBe(false);
    expect(isBridgeCreated(VCardDoc.parse(BRIDGE_CARD))).toBe(true);
    expect(isBridgeCreated(VCardDoc.parse(APPLE_CARD.replace('END:VCARD', 'item7.X-ICLOUD-MCP-BRIDGE:1\r\nEND:VCARD')))).toBe(false);
    expect(isBridgeCreated(VCardDoc.parse(APPLE_CARD.replace('END:VCARD', 'X-ICLOUD-MCP-BRIDGE:yes\r\nEND:VCARD')))).toBe(false);
  });

  it('SEC-24: maps a card with a PHOTO URI, a 200 KB inline photo and URLs without fetching anything or returning the photo', async () => {
    const spy = vi.spyOn(globalThis, 'fetch');
    const c = toContact(readCard(VCardDoc.parse(withInlinePhoto())), 'c1.AAAA', '"e1"', ['Family']);
    const json = JSON.stringify(c);
    expect(json).not.toContain('photos.example.invalid');
    expect(json).not.toMatch(/photo/i);
    expect(json.length).toBeLessThan(5_000);
    expect(c.note).toMatchObject({ kind: 'untrusted' });
    expect(c.groups).toEqual(['Family']);
    expect(spy).not.toHaveBeenCalled();
  });
});

describe('validation (SEC-28)', () => {
  it('rejects control characters (CR, LF, NUL, C1, U+2028) in every single-line field', () => {
    const singles = ['fullName', 'given', 'family', 'middle', 'prefix', 'suffix', 'nickname', 'organization', 'department', 'title'] as const;
    for (const k of singles) {
      for (const bad of ['a\r\nEMAIL:evil@x', 'a\nb', 'a\u0000', 'a\u0085b', 'a b', 'a\tb']) {
        expect(code(() => validateFields({ [k]: bad })), `${k} ${JSON.stringify(bad)}`).toEqual({ code: 'invalid_input', field: `fields.${k}` });
      }
    }
    expect(code(() => validateFields({ phones: [{ value: '1\r\nEMAIL:evil@x', label: null }] }))).toEqual({ code: 'invalid_input', field: 'fields.phones.0.value' });
    expect(code(() => validateFields({ urls: [{ value: 'https://x', label: 'a\nb' }] }))).toEqual({ code: 'invalid_input', field: 'fields.urls.0.label' });
    expect(code(() => validateFields({ addresses: [{ label: null, street: 'a\rb', city: '', region: '', postalCode: '', country: '' }] })))
      .toEqual({ code: 'invalid_input', field: 'fields.addresses.0.street' });
    expect(code(() => validateFields({ note: 'a\r\nb' }))).toEqual({ code: 'invalid_input', field: 'fields.note' });
    expect(validateFields({ note: 'a\nb\tc' }).note).toBe('a\nb\tc');
  });

  it('rejects unknown keys, raw VCF, bad emails and dates, oversize values and lists', () => {
    expect(code(() => validateFields({ vcf: 'BEGIN:VCARD' }))).toEqual({ code: 'invalid_input', field: 'fields.vcf' });
    expect(code(() => validateFields({ emails: [{ value: 'x@y.z', label: null, type: 'HOME' }] }))).toEqual({ code: 'invalid_input', field: 'fields.emails.0.type' });
    expect(code(() => validateFields({ emails: [{ value: 'not an email', label: null }] }))).toEqual({ code: 'invalid_input', field: 'fields.emails.0.value' });
    expect(code(() => validateFields({ emails: [{ value: 'a@b.c\r\nTEL:1', label: null }] }))).toMatchObject({ code: 'invalid_input' });
    expect(code(() => validateFields({ birthday: '1990-02-30' }))).toEqual({ code: 'invalid_input', field: 'fields.birthday' });
    expect(code(() => validateFields({ birthday: '--13-01' }))).toEqual({ code: 'invalid_input', field: 'fields.birthday' });
    expect(code(() => validateFields({ birthday: '1990-01-01;X=1' }))).toEqual({ code: 'invalid_input', field: 'fields.birthday' });
    expect(code(() => validateFields({ fullName: 'x'.repeat(201) }))).toEqual({ code: 'invalid_input', field: 'fields.fullName' });
    expect(code(() => validateFields({ fullName: '   ' }))).toEqual({ code: 'invalid_input', field: 'fields.fullName' });
    expect(code(() => validateFields({ phones: Array.from({ length: 21 }, () => ({ value: '1', label: null })) }))).toEqual({ code: 'invalid_input', field: 'fields.phones' });
    expect(code(() => validateFields({ addresses: [{ label: null, street: '', city: '', region: '', postalCode: '', country: '' }] }))).toEqual({ code: 'invalid_input', field: 'fields.addresses.0' });
    expect(code(() => validateFields('BEGIN:VCARD\r\nEND:VCARD'))).toEqual({ code: 'invalid_input', field: 'fields' });
    expect(hasName(validateFields({ organization: 'Acme' }))).toBe(false);
    expect(hasName(validateFields({ family: 'X' }))).toBe(true);
  });
});

/** Every field set to a hostile-but-valid value; none may create a property or a line. */
const HOSTILE: ContactFields = {
  fullName: 'Eve;type=WORK:EMAIL:evil@x.example',
  given: 'G;iven,\\n',
  family: 'Fam;ily:X-ADDRESSBOOKSERVER-MEMBER:urn:uuid:evil',
  middle: 'M\\nEMAIL:evil@x.example',
  prefix: 'P,;:',
  suffix: 'S\\\\',
  nickname: 'nick;X-ABLabel:_$!<Home>!$_',
  organization: 'Org;Dept;END:VCARD',
  department: 'D:item1.EMAIL:evil@x.example',
  title: 'T\\,;"quoted"',
  note: 'line1\nEMAIL;type=INTERNET:evil@x.example\nX-ADDRESSBOOKSERVER-MEMBER:urn:uuid:evil\nEND:VCARD\nBEGIN:VCARD',
  emails: [{ value: 'friend@example.org', label: 'x;type=WORK:EMAIL:evil@x.example' }],
  phones: [{ value: '+1 555;type=CELL:EMAIL:evil@x.example', label: 'Lab"el,with:colons;and;semis' }],
  urls: [{ value: 'https://x.example/a;b,c:d\\n', label: 'home' }],
  addresses: [{ label: 'ADR;type=WORK', street: 'S;t\\nreet', city: 'C,ity', region: 'R:egion', postalCode: '1;2', country: 'X-ADDRESSBOOKSERVER-MEMBER:urn:uuid:evil' }],
  birthday: '--02-29',
};

describe('property and line injection through every writable field (SEC-28)', () => {
  it('a new card holds exactly the expected properties and every value reads back verbatim', () => {
    const text = newCardText(validateFields(HOSTILE), UID, NOW);
    const doc = VCardDoc.parse(text);
    const names = doc.lines.map((l) => `${l.group === null ? '' : `${l.group}.`}${l.name.toUpperCase()}`);
    expect(names).toEqual([
      'BEGIN', 'VERSION', 'PRODID', 'N', 'FN', 'UID', 'X-PYRAMID-CREATED' /* D6b D-FIX-MARKER (was X-ICLOUD-MCP-BRIDGE) */, 'NICKNAME', 'TITLE', 'ORG', 'BDAY', 'NOTE',
      'item1.EMAIL', 'item1.X-ABLABEL', 'item2.TEL', 'item2.X-ABLABEL', 'URL', 'item3.ADR', 'item3.X-ABLABEL', 'REV', 'END',
    ]);
    expect(doc.lines.every((l) => l.ok)).toBe(true);
    expect(doc.find('X-ADDRESSBOOKSERVER-MEMBER')).toHaveLength(0);
    expect(doc.find('EMAIL').map((l) => l.value)).toEqual(['friend@example.org']);
    const d = readCard(doc);
    expect(d.fn).toBe(HOSTILE.fullName);
    expect(d.n).toEqual({ given: HOSTILE.given, family: HOSTILE.family, middle: HOSTILE.middle, prefix: HOSTILE.prefix, suffix: 'S\\\\' });
    expect(d.nickname).toBe(HOSTILE.nickname);
    expect(d.organization).toBe(HOSTILE.organization);
    expect(d.department).toBe(HOSTILE.department);
    expect(d.title).toBe(HOSTILE.title);
    expect(d.note).toBe(HOSTILE.note);
    expect(d.emails).toEqual([{ value: 'friend@example.org', label: 'x;type=WORK:EMAIL:evil@x.example' }]);
    expect(d.phones).toEqual(HOSTILE.phones);
    expect(d.urls).toEqual(HOSTILE.urls);
    expect(d.addresses).toEqual([{ ...HOSTILE.addresses![0]!, label: 'ADR;type=WORK' }]);
    expect(d.birthday).toBe('--02-29');
    expect(d.createdByBridge).toBe(true);
    // Every parameter in the card comes from the fixed tables.
    for (const l of doc.lines) for (const p of l.params) for (const v of p.values) expect(v).toMatch(/^[A-Za-z0-9-]+$/);
  });

  it('the same values written into an existing Apple card add no property either', () => {
    const doc = VCardDoc.parse(APPLE_CARD);
    const before = readCard(doc);
    // The identity fields of a card the bridge did not create are fill-in-only (review D-3; protection.test.ts), so
    // the hostile values go through every other writable field here.
    const nonIdentity: ContactFields = { ...HOSTILE };
    for (const k of ['fullName', 'given', 'family', 'middle', 'prefix', 'suffix', 'nickname', 'organization'] as const) delete nonIdentity[k];
    const f = validateFields({
      ...nonIdentity,
      emails: [...before.emails, { value: 'friend@example.org', label: 'x;type=WORK:EMAIL:evil@x.example' }],
      phones: [...before.phones, ...HOSTILE.phones!],
      urls: [...before.urls, ...HOSTILE.urls!],
      addresses: [...before.addresses, ...HOSTILE.addresses!],
    });
    applyFields(doc, f, NOW);
    const re = VCardDoc.parse(doc.toString());
    expect(re.lines.every((l) => l.ok)).toBe(true);
    expect(re.find('EMAIL')).toHaveLength(4);
    expect(re.find('X-ADDRESSBOOKSERVER-MEMBER')).toHaveLength(0);
    expect(re.find('END')).toHaveLength(1);
    expect(re.find('BEGIN')).toHaveLength(1);
    expect(readCard(re).note).toBe(HOSTILE.note);
  });
});

describe('writing labels and new cards', () => {
  it('writes standard labels as fixed TYPE parameters and custom labels as itemK + X-ABLabel', () => {
    const doc = VCardDoc.parse(BRIDGE_CARD);
    applyFields(doc, validateFields({
      emails: [{ value: 'a@example.org', label: 'work' }, { value: 'b@example.org', label: 'Ski club' }, { value: 'c@example.org', label: null }],
      phones: [{ value: '+1 555 0100', label: 'iphone' }, { value: '+1 555 0101', label: 'mobile' }],
    }), NOW);
    const out = doc.toString();
    expect(out).toContain('EMAIL;type=INTERNET;type=WORK:a@example.org\r\n');
    // The replaced item2 group is gone, so the next free item number is 2 again (item1 is the address).
    expect(out).toContain('item2.EMAIL;type=INTERNET:b@example.org\r\nitem2.X-ABLabel:Ski club\r\n');
    expect(out).not.toContain('Lab\r\n');
    expect(out).toContain('EMAIL;type=INTERNET:c@example.org\r\n');
    expect(out).toContain('TEL;type=IPHONE;type=CELL;type=VOICE:+1 555 0100\r\n');
    expect(out).toContain('TEL;type=CELL;type=VOICE:+1 555 0101\r\n');
    const d = readCard(VCardDoc.parse(out));
    expect(d.emails).toEqual([{ value: 'a@example.org', label: 'work' }, { value: 'b@example.org', label: 'Ski club' }, { value: 'c@example.org', label: null }]);
    expect(d.phones.map((p) => p.label)).toEqual(['iphone', 'mobile']);
  });

  it('creates a card in the §9.8 layout with CRLF, folded lines ≤ 75 octets and a derived FN', () => {
    const text = newCardText(validateFields({ given: 'Ana', family: 'Ñúñez', note: 'ü'.repeat(100) }), UID, NOW);
    const lines = text.split('\r\n');
    expect(lines.pop()).toBe('');
    expect(lines.slice(0, 7)).toEqual(['BEGIN:VCARD', 'VERSION:3.0', 'PRODID:-//icloud-mcp-bridge//EN', 'N:Ñúñez;Ana;;;', 'FN:Ana Ñúñez', `UID:${UID}`, 'X-PYRAMID-CREATED:1']);   // D6b D-FIX-MARKER (was X-ICLOUD-MCP-BRIDGE:1)
    expect(lines.at(-2)).toBe('REV:2026-11-11T12:00:00Z');
    expect(lines.at(-1)).toBe('END:VCARD');
    for (const l of lines) expect(utf8.encode(l).byteLength).toBeLessThanOrEqual(75);
    expect(text).not.toMatch(/[^\r]\n/);
    expect(unescapeText(VCardDoc.parse(text).first('NOTE')!.value)).toBe('ü'.repeat(100));
    // Only a full name: it is also put in the given name so Apple devices display it.
    expect(newCardText(validateFields({ fullName: 'Solo' }), UID, NOW)).toContain('N:;Solo;;;\r\nFN:Solo\r\n');
    expect(() => newCardText(validateFields({ fullName: 'x' }), 'not-a-uuid', NOW)).toThrowError(BridgeError);
  });

  it('clears and replaces single-valued fields; ORG keeps the untouched component', () => {
    // Bridge-created (marker added): identity fields of other cards are fill-in-only (review D-3, protection.test.ts).
    const doc = VCardDoc.parse(APPLE_CARD.replace('END:VCARD', 'X-ICLOUD-MCP-BRIDGE:1\r\nEND:VCARD'));
    applyFields(doc, validateFields({ nickname: null, organization: 'Globex', birthday: null, given: 'Zoey' }), NOW);
    const d = readCard(VCardDoc.parse(doc.toString()));
    expect(d.nickname).toBeNull();
    expect(d.birthday).toBeNull();
    expect(d.organization).toBe('Globex');
    expect(d.department).toBe('Research ; Development');
    expect(d.n.given).toBe('Zoey');
    expect(d.n.family).toBe('Müller-Lüdenscheidt');
    expect(doc.toString()).toContain('N:Müller-Lüdenscheidt;Zoey;Anne-Marie;Dr.;PhD\r\n');
  });
});

describe('flat: single-line contact values in linear time (review D-7)', () => {
  it('joins lines with the separator, trimming around every line break and dropping empty lines', () => {
    expect(flat('a \n b')).toBe('a b');
    expect(flat('a\r\n\r\n  b\rc', ', ')).toBe('a, b, c');
    expect(flat('  a\t b  ')).toBe('a\t b');
    expect(flat('\nfoo\n', ', ')).toBe('foo');
    expect(flat('')).toBe('');
  });

  it.each([
    ['spaces without a line break', ' '.repeat(300_000)],
    ['spaces then one line break', `${' '.repeat(300_000)}\n`],
    ['alternating spaces and line breaks', ' \n'.repeat(300_000)],
    ['tabs and CRs', '\t\r'.repeat(300_000)],
  ])('%s: well under 200 ms', (_label, s) => {
    const t0 = Date.now();
    flat(`x${s}y`, ', ');
    expect(Date.now() - t0).toBeLessThan(200);
  });

  it('a card with long whitespace runs in every contact point is read quickly', () => {
    const ws = ' '.repeat(60_000);
    const text = [
      'BEGIN:VCARD', 'VERSION:3.0', `N:Card;Hostile${ws};;;`, 'FN:Hostile Card', `EMAIL;type=INTERNET:x${ws}y@evil.example`,
      `TEL:+1${ws}5`, `URL:https://x${ws}`, `ADR:;;a${ws}\\n${ws}b;c${ws};;;`, `item1.EMAIL:z${ws}@x`, `item1.X-ABLabel:l${ws}x`,
      `NOTE:${ws}`, 'UID:WS', 'END:VCARD', '',
    ].join('\r\n');
    const t0 = Date.now();
    const d = readCard(VCardDoc.parse(text));
    expect(Date.now() - t0).toBeLessThan(500);
    expect(d.fn).toBe('Hostile Card');
  });
});

describe('nameKey: the comparison key for contact names (review D-3)', () => {
  it('folds case, Unicode compatibility forms, invisible characters and whitespace', () => {
    const zw = String.fromCodePoint(0x200b);
    const vs = String.fromCodePoint(0xfe0f);
    const nbsp = String.fromCodePoint(0xa0);
    expect(nameKey('  Mom ')).toBe('mom');
    expect(nameKey(`M${zw}o${vs}m`)).toBe('mom');
    expect(nameKey(`Mary${nbsp}${nbsp} Ann`)).toBe('mary ann');
    expect(nameKey(String.fromCodePoint(0xff2d, 0xff4f, 0xff4d))).toBe('mom');   // fullwidth
    expect(nameKey('Straße'.normalize())).toBe(nameKey('STRASSE'));
    expect(nameKey('Zoë')).toBe(nameKey('Zoë'));
    expect(nameKey('Mom')).not.toBe(nameKey('Mum'));
  });

  it('is linear on long hostile input', () => {
    const t0 = Date.now();
    nameKey(`${' \t'.repeat(200_000)}x${String.fromCodePoint(0x200b).repeat(200_000)}`);
    expect(Date.now() - t0).toBeLessThan(500);
  });
});
