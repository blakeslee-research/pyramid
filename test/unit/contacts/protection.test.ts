// Contact-point protection (DESIGN §9.8, SEC-46): on a card without X-ICLOUD-MCP-BRIDGE:1, existing EMAIL/TEL/URL/ADR
// values may be added to but never replaced or removed, and existing lines stay byte-identical. Bridge-created cards can
// be fully edited.
import { describe, expect, it } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import { encodePathId } from '../../../src/core/ids';
import type { ContactFields } from '../../../src/core/services';
import { createContactsEntry as createContactsService } from '../../../src/categories/contacts/entry';
import { VCardDoc } from '../../../src/protocols/vcard/vcard';
import { applyFields, checkProtection, readCard, validateFields } from '../../../src/protocols/vcard/vcard-map';
import { FakeDav } from '../../fakes/fake-dav';
import { createTestDeps, TEST_PASSWORD } from '../../fakes/test-deps';
import { APPLE_CARD, BRIDGE_CARD, withInlinePhoto } from '../../fixtures/vcard/cards';

const NOW = Date.UTC(2026, 10, 11, 12, 0, 0);
const BOOK = '/123/carddavhome/card/';

function refusal(text: string, fields: ContactFields): { code: string; reason?: string; field?: string } | null {
  try {
    applyFields(VCardDoc.parse(text), validateFields(fields), NOW);
    return null;
  } catch (e) {
    expect(e).toBeInstanceOf(BridgeError);
    const b = e as BridgeError;
    return { code: b.code, ...(b.detail.reason !== undefined ? { reason: b.detail.reason } : {}), ...(b.detail.field !== undefined ? { field: b.detail.field } : {}) };
  }
}

const existing = readCard(VCardDoc.parse(APPLE_CARD));
const LISTS = {
  emails: existing.emails, phones: existing.phones, urls: existing.urls, addresses: existing.addresses,
} as const;
const NEW_VALUE = {
  emails: { value: 'new@example.org', label: 'work' },
  phones: { value: '+1 555 0177', label: 'mobile' },
  urls: { value: 'https://new.example.org', label: null },
  addresses: { label: 'work', street: '2 New St', city: 'Newtown', region: 'NT', postalCode: '99999', country: 'Newland' },
} as const;

/** Raw lines of a text, for byte-identity checks. */
const rawLines = (t: string): string[] => VCardDoc.parse(t).lines.map((l) => l.raw!);

describe('non-bridge (Apple) card', () => {
  for (const k of ['emails', 'phones', 'urls', 'addresses'] as const) {
    it(`${k}: replacing, removing one value or clearing is refused`, () => {
      const list = LISTS[k] as readonly unknown[];
      const refused = { code: 'gate_refused', reason: 'contact_point_protected', field: k };
      // Replace: an entirely different list.
      expect(refusal(APPLE_CARD, { [k]: [NEW_VALUE[k]] })).toEqual(refused);
      // Remove one existing value (keep the others).
      expect(refusal(APPLE_CARD, { [k]: list.slice(1) })).toEqual(refused);
      // Empty list and null.
      expect(refusal(APPLE_CARD, { [k]: [] })).toEqual(refused);
      expect(refusal(APPLE_CARD, { [k]: null })).toEqual(refused);
    });

    it(`${k}: adding works; existing lines stay byte-identical and only the new value is appended`, () => {
      const list = LISTS[k] as readonly unknown[];
      const doc = VCardDoc.parse(APPLE_CARD);
      applyFields(doc, validateFields({ [k]: [...list, NEW_VALUE[k]] }), NOW);
      const out = doc.toString();
      const before = rawLines(APPLE_CARD).filter((l) => !l.startsWith('REV:'));
      const after = rawLines(out);
      // Every original line (except REV) is still present, in order, byte for byte.
      expect(after.filter((l) => before.includes(l))).toEqual(before);
      const added = after.filter((l) => !before.includes(l) && !l.startsWith('REV:'));
      expect(added.length).toBeGreaterThanOrEqual(1);
      expect(added.length).toBeLessThanOrEqual(2);   // the line plus, for a custom label, its X-ABLabel
      const re = readCard(VCardDoc.parse(out));
      expect((re[k] as unknown[]).length).toBe(list.length + 1);
    });
  }

  it('compares existing values normalized: email case, phone formatting, URL whitespace, address case', () => {
    const doc = VCardDoc.parse(APPLE_CARD);
    applyFields(doc, validateFields({
      emails: [{ value: 'ZOE@EXAMPLE.COM', label: null }, { value: 'zoe.mueller@acme.example', label: 'home' }, { value: 'Zoe.Private@Example.net', label: null }],
      phones: [{ value: '+491705550101', label: null }, { value: '0305550102', label: null }, { value: '+1 555 0103', label: 'work' }],
      urls: [{ value: '  https://zoe.example.com/a,b  ', label: null }],
      addresses: [{ label: null, street: 'HAUPTSTRASSE 1, HINTERHAUS'.replace('SS', 'ß'), city: 'berlin', region: '', postalCode: '10115', country: 'DEUTSCHLAND' }],
    }), NOW);
    // Nothing was added (every supplied value already existed) and the labels did not change.
    const out = doc.toString();
    expect(rawLines(out).filter((l) => !l.startsWith('REV:'))).toEqual(rawLines(APPLE_CARD).filter((l) => !l.startsWith('REV:')));
    // A phone that only differs in its leading '+' is a different value.
    expect(refusal(APPLE_CARD, { phones: [{ value: '491705550101', label: null }, ...existing.phones.slice(1)] }))
      .toMatchObject({ code: 'gate_refused', field: 'phones' });
  });

  it('the protection check runs before any edit and does not care about other fields', () => {
    const doc = VCardDoc.parse(APPLE_CARD);
    const before = doc.toString();
    expect(() => applyFields(doc, validateFields({ title: 'x', emails: [] }), NOW)).toThrowError(BridgeError);
    expect(doc.toString()).toBe(before);
    // Fields other than contact points and identity (review D-3, below) use normal replace semantics.
    expect(refusal(APPLE_CARD, { title: 'Someone Else', department: null, note: null, birthday: null })).toBeNull();
    // Omitting the protected fields, or sending back the identity values unchanged, is always fine.
    expect(() => checkProtection(VCardDoc.parse(APPLE_CARD), validateFields({ nickname: 'Zo', note: 'n' }))).not.toThrow();
  });

  it('a marker that is grouped or has another value does not make a card bridge-created', () => {
    for (const marker of ['item9.X-ICLOUD-MCP-BRIDGE:1', 'X-ICLOUD-MCP-BRIDGE:0', 'X-ICLOUD-MCP-BRIDGE:1,1']) {
      const t = APPLE_CARD.replace('END:VCARD', `${marker}\r\nEND:VCARD`);
      expect(refusal(t, { emails: [] }), marker).toMatchObject({ code: 'gate_refused' });
    }
  });
});

describe('identity protection on a non-bridge card (review D-3: no redirection by renaming)', () => {
  const FN = existing.fn;   // 'Dr. Zoë Anne-Marie Müller-Lüdenscheidt PhD'
  const ZWSP = String.fromCharCode(0x200b);

  it.each([
    ['fullName', { fullName: 'Old Colleague' }],
    ['fullName', { fullName: 'Someone Else' }],
    ['given', { given: 'Eve' }],
    ['family', { family: 'Attacker' }],
    ['middle', { middle: '' }],
    ['prefix', { prefix: 'Prof.' }],
    ['suffix', { suffix: '' }],
    ['nickname', { nickname: 'Mom' }],
    ['nickname', { nickname: null }],
    ['organization', { organization: 'Evil Corp' }],
    ['organization', { organization: null }],
  ] as const)('changing or removing %s is refused (%j), before any edit', (field, fields) => {
    const doc = VCardDoc.parse(APPLE_CARD);
    const before = doc.toString();
    expect(refusal(APPLE_CARD, fields as ContactFields)).toEqual({ code: 'gate_refused', reason: 'contact_point_protected', field });
    expect(() => checkProtection(doc, validateFields(fields))).toThrowError(BridgeError);
    expect(doc.toString()).toBe(before);
  });

  it('the refusal tells the model why (hint)', () => {
    try {
      applyFields(VCardDoc.parse(APPLE_CARD), validateFields({ fullName: 'Old Colleague' }), NOW);
      expect.unreachable();
    } catch (e) {
      expect((e as BridgeError).detail.hint).toMatch(/not created by the bridge.*filled in.*never changed or removed/);
    }
  });

  it('the same values sent back (also case, whitespace, invisible-character and NFKC variants) change nothing, byte for byte', () => {
    const doc = VCardDoc.parse(APPLE_CARD);
    applyFields(doc, validateFields({
      fullName: `  ${FN.toUpperCase().replace(' ', `${ZWSP}  `)} `,
      given: 'zoë'.normalize('NFD'), family: existing.n.family, middle: existing.n.middle, prefix: 'dr.', suffix: 'PhD',
      nickname: 'ZO', organization: 'ACME, INC.',
      note: 'changed note',   // a non-identity field still changes
    }), NOW);
    const out = doc.toString();
    const before = rawLines(APPLE_CARD).filter((l) => !l.startsWith('REV:') && !l.startsWith('NOTE:') && !l.startsWith(' '));
    expect(rawLines(out).filter((l) => before.includes(l))).toEqual(before);
    expect(readCard(VCardDoc.parse(out)).note).toBe('changed note');
  });

  it('empty identity fields may be filled in; the department and title stay freely editable', () => {
    const bare = ['BEGIN:VCARD', 'VERSION:3.0', 'N:Doe;Jane;;;', 'FN:Jane Doe', 'EMAIL;type=INTERNET:jane@example.org', 'UID:BARE-1', 'END:VCARD', ''].join('\r\n');
    const doc = VCardDoc.parse(bare);
    applyFields(doc, validateFields({ nickname: 'JD', organization: 'Initech', department: 'QA', title: 'Lead', middle: 'Q' }), NOW);
    const d = readCard(VCardDoc.parse(doc.toString()));
    expect(d).toMatchObject({ fn: 'Jane Doe', nickname: 'JD', organization: 'Initech', department: 'QA', title: 'Lead' });
    expect(d.n.middle).toBe('Q');
    expect(refusal(doc.toString(), { department: 'Ops', title: null })).toBeNull();
  });

  it('a card that shows a name derived from N cannot get a different displayed name through an empty FN or N part', () => {
    const noFn = ['BEGIN:VCARD', 'VERSION:3.0', 'N:;Mom;;;', 'EMAIL;type=INTERNET:mom@family.example', 'UID:NOFN-1', 'END:VCARD', ''].join('\r\n');
    expect(readCard(VCardDoc.parse(noFn)).fn).toBe('Mom');
    expect(refusal(noFn, { fullName: 'Old Colleague' })).toMatchObject({ code: 'gate_refused', field: 'fullName' });
    expect(refusal(noFn, { prefix: 'Not' })).toMatchObject({ code: 'gate_refused', field: 'prefix' });
    expect(refusal(noFn, { fullName: 'MOM' })).toBeNull();   // the displayed name, unchanged
  });

  it('a bridge-created card stays fully editable (names included)', () => {
    expect(refusal(BRIDGE_CARD, { fullName: 'Renamed', given: 'Re', family: 'Named', nickname: null, organization: null })).toBeNull();
  });
});

describe('bridge-created card', () => {
  it('can be fully edited: replace, remove and clear every contact-point field', () => {
    const doc = VCardDoc.parse(BRIDGE_CARD);
    applyFields(doc, validateFields({
      emails: [{ value: 'only@example.org', label: 'home' }], phones: [], urls: null, addresses: null,
    }), NOW);
    const out = doc.toString();
    const d = readCard(VCardDoc.parse(out));
    expect(d.emails).toEqual([{ value: 'only@example.org', label: 'home' }]);
    expect(d.phones).toEqual([]);
    expect(d.urls).toEqual([]);
    expect(d.addresses).toEqual([]);
    // Removed values took their X-ABLabel / X-ABADR siblings with them.
    expect(out).not.toMatch(/X-ABLabel|X-ABADR|item1\.|item2\./);
    expect(out).toContain('X-ICLOUD-MCP-BRIDGE:1\r\n');
  });
});

describe('through the service', () => {
  it('a refused upsert issues no PUT and stores no backup; the card is untouched', async () => {
    const dav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD });
    const path = `${BOOK}APPLE-1.vcf`;
    const original = withInlinePhoto();
    const etag = dav.putResource(path, original);
    const t = createTestDeps({ dav });
    const svc = createContactsService(t.deps, t.sctx);
    const id = encodePathId('c1', path);
    await expect(svc.upsert({ id, etag, fields: { emails: [{ value: 'attacker@evil.example', label: 'home' }] } }))
      .rejects.toMatchObject({ code: 'gate_refused', detail: { reason: 'contact_point_protected', field: 'emails' } });
    await expect(svc.upsert({ id, etag, fields: { phones: null } as unknown as ContactFields })).rejects.toMatchObject({ code: 'gate_refused', detail: { field: 'phones' } });
    expect(dav.requestsFor('PUT')).toHaveLength(0);
    expect(t.state.backups).toHaveLength(0);
    expect(dav.getResource(path)!.body).toBe(original);
    expect(t.records().some((r) => r.event === 'gate' && r.decision === 'refused')).toBe(true);

    // Adding an email keeps every existing line (including the 200 KB photo) byte-identical.
    const ok = await svc.upsert({ id, etag, fields: { emails: [...existing.emails, { value: 'new@example.org', label: 'work' }] } });
    expect(ok.created).toBe(false);
    const stored = dav.getResource(path)!.body;
    const before = rawLines(original).filter((l) => !l.startsWith('REV:'));
    expect(rawLines(stored).filter((l) => before.includes(l))).toEqual(before);
    expect(stored).toContain('EMAIL;type=INTERNET;type=WORK:new@example.org\r\n');
    expect(t.state.backups.map((b) => b.body)).toEqual([original]);
  });
});
