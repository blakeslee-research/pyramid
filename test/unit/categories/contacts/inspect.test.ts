// The `vcard-contact` inspector (src/categories/contacts/inspect.ts; D4c-contacts plan §3; SEC-46, SEC-113).
//
// What is proven here:
//  1. Registration and the framework's mapping: the production registry holds it, needsOutbound is false, every refusal
//     reaches the client as internal{inspector_refused} with the rule named by its reason.
//  2. Bodies the old update code writes pass: the real applyFields on foreign and on gateway-created cards (adds, fills,
//     department changes, clears on own cards, custom labels, folded and grouped lines). (The comparison harness runs
//     every old-path update body of its scenarios through the inspector too.)
//  3. Rule 1 (unparseable), rule 2 (provenance lines byte-equal, in order) and rule 3 (contact points and UID kept on a
//     foreign card), each with its edges; the stated limit (identity lines are not checked).
//  4. parse's output and totality; linear work on a large card (the work meter, never a clock).
import { describe, expect, it } from 'vitest';
import { vcardContactInspector as S } from '../../../../src/categories/contacts/inspect';
import type { InspectedRequest, InspectionContext, Json } from '../../../../src/gateway/contract';
import { INSPECTORS, runInspector } from '../../../../src/gateway/inspect';
import { VCardDoc } from '../../../../src/protocols/vcard/vcard';
import { applyFields, validateFields } from '../../../../src/protocols/vcard/vcard-map';

const ch = (n: number): string => String.fromCharCode(n);
const CRLF = ch(13) + ch(10);
const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const card = (...lines: string[]): string => ['BEGIN:VCARD', 'VERSION:3.0', ...lines, 'END:VCARD'].join(CRLF) + CRLF;
const NOW = Date.UTC(2026, 10, 17, 9, 0, 0);
const PATH = '/123/carddavhome/card/ABC.vcf';

const FOREIGN = card(
  'PRODID:-//Apple Inc.//iOS 18.0//EN',
  'N:Appleseed;Johnny;;;',
  'FN:Johnny Appleseed',
  'ORG:Apple;Sales',
  'item1.EMAIL;type=INTERNET;type=pref:johnny@example.com',
  'item1.X-ABLabel:_$!<Other>!$_',
  'EMAIL;type=INTERNET;type=HOME:j@home.example',
  'TEL;type=CELL;type=VOICE;type=pref:+1 (555) 010-0000',
  'TEL:5550101',
  'item2.ADR;type=HOME;type=pref:;;1 Infinite Loop;Cupertino;CA;95014;United States',
  'item2.X-ABADR:us',
  'URL;type=WORK:https://example.com/a-very-long-path-that-goes-on-and-on-so-that-the-line-is-folded-somewhere',
  'IMPP;X-SERVICE-TYPE=Jabber:xmpp:johnny@example.com',
  'BDAY;value=date:1604-04-01',
  'NOTE:An imported card',
  'UID:4F1D2E3C-0000-4000-8000-000000000001',
);
const OWN = card(
  'PRODID:-//icloud-mcp-bridge//EN', 'N:Doe;Jane;;;', 'FN:Jane Doe', 'UID:0B5E5A5E-0000-4000-8000-000000000002',
  'X-ICLOUD-MCP-BRIDGE:1', 'EMAIL;type=INTERNET:jane@example.com', 'TEL;type=CELL;type=VOICE:+15550102',
);

const cxOf = (snapshot: Json | null): InspectionContext => ({ outbound: null, self: new Set(), snapshot, resolved: new Set(), composed: new Set() });
const reqOf = (body: string | Uint8Array | null): InspectedRequest =>
  ({ route: 'card-put', method: 'PUT', path: PATH, query: {}, body: typeof body === 'string' ? enc(body) : body });
const snap = (text: string): Json | null => S.parse!(enc(text));
const check = (snapshotText: string, body: string | Uint8Array | null): unknown => S.check(reqOf(body), cxOf(snap(snapshotText)));
const OK = { ok: true };
const NO = (reason: string): unknown => ({ ok: false, reason });

/** The foreign card's existing contact points: a supplied list must keep them all (checkProtection). */
const EMAILS = [{ value: 'johnny@example.com', label: null }, { value: 'j@home.example', label: null }];
const PHONES = [{ value: '+1 (555) 010-0000', label: null }, { value: '5550101', label: null }];
const ADDRESS = { label: null, street: '1 Infinite Loop', city: 'Cupertino', region: 'CA', postalCode: '95014', country: 'United States' };
const URLS = [{ value: 'https://example.com/a-very-long-path-that-goes-on-and-on-so-that-the-line-is-folded-somewhere', label: null }];

/** The old update's edit (applyFields at 60195b3, a shared module): parse, edit, serialise. */
function oldEdit(text: string, fields: unknown): string {
  const doc = VCardDoc.parse(text);
  applyFields(doc, validateFields(fields), NOW);
  return doc.toString();
}
const replaceLine = (text: string, from: string, to: string): string => {
  expect(text.includes(from)).toBe(true);
  return text.replace(from, to);
};

describe('vcard-contact: registration and the framework mapping', () => {
  it('is registered in the production registry, format vcard, needsOutbound false', () => {
    expect(INSPECTORS.ids).toContain('vcard-contact');
    expect(S.id).toBe('vcard-contact');
    expect(S.format).toBe('vcard');
    expect(S.needsOutbound).toBe(false);
    expect(Object.isFrozen(S)).toBe(true);
  });

  it('each refusal reaches the client as internal{inspector_refused}, its reason the log rule', () => {
    const run = (body: string): unknown => {
      const o = runInspector(INSPECTORS, 'vcard-contact', { route: 'card-put', method: 'PUT', pathname: PATH, query: {}, body: enc(body) },
        { outbound: null, self: [], snapshot: snap(FOREIGN), resolved: [], composed: [] }, () => 0);
      return o.ok ? 'ok' : { code: o.error.code, reason: o.error.detail.reason, rule: o.rule };
    };
    expect(run(oldEdit(FOREIGN, { emails: [...EMAILS, { value: 'new@example.com', label: 'work' }] }))).toBe('ok');
    expect(run('not a card')).toEqual({ code: 'internal', reason: 'inspector_refused', rule: 'unparseable' });
    expect(run(replaceLine(FOREIGN, 'NOTE:', 'X-PYRAMID-CREATED:1\r\nNOTE:'))).toEqual({ code: 'internal', reason: 'inspector_refused', rule: 'forbidden_field' });
    expect(run(replaceLine(FOREIGN, 'TEL:5550101\r\n', ''))).toEqual({ code: 'internal', reason: 'inspector_refused', rule: 'body_mismatch' });
  });
});

describe('vcard-contact: the old update code\'s bodies pass', () => {
  const FOREIGN_EDITS: [string, unknown][] = [
    ['add an email with a standard label', { emails: [...EMAILS, { value: 'new@example.com', label: 'work' }] }],
    ['add a phone with a custom label (new item group)', { phones: [...PHONES, { value: '+1 555 010 0009', label: 'Boat' }] }],
    ['add an address and a URL', { addresses: [ADDRESS, { label: 'work', street: '2 Main St', city: 'X', region: '', postalCode: '', country: '' }], urls: [...URLS, { value: 'https://new.example', label: null }] }],
    ['the same contact points again (nothing appended)', { emails: EMAILS, phones: PHONES, addresses: [ADDRESS], urls: URLS }],
    ['fill an empty N component and change the department (N and ORG re-rendered)', { middle: 'Q', department: 'Marketing' }],
    ['the same full name (no-op) and a note, title, birthday without a year', { fullName: 'Johnny Appleseed', note: 'line 1\nline 2', title: 'CTO', birthday: '--05-06' }],
    ['clear the note and the birthday', { note: null, birthday: null }],
  ];
  for (const [name, fields] of FOREIGN_EDITS) {
    it(`foreign card: ${name}`, () => expect(check(FOREIGN, oldEdit(FOREIGN, fields))).toEqual(OK));
  }

  it('own (marked) card: plain replace of every contact point, rename, clear', () => {
    expect(check(OWN, oldEdit(OWN, { emails: [{ value: 'other@example.com', label: 'home' }], phones: null, fullName: 'Janet Doe' }))).toEqual(OK);
    expect(check(OWN, oldEdit(OWN, { emails: null, urls: null, addresses: null }))).toEqual(OK);
  });

  it('a pyramid-marked card, and a card with a grouped marker line (not a marker, kept as it is)', () => {
    const pyr = OWN.replace('X-ICLOUD-MCP-BRIDGE:1', 'X-PYRAMID-CREATED:1');
    expect(check(pyr, oldEdit(pyr, { emails: null }))).toEqual(OK);
    const grouped = FOREIGN.replace('NOTE:', 'item9.X-PYRAMID-CREATED:1\r\nNOTE:');
    expect(check(grouped, oldEdit(grouped, { emails: [...EMAILS, { value: 'x@example.com', label: null }] }))).toEqual(OK);
  });

  it('an LF-only card with folded lines and a tab fold', () => {
    const lf = FOREIGN.replaceAll(CRLF, '\n').replace('NOTE:An imported card', 'NOTE:An imported\n\tcard');
    expect(check(lf, oldEdit(lf, { phones: [...PHONES, { value: '+15550199', label: 'home' }] }))).toEqual(OK);
  });
});

describe('vcard-contact: rule 1, unparseable', () => {
  it.each([
    ['a missing body', null],
    ['invalid UTF-8', new Uint8Array([...enc(FOREIGN.slice(0, 40)), 0xff, 0xfe, ...enc(FOREIGN.slice(40))])],
    ['not a card', 'hello'],
    ['two cards', FOREIGN + FOREIGN],
    ['VERSION 4.0', FOREIGN.replace('VERSION:3.0', 'VERSION:4.0')],
    ['an unparseable line inside', FOREIGN.replace('NOTE:', 'garbage line\r\nNOTE:')],
  ] as [string, string | Uint8Array | null][])('%s', (_n, body) => expect(check(FOREIGN, body)).toEqual(NO('unparseable')));

  it('a missing or malformed snapshot summary', () => {
    const body = oldEdit(FOREIGN, { note: 'x' });
    for (const s of [null, 'x', [], {}, { provenance: false, markers: [], kept: [1] }, { provenance: 'no', markers: [], kept: [] }] as Json[]) {
      expect(S.check(reqOf(body), cxOf(s))).toEqual(NO('unparseable'));
    }
  });
});

describe('vcard-contact: rule 2, provenance lines byte-equal and in order', () => {
  const marked2 = card('FN:A', 'X-ICLOUD-MCP-BRIDGE:1', 'NOTE:x', 'X-PYRAMID-CREATED:1', 'UID:U');
  it.each([
    ['a marker added to a foreign card', FOREIGN, replaceLine(FOREIGN, 'NOTE:', 'X-PYRAMID-CREATED:1\r\nNOTE:')],
    ['a grouped marker added', FOREIGN, replaceLine(FOREIGN, 'NOTE:', 'item7.X-ICLOUD-MCP-BRIDGE:1\r\nNOTE:')],
    ['a marker with another value added', FOREIGN, replaceLine(FOREIGN, 'NOTE:', 'x-pyramid-created:0\r\nNOTE:')],
    ['the marker removed from an own card', OWN, replaceLine(OWN, 'X-ICLOUD-MCP-BRIDGE:1\r\n', '')],
    ['the old marker swapped for the new', OWN, replaceLine(OWN, 'X-ICLOUD-MCP-BRIDGE:1', 'X-PYRAMID-CREATED:1')],
    ['the marker\'s case changed', OWN, replaceLine(OWN, 'X-ICLOUD-MCP-BRIDGE:1', 'x-icloud-mcp-bridge:1')],
    ['the marker refolded', OWN, replaceLine(OWN, 'X-ICLOUD-MCP-BRIDGE:1', 'X-ICLOUD-MCP-BRI\r\n DGE:1')],
    ['the marker\'s line end changed', OWN, replaceLine(OWN, 'X-ICLOUD-MCP-BRIDGE:1\r\n', 'X-ICLOUD-MCP-BRIDGE:1\n')],
    ['two markers reordered', marked2, marked2.replace('X-ICLOUD-MCP-BRIDGE:1\r\nNOTE:x\r\nX-PYRAMID-CREATED:1', 'X-PYRAMID-CREATED:1\r\nNOTE:x\r\nX-ICLOUD-MCP-BRIDGE:1')],
    ['a marker duplicated', OWN, replaceLine(OWN, 'X-ICLOUD-MCP-BRIDGE:1\r\n', 'X-ICLOUD-MCP-BRIDGE:1\r\nX-ICLOUD-MCP-BRIDGE:1\r\n')],
  ])('%s is refused forbidden_field', (_n, before, after) => expect(check(before, after)).toEqual(NO('forbidden_field')));

  it('markers kept in place while other lines move pass', () => {
    expect(check(marked2, marked2.replace('NOTE:x', 'NOTE:y\r\nTITLE:z'))).toEqual(OK);
  });
});

describe('vcard-contact: rule 3, contact points and UID kept on a foreign card', () => {
  it.each([
    ['an email removed', replaceLine(FOREIGN, 'EMAIL;type=INTERNET;type=HOME:j@home.example\r\n', '')],
    ['an email redirected', replaceLine(FOREIGN, 'j@home.example', 'j@evil.example')],
    ['a phone\'s parameters changed', replaceLine(FOREIGN, 'TEL:5550101', 'TEL;type=WORK:5550101')],
    ['a grouped email moved to another group', replaceLine(FOREIGN, 'item1.EMAIL', 'item8.EMAIL')],
    ['the group prefix dropped', replaceLine(FOREIGN, 'item2.ADR', 'ADR')],
    ['an address changed', replaceLine(FOREIGN, 'Cupertino', 'Palo Alto')],
    ['the IMPP removed', replaceLine(FOREIGN, 'IMPP;X-SERVICE-TYPE=Jabber:xmpp:johnny@example.com\r\n', '')],
    ['the UID changed', replaceLine(FOREIGN, '000000000001', '000000000009')],
    ['the URL line dropped', FOREIGN.split(CRLF).filter((l) => !l.startsWith('URL')).join(CRLF)],
  ])('%s is refused body_mismatch', (_n, after) => expect(check(FOREIGN, after)).toEqual(NO('body_mismatch')));

  it('counted: of two equal lines, both must stay', () => {
    const twice = FOREIGN.replace('TEL:5550101', 'TEL:5550101\r\nTEL:5550101');
    expect(check(twice, twice)).toEqual(OK);
    expect(check(twice, FOREIGN)).toEqual(NO('body_mismatch'));
  });

  it('order, folding and line ends of a kept line are not required; blank contact points are not kept', () => {
    const lines = FOREIGN.split(CRLF);
    const tel = lines.findIndex((l) => l === 'TEL:5550101');
    const moved = [...lines.slice(0, tel), ...lines.slice(tel + 1, -2), 'TEL:5550101', ...lines.slice(-2)].join(CRLF);
    expect(check(FOREIGN, moved)).toEqual(OK);
    expect(check(FOREIGN, replaceLine(FOREIGN, 'TEL:5550101', 'TEL:5550\r\n 101'))).toEqual(OK);
    expect(check(FOREIGN, FOREIGN.replaceAll(CRLF, '\n'))).toEqual(OK);
    const blank = FOREIGN.replace('NOTE:', 'EMAIL;type=INTERNET: \r\nTEL:\r\nNOTE:');
    expect(check(blank, FOREIGN)).toEqual(OK);
  });

  it('a card that is gateway-created is not held to rule 3; a grouped or wrong-valued marker does not make it so', () => {
    expect(check(OWN, replaceLine(OWN, 'EMAIL;type=INTERNET:jane@example.com\r\n', ''))).toEqual(OK);
    const fake = FOREIGN.replace('NOTE:', 'item9.X-PYRAMID-CREATED:1\r\nX-ICLOUD-MCP-BRIDGE:0\r\nNOTE:');
    expect(check(fake, replaceLine(fake, 'TEL:5550101\r\n', ''))).toEqual(NO('body_mismatch'));
  });

  it('stated limit: identity lines (FN, N, NICKNAME, ORG) are not checked here', () => {
    expect(check(FOREIGN, replaceLine(FOREIGN, 'FN:Johnny Appleseed', 'FN:Someone Else'))).toEqual(OK);
    expect(check(FOREIGN, replaceLine(FOREIGN, 'ORG:Apple;Sales\r\n', ''))).toEqual(OK);
  });
});

describe('vcard-contact: parse', () => {
  it('summarises provenance, markers and kept lines', () => {
    expect(snap(OWN)).toEqual({ provenance: true, markers: ['X-ICLOUD-MCP-BRIDGE:1\r\n'], kept: [] });
    const f = snap(FOREIGN) as { provenance: boolean; markers: string[]; kept: string[] };
    expect(f.provenance).toBe(false);
    expect(f.markers).toEqual([]);
    expect(f.kept).toHaveLength(8);
    expect(f.kept).toContain('item1.EMAIL;type=INTERNET;type=pref:johnny@example.com');
    expect(f.kept.find((k) => k.startsWith('URL'))).not.toMatch(/[\r\n]/);
  });

  it('is total: any bytes give a summary (lenient, as the old reader), a byte-order mark is dropped, and it is deterministic', () => {
    for (const b of [new Uint8Array(), enc('x'), new Uint8Array([0xff, 0x00, 0xc3]), enc(FOREIGN + FOREIGN)]) {
      const p = S.parse!(b);
      expect(p).not.toBeNull();
      expect(S.parse!(b)).toEqual(p);
    }
    expect(S.parse!(new Uint8Array([0xef, 0xbb, 0xbf, ...enc(OWN)]))).toEqual(snap(OWN));
  });
});

describe('vcard-contact: linear work', () => {
  type Meter = { steps: number };
  const parseM = S.parse as unknown as (b: Uint8Array, m: Meter) => Json | null;
  const checkM = S.check as unknown as (r: InspectedRequest, cx: InspectionContext, m: Meter) => unknown;
  const big = (n: number): string => card('FN:Big', 'UID:BIG', ...Array.from({ length: n }, (_v, i) => `EMAIL;type=INTERNET:person${i}@example.com`));
  const work = (n: number): number => {
    const text = big(n);
    const m = { steps: 0 };
    const s = parseM(enc(text), m);
    expect(checkM(reqOf(text), cxOf(s), m)).toEqual(OK);
    return m.steps;
  };

  it('twice the card costs at most 2.2 times the work; a 4 MiB card is checked', () => {
    const a = work(20_000);
    const b = work(40_000);
    expect(b / a).toBeLessThan(2.2);
    expect(b / 40_000).toBeLessThan(10);
    const huge = big(100_000);
    expect(huge.length).toBeGreaterThan(4_000_000);
    expect(S.check(reqOf(huge), cxOf(snap(huge)))).toEqual(OK);
  });
});
