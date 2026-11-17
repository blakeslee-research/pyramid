// Line-preserving vCard 3.0 reader/editor (DESIGN §9.8; SEC-28).
import { describe, expect, it } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import {
  components, escapeText, foldLine, newLine, parseContentLine, parseLines, renderLine, splitEscaped, stripPhoto, typeValues,
  unescapeText, VCardDoc,
} from '../../../src/protocols/vcard/vcard';
import { applyFields, readCard, validateFields } from '../../../src/protocols/vcard/vcard-map';
import { APPLE_CARD, BRIDGE_CARD, GROUP_CARD, withInlinePhoto } from '../../fixtures/vcard/cards';

const utf8 = new TextEncoder();
const NOW = Date.UTC(2026, 10, 11, 12, 0, 0);

/** Physical lines of a text without terminators. */
const physical = (t: string): string[] => t.split('\r\n').filter((_, i, a) => i < a.length - 1 || a[i] !== '');

function rawLines(text: string): string[] {
  return VCardDoc.parse(text).lines.map((l) => l.raw ?? '');
}

describe('parsing and round-trips', () => {
  it('writes every realistic Apple card back byte-for-byte when nothing is edited', () => {
    for (const t of [APPLE_CARD, GROUP_CARD, BRIDGE_CARD, withInlinePhoto()]) {
      expect(VCardDoc.parse(t).toString()).toBe(t);
    }
  });

  it('preserves LF-only, CR-only and mixed line endings, blank lines and a missing final terminator', () => {
    const lf = APPLE_CARD.replace(/\r\n/g, '\n');
    expect(VCardDoc.parse(lf).toString()).toBe(lf);
    const mixed = 'BEGIN:VCARD\r\nVERSION:3.0\nFN:A\r\n\r\nNOTE:x\r\n y\rEND:VCARD';
    expect(VCardDoc.parse(mixed).toString()).toBe(mixed);
    const doc = VCardDoc.parse(mixed);
    expect(doc.first('NOTE')!.value).toBe('xy');
  });

  it('unfolds continuation lines (space or tab) including folded UTF-8 text', () => {
    const doc = VCardDoc.parse(APPLE_CARD);
    expect(unescapeText(doc.first('TITLE')!.value)).toBe('Leiterin der Abteilung für Grundlagenforschung und Entwicklung neuartiger Materialien – Zweigstelle Köln');
    expect(unescapeText(doc.first('NOTE')!.value)).toBe(
      'Line one\nLine two with a comma, a semicolon; and a backslash \\ in it. This note is long enough that Apple folded it across several physical lines of the card.');
    expect(VCardDoc.parse('BEGIN:VCARD\r\nNOTE:a\r\n\tb\r\nEND:VCARD\r\n').first('NOTE')!.value).toBe('ab');
  });

  it('parses groups, original casing, multiple TYPE parameters, bare and quoted parameters', () => {
    const doc = VCardDoc.parse(APPLE_CARD);
    const tel = doc.find('TEL')[0]!;
    expect(typeValues(tel)).toEqual(['IPHONE', 'CELL', 'VOICE', 'PREF']);
    const email = doc.find('email')[0]!;
    expect(email.group).toBe('item1');
    expect(doc.abLabel(email)).toBe('_$!<Home>!$_');
    const custom = doc.find('X-CUSTOM-THING')[0]!;
    expect(custom.name).toBe('x-custom-thing');
    expect(custom.params).toEqual([{ name: 'X-Param', values: ['quoted:value;x'] }]);
    expect(custom.value).toBe('kept as is\\, verbatim');
    expect(parseContentLine('TEL;HOME;type=a,b:1')).toEqual({ group: null, name: 'TEL', params: [{ name: null, values: ['HOME'] }, { name: 'type', values: ['a', 'b'] }], value: '1' });
    expect(parseContentLine('no colon here')).toBeNull();
    expect(parseContentLine('X;P="unterminated:x')).toBeNull();
    expect(parseLines('garbage\r\n')[0]!.ok).toBe(false);
  });

  it('splits N/ADR/ORG on unescaped semicolons and unescapes components', () => {
    const doc = VCardDoc.parse(APPLE_CARD);
    expect(components(doc.first('ORG')!.value)).toEqual(['Acme, Inc.', 'Research ; Development']);
    expect(components(doc.first('ADR')!.value)).toEqual(['', '', 'Hauptstraße 1\nHinterhaus', 'Berlin', '', '10115', 'Deutschland']);
    expect(splitEscaped('a\\;b;c\\\\;d', ';')).toEqual(['a\\;b', 'c\\\\', 'd']);
  });
});

describe('escaping', () => {
  it('escapes backslash, newlines, commas and semicolons and reverses it', () => {
    expect(escapeText('a\\b\r\nc\nd\re,f;g:h')).toBe('a\\\\b\\nc\\nd\\ne\\,f\\;g:h');
    for (const s of ['plain', 'x;y,z', 'back\\slash\\n', 'multi\nline\n', 'ümlaut 😀']) {
      expect(unescapeText(escapeText(s))).toBe(s);
    }
    expect(unescapeText('a\\Nb\\:c')).toBe('a\nb:c');
  });

  it('turns every CR/LF in a value into a two-character escape, so a value can never start a new line', () => {
    const hostile = '\r\nATTENDEE:mailto:x\r\nEMAIL:evil@x.example\nX-ADDRESSBOOKSERVER-MEMBER:urn:uuid:evil';
    const e = escapeText(hostile);
    expect(e).not.toMatch(/[\r\n]/);
    const text = VCardDoc.parse(BRIDGE_CARD);
    text.insertBeforeEnd([newLine('NOTE', e)]);
    const reparsed = VCardDoc.parse(text.toString());
    expect(reparsed.find('ATTENDEE')).toHaveLength(0);
    expect(reparsed.find('X-ADDRESSBOOKSERVER-MEMBER')).toHaveLength(0);
    expect(reparsed.find('EMAIL')).toHaveLength(2);
    expect(unescapeText(reparsed.first('NOTE')!.value)).toBe(hostile.replace(/\r\n|\r/g, '\n'));
  });
});

describe('folding and rendering', () => {
  it('folds at 75 octets with CRLF + space and never splits a UTF-8 sequence', () => {
    const value = `NOTE:${'äöü€😀abc'.repeat(40)}`;
    const folded = foldLine(value);
    expect(folded.endsWith('\r\n')).toBe(true);
    const lines = physical(folded);
    expect(lines.length).toBeGreaterThan(5);
    for (const [i, l] of lines.entries()) {
      expect(utf8.encode(l).byteLength).toBeLessThanOrEqual(75);
      if (i > 0) expect(l.startsWith(' ')).toBe(true);
      expect(l).not.toMatch(/[\ud800-\udbff]$/);   // no lone high surrogate at a fold
    }
    expect(lines.map((l, i) => (i === 0 ? l : l.slice(1))).join('')).toBe(value);
    expect(foldLine('FN:short')).toBe('FN:short\r\n');
  });

  it('renders only fixed-charset names and parameters and refuses CR/LF anywhere', () => {
    expect(renderLine({ group: 'item2', name: 'EMAIL', params: [{ name: 'type', values: ['INTERNET'] }, { name: 'type', values: ['HOME'] }], value: 'a@b.c' }))
      .toBe('item2.EMAIL;type=INTERNET;type=HOME:a@b.c\r\n');
    const bad = [
      { group: 'item1:x', name: 'EMAIL', params: [], value: 'v' },
      { group: null, name: 'EMAIL;type=WORK', params: [], value: 'v' },
      { group: null, name: 'EMAIL', params: [{ name: 'type', values: ['A:B'] }], value: 'v' },
      { group: null, name: 'EMAIL', params: [{ name: 'type', values: ['A;B'] }], value: 'v' },
      { group: null, name: 'EMAIL', params: [{ name: 'type', values: ['"x"'] }], value: 'v' },
      { group: null, name: 'EMAIL', params: [{ name: 'ty pe', values: ['A'] }], value: 'v' },
      { group: null, name: 'EMAIL', params: [], value: 'v\r\nEMAIL:evil@x' },
      { group: null, name: 'EMAIL', params: [], value: 'v\nX:y' },
    ];
    for (const l of bad) expect(() => renderLine(l), JSON.stringify(l)).toThrowError(BridgeError);
  });
});

describe('stripPhoto', () => {
  it('removes inline and URI PHOTO lines (in any group) with their continuation lines and nothing else', () => {
    const big = withInlinePhoto();
    expect(big.length).toBeGreaterThan(200_000);
    const grouped = big.replace('PHOTO;VALUE=uri', 'item9.photo;VALUE=uri');
    const stripped = stripPhoto(grouped);
    expect(stripped.length).toBeLessThan(5_000);
    expect(stripped).not.toMatch(/photo/i);
    const expected = APPLE_CARD.split('\r\n').filter((l) => !l.startsWith('PHOTO')).join('\r\n');
    expect(stripped).toBe(expected);
    // A property merely starting with the letters PHOTO is not a PHOTO line.
    expect(stripPhoto('PHOTOGRAPHER:x\r\n')).toBe('PHOTOGRAPHER:x\r\n');
  });
});

describe('editing keeps untouched lines byte-identical', () => {
  it('changes only the edited line and REV in a realistic Apple card (with a 200 KB photo)', () => {
    const original = withInlinePhoto();
    const doc = VCardDoc.parse(original);
    applyFields(doc, validateFields({ title: 'CTO', note: 'new; note, with\nnewline' }), NOW);
    const out = doc.toString();
    const before = rawLines(original);
    const after = rawLines(out);
    const changed = (l: string): boolean => /^(TITLE|NOTE|REV)[;:]/.test(l);
    expect(after.filter((l) => !changed(l))).toEqual(before.filter((l) => !changed(l)));
    expect(after.filter(changed)).toEqual(['TITLE:CTO\r\n', 'NOTE:new\\; note\\, with\\nnewline\r\n', 'REV:2026-11-11T12:00:00Z\r\n']);
    // Order is kept: the TITLE line is still where it was.
    expect(after.findIndex((l) => l.startsWith('TITLE'))).toBe(before.findIndex((l) => l.startsWith('TITLE')));
    expect(readCard(VCardDoc.parse(out)).title).toBe('CTO');
  });

  it('refuses to edit something that is not exactly one VERSION 3.0 card', () => {
    const cases = [
      'BEGIN:VCARD\r\nVERSION:4.0\r\nFN:x\r\nEND:VCARD\r\n',
      'BEGIN:VCARD\r\nFN:x\r\nEND:VCARD\r\n',
      `${BRIDGE_CARD}${BRIDGE_CARD}`,
      'VERSION:3.0\r\nFN:x\r\n',
      'BEGIN:VCARD\r\nVERSION:3.0\r\nthis is not a content line\r\nEND:VCARD\r\n',
    ];
    for (const c of cases) {
      let err: unknown;
      try {
        applyFields(VCardDoc.parse(c), validateFields({ title: 't' }), NOW);
      } catch (e) {
        err = e;
      }
      expect(err, c).toBeInstanceOf(BridgeError);
      expect((err as BridgeError).code).toBe('unsupported');
    }
  });

  it('removes grouped lines together with their X-ABLabel and X-ABADR siblings only', () => {
    const doc = VCardDoc.parse(APPLE_CARD);
    doc.remove(doc.find('ADR'));
    const out = doc.toString();
    expect(out).not.toContain('item4.');
    expect(out).toContain('item6.X-ABLabel:_$!<Spouse>!$_');
    expect(doc.nextItemNumber()).toBe(7);
  });
});
