// D4c-0a: src/core/etag.ts. Tables of accepted and refused values, then seeded property tests (the repository's
// mulberry32; no new dependency). Control and non-ASCII characters are built with String.fromCharCode so that no
// escape sequence in this file can be rewritten into a raw invisible character.
import { describe, expect, it } from 'vitest';
import { parseEntityTag, sameEtagVersion, strongEtag, strongEtagOrNull } from '../../../src/core/etag';
import { mulberry32 } from '../config/helpers';

const ch = (n: number): string => String.fromCharCode(n);
const NUL = ch(0x00);
const TAB = ch(0x09);
const DEL = ch(0x7f);
const NEL = ch(0x85);
const E_ACUTE = ch(0xe9);
const LS = ch(0x2028);

describe('parseEntityTag: accepted', () => {
  it.each([
    ['"x"', false, '"x"'],
    ['W/"x"', true, '"x"'],
    ['""', false, '""'],
    ['W/""', true, '""'],
    ['"mwej7zua"', false, '"mwej7zua"'],
    ['W/"mwej7zua"', true, '"mwej7zua"'],
    ['"!#$%&\'()*+,-./09:;<=>?@AZ[\\]^_`az{|}~"', false, '"!#$%&\'()*+,-./09:;<=>?@AZ[\\]^_`az{|}~"'],
    ['"W/x"', false, '"W/x"'],
    ['W/"W/"', true, '"W/"'],
  ])('%s', (v, weak, opaque) => {
    expect(parseEntityTag(v)).toEqual({ weak, opaque });
  });
});

describe('parseEntityTag: refused (null; treated verbatim)', () => {
  it.each([
    ['empty', ''], ['star', '*'], ['bare x', 'x'], ['bare live value', 'mwej7zua'], ['W/ alone', 'W/'], ['W/x', 'W/x'],
    ['lowercase w/', 'w/"x"'], ['trailing space', '"x" '], ['leading space', ' "x"'], ['inner space', '"a b"'],
    ['inner quote', '"a"b"'], ['list', '"a", "b"'], ['list no space', '"a","b"'], ['one quote', '"'], ['open only', '"x'],
    ['close only', 'x"'], ['double W/', 'W/W/"x"'], ['space after W/', 'W/ "x"'], ['tab', `"a${TAB}b"`], ['NUL', `"a${NUL}"`],
    ['DEL', `"a${DEL}"`], ['NEL', `"a${NEL}"`], ['Latin-1 (obs-text)', `"caf${E_ACUTE}"`], ['line separator', `"a${LS}"`],
    ['trailing newline', '"x"\n'], ['leading newline', '\n"x"'], ['weak star', 'W/*'],
    ['too long', `"${'a'.repeat(4095)}"`],
  ])('%s', (_name, v) => {
    expect(parseEntityTag(v)).toBeNull();
  });

  it('the length cap is 4096 characters including quotes and W/', () => {
    expect(parseEntityTag(`"${'a'.repeat(4094)}"`)).not.toBeNull();
    expect(parseEntityTag(`W/"${'a'.repeat(4092)}"`)).not.toBeNull();
    expect(parseEntityTag(`W/"${'a'.repeat(4093)}"`)).toBeNull();
  });

  it.each([null, undefined, 0, 1, NaN, {}, [], ['"x"'], true, Symbol('x'), () => '"x"'])('non-string %s → null', (v) => {
    expect(parseEntityTag(v)).toBeNull();
  });
});

describe('strongEtag / strongEtagOrNull', () => {
  it.each([
    ['W/"x"', '"x"'], ['"x"', '"x"'], ['W/""', '""'], ['mwej7zua', 'mwej7zua'], ['*', '*'], ['', ''],
    [`"caf${E_ACUTE}"`, `"caf${E_ACUTE}"`], [`W/"caf${E_ACUTE}"`, `W/"caf${E_ACUTE}"`], ['w/"x"', 'w/"x"'], [' "x"', ' "x"'],
    ['"a", "b"', '"a", "b"'],
  ])('strongEtag(%s) = %s', (v, out) => {
    expect(strongEtag(v)).toBe(out);
  });

  it('strongEtagOrNull passes null through and otherwise is strongEtag', () => {
    expect(strongEtagOrNull(null)).toBeNull();
    expect(strongEtagOrNull('W/"e1"')).toBe('"e1"');
    expect(strongEtagOrNull('e1')).toBe('e1');
    expect(strongEtagOrNull('')).toBe('');
  });
});

describe('sameEtagVersion', () => {
  it.each([
    ['W/"x"', '"x"', true], ['"x"', 'W/"x"', true], ['W/"x"', 'W/"x"', true], ['"x"', '"x"', true], ['""', 'W/""', true],
    ['"x"', '"y"', false], ['W/"x"', 'W/"y"', false], ['W/"x"', '"y"', false], ['mwej7zua', '"mwej7zua"', false],
    ['"x"', '"X"', false], ['x', 'x', true], ['x', 'X', false], ['*', '"x"', false], ['*', '*', true],
    ['"x" ', '"x"', false], ['w/"x"', '"x"', false], ['"x"', '""', false], ['W/"x"', 'W/"x" ', false],
    [`"caf${E_ACUTE}"`, `"caf${E_ACUTE}"`, true], [`W/"caf${E_ACUTE}"`, `"caf${E_ACUTE}"`, false],
  ])('(%s, %s) → %s', (a, b, want) => {
    expect(sameEtagVersion(a, b)).toBe(want);
    expect(sameEtagVersion(b, a)).toBe(want);
  });
});

// ------------------------------------------------------------------------------------------------------------------
// Property tests

const WEIGHTED = [
  'W', 'W', 'W', '/', '/', '/', '"', '"', '"', '"', '"', '*', ',', ' ', 'a', 'b', 'x', 'z', '0', '9', 'e', 'E', 'w',
  TAB, NUL, DEL, E_ACUTE, NEL, '!', '#', '~', '\\', '\n',
];
const ETAGC = (() => {
  const out: string[] = [ch(0x21)];
  for (let c = 0x23; c <= 0x7e; c++) out.push(ch(c));
  return out;
})();

function randomString(r: () => number, max = 12): string {
  const n = Math.floor(r() * (max + 1));
  let s = '';
  for (let i = 0; i < n; i++) s += WEIGHTED[Math.floor(r() * WEIGHTED.length)]!;
  return s;
}

function wellFormed(r: () => number, max = 10): string {
  const n = Math.floor(r() * (max + 1));
  let s = '';
  for (let i = 0; i < n; i++) s += ETAGC[Math.floor(r() * ETAGC.length)]!;
  return `${r() < 0.5 ? 'W/' : ''}"${s}"`;
}

/** A random string half the time, a well-formed tag otherwise. */
const anyValue = (r: () => number): string => (r() < 0.5 ? randomString(r) : wellFormed(r));

const N = 20_000;

describe('properties (seeded)', () => {
  it('1. nothing throws, on any input (including non-strings and very long strings)', () => {
    const r = mulberry32(0xe7a6_0001);
    const odd: unknown[] = [null, undefined, 0, -1, 1e300, NaN, {}, [], [1], true, false, Symbol('s'), () => 1, new Date(0),
      'x'.repeat(10_000), `"${'a'.repeat(10_000)}"`, `W/"${'a'.repeat(10_000)}"`, '"'.repeat(10_000)];
    for (const v of odd) expect(() => parseEntityTag(v)).not.toThrow();
    for (let i = 0; i < N; i++) {
      const a = anyValue(r);
      const b = anyValue(r);
      expect(() => { parseEntityTag(a); strongEtag(a); strongEtagOrNull(a); sameEtagVersion(a, b); }).not.toThrow();
    }
  });

  it('2. a parse is exact: rebuilding gives the input; the opaque-tag is quoted and holds only etagc (no obs-text)', () => {
    const r = mulberry32(0xe7a6_0002);
    let parsed = 0;
    for (let i = 0; i < N; i++) {
      const v = anyValue(r);
      const t = parseEntityTag(v);
      if (t === null) continue;
      parsed++;
      expect((t.weak ? 'W/' : '') + t.opaque).toBe(v);
      expect(t.opaque.startsWith('"') && t.opaque.endsWith('"') && t.opaque.length >= 2).toBe(true);
      for (const c of t.opaque.slice(1, -1)) {
        const code = c.charCodeAt(0);
        expect(code === 0x21 || (code >= 0x23 && code <= 0x7e), `char ${code} in ${JSON.stringify(v)}`).toBe(true);
      }
    }
    expect(parsed).toBeGreaterThan(N / 3);       // the generator does reach the accepting branch
  });

  it('3. strongEtag is idempotent; its output is the input (unparseable) or a strong well-formed tag', () => {
    const r = mulberry32(0xe7a6_0003);
    for (let i = 0; i < N; i++) {
      const v = anyValue(r);
      const s = strongEtag(v);
      expect(strongEtag(s)).toBe(s);
      const t = parseEntityTag(v);
      if (t === null) expect(s).toBe(v);
      else expect(parseEntityTag(s)).toEqual({ weak: false, opaque: t.opaque });
    }
  });

  it('4. sameEtagVersion ⇔ equal strong forms; it is reflexive, symmetric and transitive', () => {
    const r = mulberry32(0xe7a6_0004);
    // Small pools so that equal versions actually occur.
    const opaques = ['""', '"a"', '"b"', '"ab"'];
    const pool = [...opaques, ...opaques.map((o) => `W/${o}`), 'a', 'W/a', '*', '"a" ', 'w/"a"', `"${E_ACUTE}"`, `W/"${E_ACUTE}"`];
    const pick = (): string => (r() < 0.8 ? pool[Math.floor(r() * pool.length)]! : anyValue(r));
    let equalPairs = 0;
    for (let i = 0; i < N; i++) {
      const a = pick();
      const b = pick();
      const c = pick();
      const ab = sameEtagVersion(a, b);
      expect(ab).toBe(strongEtag(a) === strongEtag(b));
      expect(sameEtagVersion(a, a)).toBe(true);
      expect(sameEtagVersion(b, a)).toBe(ab);
      if (ab && sameEtagVersion(b, c)) expect(sameEtagVersion(a, c)).toBe(true);
      if (ab && a !== b) equalPairs++;
    }
    expect(equalPairs).toBeGreaterThan(100);     // weak/strong pairs of one version were exercised
  });

  it('5. on well-formed tags, sameEtagVersion ignores W/ and nothing else', () => {
    const r = mulberry32(0xe7a6_0005);
    for (let i = 0; i < N; i++) {
      const a = parseEntityTag(wellFormed(r))!;
      const b = parseEntityTag(r() < 0.3 ? `${r() < 0.5 ? 'W/' : ''}${a.opaque}` : wellFormed(r))!;
      for (const wa of [false, true]) {
        for (const wb of [false, true]) {
          const x = `${wa ? 'W/' : ''}${a.opaque}`;
          const y = `${wb ? 'W/' : ''}${b.opaque}`;
          expect(sameEtagVersion(x, y)).toBe(a.opaque === b.opaque);
        }
      }
    }
  });

  it('6. mutations of well-formed tags never parse', () => {
    const r = mulberry32(0xe7a6_0006);
    const bad = [' ', '"', TAB, NUL, DEL, NEL, E_ACUTE, LS, '\n', ch(0x0d), ch(0x200b), ch(0xfeff)];
    for (let i = 0; i < N; i++) {
      const v = wellFormed(r);
      const t = parseEntityTag(v)!;
      const prefix = t.weak ? 'W/' : '';
      const inner = t.opaque.slice(1, -1);
      const at = Math.floor(r() * (inner.length + 1));
      const b = bad[Math.floor(r() * bad.length)]!;
      const mutants = [
        `${prefix}"${inner.slice(0, at)}${b}${inner.slice(at)}"`,          // a forbidden character inside
        `${prefix}${t.opaque.slice(1)}`,                                     // opening quote stripped
        `${prefix}${t.opaque.slice(0, -1)}`,                                 // closing quote stripped
        `${prefix}${inner}`,                                                 // both quotes stripped
        `${b}${v}`, `${v}${b}`,                                              // edge characters
        `w/${t.opaque}`, `W/W/${t.opaque}`, `W${t.opaque}`, `/${t.opaque}`,    // broken weak prefix
        `${v}, ${v}`,                                                        // a list
      ];
      for (const m of mutants) expect(parseEntityTag(m), JSON.stringify(m)).toBeNull();
    }
  });
});
