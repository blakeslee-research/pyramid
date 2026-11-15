// The message-body text rules (src/core/body-text.ts): head and tail (exact outputs at every boundary, the budget never
// exceeded, prefix + marker + suffix, surrogate pairs, combining marks and CRLF at the cuts, today's start-only cut when
// the end is not known, marker unforgeability and its dependency on neutralization, the render-cap recut, linear time)
// and body choice (the constructed newsletters, both thresholds from both sides, today's answer wherever the rule does
// not apply, computed by running today's parser, padding, link annotations, determinism), then module hygiene.
// The HTML is converted the way the wiring will convert it: html-to-text configured as src/core/content.ts configures it
// (its options are not exported, so they are restated below and tied to the real htmlToSafeText), with safeAnchor in
// place of the built-in anchor formatter. Unusual characters are built from code points.
import { compile, type DomNode, type FormatCallback, type HtmlToTextOptions } from 'html-to-text';
import PostalMime from 'postal-mime';
import { describe, expect, it } from 'vitest';
import * as bodyText from '../../../src/core/body-text';
import {
  BODY_CHOICE, BODY_CUT, chooseBodySource, cutHeadTail, cutWholeForCap, MIDDLE_MARKER, preferHtml, recutMiddle, visibleChars,
  type BodyChoiceMeasures,
} from '../../../src/core/body-text';
import { htmlToSafeText, sanitizeText, styleIsHidden, truncateChars } from '../../../src/core/content';
import { beginLinkRun, finishLinkRun, LINK_MARKERS, neutralizeMarkers, safeAnchor } from '../../../src/core/link-render';
import { unsubscribeFromHeaders } from '../../../src/core/list-unsubscribe';
import { PARSE_OPTIONS, parseMessage } from '../../../src/protocols/mime/parse';
import * as NL from '../../fixtures/mail/mime/newsletters';
import { moduleRefsOf, resolveSpec, SRC_FILES, stripSource } from '../../security/scan-lib';

const ch = (cp: number): string => String.fromCodePoint(cp);
const L = ch(0x27ea);
const R = ch(0x27eb);
const MIDDLE_WORDS = `${L}middle of the email omitted${R}`;
const ACUTE = ch(0x0301);
const SMILE = ch(0x1f600);
const CLEF = ch(0x1d11e);
const ASTRAL_MARK = ch(0x1d165);
const enc = new TextEncoder();

/** mulberry32: a tiny deterministic PRNG (the repository's convention). */
function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return (): number => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const SEEDS = [1, 2, 3, 0xbeef, 0xc0ffee];

const count = (s: string, needle: string): number => s.split(needle).length - 1;
/** JSON form (lone surrogates escaped): a failure message holding a lone surrogate would break the test worker's channel. */
const esc = (s: string): string => JSON.stringify(s);
const isHigh = (c: number): boolean => c >= 0xd800 && c <= 0xdbff;
const isLow = (c: number): boolean => c >= 0xdc00 && c <= 0xdfff;
function loneSurrogates(s: string): number {
  let n = 0;
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (isHigh(c)) {
      if (isLow(s.charCodeAt(i + 1))) i += 1;
      else n += 1;
    } else if (isLow(c)) n += 1;
  }
  return n;
}
const isMark = (s: string, i: number): boolean => {
  const cp = s.codePointAt(i);
  return cp !== undefined && /^\p{M}$/u.test(ch(cp));
};
const CUT_SPACE = new Set([' ', '\t', '\r', '\n']);

/** The parts of a head-and-tail result: head, tail, and their positions in the input (asserts the shape). */
function split(input: string, out: string): { head: string; tail: string } {
  expect(count(out, MIDDLE_MARKER)).toBe(1);
  const at = out.indexOf(MIDDLE_MARKER);
  const head = out.slice(0, at);
  const tail = out.slice(at + MIDDLE_MARKER.length);
  expect(input.startsWith(head)).toBe(true);
  expect(input.endsWith(tail)).toBe(true);
  return { head, tail };
}

const tailLenFor = (max: number): number => Math.min(Math.floor(max / 4), 10_000);
const headLenFor = (max: number): number => max - tailLenFor(max) - 33;

// ------------------------------------------------------------------------------------------------
// The conversion as the wiring will run it (restated options; see the header).

const SKIP_TAGS = [
  'head', 'style', 'script', 'noscript', 'template', 'svg', 'img', 'iframe', 'object', 'picture', 'video', 'audio',
  'form', 'button', 'input', 'select', 'map',
] as const;

function isHiddenElement(elem: DomNode): boolean {
  const a = elem.attribs ?? {};
  if (Object.prototype.hasOwnProperty.call(a, 'hidden')) return true;
  const aria = a['aria-hidden'];
  if (typeof aria === 'string' && aria.trim().toLowerCase() === 'true') return true;
  const style = a.style;
  return typeof style === 'string' && styleIsHidden(style);
}

const hiddenAware: FormatCallback = (elem, walk, builder) => {
  if (isHiddenElement(elem)) return;
  const attribs = { ...(elem.attribs ?? {}) };
  delete attribs.hidden;
  delete attribs['aria-hidden'];
  delete attribs.style;
  const probe = Object.assign(Object.create(Object.getPrototypeOf(elem) as object | null) as DomNode, elem, { attribs });
  const def = builder.picker.pick1(probe);
  const format = def.format !== undefined && def.format !== 'hiddenAware' ? builder.options.formatters[def.format] : undefined;
  if (format) format(elem, walk, builder, def.options ?? {});
  else walk(elem.children, builder);
};

// The head: a well-placed one is skipped, any other walked (src/core/content.ts headAware).
function isWellPlacedHead(elem: DomNode): boolean {
  const parent = elem.parent;
  const atTop = parent === null || parent === undefined || parent.type === 'root'
    || (parent.type === 'tag' && parent.name === 'html' && (parent.parent === null || parent.parent === undefined || parent.parent.type === 'root'));
  if (!atTop) return false;
  let sibling = elem.prev as DomNode | null | undefined;
  for (let seen = 0; sibling !== null && sibling !== undefined; seen += 1) {
    if (seen >= 64) return true;
    if (sibling.type === 'tag' || sibling.type === 'script' || sibling.type === 'style') return false;
    sibling = sibling.prev as DomNode | null | undefined;
  }
  return true;
}
const headAware: FormatCallback = (elem, walk, builder) => {
  if (!isWellPlacedHead(elem)) walk(elem.children, builder);
};

const NEW_OPTIONS: HtmlToTextOptions = {
  baseElements: { selectors: [], returnDomByDefault: true },
  wordwrap: false,
  limits: { maxDepth: 256 },
  formatters: { hiddenAware, safeAnchor, headAware },
  selectors: [
    ...['title', ...SKIP_TAGS.filter((t) => t !== 'head')].map((t) => ({ selector: t, format: 'skip' })),
    { selector: 'a', format: 'safeAnchor' },
    { selector: 'head', format: 'headAware' },
    { selector: '[style]', format: 'hiddenAware' },
    { selector: '[aria-hidden]', format: 'hiddenAware' },
    { selector: '[hidden]', format: 'hiddenAware' },
  ],
};
const newConvert = compile(NEW_OPTIONS);

/**
 * beginLinkRun(false) → convert → finishLinkRun; a second pass with the first run as prior when it asks for one; a
 * plain-mode rerun with that prior on null; then sanitizeText (src/core/content.ts convertLinks).
 */
function render(html: string): { text: string; annotationVisibleChars: number } {
  const run = beginLinkRun(false);
  let done = finishLinkRun(run, newConvert(html, run));
  if (done !== null && done.secondPass) {
    const second = beginLinkRun(false, { prior: run });
    done = finishLinkRun(second, newConvert(html, second));
  }
  if (done !== null) return { text: sanitizeText(done.text), annotationVisibleChars: done.annotationVisibleChars };
  const plain = beginLinkRun(true, { prior: run });
  const p = finishLinkRun(plain, newConvert(html, plain));
  if (p === null) throw new Error('plain mode returned null');
  return { text: sanitizeText(p.text), annotationVisibleChars: p.annotationVisibleChars };
}

/** postal-mime with the parser's `textIsPure()` restated (src/protocols/mime/parse.ts ObservingParser). */
class PureProbe extends PostalMime {
  textIsPure(): boolean {
    const map = (this as unknown as { textMap?: unknown }).textMap;
    if (!(map instanceof Map)) return false;
    for (const entry of map.values()) {
      if (entry === null || typeof entry !== 'object') return false;
      if ('html' in entry && !('plain' in entry)) return false;
    }
    return true;
  }
}

interface Parts { text: string; html: string; pure: boolean; headers: { key: string; value: string }[] }

async function parts(raw: string): Promise<Parts> {
  const p = new PureProbe(PARSE_OPTIONS);
  const email = await p.parse(enc.encode(raw));
  return {
    text: typeof email.text === 'string' ? email.text : '', html: typeof email.html === 'string' ? email.html : '',
    pure: p.textIsPure(), headers: email.headers.map((h) => ({ key: h.key, value: h.value })),
  };
}

/**
 * Today's answer: the body choice made before the rule, restated from the parts (the plain text when it is non-empty and
 * pure or there is no HTML, else the HTML, else none). Before the wiring this was checked to agree with the real parser's
 * bodySource on every fixture.
 */
async function todaySource(raw: string): Promise<string> {
  const p = await parts(raw);
  return p.text.length > 0 && (p.pure || p.html.length === 0) ? 'text' : p.html.length > 0 ? 'html' : 'none';
}

function measureOf(p: Parts): BodyChoiceMeasures {
  const h = render(p.html);
  return { plain: neutralizeMarkers(sanitizeText(p.text)), html: h.text, annotationVisibleChars: h.annotationVisibleChars };
}

async function newSource(raw: string, mode: 'read' | 'snippet' = 'read'): Promise<{ source: string; measured: number }> {
  const p = await parts(raw);
  let measured = 0;
  const source = chooseBodySource({ text: p.text, html: p.html, pure: p.pure, mode }, () => {
    measured += 1;
    return measureOf(p);
  });
  return { source, measured };
}

// ------------------------------------------------------------------------------------------------

describe('constants and the marker', () => {
  it('BODY_CUT, BODY_CHOICE and MIDDLE_MARKER are the planned values', () => {
    expect(BODY_CUT).toEqual({ minMaxChars: 1_000, tailDivisor: 4, tailMaxChars: 10_000, snapWindow: 200, wordWindow: 50, markSteps: 32 });
    expect(BODY_CHOICE).toEqual({ ratio: 2, floorChars: 200 });
    expect(Object.isFrozen(BODY_CUT) && Object.isFrozen(BODY_CHOICE)).toBe(true);
    expect(MIDDLE_MARKER).toBe(`\n\n${MIDDLE_WORDS}\n\n`);
    expect(MIDDLE_MARKER.length).toBe(33);
    expect(MIDDLE_MARKER.charCodeAt(2)).toBe(0x27ea);
    expect(MIDDLE_MARKER.charCodeAt(30)).toBe(0x27eb);
  });

  it('uses the same reserved brackets as the link markers, which neutralizeMarkers turns into guillemets', () => {
    const omitted = LINK_MARKERS.addressOmitted;
    expect(MIDDLE_MARKER.charAt(2)).toBe(omitted.charAt(0));
    expect(MIDDLE_MARKER.charAt(30)).toBe(omitted.charAt(omitted.length - 1));
    expect(neutralizeMarkers(MIDDLE_WORDS)).toBe(`${ch(0x00ab)}middle of the email omitted${ch(0x00bb)}`);
    // sanitizeText (run again by the renderer) leaves the marker alone.
    expect(sanitizeText(MIDDLE_MARKER)).toBe(MIDDLE_MARKER);
  });
});

describe('head and tail: exact outputs at the boundaries', () => {
  const a = (n: number): string => 'a'.repeat(n);

  it('a text that fits is returned unchanged with today\'s field values (length equal to the budget, and shorter)', () => {
    for (const [len, max] of [[1_000, 1_000], [999, 1_000], [20_000, 20_000], [100_000, 100_000], [0, 1_000], [5, 10]] as const) {
      const s = a(len);
      const r = cutHeadTail(s, max);
      expect(r).toEqual({ text: s, truncated: false, originalChars: len });
      expect('middleCut' in r).toBe(false);
      expect(r.text).toBe(truncateChars(s, max).text);
    }
  });

  it('one over the budget at 1,000: head 717 + marker + tail 250, exactly 1,000', () => {
    const s = `${'b'.repeat(500)}${'c'.repeat(501)}`;
    const r = cutHeadTail(s, 1_000);
    expect(r).toEqual({ text: s.slice(0, 717) + MIDDLE_MARKER + s.slice(1_001 - 250), truncated: true, originalChars: 1_001, middleCut: true });
    expect(r.text.length).toBe(1_000);
  });

  it('the floor: 1,000 cuts head and tail; 999 keeps the start only, exactly as truncateChars', () => {
    const s = a(5_000);
    expect(cutHeadTail(s, 1_000).middleCut).toBe(true);
    const below = cutHeadTail(s, 999);
    expect(below).toEqual({ text: truncateChars(s, 999).text, truncated: true, originalChars: 5_000 });
    expect('middleCut' in below).toBe(false);
    for (const max of [0, 1, 10, 500, 998]) expect(cutHeadTail(s, max).text).toBe(truncateChars(s, max).text);
  });

  it('the tail is a quarter of the budget, capped at 10,000 (budgets 1,000, 20,000, 39,999, 40,000, 40,004, 100,000)', () => {
    const s = Array.from({ length: 250_000 }, (_, i) => String.fromCharCode(0x61 + (i % 26))).join('');
    for (const [max, tail] of [[1_000, 250], [20_000, 5_000], [39_999, 9_999], [40_000, 10_000], [40_004, 10_000], [100_000, 10_000]] as const) {
      const r = cutHeadTail(s, max);
      expect(r.text.length, String(max)).toBe(max);
      expect(r.text).toBe(s.slice(0, max - tail - 33) + MIDDLE_MARKER + s.slice(s.length - tail));
      expect(r.originalChars).toBe(250_000);
    }
  });

  it('the head ends at a line end and the tail starts at a line start (line feed within 200)', () => {
    const s = `${'x'.repeat(99)}\n`.repeat(30);                // 3,000 characters, line feeds at 99, 199, …
    const r = cutHeadTail(s, 1_000);
    // headLen 717 → back to after the line feed at 699, then the line feed itself is dropped: 699.
    // tail nominal start 2,750 → past the line feed at 2,799: 2,800.
    expect(r.text).toBe(s.slice(0, 699) + MIDDLE_MARKER + s.slice(2_800));
    expect(r.text.length).toBe(699 + 33 + 200);
  });

  it('with no line feed in reach, a space or tab within 50; with neither, the exact count', () => {
    const words = `${'y'.repeat(39)} `.repeat(100);              // 4,000 characters, spaces at 39, 79, …
    const r = cutHeadTail(words, 1_000);
    // headLen 717 → last space before it at 679 → 680, then the space is dropped: 679. Tail 3,750 → space at 3,759 → 3,760.
    expect(r.text).toBe(words.slice(0, 679) + MIDDLE_MARKER + words.slice(3_760));
    const far = `${'z'.repeat(99)} `.repeat(40);                  // spaces 100 apart: the one before 717 (at 699) is in reach
    expect(cutHeadTail(far, 1_000).text).toBe(far.slice(0, 699) + MIDDLE_MARKER + far.slice(3_800));
    const lfFar = `${'q'.repeat(400)}\n`.repeat(10);              // line feeds at 400, 801, …: none within 200 of 717, no space
    expect(cutHeadTail(lfFar, 1_000).text).toBe(lfFar.slice(0, 717) + MIDDLE_MARKER + lfFar.slice(lfFar.length - 250));
  });

  it('a line feed beats a nearer space; the 200 window is counted from the nominal cut', () => {
    const s = `${'k'.repeat(550)}\n${'k'.repeat(160)} ${'k'.repeat(2_000)}`;   // LF at 550, space at 711
    expect(cutHeadTail(s, 1_000).text.startsWith(`${s.slice(0, 550)}\n\n${L}`)).toBe(true);
    const out = `${'k'.repeat(516)}\n${'k'.repeat(2_000)}`;                 // LF at 516: 717 - 516 = 201, out of reach
    expect(cutHeadTail(out, 1_000).text.slice(0, 717)).toBe(out.slice(0, 717));
  });

  it('never splits a surrogate pair at either cut', () => {
    const s = `${'a'.repeat(716)}${SMILE}${'a'.repeat(1_000)}${CLEF}${'a'.repeat(249)}`;
    // the pair occupies 716-717 (headLen 717 would split it) and the tail's nominal start lands on the low half of CLEF
    const r = cutHeadTail(s, 1_000);
    expect(s.length - 250).toBe(716 + 2 + 1_000 + 1);
    expect(esc(r.text)).toBe(esc(s.slice(0, 716) + MIDDLE_MARKER + s.slice(s.length - 249)));
    expect(loneSurrogates(r.text)).toBe(0);
  });

  it('moves back over combining marks at the head and forward over them at the tail (at most 32)', () => {
    const s = `${'a'.repeat(716)}e${ACUTE}${'a'.repeat(1_000)}o${ACUTE}${ACUTE}${'a'.repeat(248)}`;
    const r = cutHeadTail(s, 1_000);
    // head: position 717 is the acute: the base e (716) goes too. tail: nominal start 1,968 is the first acute of o.
    expect(r.text).toBe(s.slice(0, 716) + MIDDLE_MARKER + s.slice(s.length - 248));
    const astral = `${'a'.repeat(716)}u${ASTRAL_MARK}${'a'.repeat(2_000)}`;
    expect(cutHeadTail(astral, 1_000).text.startsWith(`${'a'.repeat(716)}\n`)).toBe(true);
    const zalgo = `${'a'.repeat(680)}e${ACUTE.repeat(40)}${'a'.repeat(2_000)}`;     // 40 marks: stops after 32 steps
    expect(cutHeadTail(zalgo, 1_000).text.slice(0, 685)).toBe(zalgo.slice(0, 685));
    expect(cutHeadTail(zalgo, 1_000).text.indexOf(MIDDLE_MARKER)).toBe(717 - 32);
  });

  it('CRLF (unsanitized input) is never split, and whitespace at the join is dropped', () => {
    const s = `${'w'.repeat(98)}\r\n`.repeat(40);
    const r = cutHeadTail(s, 1_000);
    const { head, tail } = split(s, r.text);
    expect(head.endsWith('\r') || head.endsWith('\n')).toBe(false);
    expect(tail.startsWith('\n') || tail.startsWith('\r')).toBe(false);
    expect(head).toBe(s.slice(0, 698));            // the CRLF ending at 699 (LF at 699) is dropped with its CR
  });

  it('a non-finite or negative budget behaves as truncateChars (0)', () => {
    for (const max of [Number.NaN, Number.POSITIVE_INFINITY, -5]) {
      expect(cutHeadTail('abc', max).text).toBe(truncateChars('abc', max).text);
      expect(cutHeadTail('abc', max).truncated).toBe(true);
    }
    expect(cutHeadTail(undefined as unknown as string, 1_000)).toEqual({ text: '', truncated: false, originalChars: 0 });
  });
});

describe('head and tail: the true end not available', () => {
  it('endKnown: false gives truncateChars\' output byte for byte (seeded inputs and budgets) and never a marker', () => {
    for (const seed of SEEDS) {
      const rnd = mulberry32(seed);
      for (let k = 0; k < 40; k += 1) {
        const max = 1_000 + Math.floor(rnd() * 99_001);
        const s = genText(rnd, max + 1 + Math.floor(rnd() * max), true);
        const r = cutHeadTail(s, max, { endKnown: false });
        const t = truncateChars(s, max);
        expect(esc(r.text)).toBe(esc(t.text));
        expect(r.truncated).toBe(t.truncated);
        expect(r.originalChars).toBe(s.length);
        expect('middleCut' in r).toBe(false);
      }
    }
    const pair = `${'a'.repeat(999)}${SMILE}`;
    expect(cutHeadTail(pair, 1_000, { endKnown: false }).text).toBe('a'.repeat(999));
    expect(cutHeadTail('short', 1_000, { endKnown: false })).toEqual({ text: 'short', truncated: false, originalChars: 5 });
  });
});

// Random text: astral characters, combining sequences, CRLF, very long lines, whitespace, marker-like content.
const PIECES = [
  'a', 'word ', 'words and more ', ' ', '\n', '\n\n', '\t', SMILE, CLEF, `e${ACUTE}`, `u${ASTRAL_MARK}`, ch(0xe9), ch(0x00a0),
  'x'.repeat(400), L, R, MIDDLE_WORDS, MIDDLE_MARKER, LINK_MARKERS.addressOmitted, LINK_MARKERS.imageLink, `${L}${L}${R}`,
];
function genText(rnd: () => number, len: number, crlf = false): string {
  const parts: string[] = [];
  let n = 0;
  while (n < len) {
    const p = crlf && rnd() < 0.05 ? '\r\n' : (PIECES[Math.floor(rnd() * PIECES.length)] as string);
    parts.push(p);
    n += p.length;
  }
  return parts.join('');
}

describe('head and tail: seeded properties', () => {
  it('never exceeds the budget; prefix + one marker + suffix; no lone surrogate; no split cluster; stable under sanitizeText', () => {
    let cut = 0;
    for (const seed of SEEDS) {
      const rnd = mulberry32(seed);
      for (let k = 0; k < 40; k += 1) {
        const max = 1_000 + Math.floor(rnd() * 99_001);
        const extra = rnd() < 0.3 ? 1 + Math.floor(rnd() * 64) : 1 + Math.floor(rnd() * 2 * max);
        const clean = neutralizeMarkers(sanitizeText(genText(rnd, max + extra)));
        const r = cutHeadTail(clean, max);
        expect(r.text.length).toBeLessThanOrEqual(max);
        expect(r.originalChars).toBe(clean.length);
        expect(count(r.text, L)).toBe(r.middleCut ? 1 : 0);      // the only reserved bracket is the server's
        if (clean.length <= max) {
          expect(r.text).toBe(clean);
          continue;
        }
        expect(r.middleCut).toBe(true);
        cut += 1;
        const { head, tail } = split(clean, r.text);
        expect(head.length).toBeLessThanOrEqual(headLenFor(max));
        expect(tail.length).toBeLessThanOrEqual(tailLenFor(max));
        expect(loneSurrogates(r.text)).toBe(0);
        expect(esc(sanitizeText(r.text))).toBe(esc(r.text));
        if (head.length > 0) expect(CUT_SPACE.has(head.charAt(head.length - 1))).toBe(false);
        if (tail.length > 0) expect(CUT_SPACE.has(tail.charAt(0))).toBe(false);
        // the character after the head is not a combining mark (the generator puts marks only after letters, in runs < 32)
        expect(isMark(clean, head.length)).toBe(false);
        if (tail.length > 0) expect(isMark(tail, 0)).toBe(false);
        // the end of the input is the end of the result whenever the input's last tail holds visible text
        const reach = BODY_CUT.snapWindow * 2 + BODY_CUT.markSteps * 2;
        if (clean.slice(clean.length - tailLenFor(max) + reach).trim() !== '') {
          expect(tail.length).toBeGreaterThan(0);
          expect(r.text.charAt(r.text.length - 1)).toBe(clean.charAt(clean.length - 1));
        }
        // and each cut moves by a bounded amount
        expect(head.length).toBeGreaterThanOrEqual(headLenFor(max) - reach);
        expect(tail.length).toBeGreaterThanOrEqual(Math.max(0, tailLenFor(max) - reach));
      }
    }
    expect(cut).toBeGreaterThan(150);
  });

  it('unsanitized input with CRLF: the budget holds, no lone surrogate, no CR/LF at the join', () => {
    for (const seed of SEEDS) {
      const rnd = mulberry32(seed * 31);
      for (let k = 0; k < 25; k += 1) {
        const max = 1_000 + Math.floor(rnd() * 30_000);
        const s = genText(rnd, max + 1 + Math.floor(rnd() * max), true);
        const r = cutHeadTail(s, max);
        expect(r.text.length).toBeLessThanOrEqual(max);
        expect(loneSurrogates(r.text)).toBe(0);
        if (!r.middleCut) continue;
        const at = r.text.lastIndexOf(MIDDLE_MARKER);
        const head = r.text.slice(0, r.text.indexOf(MIDDLE_MARKER));
        const tail = r.text.slice(at + MIDDLE_MARKER.length);
        expect(s.startsWith(head) && s.endsWith(tail)).toBe(true);
        expect(head.endsWith('\r')).toBe(false);
        expect(tail.startsWith('\n')).toBe(false);
      }
    }
  });

  it('texts made only of marker-like content: still within budget, still one server marker once neutralized', () => {
    for (const unit of [MIDDLE_MARKER, MIDDLE_WORDS, `${L}${R}`, LINK_MARKERS.addressOmitted, `${L}middle${R} `]) {
      for (const max of [1_000, 20_000]) {
        const clean = neutralizeMarkers(sanitizeText(unit.repeat(Math.ceil((3 * max) / unit.length))));
        const r = cutHeadTail(clean, max);
        expect(r.text.length).toBeLessThanOrEqual(max);
        expect(count(r.text, MIDDLE_WORDS)).toBe(1);
        expect(count(r.text, L)).toBe(1);
      }
    }
  });

  it('a reply quote (first 20,000 characters of a 100,000 cut) is identical with and without the tail', () => {
    for (const seed of SEEDS) {
      const rnd = mulberry32(seed + 77);
      const clean = neutralizeMarkers(sanitizeText(genText(rnd, 100_001 + Math.floor(rnd() * 200_000))));
      const withTail = cutHeadTail(clean, 100_000).text;
      expect(truncateChars(withTail, 20_000).text).toBe(truncateChars(clean, 20_000).text);
    }
  });
});

describe('head and tail: the marker cannot be forged (and what the wiring must apply first)', () => {
  it('after sanitizeText + neutralizeMarkers, imitations read as guillemets and the cut holds exactly one marker', async () => {
    const p = await parts(NL.MARKER_IMITATION_PLAIN);
    const raw = sanitizeText(p.text);
    expect(count(raw, MIDDLE_WORDS)).toBe(3);
    const clean = neutralizeMarkers(raw);
    expect(count(clean, L) + count(clean, R)).toBe(0);
    const r = cutHeadTail(clean, 20_000);
    expect(r.middleCut).toBe(true);
    expect(count(r.text, MIDDLE_WORDS)).toBe(1);
    expect(count(r.text, L)).toBe(1);
    expect(r.text).toContain(`start: \n\n${ch(0x00ab)}middle of the email omitted${ch(0x00bb)}`);
    expect(r.text).toContain(`end: \n\n${ch(0x00ab)}middle`);
  });

  it('WITHOUT neutralization the imitation survives in the head; the cut then adds no marker of its own', async () => {
    const p = await parts(NL.MARKER_IMITATION_PLAIN);
    const unneutralized = sanitizeText(p.text);
    const r = cutHeadTail(unneutralized, 20_000);
    // defence in depth: no second marker, the start only, not flagged as a middle cut ...
    expect('middleCut' in r).toBe(false);
    expect(r.text).toBe(truncateChars(unneutralized, 20_000).text);
    // ... but the mail's imitation is still there and reads like the server's marker: neutralization is required.
    expect(count(r.text, MIDDLE_WORDS)).toBeGreaterThan(0);
    expect(r.text.startsWith(`start: \n\n${MIDDLE_WORDS}`)).toBe(true);
    // and other reserved-bracket content (link-marker imitations) passes through a cut untouched without it
    const linkOnly = `${LINK_MARKERS.addressOmitted} ${'n'.repeat(3_000)}`;
    expect(cutHeadTail(linkOnly, 1_000).text.startsWith(LINK_MARKERS.addressOmitted)).toBe(true);
    expect(cutHeadTail(neutralizeMarkers(linkOnly), 1_000).text.startsWith(ch(0x00ab))).toBe(true);
  });

  it('the HTML imitation (literal brackets and numeric entities) is neutralized by the link run; one marker after a cut', async () => {
    const p = await parts(NL.MARKER_IMITATION_HTML);
    const h = render(p.html);
    expect(count(h.text, L)).toBe(0);
    const r = cutHeadTail(h.text, 10_000);
    expect(r.middleCut).toBe(true);
    expect(count(r.text, L)).toBe(1);
  });
});

describe('head and tail: the long newsletter (N4) through the real parse and the new conversion', () => {
  it('at 20,000 the text ends with the footer, holds the marker once, and keeps originalChars', async () => {
    const p = await parts(NL.N4_LONG_HTML);
    expect(NL.N4_LONG_HTML.length).toBeGreaterThan(145_000);
    expect(NL.N4_LONG_HTML.length).toBeLessThan(160_000);
    const full = render(p.html).text;
    for (const max of [1_000, 20_000, 100_000]) {
      const r = cutHeadTail(full, max);
      expect(r.text.length).toBeLessThanOrEqual(max);
      expect(r.truncated).toBe(true);
      expect(r.originalChars).toBe(full.length);
      expect(count(r.text, MIDDLE_MARKER)).toBe(1);
      expect(r.text.endsWith(NL.N4_FOOTER_TEXT)).toBe(true);
      expect(r.text.startsWith('Paragraph 0001:')).toBe(true);
    }
    const r = cutHeadTail(full, 20_000);
    expect(r.text).toContain(`Unsubscribe [${NL.N4_UNSUBSCRIBE_URL}] ${NL.N4_FOOTER_TEXT}`);
    // today: the footer is cut off
    expect(htmlToSafeText(p.html, 20_000).text.includes(NL.N4_FOOTER_TEXT)).toBe(false);
  });
});

describe('recutMiddle (the result-size cap)', () => {
  const simple = cutHeadTail(`${'H'.repeat(3_000)}${'T'.repeat(3_000)}`, 2_000).text;
  const full = cutHeadTail(`${`H${SMILE}`.repeat(2_000)}${`T${CLEF}`.repeat(2_000)}`, 3_000).text;

  it('keeps the marker and the end, a quarter of the cap from the tail, the rest from the head', () => {
    expect(simple).toBe(`${'H'.repeat(1_467)}${MIDDLE_MARKER}${'T'.repeat(500)}`);
    expect(recutMiddle(simple, simple.length)).toEqual({ text: simple, truncated: false });
    const r = recutMiddle(simple, 1_000);
    expect(r.truncated).toBe(true);
    expect(r.text).toBe(`${'H'.repeat(1_000 - 33 - 250)}${MIDDLE_MARKER}${'T'.repeat(250)}`);
    expect(r.text.length).toBe(1_000);
  });

  it('caps the tail by its own length and by cap - marker; below marker + 2 the result is empty', () => {
    const small = `abc${MIDDLE_MARKER}xyz`;
    expect(small.length).toBe(39);
    // tailKeep = min(tail 3, floor(cap / 4), cap - 33); headKeep = min(head 3, cap - 33 - tailKeep)
    expect(recutMiddle(small, 38)).toEqual({ text: `ab${MIDDLE_MARKER}xyz`, truncated: true });
    expect(recutMiddle(small, 37)).toEqual({ text: `a${MIDDLE_MARKER}xyz`, truncated: true });
    expect(recutMiddle(small, 36)).toEqual({ text: `${MIDDLE_MARKER}xyz`, truncated: true });
    expect(recutMiddle(small, 35)).toEqual({ text: `${MIDDLE_MARKER}yz`, truncated: true });
    expect(recutMiddle(small, 34)).toEqual({ text: '', truncated: true });
    expect(recutMiddle(small, 0)).toEqual({ text: '', truncated: true });
  });

  it('a text without exactly one marker is cut as truncateChars (start only)', () => {
    const plain = 'p'.repeat(5_000);
    expect(recutMiddle(plain, 1_000)).toEqual(truncateChars(plain, 1_000));
    const two = `a${MIDDLE_MARKER}b${MIDDLE_MARKER}${'c'.repeat(2_000)}`;
    expect(recutMiddle(two, 1_000)).toEqual(truncateChars(two, 1_000));
  });

  it('never splits a surrogate pair; the output for cap + 1 contains the output for cap; escaped length never decreases', () => {
    let prevEscaped = -1;
    let prev = { head: '', tail: '' };
    for (let cap = 0; cap <= full.length; cap += 1) {
      const r = recutMiddle(full, cap);
      expect(r.text.length).toBeLessThanOrEqual(cap);
      expect(loneSurrogates(r.text)).toBe(0);
      const escaped = JSON.stringify(r.text).length;
      expect(escaped).toBeGreaterThanOrEqual(prevEscaped);
      prevEscaped = escaped;
      if (r.text === '' || r.text === full) continue;
      const { head, tail } = split(full, r.text);
      expect(head.startsWith(prev.head) && tail.endsWith(prev.tail)).toBe(true);
      prev = { head, tail };
      expect(full.endsWith(tail)).toBe(true);
    }
  });

  it('seeded: escaped length non-decreasing in cap for line-heavy texts, marker kept, end kept', () => {
    for (const seed of SEEDS) {
      const rnd = mulberry32(seed + 5);
      const clean = neutralizeMarkers(sanitizeText(genText(rnd, 6_000)));
      const cutText = cutHeadTail(clean, 3_000).text;
      let prev = -1;
      for (let cap = 0; cap <= cutText.length; cap += 7) {
        const r = recutMiddle(cutText, cap);
        const e = JSON.stringify(r.text).length;
        expect(e).toBeGreaterThanOrEqual(prev);
        prev = e;
        if (cap >= 35 && cap < cutText.length) {
          expect(count(r.text, MIDDLE_MARKER)).toBe(1);
          expect(cutText.endsWith(r.text.slice(r.text.indexOf(MIDDLE_MARKER) + 33))).toBe(true);
        }
      }
    }
  });
});

describe('cutWholeForCap (the result-size cap on a whole body that has no marker)', () => {
  const s = `${'H'.repeat(3_000)}${'T'.repeat(3_000)}`;

  it('exact outputs: unchanged when it fits; start, marker and end from 1,000; below, the start only, never past 717', () => {
    expect(cutWholeForCap(s, 6_000)).toEqual({ text: s, truncated: false });
    expect(cutWholeForCap(s, 9_999)).toEqual({ text: s, truncated: false });
    expect(cutWholeForCap(s, 4_000)).toEqual({ text: `${'H'.repeat(2_967)}${MIDDLE_MARKER}${'T'.repeat(1_000)}`, truncated: true });
    expect(cutWholeForCap(s, 1_000)).toEqual({ text: `${'H'.repeat(717)}${MIDDLE_MARKER}${'T'.repeat(250)}`, truncated: true });
    expect(cutWholeForCap(s, 999)).toEqual({ text: 'H'.repeat(717), truncated: true });
    expect(cutWholeForCap(s, 717)).toEqual({ text: 'H'.repeat(717), truncated: true });
    expect(cutWholeForCap(s, 716)).toEqual({ text: 'H'.repeat(716), truncated: true });
    expect(cutWholeForCap(s, 0)).toEqual({ text: '', truncated: true });
    // The top: caps 5,996 to 5,999 give the same text, head 4,464 and tail 1,499: 37 characters always go.
    for (const cap of [5_996, 5_997, 5_998, 5_999]) {
      expect(cutWholeForCap(s, cap)).toEqual({ text: s.slice(0, 4_464) + MIDDLE_MARKER + s.slice(4_501), truncated: true });
    }
    expect(cutWholeForCap(`${'x'.repeat(50_000)}${'y'.repeat(50_000)}`, 60_000).text).toBe(`${'x'.repeat(49_967)}${MIDDLE_MARKER}${'y'.repeat(10_000)}`);
  });

  it('a text shorter than 1,004 characters, or holding the marker\'s words, is cut at the start only, exactly as truncateChars', () => {
    const short = 'a'.repeat(1_003);
    for (const cap of [0, 500, 717, 999, 1_000, 1_002]) expect(cutWholeForCap(short, cap)).toEqual(truncateChars(short, cap));
    const four = 'b'.repeat(1_004);
    expect(cutWholeForCap(four, 1_000)).toEqual({ text: `${'b'.repeat(717)}${MIDDLE_MARKER}${'b'.repeat(250)}`, truncated: true });
    expect(cutWholeForCap(four, 1_003)).toEqual(cutWholeForCap(four, 1_000));
    const marked = `${'c'.repeat(3_000)}${MIDDLE_WORDS}${'d'.repeat(3_000)}`;
    for (const cap of [10, 999, 1_000, 5_000]) expect(cutWholeForCap(marked, cap)).toEqual(truncateChars(marked, cap));
    expect(cutWholeForCap(undefined as unknown as string, 5)).toEqual({ text: '', truncated: false });
  });

  it('over every cap: within the cap, no lone surrogate, start + marker + end growing with the cap, escaped length never decreasing', () => {
    const full = `${`H${SMILE}`.repeat(800)}${`T${CLEF}`.repeat(800)}`;
    let prevEscaped = -1;
    let prev = { head: '', tail: '' };
    for (let cap = 0; cap <= full.length + 2; cap += 1) {
      const r = cutWholeForCap(full, cap);
      expect(r.text.length).toBeLessThanOrEqual(cap);
      expect(r.truncated).toBe(cap < full.length);
      expect(loneSurrogates(r.text)).toBe(0);
      const escaped = JSON.stringify(r.text).length;
      expect(escaped).toBeGreaterThanOrEqual(prevEscaped);
      prevEscaped = escaped;
      if (r.text === full) continue;
      if (!r.text.includes(MIDDLE_MARKER)) {
        expect(cap).toBeLessThan(1_000);
        expect(full.startsWith(r.text)).toBe(true);
        expect(r.text.length).toBeLessThanOrEqual(717);
        prev = { head: r.text, tail: '' };
        continue;
      }
      expect(cap).toBeGreaterThanOrEqual(1_000);
      const { head, tail } = split(full, r.text);
      expect(head.startsWith(prev.head) && tail.endsWith(prev.tail)).toBe(true);
      expect(full.endsWith(tail) && tail.length > 0).toBe(true);
      prev = { head, tail };
    }
  });

  it('escape-heavy text (quotes, backslashes, line feeds, tabs, lone surrogates): the escaped length never decreases over every cap', () => {
    const units = ['"', '\\', '\n', '\t', String.fromCharCode(0xd800), 'a', SMILE, ' ', 'xxxxx'];
    for (const seed of SEEDS) {
      const rnd = mulberry32(seed + 11);
      let t = '';
      while (t.length < 2_500) t += units[Math.floor(rnd() * units.length)] as string;
      let prev = -1;
      for (let cap = 0; cap <= t.length + 1; cap += 1) {
        const r = cutWholeForCap(t, cap);
        expect(r.text.length).toBeLessThanOrEqual(cap);
        const e = JSON.stringify(r.text).length;
        expect(e, String(cap)).toBeGreaterThanOrEqual(prev);
        prev = e;
      }
    }
  });

  it('the hand-over at 1,000 needs the 717 limit: the start alone at 999 would be longer once escaped than the cut at 1,000', () => {
    const t = `${'a\n'.repeat(1_000)}${'z'.repeat(3_000)}`;
    const escaped = (cap: number): number => JSON.stringify(cutWholeForCap(t, cap).text).length - 2;
    expect(escaped(999)).toBe(717 + 358);
    expect(escaped(1_000)).toBe(717 + 358 + 37 + 250);
    expect(JSON.stringify(truncateChars(t, 999).text).length - 2).toBe(999 + 499);
    expect(escaped(t.length - 1)).toBeLessThanOrEqual(JSON.stringify(t).length);
  });
});

describe('linear time (generous bounds; workerd clocks may advance coarsely)', () => {
  it('5 MB texts of every shape cut, recut and count quickly', () => {
    const shapes = [
      'a'.repeat(5_000_000), ' '.repeat(5_000_000), '\n'.repeat(5_000_000), `e${ACUTE.repeat(4_999_999)}`,
      SMILE.repeat(2_500_000), `${'word '.repeat(999_999)}end..`, MIDDLE_MARKER.repeat(151_516),
    ];
    const t0 = Date.now();
    for (const s of shapes) {
      for (const max of [1_000, 20_000, 100_000]) {
        const r = cutHeadTail(s, max);
        expect(r.text.length).toBeLessThanOrEqual(max);
        recutMiddle(r.text, Math.floor(max / 2));
      }
      visibleChars(s);
      preferHtml(s, s, 0);
    }
    expect(Date.now() - t0).toBeLessThan(15_000);
  });
});

// ------------------------------------------------------------------------------------------------
// Body choice

describe('visibleChars and preferHtml', () => {
  it('counts non-whitespace UTF-16 units (\\s: space, tab, line breaks, no-break and ideographic spaces, BOM)', () => {
    expect(visibleChars('')).toBe(0);
    expect(visibleChars(` a\tb\nc\r\n${ch(0x00a0)}${ch(0x3000)}${ch(0xfeff)}${ch(0x2003)}d `)).toBe(4);
    expect(visibleChars(SMILE)).toBe(2);
    expect(visibleChars(undefined as unknown as string)).toBe(0);
  });

  const p = (n: number): string => 'p'.repeat(n);
  const h = (n: number): string => 'h'.repeat(n);

  it('both thresholds from both sides', () => {
    expect(preferHtml(p(500), h(1_000), 0)).toBe(true);      // exactly half
    expect(preferHtml(p(501), h(1_000), 0)).toBe(false);     // just over half
    expect(preferHtml(p(499), h(1_000), 0)).toBe(true);
    expect(preferHtml(p(100), h(299), 0)).toBe(false);       // difference 199
    expect(preferHtml(p(100), h(300), 0)).toBe(true);        // 200
    expect(preferHtml(p(100), h(301), 0)).toBe(true);        // 201
    expect(preferHtml(p(199), h(398), 0)).toBe(false);       // ratio met, difference 199
    expect(preferHtml(p(200), h(400), 0)).toBe(true);
    expect(preferHtml(p(0), h(1), 0)).toBe(true);            // no visible plain text
    expect(preferHtml(p(0), h(0), 0)).toBe(false);           // no visible HTML either
    expect(preferHtml(p(10), h(0), 0)).toBe(false);
  });

  it('link annotations do not count: subtracting them can only keep the plain version', () => {
    expect(preferHtml(p(300), h(300 + 5_000), 5_000)).toBe(false);
    expect(preferHtml(p(300), h(300 + 5_000), 0)).toBe(true);
    expect(preferHtml(p(0), h(50), 50)).toBe(false);          // only annotations: hc = 0
    expect(preferHtml(p(0), h(50), 80)).toBe(false);          // more annotations than visible: hc clamps at 0
    for (const bad of [Number.NaN, -10, Number.NEGATIVE_INFINITY]) expect(preferHtml(p(100), h(300), bad)).toBe(true);
  });

  it('whitespace cannot win or lose on either side', () => {
    const ws = ` \t\n${ch(0x00a0)}${ch(0x3000)}`.repeat(2_000);
    expect(preferHtml(p(100), `${h(100)}${ws}`, 0)).toBe(false);   // a whitespace-only difference never switches
    expect(preferHtml(`${p(100)}${ws}`, h(300), 0)).toBe(true);
    expect(preferHtml(`${p(101)}${ws}`, h(300), 0)).toBe(false);
  });

  it('seeded: padding the plain part with whitespace, or with characters sanitizeText removes, changes nothing', () => {
    for (const seed of SEEDS) {
      const rnd = mulberry32(seed + 3);
      for (let k = 0; k < 200; k += 1) {
        const pc = Math.floor(rnd() * 1_500);
        const hc = Math.floor(rnd() * 3_000);
        const ann = Math.floor(rnd() * 400);
        const base = preferHtml(p(pc), h(hc), ann);
        const wsPad = ` \n\t${ch(0x00a0)}`.repeat(Math.floor(rnd() * 500));
        const invisible = `${ch(0x200b)}${ch(0x2060)}${ch(0x00ad)}${ch(0xe0041)}`.repeat(Math.floor(rnd() * 500));
        expect(preferHtml(`${wsPad}${p(pc)}${wsPad}`, h(hc), ann)).toBe(base);
        expect(preferHtml(neutralizeMarkers(sanitizeText(`${invisible}${p(pc)}${invisible}`)), h(hc), ann)).toBe(base);
        expect(preferHtml(p(pc), h(hc), ann)).toBe(base);    // deterministic
      }
    }
  });
});

describe('body choice on the constructed newsletters', () => {
  const PLANNED: readonly (readonly [string, string, string | null])[] = [
    // [fixture, planned answer, today's answer (null: same)]
    ['N1_STUB_PLAIN', 'html', 'text'],
    ['N2_FULL_PLAIN', 'text', null],
    ['N3_HTML_ONLY_TRACKING', 'html', null],
    ['N3B_CLICK_HERE', 'html', null],
    ['N4_LONG_HTML', 'html', null],
    ['N5_LIST_HEADERS', 'html', null],
    ['FAITHFUL_SHORTER_PLAIN', 'text', null],
    ['HIDDEN_HEAVY_HTML', 'text', null],
    ['LINK_HEAVY_HTML', 'text', null],
    ['WHITESPACE_ONLY_PLAIN', 'html', 'text'],
    ['HTML_ONLY_SHORT', 'html', null],
    ['PLAIN_ONLY_SHORT', 'text', null],
    ['IMPURE_MIXED', 'html', null],
    ['EMPTY_BODY', 'none', null],
    ['MARKER_IMITATION_PLAIN', 'text', null],
    ['MARKER_IMITATION_HTML', 'html', null],
  ];
  const fixture = (name: string): string => (NL as unknown as Record<string, string>)[name] as string;

  for (const [name, planned, today] of PLANNED) {
    it(`${name}: '${planned}' (today '${today ?? planned}', from today's parser)`, async () => {
      const raw = fixture(name);
      expect(typeof raw).toBe('string');
      expect(await todaySource(raw)).toBe(today ?? planned);
      expect((await newSource(raw, 'snippet')).source).toBe(today ?? planned);    // snippets keep today's choice
      expect((await newSource(raw, 'read')).source).toBe(planned);
    });
  }

  it('the measure (a full HTML conversion) runs only when the rule applies: both parts, pure text, read mode', async () => {
    for (const [name] of PLANNED) {
      const raw = fixture(name);
      const p = await parts(raw);
      const applies = p.text.length > 0 && p.html.length > 0 && p.pure;
      expect((await newSource(raw, 'read')).measured, name).toBe(applies ? 1 : 0);
      expect((await newSource(raw, 'snippet')).measured, name).toBe(0);
      if (!applies) expect((await newSource(raw, 'read')).source, name).toBe(await todaySource(raw));
    }
    const impure = await parts(NL.IMPURE_MIXED);
    expect(impure.pure).toBe(false);
  });

  it('every threshold case gives its planned answer, with and without padding of the plain part', async () => {
    for (const c of NL.THRESHOLD_CASES) {
      for (const padding of ['none', 'whitespace', 'invisible'] as const) {
        const raw = NL.thresholdMessage(c.plainVisible, c.htmlVisible, padding);
        const p = await parts(raw);
        const m = measureOf(p);
        expect(visibleChars(m.plain), `${c.name} ${padding}`).toBe(c.plainVisible);
        expect(visibleChars(m.html) - m.annotationVisibleChars, `${c.name} ${padding}`).toBe(c.htmlVisible);
        expect((await newSource(raw)).source, `${c.name} ${padding}`).toBe(c.expected);
        expect(await todaySource(raw), `${c.name} ${padding}`).toBe('text');
      }
    }
  });

  it('the fixtures render as their comments say (links, footers, the unsubscribe field)', async () => {
    const n1 = render((await parts(NL.N1_STUB_PLAIN)).html).text;
    expect(n1).toContain(`Unsubscribe [${NL.N1_UNSUBSCRIBE_URL}] | ${NL.N1_FOOTER_TEXT}`);
    const n3 = render((await parts(NL.N3_HTML_ONLY_TRACKING)).html).text;
    expect(NL.N3_TRACKING_URL.length).toBe(445);
    expect(n3).toContain(`Unsubscribe [${NL.N3_TRACKING_URL}]`);
    expect(n3).toContain(`${LINK_MARKERS.imageLink} [${NL.N3_IMAGE_LINK_URL}]`);
    const n3b = render((await parts(NL.N3B_CLICK_HERE)).html).text;
    expect(n3b).toContain(`Click here ${LINK_MARKERS.addressOmitted}`);
    const n5 = await parts(NL.N5_LIST_HEADERS);
    expect(render(n5.html).text).toContain(`[${NL.N5_MAILTO_LINK}]`);
    expect(unsubscribeFromHeaders(n5.headers)).toEqual(NL.N5_EXPECTED_UNSUBSCRIBE);
    const hidden = measureOf(await parts(NL.HIDDEN_HEAVY_HTML));
    expect(visibleChars(hidden.html)).toBeLessThan(300);
    const linkHeavy = measureOf(await parts(NL.LINK_HEAVY_HTML));
    expect(linkHeavy.annotationVisibleChars).toBe(30 * 122);
    expect(visibleChars(linkHeavy.html) - linkHeavy.annotationVisibleChars).toBe(visibleChars(linkHeavy.plain));
    // The restated conversion above is the real htmlToSafeText on these fixtures (the tie that makes the measures here
    // valid). It compares new with new: the comparison with the code before this step is in body-wiring.test.ts.
    for (const raw of [NL.N1_STUB_PLAIN, NL.N4_LONG_HTML, NL.FAITHFUL_SHORTER_PLAIN, NL.HIDDEN_HEAVY_HTML]) {
      const html = (await parts(raw)).html;
      expect(render(html).text).toBe(htmlToSafeText(html, 10_000_000).text);
    }
  });

  it('is deterministic: the same input gives the same answer, call after call', async () => {
    for (const raw of [NL.N1_STUB_PLAIN, NL.N2_FULL_PLAIN, NL.thresholdMessage(200, 400)]) {
      const first = (await newSource(raw)).source;
      for (let i = 0; i < 3; i += 1) expect((await newSource(raw)).source).toBe(first);
    }
  });
});

// ------------------------------------------------------------------------------------------------

describe('hygiene', () => {
  it('exports exactly the planned names (plus chooseBodySource, and cutWholeForCap for the result cap)', () => {
    expect(Object.keys(bodyText).sort()).toEqual([
      'BODY_CHOICE', 'BODY_CUT', 'MIDDLE_MARKER', 'chooseBodySource', 'cutHeadTail', 'cutWholeForCap', 'preferHtml', 'recutMiddle', 'visibleChars',
    ]);
  });

  it('imports nothing, keeps no module-scope mutable state, holds no raw invisible character, and exactly the message parser and the result renderer import it', () => {
    const src = SRC_FILES.get('src/core/body-text.ts') ?? '';
    expect(src.length).toBeGreaterThan(2_000);
    expect(/^\s*import\s/m.test(src)).toBe(false);
    expect(/\brequire\s*\(|\bimport\s*\(/.test(src)).toBe(false);
    expect(/^(?:export\s+)?(?:let|var)\s/m.test(src)).toBe(false);
    for (const c of src) {
      const cp = c.codePointAt(0) ?? 0;
      expect(cp === 0x0a || (cp >= 0x20 && cp < 0x7f) || cp === 0x2026 || cp === 0x2192 || cp === 0x00a7 || cp === 0x2014, `U+${cp.toString(16)}`).toBe(true);
    }
    // An import or re-export whose specifier resolves to the module; a comment or string that merely names it does not count.
    const importers = [...SRC_FILES]
      .filter(([file, text]) => moduleRefsOf(stripSource(text)).some((r) => r.spec !== null && resolveSpec(file, r.spec) === 'src/core/body-text'))
      .map(([file]) => file);
    expect(importers.sort()).toEqual(['src/mcp/render.ts', 'src/protocols/mime/parse.ts']);
  });
});
