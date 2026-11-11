// Untrusted content hygiene (DESIGN §6.8). Nothing here fetches anything.
import { compile, type DomNode, type FormatCallback, type HtmlToTextOptions } from 'html-to-text';

export interface UntrustedText { kind: 'untrusted'; text: string; truncated: boolean; originalChars: number }

// C0/C1 controls except \n and \t (CR is handled first by the CRLF → LF step, then a lone CR is removed here).
const CONTROLS_RE = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g;
/**
 * Invisible (default-ignorable / format / filler) code points removed by sanitizeText, as inclusive [first, last]
 * ranges. Several can carry hidden data that a reader never sees (variation-selector and tag-character smuggling).
 * The character class is built from these numbers at load time, so the source stays pure ASCII.
 * (U+2028 / U+2029 are line breaks, not invisible: they are converted to \n in sanitizeText.)
 * `src/core/log.ts` strips the same set from log fields (a unit test keeps the two in sync).
 */
export const INVISIBLE_CODE_POINT_RANGES: readonly (readonly [number, number])[] = Object.freeze([
  [0x00ad, 0x00ad],     // soft hyphen
  [0x034f, 0x034f],     // combining grapheme joiner
  [0x061c, 0x061c],     // Arabic letter mark
  [0x115f, 0x1160],     // Hangul choseong / jungseong fillers
  [0x17b4, 0x17b5],     // Khmer inherent vowels (invisible)
  [0x180b, 0x180f],     // Mongolian free variation selectors 1-4 and the vowel separator
  [0x200b, 0x200f],     // zero-width space/non-joiner/joiner, LRM, RLM
  [0x202a, 0x202e],     // bidi embeddings and overrides
  [0x2060, 0x206f],     // word joiner, invisible operators, bidi isolates, deprecated format characters
  [0x3164, 0x3164],     // Hangul filler
  [0xfe00, 0xfe0f],     // variation selectors 1-16
  [0xfeff, 0xfeff],     // BOM / zero-width no-break space
  [0xffa0, 0xffa0],     // halfwidth Hangul filler
  [0xfff0, 0xfffb],     // reserved default-ignorables and interlinear annotation controls
  [0x1bca0, 0x1bca3],   // shorthand format controls
  [0x1d173, 0x1d17a],   // musical symbol format controls
  [0xe0000, 0xe0fff],   // tag characters, variation selectors 17-256, and the rest of that default-ignorable block
] as const);

/** A regex character-class body (no brackets) for code point ranges, written with ASCII escapes only. */
export function codePointClass(ranges: readonly (readonly [number, number])[]): string {
  const esc = (cp: number): string => `\\u{${cp.toString(16)}}`;
  return ranges.map(([lo, hi]) => (lo === hi ? esc(lo) : `${esc(lo)}-${esc(hi)}`)).join('');
}

// One linear pass: a single character class, no quantifiers.
const INVISIBLES_RE = new RegExp(`[${codePointClass(INVISIBLE_CODE_POINT_RANGES)}]`, 'gu');
// Three or more blank (empty or space/tab-only) lines → exactly two blank lines.
const BLANK_RUN_RE = /\n(?:[ \t]*\n){3,}/g;

/** CRLF → LF; U+2028/U+2029 → LF; strip controls and invisible characters; collapse ≥ 3 blank lines to 2; ⟦ → [, ⟧ → ] (and the look-alikes U+301A → [, U+301B → ]). Idempotent. */
export function sanitizeText(s: string): string {
  if (typeof s !== 'string') return '';
  return s
    .replace(/\r\n/g, '\n')
    .replace(/[\u2028\u2029]/g, '\n')
    .replace(CONTROLS_RE, '')
    .replace(INVISIBLES_RE, '')
    .replace(BLANK_RUN_RE, '\n\n\n')
    .replace(/⟦/g, '[')
    .replace(/⟧/g, ']')
    .replace(/\u301A/g, '[')
    .replace(/\u301B/g, ']');
}

/** Truncates to at most `max` UTF-16 code units without splitting a surrogate pair. */
export function truncateChars(s: string, max: number): { text: string; truncated: boolean } {
  const limit = Number.isFinite(max) ? Math.max(0, Math.floor(max)) : 0;
  if (s.length <= limit) return { text: s, truncated: false };
  let end = limit;
  if (end > 0) {
    const c = s.charCodeAt(end - 1);
    if (c >= 0xd800 && c <= 0xdbff) end -= 1; // would cut a pair: drop the high surrogate
  }
  return { text: s.slice(0, end), truncated: true };
}

/** sanitizeText + truncate. `originalChars` is the sanitized length before truncation. */
export function untrusted(raw: string, maxChars: number): UntrustedText {
  const clean = sanitizeText(typeof raw === 'string' ? raw : '');
  const t = truncateChars(clean, maxChars);
  return { kind: 'untrusted', text: t.text, truncated: t.truncated, originalChars: clean.length };
}

/** Deep copy; sanitizeText on every string value (keys untouched). Cycles and excessive depth fail closed. */
export function sanitizeTree(v: unknown): unknown {
  const seen = new WeakSet<object>();
  const walk = (x: unknown, depth: number): unknown => {
    if (typeof x === 'string') return sanitizeText(x);
    if (x === null || typeof x !== 'object') {
      return typeof x === 'function' || typeof x === 'symbol' || typeof x === 'bigint' ? undefined : x;
    }
    if (depth > 64 || seen.has(x)) throw new TypeError('sanitizeTree: cyclic or too deep');
    seen.add(x);
    let out: unknown;
    if (Array.isArray(x)) {
      out = x.map((e) => walk(e, depth + 1));
    } else if (x instanceof Date) {
      out = Number.isNaN(x.getTime()) ? null : x.toISOString();
    } else {
      const o: Record<string, unknown> = {};
      for (const k of Object.keys(x)) o[k] = walk((x as Record<string, unknown>)[k], depth + 1);
      out = o;
    }
    seen.delete(x);
    return out;
  };
  return walk(v, 0);
}

// ---------------------------------------------------------------------------------------------
// HTML → text

const SKIP_TAGS = [
  'head', 'style', 'script', 'noscript', 'template', 'svg', 'img', 'iframe', 'object', 'picture', 'video', 'audio',
  'form', 'button', 'input', 'select', 'map',
] as const;

const MAX_LINK_CHARS = 200;

/**
 * Longest inline style examined. Longer styles are treated as hidden (the element is dropped): real mail never needs
 * one this large on a single element, and the bound keeps the work per attribute small whatever the content.
 */
export const STYLE_MAX_CHARS = 8_192;

/**
 * Inline-style tests, applied after lowercasing and removing whitespace and CSS comments. Each is linear: matching can
 * only start at the beginning or at a ';' (which none of the quantified parts can consume), and every quantified part
 * is a single character class followed by a disjoint token, so a failed attempt backtracks at most over its own run.
 */
const HIDDEN_STYLE_RES: readonly RegExp[] = [
  /(?:^|;)display:none(?:!important)?(?:;|$)/,
  /(?:^|;)visibility:hidden(?:!important)?(?:;|$)/,
  /(?:^|;)opacity:[+]?0*(?:\.0*)?(?:%)?(?:!important)?(?:;|$)/,
  /(?:^|;)font-size:[+]?0*(?:\.0*)?(?:[a-z]+|%)?(?:!important)?(?:;|$)/,
  /(?:^|;)max-height:[+]?0*(?:\.0*)?(?:[a-z]+|%)?(?:!important)?(?:;|$)/,
  /(?:^|;)mso-hide:all(?:!important)?(?:;|$)/,
];

/**
 * Removes CSS comments in one left-to-right scan (indexOf only, so O(n) even for thousands of unterminated `/*`):
 * an unterminated comment runs to the end of the text, as in CSS.
 */
export function stripCssComments(s: string): string {
  let out = '';
  let i = 0;
  for (;;) {
    const open = s.indexOf('/*', i);
    if (open < 0) return out + s.slice(i);
    out += s.slice(i, open);
    const close = s.indexOf('*/', open + 2);
    if (close < 0) return out;
    i = close + 2;
  }
}

/** True when an inline style hides its element (an oversized style counts as hidden). */
export function styleIsHidden(style: string): boolean {
  if (style.length > STYLE_MAX_CHARS) return true;
  const norm = stripCssComments(style.toLowerCase()).replace(/\s+/g, '');
  return HIDDEN_STYLE_RES.some((re) => re.test(norm));
}

function isHiddenElement(elem: DomNode): boolean {
  const a = elem.attribs ?? {};
  if (Object.prototype.hasOwnProperty.call(a, 'hidden')) return true;
  const aria = a['aria-hidden'];
  if (typeof aria === 'string' && aria.trim().toLowerCase() === 'true') return true;
  const style = a.style;
  return typeof style === 'string' && styleIsHidden(style);
}

/**
 * Attached to `[hidden]`, `[aria-hidden]` and `[style]` (attribute selectors outrank every tag-only
 * selector). Drops hidden elements with their subtree; otherwise delegates to the formatter the element
 * would get without those attributes.
 */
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

const HTML_OPTIONS: HtmlToTextOptions = {
  wordwrap: false,
  // The DOM walk is recursive: ~1–2k nested elements overflow the stack, which would lose the whole body.
  // Deeper subtrees are replaced by an ellipsis instead (content outside them survives).
  limits: { maxDepth: 256 },
  formatters: { hiddenAware },
  selectors: [
    ...SKIP_TAGS.map((t) => ({ selector: t, format: 'skip' })),
    {
      selector: 'a',
      format: 'anchor',
      options: {
        linkBrackets: ['[', ']'],
        pathRewrite: (path: string): string => (typeof path === 'string' && path.length <= MAX_LINK_CHARS ? path : ''),
      },
    },
    { selector: '[style]', format: 'hiddenAware' },
    { selector: '[aria-hidden]', format: 'hiddenAware' },
    { selector: '[hidden]', format: 'hiddenAware' },
  ],
};

let converter: ((html: string) => string) | null = null;

function getConverter(): (html: string) => string {
  if (converter === null) converter = compile(HTML_OPTIONS);
  return converter;
}

/** html-to-text (no fetching, hidden content dropped, links as `text [url]`), then sanitizeText and truncation. */
export function htmlToSafeText(html: string, maxChars: number): { text: string; truncated: boolean; originalChars: number } {
  let raw: string;
  try {
    raw = getConverter()(typeof html === 'string' ? html : '');
  } catch {
    raw = '';
  }
  const clean = sanitizeText(raw);
  const t = truncateChars(clean, maxChars);
  return { text: t.text, truncated: t.truncated, originalChars: clean.length };
}
