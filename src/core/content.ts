// Untrusted content hygiene (DESIGN §6.8). Nothing here fetches anything.
import { compile, type DomNode, type FormatCallback, type HtmlToTextOptions } from 'html-to-text';
import { beginLinkRun, finishLinkRun, neutralizeMarkers, safeAnchor } from './link-render';

/**
 * `middleCut` is present (true) only on a message body that kept its start AND its end around the middle marker
 * (cutHeadTail, src/core/body-text.ts). It is never rendered: the result-size cap (src/mcp/render.ts) re-cuts such a text
 * around its marker so that it keeps its end.
 * `wholeText` is present (true) only on a message body that is the email's whole text through its true end: not cut,
 * at least BODY_CUT.minMaxChars (1,000) characters long, from a message read whole (and, for a body a work account
 * rebuilt, not sliced); the message parser sets it (src/protocols/mime/parse.ts). It is never rendered either: when the
 * result-size cap must shorten such a text it keeps the start, the middle marker and the end (cutWholeForCap,
 * src/core/body-text.ts). Without either flag a text the cap shortens is cut from the end, as before.
 */
export interface UntrustedText { kind: 'untrusted'; text: string; truncated: boolean; originalChars: number; middleCut?: true; wholeText?: true }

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

// Elements dropped with their subtree wherever they are. `title` is never shown by a browser; `head` is not listed: a
// well-placed head is skipped by headAware, a misplaced one is walked (see headAware).
const SKIP_TAGS = [
  'title', 'style', 'script', 'noscript', 'template', 'svg', 'img', 'iframe', 'object', 'picture', 'video', 'audio',
  'form', 'button', 'input', 'select', 'map',
] as const;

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

/** Siblings examined before a `head` when deciding whether it is well placed; beyond this it is treated as well placed. */
const HEAD_PLACEMENT_MAX_SIBLINGS = 64;

/**
 * A well-placed `head`: a child of the document or of a top-level `html` element, with no element before it among its
 * siblings (text, comments and the doctype may precede it). That is the head of every well-formed document, with or
 * without an `html` element, with or without a body after it.
 */
function isWellPlacedHead(elem: DomNode): boolean {
  const parent = elem.parent;
  const atTop = parent === null || parent === undefined || parent.type === 'root'
    || (parent.type === 'tag' && parent.name === 'html' && (parent.parent === null || parent.parent === undefined || parent.parent.type === 'root'));
  if (!atTop) return false;
  let sibling = elem.prev as DomNode | null | undefined;
  for (let seen = 0; sibling !== null && sibling !== undefined; seen += 1) {
    if (seen >= HEAD_PLACEMENT_MAX_SIBLINGS) return true;
    if (sibling.type === 'tag' || sibling.type === 'script' || sibling.type === 'style') return false;
    sibling = sibling.prev as DomNode | null | undefined;
  }
  return true;
}

/**
 * The formatter of `head` (hiddenAware hands a styled or hidden-attribute head to it by name, after dropping a hidden
 * one). A well-placed head is skipped with everything in it, exactly as before: nothing from the head of a well-formed
 * document is ever rendered. Any other head (inside or after the body, inside another element) is walked like any
 * element, as a browser shows what such a head holds; hidden-content removal applies inside it as anywhere.
 */
const headAware: FormatCallback = (elem, walk, builder) => {
  if (isWellPlacedHead(elem)) return;
  walk(elem.children, builder);
};

const HTML_OPTIONS: HtmlToTextOptions = {
  // The whole document is converted: no base element is chosen. (html-to-text's default takes the `body` elements it
  // finds first as the only content: a body nested in a hidden element, a skipped element or an anchor would then be
  // rendered alone, hidden ancestor and all other content ignored.) `html` and `body` are ordinary inline elements here,
  // wherever and however often they appear; the head is handled by headAware.
  baseElements: { selectors: [], returnDomByDefault: true },
  wordwrap: false,
  // The DOM walk is recursive: ~1–2k nested elements overflow the stack, which would lose the whole body.
  // Deeper subtrees are replaced by an ellipsis instead (content outside them survives). Every element counts, `html`
  // included: in a document wrapped in `html` the cut-off arrives one level earlier than when the body was the base.
  limits: { maxDepth: 256 },
  // Anchors: the link rule of src/core/link-render.ts (registered by this name, which hiddenAware looks up for a styled
  // or aria-attributed anchor). It enforces the address rules itself (schemes, the 200-character cap, the unsubscribe
  // allowance), so the built-in anchor options are gone.
  formatters: { hiddenAware, safeAnchor, headAware },
  selectors: [
    ...SKIP_TAGS.map((t) => ({ selector: t, format: 'skip' })),
    { selector: 'a', format: 'safeAnchor' },
    { selector: 'head', format: 'headAware' },
    { selector: '[style]', format: 'hiddenAware' },
    { selector: '[aria-hidden]', format: 'hiddenAware' },
    { selector: '[hidden]', format: 'hiddenAware' },
  ],
};

let converter: ((html: string, metadata?: unknown) => string) | null = null;

function getConverter(): (html: string, metadata?: unknown) => string {
  if (converter === null) converter = compile(HTML_OPTIONS);
  return converter;
}

/** How htmlToSafeFullText renders links. */
export interface HtmlTextOptions {
  /**
   * A search snippet: plain mode (no ⟪…⟫ notes, no sentinels) and no address over 200 characters; the mail's own
   * reserved brackets are still neutralized.
   */
  snippet?: boolean;
  /**
   * Only for the conversion that measures a multipart/alternative's HTML for reading: the plain part's text as it would
   * be shown (sanitizeBodyText). A long link address that is one of its tokens is shown (src/core/link-render.ts, THE
   * PLAIN PART).
   */
  plainPart?: string;
}

/**
 * One conversion under the link rule: a fresh link run is handed to the converter as its metadata and finished on the
 * converter's RAW output, before sanitizeText, so the sentinel count check sees exactly what the formatter and the mail
 * produced. When more unsubscribe links qualified than the allowance keeps (the run kept the first ones), the
 * conversion is done once more taking that run's decisions, so that the last ones keep their address. When the check
 * fails (mail carried a sentinel character), the conversion is redone in plain mode with the same decisions: no markers
 * and no sentinel characters. A snippet is converted in plain mode only. Either way the mail's ⟪ ⟫ come out as « ».
 * A converter failure gives '' (as before).
 */
function convertLinks(html: string, o: HtmlTextOptions): { text: string; annotationVisibleChars: number } {
  const src = typeof html === 'string' ? html : '';
  try {
    const convert = getConverter();
    if (o.snippet === true) {
      const run = beginLinkRun(true, { snippet: true });
      const r = finishLinkRun(run, convert(src, run));
      if (r !== null) return { text: r.text, annotationVisibleChars: r.annotationVisibleChars };
    } else {
      const first = beginLinkRun(false, typeof o.plainPart === 'string' ? { plainPart: o.plainPart } : {});
      let done = finishLinkRun(first, convert(src, first));
      if (done !== null && done.secondPass) {
        const second = beginLinkRun(false, { prior: first });
        done = finishLinkRun(second, convert(src, second));
      }
      if (done !== null) return { text: done.text, annotationVisibleChars: done.annotationVisibleChars };
      const plain = beginLinkRun(true, { prior: first });
      const fallback = finishLinkRun(plain, convert(src, plain));
      if (fallback !== null) return { text: fallback.text, annotationVisibleChars: fallback.annotationVisibleChars };
    }
  } catch {
    // as before: a failed conversion yields no text
  }
  return { text: '', annotationVisibleChars: 0 };
}

/**
 * The whole HTML as text, not cut: html-to-text (no fetching, hidden content dropped, links as `text [address]` with a
 * ⟪…⟫ note where an address is left out or an anchor has no text; see src/core/link-render.ts), ⟪ ⟫ from the mail
 * neutralized, then sanitizeText. `annotationVisibleChars` counts the non-whitespace characters the link rendering
 * inserted (the body choice leaves them out of the HTML's count). See HtmlTextOptions for `o`.
 */
export function htmlToSafeFullText(html: string, o: HtmlTextOptions = {}): { clean: string; annotationVisibleChars: number } {
  const r = convertLinks(html, o !== null && typeof o === 'object' ? o : {});
  return { clean: sanitizeText(r.text), annotationVisibleChars: r.annotationVisibleChars };
}

/** htmlToSafeFullText, then truncation (the start only). `originalChars` is the sanitized length before truncation. */
export function htmlToSafeText(html: string, maxChars: number): { text: string; truncated: boolean; originalChars: number } {
  const { clean } = htmlToSafeFullText(html);
  const t = truncateChars(clean, maxChars);
  return { text: t.text, truncated: t.truncated, originalChars: clean.length };
}

/**
 * Mail body text that does not pass the link run (a plain-text body, the plain text a snippet is made from, a plain-text
 * attachment): sanitizeText, then ⟪ → « and ⟫ → » (neutralizeMarkers), so that in body text every ⟪…⟫ is the server's
 * own note. One unit for one unit: the length is sanitizeText's. Header values (subject, names, filenames) do not go
 * through it.
 */
export function sanitizeBodyText(raw: string): string {
  return neutralizeMarkers(sanitizeText(typeof raw === 'string' ? raw : ''));
}
