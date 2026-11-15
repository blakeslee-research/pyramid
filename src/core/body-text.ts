// Message body text rules (DESIGN §6.8): how a long body is shortened (head and tail) and which version of a
// multipart/alternative body is shown (body choice). Pure: no imports, no I/O, no logging, no module-scope mutable
// state. Every function is linear in its input.
//
// HEAD AND TAIL (cutHeadTail). A body longer than its budget keeps its start AND its end, joined by MIDDLE_MARKER on
// its own line; the end of a newsletter is where its footer (and the unsubscribe link) is. The tail comes OUT of the
// budget, so a result is never longer than `maxChars`:
//  - fits (length <= maxChars): returned unchanged, `truncated: false` (today's values, byte for byte);
//  - the true end is not available (`endKnown: false`: the partial parse of a message over the full-parse size, or a
//    body that was sliced before parsing), or `maxChars < BODY_CUT.minMaxChars`: the start only, exactly as
//    truncateChars in content.ts cuts it (a tail would be the end of a slice, not of the email);
//  - otherwise: tailLen = min(floor(maxChars / tailDivisor), tailMaxChars); headLen = maxChars - tailLen - marker.
//    The head's end moves BACK to just after the last line feed among the head's last `snapWindow` characters, else
//    just after the last space or tab among its last `wordWindow`, else stays; it is then never left between the two
//    halves of a surrogate pair, it moves back over combining marks (`\p{M}`, at most `markSteps` code points) so a
//    base character keeps its marks, and finally trailing whitespace (space, tab, CR, LF; at most `snapWindow`
//    characters) is dropped. The tail's start moves FORWARD past the first line feed among the `snapWindow` characters
//    from the tail's nominal start, else past the first space or tab among `wordWindow`, else stays; then never on the
//    second half of a surrogate pair, never on a combining mark (at most `markSteps` code points), and leading
//    whitespace is dropped (at most `snapWindow`). Every step is bounded, so the head is at least
//    headLen - 2 * snapWindow - 2 * markSteps long (89,503 at the 100,000 maximum: a reply quote's first 20,000
//    characters never meet the marker). Snapping only shortens either side, so the result is
//    `head + MIDDLE_MARKER + tail` with head a prefix and tail a suffix of the input and a length of at most maxChars.
//    Dropping whitespace at the join makes the join exactly one blank line on each side of the marker, so sanitizeText
//    (CRLF, blank-run collapse) leaves the result unchanged and no CR/LF pair is split (a whitespace run longer than
//    snapWindow at a cut is the one exception: part of it stays, which is harmless).
//    A combining mark that follows whitespace in the input is already detached there and may start the tail. A
//    regional-indicator pair can still be split (cosmetic); ZWJ and variation selectors are removed by sanitizeText.
//    `originalChars` is the input's length; `middleCut: true` is present only on a head-and-tail result.
//
// WHY THE MARKER CANNOT BE FORGED. MIDDLE_MARKER uses the reserved brackets U+27EA / U+27EB (built from code points,
// like LINK_MARKERS in link-render.ts). The caller MUST pass text that has been through sanitizeText and then
// neutralizeMarkers (link-render.ts), which turns every U+27EA / U+27EB that came from mail into a guillemet: after
// that, the marker inserted here is the only middle marker in the result. As defence in depth, a text that still
// contains the marker's bracketed words gets no marker at all (the start only, as when the end is unknown), so even a
// caller that forgot the neutralization never produces a second one.
//
// RECUT (recutMiddle). The result-size cap in src/mcp/render.ts must shorten a head-and-tail body without losing its
// end: it keeps the marker, `min(tail, floor(cap / tailDivisor))` characters of the tail's END and fills the rest
// with the head's START. No snapping (surrogate safety only), so each output for cap + 1 contains the output for cap:
// the rendered length never decreases as cap grows, as the cap's bisection requires. Below `marker + 2` characters
// the result is empty (see recutMiddle).
//
// WHOLE BODY (cutWholeForCap). A body that fitted its budget, and so has no marker, can still be too long for the
// result-size cap. When it is the email's whole text through its true end (UntrustedText.wholeText: the parser sets it
// only on an uncut body of at least minMaxChars from a message read whole), the cap keeps its start AND its end:
//  - cap >= length: unchanged;
//  - cap >= minMaxChars (the smallest cap that keeps an end): head + MIDDLE_MARKER + tail over the effective budget
//    e = min(cap, length - 4), tail = min(floor(e / tailDivisor), tailMaxChars), head = e - marker - tail (717 + 33 + 250
//    at 1,000), cut as recutMiddle cuts (surrogate safety only, no snapping). The 4 is the marker's growth in JSON (four
//    line feeds of two characters each): at least 37 characters are always removed, as many as the marker takes once
//    escaped, so a cut text is never longer in the rendered JSON than the whole one;
//  - cap < minMaxChars: the start only, as for any other text, but never more than the head kept at minMaxChars (717):
//    for caps 717 to 999 the start stays at 717 characters, so that reaching 1,000 never shortens the rendered text;
//  - a body shorter than minMaxChars + 4 (never head-and-tail cut here) and a text holding the marker's words (defence
//    in depth, as in cutHeadTail): the start only, exactly as truncateChars.
// Each output for cap + 1 contains the output for cap (or is the whole text), so the rendered length never decreases
// as cap grows, including at the hand-over at minMaxChars and at the top; no cut splits a surrogate pair.
//
// BODY CHOICE (chooseBodySource, preferHtml). Today the plain part of a multipart/alternative always wins when it is
// non-empty. The rule here: when the parse has both a plain part and an HTML part and the plain text is the real
// plain alternative (the parser's `textIsPure()`), the HTML version is used iff its visible characters hc and the
// plain one's pc satisfy `hc > 0 && (pc === 0 || (hc >= ratio * pc && hc - pc >= floorChars))`. Visible characters are
// non-whitespace UTF-16 units; the HTML's count leaves out the characters the link rendering itself inserted
// (`annotationVisibleChars` from finishLinkRun), so annotations never make HTML look longer than it is. Every other
// case keeps today's choice, and snippets keep today's choice entirely.

/** Bounds of the head-and-tail rule. */
export const BODY_CUT = Object.freeze({
  /** Below this budget only the start is kept (the tool's minimum `maxChars`). */
  minMaxChars: 1_000,
  /** The tail is this fraction of the budget ... */
  tailDivisor: 4,
  /** ... and at most this many characters. */
  tailMaxChars: 10_000,
  /** A cut moves to a line feed at most this far. */
  snapWindow: 200,
  /** Else to a space or tab at most this far. */
  wordWindow: 50,
  /** At most this many combining marks are stepped over at a cut. */
  markSteps: 32,
});

const LEFT = String.fromCharCode(0x27ea);
const RIGHT = String.fromCharCode(0x27eb);
const MIDDLE_WORDS = `${LEFT}middle of the email omitted${RIGHT}`;

/** The server's middle marker (33 characters), in the reserved brackets U+27EA / U+27EB, on its own line. */
export const MIDDLE_MARKER = `\n\n${MIDDLE_WORDS}\n\n`;

/** Bounds of the body-choice rule. */
export const BODY_CHOICE = Object.freeze({
  /** The HTML version needs at least this many times the plain version's visible characters ... */
  ratio: 2,
  /** ... and at least this many more. */
  floorChars: 200,
});

export interface HeadTailCut {
  text: string;
  truncated: boolean;
  /** The input's length (the sanitized length before any cut). */
  originalChars: number;
  /** Present (and true) only when the result is head + MIDDLE_MARKER + tail. */
  middleCut?: true;
}

export type BodySource = 'text' | 'html' | 'none';

export interface BodyChoiceInput {
  /** postal-mime's `text` ('' when absent), as delivered: today's tests use its raw length. */
  text: string;
  /** postal-mime's `html` ('' when absent). */
  html: string;
  /** The observing parser's `textIsPure()`. */
  pure: boolean;
  /** 'read' (mail_get, compose originals) applies the rule; 'snippet' is today's choice. */
  mode: 'read' | 'snippet';
}

export interface BodyChoiceMeasures {
  /** The plain part after sanitizeText and neutralizeMarkers. */
  plain: string;
  /** The HTML part converted in full (hidden content dropped, links rendered), after sanitizeText. */
  html: string;
  /** finishLinkRun's count of the non-whitespace characters the link rendering inserted. */
  annotationVisibleChars: number;
}

// Single code point test, no global flag: no lastIndex state.
const MARK_RE = /^\p{M}$/u;

function isHigh(c: number): boolean {
  return c >= 0xd800 && c <= 0xdbff;
}

function isLow(c: number): boolean {
  return c >= 0xdc00 && c <= 0xdfff;
}

/** Space, tab, CR or LF. */
function isCutSpace(c: number): boolean {
  return c === 0x20 || c === 0x09 || c === 0x0d || c === 0x0a;
}

function budgetOf(max: number): number {
  return Number.isFinite(max) ? Math.max(0, Math.floor(max)) : 0;
}

/** The first `end` units of s, one fewer if that would split a surrogate pair (truncateChars' cut). */
function headOnly(s: string, limit: number): string {
  let end = limit;
  if (end > 0 && isHigh(s.charCodeAt(end - 1))) end -= 1;
  return s.slice(0, end);
}

/** True when the code point starting at index i is a combining mark. */
function markAt(s: string, i: number): boolean {
  const cp = s.codePointAt(i);
  return cp !== undefined && MARK_RE.test(String.fromCodePoint(cp));
}

/** Length (1 or 2) of the code point that ends just before index i (i > 0). */
function lengthBefore(s: string, i: number): number {
  return i >= 2 && isLow(s.charCodeAt(i - 1)) && isHigh(s.charCodeAt(i - 2)) ? 2 : 1;
}

/** Length (1 or 2) of the code point that starts at index i. */
function lengthAt(s: string, i: number): number {
  return isHigh(s.charCodeAt(i)) && isLow(s.charCodeAt(i + 1)) ? 2 : 1;
}

/** The head's end (exclusive) for a nominal end `e`. Never greater than e. */
function headEnd(s: string, e: number): number {
  let end = e;
  const lf = Math.max(0, e - BODY_CUT.snapWindow);
  const ws = Math.max(0, e - BODY_CUT.wordWindow);
  let snapped = -1;
  for (let i = e - 1; i >= lf; i -= 1) {
    if (s.charCodeAt(i) === 0x0a) {
      snapped = i + 1;
      break;
    }
  }
  if (snapped < 0) {
    for (let i = e - 1; i >= ws; i -= 1) {
      const c = s.charCodeAt(i);
      if (c === 0x20 || c === 0x09) {
        snapped = i + 1;
        break;
      }
    }
  }
  if (snapped >= 0) end = snapped;
  if (end > 0 && isHigh(s.charCodeAt(end - 1)) && isLow(s.charCodeAt(end))) end -= 1;
  for (let k = 0; k < BODY_CUT.markSteps && end > 0 && markAt(s, end); k += 1) end -= lengthBefore(s, end);
  for (let k = 0; k < BODY_CUT.snapWindow && end > 0 && isCutSpace(s.charCodeAt(end - 1)); k += 1) end -= 1;
  return end;
}

/** The tail's start for a nominal start `t`. Never less than t. */
function tailStart(s: string, t: number): number {
  const n = s.length;
  let start = t;
  const lf = Math.min(n, t + BODY_CUT.snapWindow);
  const ws = Math.min(n, t + BODY_CUT.wordWindow);
  let snapped = -1;
  for (let i = t; i < lf; i += 1) {
    if (s.charCodeAt(i) === 0x0a) {
      snapped = i + 1;
      break;
    }
  }
  if (snapped < 0) {
    for (let i = t; i < ws; i += 1) {
      const c = s.charCodeAt(i);
      if (c === 0x20 || c === 0x09) {
        snapped = i + 1;
        break;
      }
    }
  }
  if (snapped >= 0) start = snapped;
  if (start > 0 && start < n && isLow(s.charCodeAt(start)) && isHigh(s.charCodeAt(start - 1))) start += 1;
  for (let k = 0; k < BODY_CUT.markSteps && start < n && markAt(s, start); k += 1) start += lengthAt(s, start);
  for (let k = 0; k < BODY_CUT.snapWindow && start < n && isCutSpace(s.charCodeAt(start)); k += 1) start += 1;
  return start;
}

/**
 * Shortens a body to at most `maxChars` UTF-16 units, keeping its start and (when the end is known and the budget is
 * at least BODY_CUT.minMaxChars) its end. `clean` must already be sanitizeText + neutralizeMarkers output. See the
 * header for the rule. `o.endKnown` defaults to true; false gives truncateChars' start-only cut byte for byte.
 */
export function cutHeadTail(clean: string, maxChars: number, o?: { endKnown?: boolean }): HeadTailCut {
  const s = typeof clean === 'string' ? clean : '';
  const limit = budgetOf(maxChars);
  if (s.length <= limit) return { text: s, truncated: false, originalChars: s.length };
  const endKnown = o?.endKnown !== false;
  if (!endKnown || limit < BODY_CUT.minMaxChars || s.includes(MIDDLE_WORDS)) {
    return { text: headOnly(s, limit), truncated: true, originalChars: s.length };
  }
  const tailLen = Math.min(Math.floor(limit / BODY_CUT.tailDivisor), BODY_CUT.tailMaxChars);
  const headLen = limit - tailLen - MIDDLE_MARKER.length;
  const h = headEnd(s, headLen);
  const t = tailStart(s, s.length - tailLen);
  return { text: s.slice(0, h) + MIDDLE_MARKER + s.slice(t), truncated: true, originalChars: s.length, middleCut: true };
}

/**
 * Re-applies a smaller cap `cap` to a text cutHeadTail produced with `middleCut: true` (the result-size cap). Returns
 * what truncateChars returns, `{ text, truncated }`:
 *  - `full.length <= cap`: unchanged;
 *  - `cap < MIDDLE_MARKER.length + 2`: empty (a marker with less than one character either side says nothing, and an
 *    empty result keeps the output length non-decreasing in cap across this threshold);
 *  - the marker not found exactly once (not a head-and-tail text): the start only, as truncateChars;
 *  - otherwise the head's first `cap - marker - tailKeep` units + MIDDLE_MARKER + the tail's last `tailKeep` units,
 *    tailKeep = min(tail length, floor(cap / tailDivisor), cap - marker); no cut splits a surrogate pair.
 */
export function recutMiddle(full: string, cap: number): { text: string; truncated: boolean } {
  const s = typeof full === 'string' ? full : '';
  const limit = budgetOf(cap);
  if (s.length <= limit) return { text: s, truncated: false };
  const m = MIDDLE_MARKER.length;
  if (limit < m + 2) return { text: '', truncated: true };
  const at = s.indexOf(MIDDLE_MARKER);
  if (at < 0 || s.indexOf(MIDDLE_MARKER, at + 1) >= 0) return { text: headOnly(s, limit), truncated: true };
  const head = s.slice(0, at);
  const tail = s.slice(at + m);
  const tailKeep = Math.min(tail.length, Math.floor(limit / BODY_CUT.tailDivisor), limit - m);
  const headKeep = Math.min(head.length, limit - m - tailKeep);
  let from = tail.length - tailKeep;
  if (from > 0 && from < tail.length && isLow(tail.charCodeAt(from)) && isHigh(tail.charCodeAt(from - 1))) from += 1;
  return { text: headOnly(head, headKeep) + MIDDLE_MARKER + tail.slice(from), truncated: true };
}

/** What JSON adds to the marker: its four line feeds are written as two characters each. */
const MARKER_JSON_GROWTH = JSON.stringify(MIDDLE_MARKER).length - 2 - MIDDLE_MARKER.length;

/** The tail kept for an effective budget `e` (the same share as cutHeadTail's). */
function wholeTailFor(e: number): number {
  return Math.min(Math.floor(e / BODY_CUT.tailDivisor), BODY_CUT.tailMaxChars);
}

/** The head kept at the smallest cap that keeps an end (717): below that cap the start never grows past it. */
const WHOLE_FLOOR_HEAD = BODY_CUT.minMaxChars - MIDDLE_MARKER.length - wholeTailFor(BODY_CUT.minMaxChars);

/**
 * The result-size cap's cut for a text flagged as a whole body (UntrustedText.wholeText) that holds no middle marker.
 * Returns what truncateChars returns, `{ text, truncated }`. See WHOLE BODY in the header for the rule and why the
 * rendered length never decreases as `cap` grows.
 */
export function cutWholeForCap(full: string, cap: number): { text: string; truncated: boolean } {
  const s = typeof full === 'string' ? full : '';
  const limit = budgetOf(cap);
  if (s.length <= limit) return { text: s, truncated: false };
  const top = s.length - MARKER_JSON_GROWTH;
  if (top < BODY_CUT.minMaxChars || s.includes(MIDDLE_WORDS)) return { text: headOnly(s, limit), truncated: true };
  const e = Math.min(limit, top);
  if (e < BODY_CUT.minMaxChars) return { text: headOnly(s, Math.min(limit, WHOLE_FLOOR_HEAD)), truncated: true };
  const tailKeep = wholeTailFor(e);
  const headKeep = e - MIDDLE_MARKER.length - tailKeep;
  let from = s.length - tailKeep;
  if (from > 0 && from < s.length && isLow(s.charCodeAt(from)) && isHigh(s.charCodeAt(from - 1))) from += 1;
  return { text: headOnly(s, headKeep) + MIDDLE_MARKER + s.slice(from), truncated: true };
}

/** Non-whitespace UTF-16 units (whitespace as `\s`; the same count link-render uses for its annotations). */
export function visibleChars(s: string): number {
  return typeof s === 'string' ? s.replace(/\s+/g, '').length : 0;
}

/**
 * The body-choice rule on measured texts: true when the HTML version should be shown instead of the plain one.
 * `plain` is the plain part after sanitizeText + neutralizeMarkers; `html` the converted HTML after sanitizeText;
 * `annotationVisibleChars` finishLinkRun's count (a non-finite or negative count counts as 0).
 */
export function preferHtml(plain: string, html: string, annotationVisibleChars: number): boolean {
  const ann = Number.isFinite(annotationVisibleChars) && annotationVisibleChars > 0 ? Math.floor(annotationVisibleChars) : 0;
  const pc = visibleChars(plain);
  const hc = Math.max(0, visibleChars(html) - ann);
  return hc > 0 && (pc === 0 || (hc >= BODY_CHOICE.ratio * pc && hc - pc >= BODY_CHOICE.floorChars));
}

/**
 * Which version of the body to show, in `bodySource` terms. Today's choice: postal-mime's `text` when it is non-empty
 * and pure (or there is no HTML), else the HTML when there is some, else none. In 'read' mode, when `text` and
 * `html` are both non-empty and `pure` is true, preferHtml decides on the texts `measure()` returns; `measure` is
 * called only then (it costs a full HTML conversion, which the caller can keep for the body).
 */
export function chooseBodySource(input: BodyChoiceInput, measure: () => BodyChoiceMeasures): BodySource {
  const text = typeof input.text === 'string' ? input.text : '';
  const html = typeof input.html === 'string' ? input.html : '';
  const pure = input.pure === true;
  if (text.length > 0 && (pure || html.length === 0)) {
    if (input.mode === 'read' && pure && html.length > 0) {
      const m = measure();
      return preferHtml(m.plain, m.html, m.annotationVisibleChars) ? 'html' : 'text';
    }
    return 'text';
  }
  return html.length > 0 ? 'html' : 'none';
}
