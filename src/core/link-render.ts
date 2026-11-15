// Link rendering for the HTML-to-text conversion (DESIGN §6.8). Pure: no I/O, no logging, nothing is ever fetched.
// Imports html-to-text TYPES only. There is no module-scope mutable state: everything a conversion needs (the decisions
// on long addresses, the work budget, the number of sentinels emitted, the annotation count) lives in a LinkRun that the
// caller creates with beginLinkRun() and hands to the compiled converter as its `metadata` argument; safeAnchor reads it
// from `builder.metadata`. Two conversions, in a row or interleaved, therefore share nothing.
//
// THE RULE (safeAnchor, registered as the formatter of `a`; hiddenAware hands styled/hidden-attribute anchors to it by
// name, after dropping the hidden ones with their subtree):
//  - classifyHref: the href (already entity-decoded by htmlparser2) loses leading and trailing C0 controls and spaces
//    and every TAB, LF and CR (what a browser's URL parser does). Empty, `#…`, or holding a private-use character
//    (U+E000-U+F8FF) → no address. A scheme of https, http or mailto (case-insensitive) → the address, shown as written,
//    WITH its scheme. tel → the address when everything after `tel:` is digits (at least one), `+`, `-`, `.`,
//    parentheses and spaces, and the whole is at most shownMaxChars; any other tel: href is text only. Any other scheme
//    (javascript:, data:, file:, cid:, …) or none (relative) → no address. With no address the anchor renders as its
//    text alone and nothing is added (no marker).
//  - Visible text: the words the anchor's subtree renders, captured with a word transform as the built-in does (inside
//    <pre> words bypass transforms, so there the text is read from the DOM instead, bounded).
//  - Address length (UTF-16 units of the shown address): ≤ shownMaxChars (200) → kept. Over longShownMaxChars (2,048)
//    → omitted. In between, a LONG address, kept when
//      (a) THE PLAIN PART SHOWS IT: the conversion was given the plain part's text and the address is one of its
//          tokens (see THE PLAIN PART), whatever the link's text, without spending the allowance; or
//      (b) the link is an UNSUBSCRIBE LINK and the allowance keeps it: its visible text, as captured (words joined by
//          spaces) or joined without separators, or the text rendered just before it in its block since the previous
//          link (see THE TEXT BEFORE A LINK), contains an UNSUBSCRIBE_LINK_WORDS entry once folded (lowercase, accents
//          removed, see foldText); at most longShownMax (3) per conversion: links matched by their own text first, then
//          links matched only by the text before them, the LAST ones of each in document order (see THE LAST THREE).
//    Otherwise omitted. A snippet run (beginLinkRun(true, { snippet: true })) keeps no long address at all.
//  - Output: text + ` [address]` (today's form, byte for byte); text + ` ⟪link address omitted⟫`; with no visible text
//    `⟪image link⟫ [address]` / `⟪link⟫ [address]` (image: an `img` within the first 64 nodes of the subtree) or
//    `⟪image link, address omitted⟫` / `⟪link, address omitted⟫`. Inside <pre> a kept address after visible text is
//    appended bare, exactly as today. Plain mode: no marker; an omitted address simply disappears; a text-less link
//    shows `[address]` (a snippet run: the bare address, as before the link rule).
//
// THE PLAIN PART. Only the measuring conversion of a multipart/alternative read whole is given the plain part's text
// (src/protocols/mime/parse.ts; never a snippet, never an attachment): the text as it would be shown, sanitized and with
// the reserved brackets neutralized. Its first plainSearchChars characters are split once into tokens at whitespace and
// at < > " ' ( ) [ ] { }, and a token also counts without up to three trailing characters of . , ; : ! ? (sentence
// punctuation after an address); a long address is shown when it equals such a token exactly (never a prefix or a part of
// a longer token). At most plainLookups long links (in document order) are looked up; beyond that, or once the budget is
// spent, the plain part is not consulted and the address is omitted unless (b) keeps it. Why this shows nothing new: the
// sender could already show that address by making the plain part the version that is chosen (plain text has no address
// limit); the HTML version is chosen only when the plain one is much thinner, so these addresses are text the plain part
// holds anyway. The body choice is not moved by them: annotationVisibleChars counts every address shown, and the choice
// leaves annotations out of the HTML's visible characters.
//
// THE TEXT BEFORE A LINK. Read before the link's own words are added, from the words the conversion has already put on
// the lines of the innermost open block or list item that the link's text goes into (html-to-text 10.0.1's builder; if
// its state is not as expected, nothing is read), backwards from the newest word, in WHOLE WORDS: a word is read only
// when it fits in what is left of precedingChars characters, and its length is all that is looked at before that (a
// word that does not fit ends the text unread, however long: one word can be megabytes of mail text with links' notes
// joined to it); at most precedingSteps words and line ends are visited; [address] words and sentinels this run added
// are left out. The text ENDS AT THE PREVIOUS LINK: when an anchor with an href is done, the run records where the
// builder stands (the stack item, the length of the item's finished text, the line, its word array and word count, the
// length of its last word: lengths only), and only what comes after that point is read, so the previous link's text,
// address and notes never count, whatever the spacing or punctuation. Text joined to the previous link's last word
// without a space (a comma, the next table cell's first word) is the part of that word past the recorded length, read
// only when the whole word fits as above. The record holds while it describes the builder: between two links of one
// block html-to-text only adds words, joins text to the last word and starts lines; a block closing inside moves the
// lines into the item's finished text (its length grows), so everything then on the lines came after the link; a link
// that ended in another stack item is not on these lines. Structurally that is the inline text between the previous
// link (or the start of the block) and this link in its own paragraph, div or list item (a `<br>` ends a line, not the
// block; a layout table is one block whose cells run together, so an earlier cell of the row counts); it never reaches
// the text of a block closed before (a previous paragraph or item, or a block closed inside the same container), nor
// text inside <pre> (kept apart by html-to-text), nor anything that was not rendered: hidden elements and skipped tags
// were dropped before anything was added, so hidden text cannot be read here. Mail text can at worst make a long
// address be SHOWN (bounded by the allowance); a decision is only ever "show the address", so no marker can be forged
// this way.
//
// THE LAST THREE. When more than longShownMax links qualify under (b), a link whose OWN text matches (as captured or
// joined) ranks above a link that qualifies only by the text before it, and within a rank the last ones win (footers
// come last): the last longShownMax own-text matches are kept, and the places left go to the last text-before-only
// matches. The run that decides (no `prior`) keeps the first ones while it counts them and finishLinkRun reports
// `secondPass` when more qualified than the allowance keeps; the caller then converts once more with
// beginLinkRun(false, { prior: run }). A run with a prior takes every decision from it, by the anchor's position among
// the anchors with an address (the walk visits them in the same order each time): the plain part's addresses as before,
// and the ranked qualifying links. So at most one extra conversion, deterministic, and the count check and the
// plain-mode fallback (also given `prior`) apply to the final conversion as to any.
//
// COST. All work this rule adds to a conversion is bounded, and the unsubscribe test and the plain-part lookup read no
// string whose length a named bound has not already limited: a link's visible text is captured up to labelMatchChars
// characters, each piece cut from its word before anything else reads it (and only for a long address that is still to
// be decided); of a word before the link nothing but its length is read until it is known to fit (above); an address is
// looked up only when it is at most longShownMaxChars long; the plain part is cut to plainSearchChars once. One budget
// of matchBudget units per conversion pays for every character the test examines (the captured text in its two forms;
// every word of the text before the link that is read, whole, this run's own words included, and the whole word that
// holds the previous link's end when its tail is read), each word and line end visited, the plain part (its length,
// split once) and each address looked up (its length). A test sets aside the most it can take (LINK_TEST_MAX_COST)
// before the link's children are walked, and gives back what it did not use. A link that would need more than what is
// left gets no test (the budget is then spent): it is treated as not matching, so its long address is omitted. Bounded
// per anchor, not from the budget: classifying the href (linear in its length, once per anchor and conversion), the
// subtree walk (subtreeWalkNodes nodes, labelMatchChars characters of each text node), the <pre> test (each node's
// answer remembered for the rest of the conversion) and recording where a link ended (lengths only). Runs with a prior
// take no decisions and spend nothing.
//
// WHY MAIL CANNOT FORGE A MARKER. The formatter never writes ⟪ or ⟫. It writes a SENTINEL: U+E000, one ASCII code letter,
// U+E001, added with noWordTransform (so a heading or header-cell uppercase cannot touch it) and counted in the run.
// finishLinkRun then (1) checks that every U+E000 in the converter output starts a well-formed sentinel, that no U+E001
// stands outside one, and that the number found equals the number emitted; (2) maps ⟪ → « and ⟫ → » in everything
// else (neutralizeMarkers); (3) replaces each sentinel with its marker. Mail that carries a sentinel character in any
// form (text, entity, <pre>, heading, table, hidden-then-shown) makes the counts differ, and finishLinkRun returns null:
// the caller then converts again in PLAIN mode (beginLinkRun(true)), which emits no sentinel and no marker (an omitted
// address simply disappears, as before) and strips U+E000/U+E001 from the output. A hostile email can at most suppress
// markers, never forge one. In this configuration no formatter output is ever dropped by html-to-text (data tables are
// off, every inserted string has a word), so equal counts mean every sentinel found is one the formatter emitted.
import type { BlockTextBuilder, DomNode, FormatCallback } from 'html-to-text';

/** Bounds of the rule (every value is pinned by a test). */
export const LINK_LIMITS = Object.freeze({
  /** Longest address shown for any link (today's MAX_LINK_CHARS), and the longest tel: address shown. */
  shownMaxChars: 200,
  /** Longest address shown under (a) or (b) (the unsubscribe field's limit for an https address). */
  longShownMaxChars: 2_048,
  /** At most this many links keep a long address under (b) per conversion: the last ones in document order. */
  longShownMax: 3,
  /** Nodes of an anchor's subtree examined for an `img` (and, inside <pre>, for text). */
  subtreeWalkNodes: 64,
  /** Characters of a link's visible text examined for the unsubscribe words. */
  labelMatchChars: 256,
  /**
   * Characters of the text rendered just before a link (in its block, since the previous link) examined for the
   * unsubscribe words, in whole words: a word longer than what is left ends that text unread (its length alone is
   * looked at) ...
   */
  precedingChars: 80,
  /** ... collected from at most this many words and line ends. */
  precedingSteps: 80,
  /** Ancestors examined for an enclosing <pre> (each node's answer is remembered for the rest of the conversion). */
  preAncestorHops: 1_024,
  /** Long links per conversion looked up in the plain part (the first ones in document order). */
  plainLookups: 64,
  /** Characters of the plain part (its start) split into tokens for the lookups. */
  plainSearchChars: 262_144,
  /** Work units per conversion for the unsubscribe test and the plain-part lookups (see COST in the header). */
  matchBudget: 1_000_000,
});

/**
 * The most one unsubscribe test can take from the budget: the text before the link (its words and line ends visited,
 * and the characters it examines) and the captured text twice.
 */
const LINK_TEST_MAX_COST = LINK_LIMITS.precedingChars + LINK_LIMITS.precedingSteps + 2 * LINK_LIMITS.labelMatchChars;

const LEFT = String.fromCharCode(0x27ea);
const RIGHT = String.fromCharCode(0x27eb);
const GUILLEMET_LEFT = String.fromCharCode(0x00ab);
const GUILLEMET_RIGHT = String.fromCharCode(0x00bb);

/** The marker texts, in the reserved brackets U+27EA / U+27EB. */
export const LINK_MARKERS = Object.freeze({
  addressOmitted: `${LEFT}link address omitted${RIGHT}`,
  imageLink: `${LEFT}image link${RIGHT}`,
  link: `${LEFT}link${RIGHT}`,
  imageLinkAddressOmitted: `${LEFT}image link, address omitted${RIGHT}`,
  linkAddressOmitted: `${LEFT}link, address omitted${RIGHT}`,
});

/** The sentinel's code points and its code letters (O, I, L, J, K: the five markers in LINK_MARKERS order). */
export const LINK_SENTINELS = Object.freeze({ open: 0xe000, close: 0xe001, codes: 'OILJK' });

const OPEN = String.fromCharCode(LINK_SENTINELS.open);
const CLOSE = String.fromCharCode(LINK_SENTINELS.close);

/**
 * Unsubscribe words, stems and phrases, already folded (lowercase, no accents, single spaces: see foldText). A link is an
 * unsubscribe link when its visible text, or the text just before it, folded the same way, contains one. English,
 * German, French, Spanish, Italian, Dutch, Portuguese and Swedish; stems cover the inflected forms (unsubscribe,
 * unsubscribing, unsubscription; abmelden, Abmeldung; désabonner, désabonnement; desuscribirse; afmelden, afmelding; …).
 */
export const UNSUBSCRIBE_LINK_WORDS: readonly string[] = Object.freeze([
  'unsubscri', 'opt out', 'opt-out', 'optout', 'stop receiving', 'preferences', 'preference center', 'preference centre',
  'manage subscription', 'manage your subscription', 'subscription settings',
  'abmeld', 'abbestell',
  'desabonn', 'desinscri',
  'de baja', 'desuscri', 'cancelar suscripcion', 'cancelar la suscripcion', 'cancelar mi suscripcion',
  'cancelar tu suscripcion', 'cancelar su suscripcion',
  'disiscri', 'cancella iscrizione',
  'afmeld', 'uitschrijv',
  'cancelar inscricao', 'cancelar a inscricao', 'descadastr', 'deixar de receber',
  'avregistrer', 'avsluta prenumeration', 'avprenumerer',
]);

/** Per-conversion state. Opaque to callers: create with beginLinkRun, pass as the converter's metadata. */
export interface LinkRun { readonly plain: boolean }

/** Options of beginLinkRun. */
export interface LinkRunOptions {
  /** A snippet: plain mode, and no address longer than shownMaxChars is kept. */
  snippet?: boolean;
  /** The plain part's text as it would be shown (sanitized, brackets neutralized): rule (a). Ignored with `prior`. */
  plainPart?: string;
  /** A finished run of the same document: its decisions on long addresses are taken, keeping its last qualifiers. */
  prior?: LinkRun;
}

export interface LinkRunResult {
  /** The converted text with markers in place and ⟪ ⟫ from content turned into « ». Not yet sanitized. */
  text: string;
  /** Non-whitespace characters the formatter inserted (` [address]` parts and marker texts). */
  annotationVisibleChars: number;
  /**
   * More links qualified under (b) than the allowance keeps, and this run kept the first ones: convert again with
   * beginLinkRun(false, { prior: run }) so that the last ones keep their address instead.
   */
  secondPass: boolean;
}

/** The decisions on long addresses taken from a prior run, by visit (position among the anchors with an address). */
interface Decisions { readonly plainShown: ReadonlySet<number>; readonly kept: ReadonlySet<number> }

/**
 * Where html-to-text's builder stood when a link was done (THE TEXT BEFORE A LINK): the stack item, the length of its
 * finished text, the line (index), that line's word array and its word count, and the length of its last word.
 */
interface LinkEnd {
  readonly item: object;
  readonly rawChars: number;
  readonly line: number;
  readonly words: readonly unknown[];
  readonly count: number;
  readonly lastChars: number;
}

class LinkRunState implements LinkRun {
  readonly plain: boolean;
  readonly snippet: boolean;
  readonly decisions: Decisions | null;
  /** The start of the plain part (rule (a)); '' when none. */
  readonly plainPart: string;
  emitted = 0;
  annotationVisibleChars = 0;
  /** Anchors with an address seen so far. */
  visits = 0;
  longKept = 0;
  budget: number = LINK_LIMITS.matchBudget;
  plainLookups = 0;
  plainTokens: ReadonlySet<string> | null = null;
  /**
   * Visits kept under (a), and visits that qualified under (b) by their own text or only by the text before them, in
   * document order (deciding runs only).
   */
  readonly plainShown: number[] = [];
  readonly ownQualifiers: number[] = [];
  readonly beforeQualifiers: number[] = [];
  /** Where the last anchor with an href was done (the text before the next link starts after it). */
  lastLinkEnd: LinkEnd | null = null;
  /** The `[address]` words this run added (left out of the text before a link). */
  readonly annotations = new Set<string>();
  /** Whether a node is a <pre> or inside one. */
  readonly preMemo = new WeakMap<object, boolean>();
  constructor(plain: boolean, snippet: boolean, decisions: Decisions | null, plainPart: string) {
    this.plain = plain;
    this.snippet = snippet;
    this.decisions = decisions;
    this.plainPart = plainPart;
  }
}

/** Maps the reserved brackets ⟪ (U+27EA) → « and ⟫ (U+27EB) → ». Everything else is unchanged. */
export function neutralizeMarkers(s: string): string {
  if (typeof s !== 'string') return '';
  return s.split(LEFT).join(GUILLEMET_LEFT).split(RIGHT).join(GUILLEMET_RIGHT);
}

function isPrivateUse(c: number): boolean {
  return c >= 0xe000 && c <= 0xf8ff;
}

/** A tel: number as shown: digits (at least one), `+`, `-`, `.`, parentheses and spaces only. */
function isPhoneNumber(s: string): boolean {
  return /^[0-9+\-.() ]+$/.test(s) && /[0-9]/.test(s);
}

/**
 * The address to show for an href, or null when the anchor shows its text only. See the header for the rule.
 * The returned address is the cleaned href, scheme included, as written (scheme case kept).
 */
export function classifyHref(href: unknown): string | null {
  if (typeof href !== 'string') return null;
  let start = 0;
  let end = href.length;
  while (start < end && href.charCodeAt(start) <= 0x20) start += 1;
  while (end > start && href.charCodeAt(end - 1) <= 0x20) end -= 1;
  const s = href.slice(start, end).replace(/[\t\n\r]/g, '');
  if (s.length === 0 || s.charAt(0) === '#') return null;
  for (let i = 0; i < s.length; i += 1) if (isPrivateUse(s.charCodeAt(i))) return null;
  const m = /^([A-Za-z][A-Za-z0-9+.-]*):/.exec(s);
  if (m === null) return null;
  const scheme = (m[1] ?? '').toLowerCase();
  if (scheme === 'https' || scheme === 'http' || scheme === 'mailto') return s;
  if (scheme === 'tel') return s.length <= LINK_LIMITS.shownMaxChars && isPhoneNumber(s.slice(m[0].length)) ? s : null;
  return null;
}

/**
 * Text folded for the unsubscribe test: canonical decomposition with every combining mark removed (so accents do not
 * matter, whatever the normalization form of the mail), lowercase (locale-independent), every whitespace run (no-break
 * spaces included) one space.
 */
function foldText(s: string): string {
  let ascii = true;
  for (let i = 0; i < s.length && ascii; i += 1) if (s.charCodeAt(i) > 0x7f) ascii = false;
  // ASCII has nothing to decompose and no combining mark.
  return (ascii ? s : s.normalize('NFD').replace(/\p{M}+/gu, '')).toLowerCase().replace(/\s+/g, ' ');
}

/**
 * True when any of the texts, folded, holds an UNSUBSCRIBE_LINK_WORDS entry. They are folded together, joined by `|`,
 * which no entry contains, so no entry can match across two of them.
 */
function holdsUnsubscribeWord(...texts: string[]): boolean {
  const folded = foldText(texts.join('|'));
  return UNSUBSCRIBE_LINK_WORDS.some((w) => folded.includes(w));
}

/** Takes `n` work units from the run's budget; false (and nothing is left) when they are not all there. */
function spend(run: LinkRunState, n: number): boolean {
  if (run.budget >= n) {
    run.budget -= n;
    return true;
  }
  run.budget = 0;
  return false;
}

/** The plain part's tokens that could be a long address (see THE PLAIN PART). */
function plainTokensOf(text: string): ReadonlySet<string> {
  const out = new Set<string>();
  const fits = (n: number): boolean => n > LINK_LIMITS.shownMaxChars && n <= LINK_LIMITS.longShownMaxChars;
  for (const t of text.split(/[\s<>"'()[\]{}]+/)) {
    if (t.length <= LINK_LIMITS.shownMaxChars) continue;
    if (fits(t.length)) out.add(t);
    let end = t.length;
    for (let k = 0; k < 3 && end > 0 && '.,;:!?'.includes(t.charAt(end - 1)); k += 1) end -= 1;
    if (end < t.length && fits(end)) out.add(t.slice(0, end));
  }
  return out;
}

/** Rule (a): the plain part shows this long address (bounded; see THE PLAIN PART). */
function plainPartShows(run: LinkRunState, address: string): boolean {
  if (run.plainPart === '' || run.plainLookups >= LINK_LIMITS.plainLookups) return false;
  run.plainLookups += 1;
  if (run.plainTokens === null) {
    run.plainTokens = spend(run, run.plainPart.length) ? plainTokensOf(run.plainPart) : new Set<string>();
  }
  return spend(run, address.length) && run.plainTokens.has(address);
}

interface BlockLines { item: object; rawChars: number; lines: readonly unknown[]; current: readonly unknown[] }

/**
 * The innermost open block, table cell or list item of html-to-text 10.0.1's builder: the item, the length of its
 * finished text (`rawText`), its finished lines of words and its current line; or null when that state is not as
 * expected. Lengths and references only: no word is read.
 */
function blockLinesOf(builder: BlockTextBuilder): BlockLines | null {
  const item = (builder as unknown as { _stackItem?: unknown })._stackItem;
  if (item === null || typeof item !== 'object') return null;
  const { inlineTextBuilder, rawText } = item as { inlineTextBuilder?: unknown; rawText?: unknown };
  if (inlineTextBuilder === null || typeof inlineTextBuilder !== 'object' || typeof rawText !== 'string') return null;
  const { lines, nextLineWords } = inlineTextBuilder as { lines?: unknown; nextLineWords?: unknown };
  if (!Array.isArray(lines) || !Array.isArray(nextLineWords)) return null;
  return { item, rawChars: rawText.length, lines, current: nextLineWords };
}

/** Where the builder stands as a link is done (see LinkEnd), or null when its state is not as expected. */
function linkEndOf(builder: BlockTextBuilder): LinkEnd | null {
  const block = blockLinesOf(builder);
  if (block === null) return null;
  const words = block.current;
  const last: unknown = words.length > 0 ? words[words.length - 1] : '';
  return {
    item: block.item, rawChars: block.rawChars, line: block.lines.length, words, count: words.length,
    lastChars: typeof last === 'string' ? last.length : 0,
  };
}

/**
 * A sentinel or an [address] word this run added. It reads the whole word, so it charges every character to `tally`
 * itself; it is called only on a word whose length is already bounded.
 */
function isOwnAnnotation(run: LinkRunState, word: string, tally: { examined: number }): boolean {
  tally.examined += word.length;
  return word.includes(OPEN) || run.annotations.has(word);
}

/**
 * The text rendered just before the link in its block since the previous link, and the work it took: every word and
 * line end visited, plus every character examined (see THE TEXT BEFORE A LINK).
 */
function textBefore(builder: BlockTextBuilder, run: LinkRunState): { text: string; cost: number } {
  const block = blockLinesOf(builder);
  if (block === null) return { text: '', cost: 0 };
  // Reading stops at the previous link's end when it is on these lines, else at the start of the block.
  let stopLine = 0;
  let stopWord = 0;
  let stopChars = 0;
  const end = run.lastLinkEnd;
  if (end !== null && end.item === block.item && end.rawChars === block.rawChars) {
    const onLine: unknown = end.line === block.lines.length ? block.current : block.lines[end.line];
    if (onLine !== end.words || end.count > end.words.length) return { text: '', cost: 0 }; // not as expected
    stopLine = end.line;
    stopWord = end.count;
    stopChars = end.lastChars;
  }
  const { precedingChars, precedingSteps } = LINK_LIMITS;
  const parts: string[] = [];
  // Characters examined, charged where they are read; the window is what is left of precedingChars.
  const tally = { examined: 0 };
  let steps = 0;
  outer: for (let l = block.lines.length; l >= stopLine; l -= 1) {
    const words = l === block.lines.length ? block.current : block.lines[l];
    if (!Array.isArray(words)) break;
    for (let w = words.length - 1; w >= (l === stopLine ? stopWord : 0); w -= 1) {
      if (steps >= precedingSteps) break outer;
      steps += 1;
      const word: unknown = words[w];
      // Its length is all that is read of a word until it is known to fit what is left of the window; a longer one
      // ends the text untouched.
      if (typeof word !== 'string' || word.length > precedingChars - tally.examined) break outer;
      if (!isOwnAnnotation(run, word, tally)) parts.push(word);
    }
    if (l === stopLine && stopWord > 0) {
      // The word holding the previous link's end: only what was joined to it after the link, and only when the whole
      // word fits (taking its tail reads all of it, so all of it is charged).
      const word: unknown = words[stopWord - 1];
      if (steps < precedingSteps && typeof word === 'string' && word.length > stopChars && word.length <= precedingChars - tally.examined) {
        steps += 1;
        tally.examined += word.length;
        parts.push(word.slice(stopChars));
      }
      break;
    }
    if (steps >= precedingSteps || tally.examined >= precedingChars) break;
    steps += 1; // the line end
  }
  // At most precedingSteps + precedingChars: within LINK_TEST_MAX_COST with the two label forms.
  return { text: parts.reverse().join(' '), cost: steps + tally.examined };
}

/** Whether `node` is a <pre> or inside one (the answer for every node on the way is remembered for this run). */
function preState(run: LinkRunState, node: DomNode | null | undefined): boolean {
  const path: object[] = [];
  let n = node;
  let result = false;
  for (let hops = 0; n !== null && n !== undefined && hops < LINK_LIMITS.preAncestorHops; hops += 1) {
    const known = run.preMemo.get(n);
    if (known !== undefined) {
      result = known;
      break;
    }
    path.push(n);
    if (n.type === 'tag' && n.name === 'pre') {
      result = true;
      break;
    }
    n = n.parent;
  }
  for (const p of path) run.preMemo.set(p, result);
  return result;
}

interface Subtree { img: boolean; text: string; visible: boolean; complete: boolean }

const NO_SUBTREE: Readonly<Subtree> = Object.freeze({ img: false, text: '', visible: false, complete: true });

/**
 * Bounded walk of the subtree (subtreeWalkNodes nodes): an `img` found; for <pre>, its text (the first labelMatchChars
 * characters of each text node, labelMatchChars in all) and whether any is visible (a non-space character among those,
 * or a text node longer than that, which is not examined further). `complete` is false when the node bound cut the walk.
 */
function walkSubtree(elem: DomNode): Subtree {
  const stack: DomNode[] = [...(elem.children ?? [])].reverse();
  let img = false;
  let text = '';
  let visible = false;
  let seen = 0;
  while (stack.length > 0) {
    if (seen >= LINK_LIMITS.subtreeWalkNodes) return { img, text, visible, complete: false };
    const n = stack.pop() as DomNode;
    seen += 1;
    if (n.type === 'text' && typeof n.data === 'string') {
      const d = n.data.length > LINK_LIMITS.labelMatchChars ? n.data.slice(0, LINK_LIMITS.labelMatchChars) : n.data;
      if (!visible && (d !== n.data || d.trim() !== '')) visible = true;
      if (text.length < LINK_LIMITS.labelMatchChars) text += `${d} `;
    } else if (n.type === 'tag') {
      if (n.name === 'img') img = true;
      const kids = n.children ?? [];
      for (let i = kids.length - 1; i >= 0; i -= 1) stack.push(kids[i] as DomNode);
    }
  }
  return { img, text, visible, complete: true };
}

function nonWhitespaceChars(s: string): number {
  return s.replace(/\s+/g, '').length;
}

const CODE_MARKERS: readonly (readonly [string, string])[] = Object.freeze([
  ['O', LINK_MARKERS.addressOmitted],
  ['I', LINK_MARKERS.imageLink],
  ['L', LINK_MARKERS.link],
  ['J', LINK_MARKERS.imageLinkAddressOmitted],
  ['K', LINK_MARKERS.linkAddressOmitted],
] as const);

function markerFor(code: string): string | undefined {
  for (const [c, marker] of CODE_MARKERS) if (c === code) return marker;
  return undefined;
}

/** Records a sentinel in the run and returns it. */
function sentinel(run: LinkRunState, code: string): string {
  run.emitted += 1;
  run.annotationVisibleChars += nonWhitespaceChars(markerFor(code) ?? '');
  return `${OPEN}${code}${CLOSE}`;
}

/**
 * The decisions a run with this prior takes (a prior that itself had one passes those on): the last longShownMax
 * own-text qualifiers, then the last text-before-only ones for the places left (THE LAST THREE).
 */
function decisionsOf(prior: LinkRunState): Decisions {
  if (prior.decisions !== null) return prior.decisions;
  const max = LINK_LIMITS.longShownMax;
  const own = prior.ownQualifiers.slice(-max);
  const before = own.length < max ? prior.beforeQualifiers.slice(-(max - own.length)) : [];
  return { plainShown: new Set(prior.plainShown), kept: new Set([...own, ...before]) };
}

/**
 * Starts one conversion. Plain mode emits no sentinel and no marker (the fallback after finishLinkRun returned null).
 * `o.snippet`: plain mode, no long address. `o.plainPart`: rule (a). `o.prior`: take the long-address decisions of that
 * finished run (the second pass of THE LAST THREE, and the plain-mode fallback); anything else there is ignored.
 */
export function beginLinkRun(plain: boolean, o?: LinkRunOptions): LinkRun {
  const opts: LinkRunOptions = o !== null && typeof o === 'object' ? o : {};
  const snippet = opts.snippet === true;
  const prior = opts.prior instanceof LinkRunState ? opts.prior : null;
  const plainPart = !snippet && prior === null && typeof opts.plainPart === 'string'
    ? opts.plainPart.slice(0, LINK_LIMITS.plainSearchChars) : '';
  return new LinkRunState(plain === true || snippet, snippet, prior === null ? null : decisionsOf(prior), plainPart);
}

/** The anchor formatter. Reads its LinkRun from `builder.metadata`; without one it renders in plain mode. */
export const safeAnchor: FormatCallback = (elem, walk, builder) => {
  const meta = builder.metadata;
  const run = meta instanceof LinkRunState ? meta : new LinkRunState(true, false, null, '');
  const attribs = elem.attribs;
  const href = attribs !== undefined && Object.prototype.hasOwnProperty.call(attribs, 'href') ? attribs.href : undefined;
  const address = classifyHref(href);
  if (address === null) {
    walk(elem.children, builder);
    // A link without an address (javascript:, relative, ...) still ends the text read before the next link.
    if (href !== undefined) run.lastLinkEnd = linkEndOf(builder);
    return;
  }
  const visit = run.visits;
  run.visits += 1;

  // A long address is decided before the children render: from the prior run, by the plain part, or (after the walk)
  // by the unsubscribe test, for which the text before the link is read now.
  let keep = address.length <= LINK_LIMITS.shownMaxChars;
  let test = false;
  let before = { text: '', cost: 0 };
  if (!keep && address.length <= LINK_LIMITS.longShownMaxChars && !run.snippet) {
    if (run.decisions !== null) {
      keep = run.decisions.plainShown.has(visit) || run.decisions.kept.has(visit);
    } else if (plainPartShows(run, address)) {
      run.plainShown.push(visit);
      keep = true;
    } else if (spend(run, LINK_TEST_MAX_COST)) {
      // The most the test can take is set aside now (anchors nested in this one spend while it is walked); what it
      // does not use is given back after the test.
      test = true;
      before = textBefore(builder, run);
    }
  }

  let words = 0;
  const captured: string[] = [];
  let capturedChars = 0;
  builder.pushWordTransform((w: string): string => {
    if (w) {
      words += 1;
      if (test && capturedChars < LINK_LIMITS.labelMatchChars) {
        const part = w.slice(0, LINK_LIMITS.labelMatchChars - capturedChars);
        captured.push(part);
        capturedChars += part.length;
      }
    }
    return w;
  });
  walk(elem.children, builder);
  builder.popWordTransform();

  const inPre = preState(run, elem.parent);
  const sub = inPre || words === 0 ? walkSubtree(elem) : NO_SUBTREE;
  // Inside <pre> words skip the transform stack, so the DOM decides (an incomplete walk counts as having text).
  const hasText = inPre ? !sub.complete || sub.visible : words > 0;

  if (test) {
    const spaced = (inPre ? sub.text : captured.join(' ')).slice(0, LINK_LIMITS.labelMatchChars);
    const joined = inPre ? spaced.replace(/\s+/g, '') : captured.join('');
    run.budget += LINK_TEST_MAX_COST - (before.cost + spaced.length + joined.length);
    // Its own text ranks above the text before it (THE LAST THREE).
    const own = holdsUnsubscribeWord(spaced, joined);
    if (own || holdsUnsubscribeWord(before.text)) {
      (own ? run.ownQualifiers : run.beforeQualifiers).push(visit);
      if (run.longKept < LINK_LIMITS.longShownMax) {
        run.longKept += 1;
        keep = true;
      }
    }
  }

  let out: string;
  if (keep) {
    const shown = `[${address}]`;
    if (hasText) out = inPre ? address : ` ${shown}`;
    else if (run.snippet) out = address; // a snippet shows a text-less link's address bare, as before the link rule
    else if (run.plain) out = shown;
    else out = `${sentinel(run, sub.img ? 'I' : 'L')} ${shown}`;
    run.annotationVisibleChars += nonWhitespaceChars((hasText && inPre) || (!hasText && run.snippet) ? address : shown);
    run.annotations.add(shown);
  } else {
    if (run.plain) {
      run.lastLinkEnd = linkEndOf(builder);
      return; // the address simply disappears, as before this rule
    }
    out = hasText ? ` ${sentinel(run, 'O')}` : sentinel(run, sub.img ? 'J' : 'K');
  }
  builder.addInline(out, { noWordTransform: true });
  run.lastLinkEnd = linkEndOf(builder);
};

function stripSentinelChars(s: string): string {
  return s.split(OPEN).join('').split(CLOSE).join('');
}

function needsSecondPass(run: LinkRunState): boolean {
  return run.decisions === null && !run.snippet && run.ownQualifiers.length + run.beforeQualifiers.length > LINK_LIMITS.longShownMax;
}

/**
 * Finishes one conversion of `raw` (the converter's output for this run). Plain mode: strips U+E000/U+E001 and
 * neutralizes; never null. Marker mode: null when the sentinels found are malformed or their number differs from the
 * number emitted (the caller must convert again with beginLinkRun(true, { prior: run })); otherwise neutralizes and puts
 * the markers in. Null too for a run that did not come from beginLinkRun.
 */
export function finishLinkRun(run: LinkRun, raw: string): LinkRunResult | null {
  if (!(run instanceof LinkRunState)) return null;
  const s = typeof raw === 'string' ? raw : '';
  const secondPass = needsSecondPass(run);
  if (run.plain) return { text: neutralizeMarkers(stripSentinelChars(s)), annotationVisibleChars: run.annotationVisibleChars, secondPass };
  let out = '';
  let last = 0;
  let found = 0;
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (c === LINK_SENTINELS.close) return null;
    if (c !== LINK_SENTINELS.open) continue;
    const marker = s.charCodeAt(i + 2) === LINK_SENTINELS.close ? markerFor(s.charAt(i + 1)) : undefined;
    if (marker === undefined) return null;
    found += 1;
    out += neutralizeMarkers(s.slice(last, i)) + marker;
    i += 2;
    last = i + 1;
  }
  if (found !== run.emitted) return null;
  out += neutralizeMarkers(s.slice(last));
  return { text: out, annotationVisibleChars: run.annotationVisibleChars, secondPass };
}
