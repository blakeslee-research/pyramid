// The mail filter's rules: how one rule matches a message, and what rules and categories decide together. Pure: it judges
// only Facts (facts.ts), which are the same for a search result and for a message read by id.
//
// NORMALISATION is one definition for both sides (src/settings/mail-filter-doc.ts): a rule's value is stored in its canonical
// form, and the facts' addresses went through the same canonicalAddr. Only the parsed address is ever compared: a display
// name that spells another address changes nothing.
//
// STATED LIMITS. Look-alike letters of another script (a Cyrillic letter for a Latin one) are not folded. A sender can use
// another address, or forge one: an allow rule by sender is a convenience, not a lock.
import type { FilterRule, FrozenFilterPolicy } from '../../settings/mail-filter-doc';
import { FOLDER_ROLE_WORDS } from '../../settings/mail-filter-doc';
import { categoryMatch, phraseIn, phraseOf, wordsOf, type Phrase } from './categories';
import type { Addr, Facts, FactsDecision, FolderFact } from './types';

type AddressRule = Extract<FilterRule, { kind: 'address' | 'domain' }>;

// ---------------------------------------------------------------------------------------------
// Addresses and domains

/** The addresses a rule looks at: From only, or From, To and Cc. */
function addressesFor(rule: Readonly<AddressRule>, facts: Facts): readonly Addr[] {
  return rule.field === 'from' ? facts.from : [...facts.from, ...facts.to, ...facts.cc];
}
/** Whether a field the rule looks at holds an address that could not be read. A block rule then matches (that address may be
 *  the blocked one, as with labels that were cut); an allow rule never does on it. */
function blocksUnreadable(rule: Readonly<AddressRule>, facts: Facts): boolean {
  const u = facts.unreadable;
  return rule.effect === 'block' && u !== undefined && (u.from || (rule.field === 'any' && (u.to || u.cc)));
}

/** One address. A block rule also covers the plus variants of its local part (`alice` covers `alice+tag`). */
function addressCovers(rule: Readonly<AddressRule>, a: Addr): boolean {
  const at = rule.value.lastIndexOf('@');
  if (a.domain !== rule.value.slice(at + 1)) return false;
  const local = rule.value.slice(0, at);
  return a.local === local || (rule.effect === 'block' && a.local.startsWith(`${local}+`));
}

/** One domain. A block rule covers the subdomains too; an allow rule only when it is written `*.example.com`. */
function domainCovers(rule: Readonly<AddressRule>, a: Addr): boolean {
  const star = rule.value.startsWith('*.');
  const domain = star ? rule.value.slice(2) : rule.value;
  return a.domain === domain || ((star || rule.effect === 'block') && a.domain.endsWith(`.${domain}`));
}

// ---------------------------------------------------------------------------------------------
// Folders

/** A path or a rule's value as they are compared: without the whitespace and the `/` around it, NFC, lower case. (The edit
 *  drops them from a rule value; this holds for one stored before, and for a folder whose own name has them.) */
function foldPath(s: string): string {
  const outer = (c: string | undefined): boolean => c === '/' || c?.trim() === '';
  let from = 0;
  let to = s.length;
  while (from < to && outer(s[from])) from++;
  while (to > from && outer(s[to - 1])) to--;
  return s.slice(from, to).normalize('NFC').toLowerCase();
}

/**
 * The folder's own path and the path of every folder above it, folded. The provider's separator is not told to us, but
 * `path` is the segments joined with it, so its length follows from theirs and each parent path is a cut of `path` itself.
 * A Gmail label is one segment, whatever its name holds, and nests by `/` in the name.
 */
function pathsOf(f: FolderFact): string[] {
  const out = [foldPath(f.path)];
  const n = f.segments.length;
  if (n <= 1) {
    for (let at = f.path.indexOf('/'); at !== -1; at = f.path.indexOf('/', at + 1)) if (at > 0) out.push(foldPath(f.path.slice(0, at)));
    return out;
  }
  const gap = (f.path.length - f.segments.reduce((sum, s) => sum + s.length, 0)) / (n - 1);
  let end = 0;
  for (let i = 0; i < n - 1; i++) {
    end += f.segments[i]!.length;
    out.push(foldPath(Number.isInteger(gap) && gap >= 1 ? f.path.slice(0, end) : f.segments.slice(0, i + 1).join('/')));
    end += gap;
  }
  return out;
}

/**
 * One folder. A rule covers the folder it names and every folder inside it, whether it names it by path or by a role word,
 * as a block rule and as an allow rule. The one exception is `inbox`, which covers the Inbox alone: some servers keep every
 * folder below INBOX. A role word names the folder that holds the role; as a block rule also a folder whose whole path is
 * that word (an ordinary folder the owner named "Archive").
 */
function folderCovers(rule: Readonly<FilterRule>, f: FolderFact): boolean {
  if (!FOLDER_ROLE_WORDS.includes(rule.value)) {
    const value = foldPath(rule.value);
    return value === '' ? foldPath(f.path) === '' : pathsOf(f).includes(value);
  }
  const names = (r: string | null): boolean => r === rule.value;
  if (names(f.role) || f.roleHints.some(names)) return true;
  if (rule.value === 'inbox') return rule.effect === 'block' && foldPath(f.path) === rule.value;
  return f.within?.some(names) === true || (rule.effect === 'block' && pathsOf(f).includes(rule.value));
}

// ---------------------------------------------------------------------------------------------
// Subject words (each message and each rule is folded once: a policy may hold 200 rules, a page 50 messages)

const SUBJECTS = new WeakMap<Facts, readonly string[]>();
const PHRASES = new WeakMap<Readonly<FilterRule>, { readonly value: string; readonly phrase: Phrase }>();

function subjectMatches(rule: Readonly<FilterRule>, facts: Facts): boolean {
  let words = SUBJECTS.get(facts);
  if (words === undefined) {
    words = wordsOf(facts.subject);
    SUBJECTS.set(facts, words);
  }
  let known = PHRASES.get(rule);
  if (known === undefined || known.value !== rule.value) {
    known = { value: rule.value, phrase: phraseOf(rule.value) };
    PHRASES.set(rule, known);
  }
  return phraseIn(known.phrase, words);
}

// ---------------------------------------------------------------------------------------------
// Rules and the decision

/** Whether one rule matches the message; its effect decides how addresses and domains widen. */
export function ruleMatches(rule: Readonly<FilterRule>, facts: Facts): boolean {
  switch (rule.kind) {
    case 'address': return blocksUnreadable(rule, facts) || addressesFor(rule, facts).some((a) => addressCovers(rule, a));
    case 'domain': return blocksUnreadable(rule, facts) || addressesFor(rule, facts).some((a) => domainCovers(rule, a));
    case 'subject': return subjectMatches(rule, facts);
    case 'folder':
      // Labels that were cut: any of them may be the blocked one, and none can be shown to be the allowed one.
      if (facts.labelsTruncated) return rule.effect === 'block';
      return facts.folders.some((f) => folderCovers(rule, f));
    default: return false;
  }
}

/**
 * What the rules and categories say about a message, in this order: in allow mode, no allow rule matches; the first
 * matching block rule; the first matching ticked category; then the model is needed (AI on, a category ticked), or the
 * message is visible. Allow rules have no effect in block mode.
 */
export function decideFacts(policy: FrozenFilterPolicy, facts: Facts): FactsDecision {
  if (policy.mode === 'allow' && !policy.rules.some((r) => r.effect === 'allow' && ruleMatches(r, facts))) return { kind: 'hidden', by: 'allow' };
  const index = policy.rules.findIndex((r) => r.effect === 'block' && ruleMatches(r, facts));
  if (index !== -1) return { kind: 'hidden', by: 'rule', index };
  for (const category of policy.categories) {
    const via = categoryMatch(category, facts);
    if (via !== null) return { kind: 'hidden', by: 'category', category, via };
  }
  return policy.ai && policy.categories.length > 0 ? { kind: 'needsModel' } : { kind: 'visible' };
}

/** Whether a folder may be listed and resolved: not when a block rule covers it, and, in allow mode where every allow rule
 *  is a folder rule (or there is none), only when one of them covers it. */
export function folderVisible(policy: FrozenFilterPolicy, folder: FolderFact): boolean {
  if (policy.rules.some((r) => r.kind === 'folder' && r.effect === 'block' && folderCovers(r, folder))) return false;
  if (policy.mode !== 'allow') return true;
  const allow = policy.rules.filter((r) => r.effect === 'allow');
  return allow.some((r) => r.kind !== 'folder') || allow.some((r) => folderCovers(r, folder));
}

/** Whether a folder rule can matter: any block folder rule, or an allow folder rule in allow mode. */
export function needsFolderFacts(policy: FrozenFilterPolicy): boolean {
  return policy.rules.some((r) => r.kind === 'folder' && (r.effect === 'block' || policy.mode === 'allow'));
}

/** Whether a folder may exist only if it is known not to be blocked, or known to be allowed: a block folder rule, or allow
 *  mode where nothing but a folder rule could allow a message. A message in a folder the listing does not hold is then hidden
 *  (enforce.ts), unless its connector's containers are labels. */
export function needsKnownFolder(policy: FrozenFilterPolicy): boolean {
  return policy.rules.some((r) => r.kind === 'folder' && r.effect === 'block')
    || (policy.mode === 'allow' && !policy.rules.some((r) => r.effect === 'allow' && r.kind !== 'folder'));
}

/** Whether a category or the model reads the preview (the model is never asked without a ticked category). */
export function needsPreview(policy: FrozenFilterPolicy): boolean {
  return policy.categories.length > 0;
}
