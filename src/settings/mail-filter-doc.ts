// The `mailFilter` section of the settings document (the mail-filter step): which mail Claude can see, account by account.
// This module holds the section's types, its bounds, the zod schemas and the parse, the defaults of a new section, the
// canonical form of a rule's value (the ONE definition of the text, domain and address normalisation, which the matcher
// src/gateway/mail-filter/rules.ts uses for the mail side too) and the view the tool layer reads. Pure: no I/O, no clock.
//
// IMPORT RULE. Like src/settings/tools-doc.ts: this module imports no settings module apart from ./canonical and nothing
// from src/gateway or src/mcp, so src/settings/doc.ts can import it at load and the filter core can import it at run time.
//
// STORED AS `sections.mailFilter = { minReader: 1, items: MailFilterItems }`; the minReader stays 1 forever.
//
// WHAT A STORED SECTION MEANS (the section rule of src/settings/doc.ts, for the mail filter):
//  - MISSING: the identity. `SettingsView.mailFilter` is null, no account is filtered and nothing is built for a filter;
//  - READABLE: `{state:'ready', ...}`. An account's policy is its own entry when it has one, else `defaults`: an entry
//    REPLACES the defaults wholly and is never merged with them;
//  - PRESENT BUT UNREADABLE (minReader above 1, a schema failure, a bound exceeded): `{state:'unreadable', cause:'section'}`
//    and the problem `settings_section_unreadable{section:'mailFilter'}`. Nothing is dropped entry by entry (unlike the
//    tools section): a dropped block rule would show mail the owner hid. Every call that reads or names stored mail is
//    then refused, for every account, because the section cannot say which accounts it protects;
//  - NOT KNOWN (the settings store did not answer, and no young cached head shows that there is no such section):
//    `{state:'unreadable', cause:'settings'}`, treated the same with another hint.
import { z } from 'zod';
import { sha256Hex } from '../core/crypto';
import { canonicalJson, utf8Bytes } from './canonical';

// ---------------------------------------------------------------------------------------------
// Types

/** The built-in categories, in their fixed order (their word lists and texts are src/gateway/mail-filter/categories.ts). */
export const CATEGORY_IDS = Object.freeze(['financial', 'medical', 'legal', 'government', 'security', 'employment'] as const);
/** A mail-filter category (not the gateway's CategoryId of src/gateway/contract.ts: mail, calendar, contacts). */
export type CategoryId = (typeof CATEGORY_IDS)[number];

export type FilterMode = 'block' | 'allow';
export type RuleEffect = 'block' | 'allow';
export type RuleField = 'from' | 'any';
export type RuleKind = 'address' | 'domain' | 'folder' | 'subject';
/**
 * One rule. `value` is always stored in its canonical form (canonicalRuleValue); a value in another form is unreadable:
 *  - address: `local@domain`, lowercase, the domain as IDNA A-labels. `from`: the From addresses; `any`: From, To or Cc.
 *    A block rule also covers the plus variants of the local part (`alice` covers `alice+tag`); an allow rule only itself.
 *  - domain: `example.com` as A-labels. A block rule covers the domain and every subdomain. An allow rule covers that domain
 *    only, unless written `*.example.com`, which covers the domain and every subdomain (never stored on a block rule).
 *  - folder: a role word (FOLDER_ROLE_WORDS, stored in lower case) or a full folder path or label name, in NFC, in the
 *    owner's own letter case, without outer spaces or slashes and with no empty part or space next to a slash. A rule
 *    covers its folder and every folder inside it; the role word `inbox` covers the Inbox itself only.
 *  - subject: a word or phrase in NFC, with at least one letter or number; one `*` may end it, directly after a letter or
 *    number (the last word then matches as a prefix).
 */
export type FilterRule =
  | { kind: 'address' | 'domain'; value: string; effect: RuleEffect; field: RuleField }
  | { kind: 'folder' | 'subject'; value: string; effect: RuleEffect };

export interface FilterPolicy {
  /** 'block': everything except what the filter catches (allow rules have no effect). 'allow': only what an allow rule
   *  matches, minus what the filter catches; with no allow rule, nothing. */
  mode: FilterMode;
  /** At most MAX_RULES_PER_POLICY, in the owner's order (an edit names a rule by its index). */
  rules: FilterRule[];
  /** The ticked built-in categories, distinct, in CATEGORY_IDS order. */
  categories: CategoryId[];
  /** Ask the model about mail the rules and categories did not catch. Has no effect without a ticked category. */
  ai: boolean;
  /** This account's own daily cap on model calls, 0 to MAX_AI_DAILY_CALLS; absent: only the global budget. */
  aiDailyCalls?: number;
}
export type AiModel = 'clef-flash' | 'clef-2';
export const AI_MODELS: readonly AiModel[] = Object.freeze(['clef-flash', 'clef-2'] as const);
export interface FilterAi { model: AiModel; dailyCalls: number; threshold: number }
export interface MailFilterItems {
  /** Every account without an entry of its own, future ones included. */
  defaults: FilterPolicy;
  /** Account id ('icloud' allowed; the account need not exist) to its own policy; at most MAX_FILTER_ACCOUNTS. */
  accounts: Record<string, FilterPolicy>;
  ai: FilterAi;
}

/** A policy as read from a view: deep-frozen. */
export interface FrozenFilterPolicy {
  readonly mode: FilterMode;
  readonly rules: readonly Readonly<FilterRule>[];
  readonly categories: readonly CategoryId[];
  readonly ai: boolean;
  readonly aiDailyCalls?: number;
}
/** The validated section, deep-frozen. `accounts` is a null-prototype map: read it with policyFor (or Object.hasOwn),
 *  never by a bare index (an account id may be `constructor`). */
export interface ReadyMailFilter {
  readonly state: 'ready';
  readonly defaults: FrozenFilterPolicy;
  readonly accounts: Readonly<Record<string, FrozenFilterPolicy>>;
  readonly ai: Readonly<FilterAi>;
}
/** A filter that is stored, or may be stored, and cannot be applied. `cause`: 'section' = the stored section (or the whole
 *  stored document) cannot be read by this code; 'settings' = the settings store could not be read. */
export interface UnreadableMailFilter { readonly state: 'unreadable'; readonly cause: 'section' | 'settings' }
/** SettingsView.mailFilter when it is not null (null: no filter is stored, for any account). */
export type MailFilterView = ReadyMailFilter | UnreadableMailFilter;

export const UNREADABLE_SECTION: UnreadableMailFilter = Object.freeze({ state: 'unreadable' as const, cause: 'section' as const });
export const UNREADABLE_SETTINGS: UnreadableMailFilter = Object.freeze({ state: 'unreadable' as const, cause: 'settings' as const });

/** What applies to one account (accountFilter). 'off': the connector is handed on as it is. */
export type AccountFilter =
  | { readonly state: 'off' }
  | { readonly state: 'on'; readonly policy: FrozenFilterPolicy; readonly ai: Readonly<FilterAi> }
  | UnreadableMailFilter;

// ---------------------------------------------------------------------------------------------
// Bounds

/** The section's minReader, forever. */
export const MAIL_FILTER_MIN_READER = 1;
/** UTF-16 units of a rule's value. */
export const MAX_RULE_VALUE = 254;
export const MAX_RULES_PER_POLICY = 200;
/** Rules in the whole section (the defaults and every account's own). */
export const MAX_RULES_IN_SECTION = 1_000;
/** Own entries: the 32 panel accounts and iCloud. */
export const MAX_FILTER_ACCOUNTS = 33;
export const MAX_AI_DAILY_CALLS = 50_000;
export const MIN_THRESHOLD = 0.2;
export const MAX_THRESHOLD = 0.8;
/** UTF-8 bytes of the canonical JSON of the whole section (`{minReader, items}`): 64 KiB, also its budget. */
export const MAX_MAIL_FILTER_SECTION_BYTES = 65_536;
export const DEFAULT_FILTER_AI: Readonly<FilterAi> = Object.freeze({ model: 'clef-flash' as const, dailyCalls: 2_000, threshold: 0.4 });

/** The words of a folder rule that name a role instead of a folder (src/categories/mail/dto.ts MAIL_FOLDER_ROLES; a test
 *  ties the two). */
export const FOLDER_ROLE_WORDS: readonly string[] = Object.freeze(['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive']);
const ROLE_WORDS: ReadonlySet<string> = new Set(FOLDER_ROLE_WORDS);

/** An account id an entry may be stored under: src/config/schema.ts AccountIdZ, `icloud` included (a test ties the two). */
const FILTER_ACCOUNT_RE = /^[a-z][a-z0-9-]{1,30}$/;
export function isFilterAccountId(v: unknown): v is string {
  return typeof v === 'string' && FILTER_ACCOUNT_RE.test(v);
}
export function isFilterCategory(v: unknown): v is CategoryId {
  return typeof v === 'string' && (CATEGORY_IDS as readonly string[]).includes(v);
}
/** A multiple of 0.05 from 0.20 to 0.80, exactly as a decimal literal gives it. */
export function isThreshold(v: unknown): v is number {
  return typeof v === 'number' && v >= MIN_THRESHOLD && v <= MAX_THRESHOLD && Math.round(v * 20) / 20 === v;
}
export function isDailyCalls(v: unknown): v is number {
  return typeof v === 'number' && Number.isInteger(v) && v >= 0 && v <= MAX_AI_DAILY_CALLS;
}

// ---------------------------------------------------------------------------------------------
// Normalisation (rules and mail alike)

/** The character classes of the owner-text screen (src/settings/tools-doc.ts), with no exception: a rule's value is one
 *  line, so a line feed is refused too. Escapes only: the source never holds an invisible character. */
const VALUE_CLASSES_RE = /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Zl}\p{Zp}]/u;
/**
 * What else renders as nothing or as a blank, so a rule holding it would not read as what it matches (refused, never
 * removed): every space but the ordinary one (the no-break and ideographic spaces among them), the combining grapheme
 * joiner, the Hangul fillers, the Khmer and Mongolian invisibles, the Braille blank, the object replacement character, and
 * a variation selector that changes nothing (one that does not follow an emoji or a Han character, keycaps apart). The
 * zero-width characters and bidirectional controls are format characters, in VALUE_CLASSES_RE already.
 */
const BLANK_LOOKING_RE = /(?! )\p{Zs}|[\u{034F}\u{115F}\u{1160}\u{17B4}\u{17B5}\u{180B}-\u{180F}\u{2800}\u{3164}\u{FFA0}\u{FFFC}]|(?<![\p{Extended_Pictographic}\p{Script=Han}])[\u{FE00}-\u{FE0F}\u{E0100}-\u{E01EF}](?!\u{20E3})/u;
const FORMAT_CHARS_RE = /\p{Cf}/gu;
const MARKS_RE = /\p{M}/gu;

/** The base normalisation of every compared text, of a rule and of a message: NFKC, format characters removed, lowercase. */
export function normalizeFilterText(s: string): string {
  return s.normalize('NFKC').replace(FORMAT_CHARS_RE, '').toLowerCase();
}

/** normalizeFilterText with the diacritics folded (NFD, combining marks removed): subject words and category words. */
export function foldFilterText(s: string): string {
  return normalizeFilterText(s).normalize('NFD').replace(MARKS_RE, '');
}

/** What can never stand in a host name handed to the URL parser (it would end or change the host). */
const NOT_HOST_RE = /[\s\/\\:@?#%<>[\]^|"'`{},;()]/u;
const HOST_RE = /^[a-z0-9_.-]{1,253}$/;

/**
 * A domain in its compared form: normalizeFilterText, then the WHATWG IDNA conversion to A-labels, one final dot removed.
 * Null when it does not convert (such a domain matches no rule). Lenient about labels a real sender may use (an
 * underscore, one label only); what a RULE may name is stricter (canonicalRuleValue).
 */
export function canonicalDomain(raw: string): string | null {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 1_024) return null;
  const d = normalizeFilterText(raw);
  if (d === '' || NOT_HOST_RE.test(d)) return null;
  let host: string;
  try {
    host = new URL(`https://${d}`).hostname;
  } catch {
    return null;
  }
  if (host.endsWith('.')) host = host.slice(0, -1);
  // An empty label names no host, and `bank.example.` would compare unequal to `bank.example`.
  return HOST_RE.test(host) && !host.split('.').includes('') ? host : null;
}

/**
 * A bare address (`local@domain`, split at the last `@`; no display name, no angle brackets) in its compared form: the local
 * part through normalizeFilterText, the domain through canonicalDomain. Null when it has no local part or no usable domain.
 */
export function canonicalAddr(raw: string): { local: string; domain: string } | null {
  if (typeof raw !== 'string') return null;
  const at = raw.lastIndexOf('@');
  if (at < 1) return null;
  const local = normalizeFilterText(raw.slice(0, at));
  const domain = canonicalDomain(raw.slice(at + 1));
  return local === '' || domain === null ? null : { local, domain };
}

/** Why a rule's value is refused (a code, never the value). */
export type RuleValueRefusal = 'not_text' | 'empty' | 'too_long' | 'character' | 'address' | 'domain' | 'wildcard' | 'no_word' | 'all_mail'
  | 'folder_path';

/** Gmail's All Mail (src/protocols/mailrest/gmail.ts ALL_MAIL; a test ties the two), in the compared form of a folder. It is
 *  no folder of a message (the filter leaves a virtual container out of the facts), so a rule naming it would match
 *  nothing: a new folder rule may not name it. */
const ALL_MAIL_PATH = 'all mail';

const DOMAIN_LABEL = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
const RULE_DOMAIN_RE = new RegExp(`^(?=.{1,253}$)${DOMAIN_LABEL}(?:\\.${DOMAIN_LABEL})+$`);
/** What a rule's local part may not hold: whitespace, quotes, brackets, separators and a second `@`. */
const NOT_LOCAL_RE = /[\s"'(),:;<>@[\\\]]/u;
const LETTER_OR_NUMBER_RE = /[\p{L}\p{N}]/u;

function isRuleDomain(d: string): boolean {
  return RULE_DOMAIN_RE.test(d) && !/^\d+$/.test(d.slice(d.lastIndexOf('.') + 1));
}
function isRuleAddress(v: string): boolean {
  const at = v.lastIndexOf('@');
  if (at < 1) return false;
  const local = v.slice(0, at);
  return !NOT_LOCAL_RE.test(local) && normalizeFilterText(local) === local && isRuleDomain(v.slice(at + 1));
}

/** The checks every value passes first: text, 1 to 254 units, no refused character, not blank. */
function textProblem(v: unknown): RuleValueRefusal | null {
  if (typeof v !== 'string') return 'not_text';
  if (v.length > MAX_RULE_VALUE) return 'too_long';
  if (VALUE_CLASSES_RE.test(v) || BLANK_LOOKING_RE.test(v)) return 'character';
  return v.trim() === '' ? 'empty' : null;
}

function subjectProblem(v: string): RuleValueRefusal | null {
  const f = foldFilterText(v);
  if (!LETTER_OR_NUMBER_RE.test(f)) return 'no_word';
  const star = f.indexOf('*');
  if (star === -1) return null;
  // One `*`, at the very end, directly after the word it extends.
  const before = Array.from(f.slice(0, star)).at(-1) ?? '';
  return star === f.length - 1 && LETTER_OR_NUMBER_RE.test(before) ? null : 'wildcard';
}

function refusedValue(reason: RuleValueRefusal): { ok: false; reason: RuleValueRefusal } {
  return { ok: false, reason };
}

/**
 * The canonical form of the value the owner typed for a rule (see FilterRule), or why it is refused. Edits store only this
 * form. A `*.` before a block rule's domain is dropped (a block rule covers the subdomains anyway).
 */
export function canonicalRuleValue(kind: RuleKind, effect: RuleEffect, raw: unknown): { ok: true; value: string } | { ok: false; reason: RuleValueRefusal } {
  const why = textProblem(raw);
  if (why !== null) return refusedValue(why);
  const s = raw as string;
  let value: string;
  if (kind === 'address') {
    const a = canonicalAddr(s.trim());
    if (a === null) return refusedValue('address');
    value = `${a.local}@${a.domain}`;
  } else if (kind === 'domain') {
    const t = s.trim();
    const star = t.startsWith('*.');
    if (t.includes('*', star ? 1 : 0)) return refusedValue('wildcard');
    const d = canonicalDomain(star ? t.slice(2) : t);
    if (d === null) return refusedValue('domain');
    value = star && effect === 'allow' ? `*.${d}` : d;
  } else if (kind === 'subject') {
    value = s.normalize('NFC').trim();
  } else if (kind === 'folder') {
    // The matcher compares without outer spaces and slashes, so they are dropped here. An empty part, or a space next to a
    // slash, would name no folder: the rule would be accepted and hide nothing.
    const f = s.normalize('NFC').trim().replace(/^\/+|\/+$/g, '');
    if (f.split('/').some((part) => part === '' || part.trim() !== part)) return refusedValue('folder_path');
    const word = f.toLowerCase();
    if (word === ALL_MAIL_PATH) return refusedValue('all_mail');
    value = ROLE_WORDS.has(word) ? word : f;
  } else {
    return refusedValue('not_text');
  }
  const after = storedValueProblem(kind, effect, value);
  return after === null ? { ok: true, value } : refusedValue(after);
}

/** Null when `value` is a canonical value of such a rule, else why not. The check of a stored rule: it runs no IDNA
 *  conversion (a stored domain is already A-labels), so a change of the runtime's tables cannot make a section unreadable. */
export function storedValueProblem(kind: RuleKind, effect: RuleEffect, value: unknown): RuleValueRefusal | null {
  const why = textProblem(value);
  if (why !== null) return why;
  const v = value as string;
  switch (kind) {
    case 'address': return isRuleAddress(v) ? null : 'address';
    case 'domain': {
      const star = v.startsWith('*.');
      if (star && effect === 'block') return 'wildcard';
      return isRuleDomain(star ? v.slice(2) : v) ? null : 'domain';
    }
    case 'subject': return v.trim() !== v || v.normalize('NFC') !== v ? 'character' : subjectProblem(v);
    case 'folder': return v.normalize('NFC') !== v || (ROLE_WORDS.has(v.trim().toLowerCase()) && !ROLE_WORDS.has(v)) ? 'character' : null;
    default: return 'not_text';
  }
}

// ---------------------------------------------------------------------------------------------
// Schemas and the parse

const EffectZ = z.enum(['block', 'allow']);
const valueOk = (r: { kind: RuleKind; effect: RuleEffect; value: string }): boolean => storedValueProblem(r.kind, r.effect, r.value) === null;
export const FilterRuleZ = z.union([
  z.object({ kind: z.enum(['address', 'domain']), value: z.string(), effect: EffectZ, field: z.enum(['from', 'any']) }).strict().refine(valueOk),
  z.object({ kind: z.enum(['folder', 'subject']), value: z.string(), effect: EffectZ }).strict().refine(valueOk),
]);
const CategoriesZ = z.array(z.enum(CATEGORY_IDS)).max(CATEGORY_IDS.length)
  .refine((l) => l.every((c, i) => i === 0 || CATEGORY_IDS.indexOf(l[i - 1]!) < CATEGORY_IDS.indexOf(c)));
const DailyCallsZ = z.number().refine(isDailyCalls);
export const FilterPolicyZ = z.object({
  mode: z.enum(['block', 'allow']), rules: z.array(FilterRuleZ).max(MAX_RULES_PER_POLICY), categories: CategoriesZ,
  ai: z.boolean(), aiDailyCalls: DailyCallsZ.optional(),
}).strict();
export const FilterAiZ = z.object({ model: z.enum(['clef-flash', 'clef-2']), dailyCalls: DailyCallsZ, threshold: z.number().refine(isThreshold) }).strict();

function isPlain(v: unknown): v is Record<string, unknown> {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v) as unknown;
  return proto === Object.prototype || proto === null;
}

/** The section's `items`, every bound but its size checked: fresh items (`accounts` a null-prototype map), or null when
 *  unreadable. All or nothing: no entry is ever dropped on its own. */
export function parseMailFilterItems(items: unknown): MailFilterItems | null {
  if (!isPlain(items) || !Object.keys(items).every((k) => k === 'defaults' || k === 'accounts' || k === 'ai') || !isPlain(items.accounts)) return null;
  const defaults = FilterPolicyZ.safeParse(items.defaults);
  const ai = FilterAiZ.safeParse(items.ai);
  if (!defaults.success || !ai.success) return null;
  const ids = Object.keys(items.accounts);
  if (ids.length > MAX_FILTER_ACCOUNTS) return null;
  let rules = defaults.data.rules.length;
  const accounts = Object.create(null) as Record<string, FilterPolicy>;
  for (const id of ids) {
    if (!isFilterAccountId(id)) return null;
    const p = FilterPolicyZ.safeParse(items.accounts[id]);
    if (!p.success) return null;
    accounts[id] = p.data as FilterPolicy;
    rules += p.data.rules.length;
  }
  if (rules > MAX_RULES_IN_SECTION) return null;
  return { defaults: defaults.data as FilterPolicy, accounts, ai: ai.data as FilterAi };
}

/** The view of a stored section (the whole shell `sec`, already known to be a readable shell, and its `items`), or null when
 *  it cannot be read: parseMailFilterItems, and the whole section at most MAX_MAIL_FILTER_SECTION_BYTES. */
export function parseMailFilterSection(sec: unknown, items: unknown): ReadyMailFilter | null {
  const parsed = parseMailFilterItems(items);
  if (parsed === null || utf8Bytes(canonicalJson(sec)) > MAX_MAIL_FILTER_SECTION_BYTES) return null;
  return mailFilterViewOf(parsed);
}

// ---------------------------------------------------------------------------------------------
// Defaults and views

/** The policy that filters nothing: what a new section's `defaults` are. A fresh object. */
export function newFilterPolicy(): FilterPolicy {
  return { mode: 'block', rules: [], categories: [], ai: false };
}
/** The items of a new section: nothing filtered, the default model, budget and threshold. */
export function newMailFilterItems(): MailFilterItems {
  return { defaults: newFilterPolicy(), accounts: Object.create(null) as Record<string, FilterPolicy>, ai: { ...DEFAULT_FILTER_AI } };
}

/** A mutable deep copy of a policy. */
export function copyPolicy(p: FrozenFilterPolicy): FilterPolicy {
  return {
    mode: p.mode, rules: p.rules.map((r) => ({ ...r })), categories: [...p.categories], ai: p.ai,
    ...(p.aiDailyCalls !== undefined ? { aiDailyCalls: p.aiDailyCalls } : {}),
  };
}

function freezeDeep<T>(v: T): T {
  if (typeof v === 'object' && v !== null && !Object.isFrozen(v)) {
    Object.freeze(v);
    for (const k of Object.keys(v as Record<string, unknown>)) freezeDeep((v as Record<string, unknown>)[k]);
  }
  return v;
}

/** The deep-frozen view of parsed items (copied, so the items stay mutable). */
export function mailFilterViewOf(items: MailFilterItems): ReadyMailFilter {
  const accounts = Object.create(null) as Record<string, FilterPolicy>;
  for (const id of Object.keys(items.accounts)) accounts[id] = copyPolicy(items.accounts[id]!);
  return freezeDeep({ state: 'ready', defaults: copyPolicy(items.defaults), accounts, ai: { ...items.ai } } as ReadyMailFilter);
}

/** Whether `account` has a policy of its own. */
export function hasOwnPolicy(view: ReadyMailFilter, account: string): boolean {
  return Object.hasOwn(view.accounts, account);
}
/** The policy of `account`: its own entry, else the defaults. `'*'` (never an account id) gives the defaults. */
export function policyFor(view: ReadyMailFilter, account: string): FrozenFilterPolicy {
  return hasOwnPolicy(view, account) ? view.accounts[account]! : view.defaults;
}
/** Whether a policy catches nothing at all: block mode, no block rule and no ticked category (without one the model is
 *  never asked, and allow rules have no effect in block mode). */
export function policyIsOff(p: FrozenFilterPolicy): boolean {
  return p.mode === 'block' && p.categories.length === 0 && !p.rules.some((r) => r.effect === 'block');
}
/** Whether the policy asks the model about mail its rules and categories did not catch. */
export function policyAsksModel(p: FrozenFilterPolicy): boolean {
  return p.ai && p.categories.length > 0;
}

const OFF: AccountFilter = Object.freeze({ state: 'off' as const });
/** What applies to `account` under the view (SettingsView.mailFilter): 'off' with no section or a policy that catches
 *  nothing, 'on' with the policy, or the unreadable view itself (then for every account). */
export function accountFilter(view: MailFilterView | null, account: string): AccountFilter {
  if (view === null) return OFF;
  if (view.state === 'unreadable') return view;
  const policy = policyFor(view, account);
  return policyIsOff(policy) ? OFF : Object.freeze({ state: 'on' as const, policy, ai: view.ai });
}

// ---------------------------------------------------------------------------------------------
// Fingerprints

/** The digest of one rule (16 hex) a removal form carries, so a stale form cannot remove another rule. It covers the whole
 *  rule and holds none of its text. */
export async function ruleDigest(rule: Readonly<FilterRule>): Promise<string> {
  return (await sha256Hex(`pyramid-mail-filter-rule-v1\n${canonicalJson(rule)}`)).slice(0, 16);
}

const VERSIONS = new WeakMap<ReadyMailFilter, Promise<string>>();
/** The version of a readable filter: the first 16 hex of sha256 over the canonical section. The search cursor binds it, so a
 *  page never resumes under other rules. Memoised per view. */
export function mailFilterVersion(view: ReadyMailFilter): Promise<string> {
  let v = VERSIONS.get(view);
  if (v === undefined) {
    const section = { minReader: MAIL_FILTER_MIN_READER, items: { defaults: view.defaults, accounts: view.accounts, ai: view.ai } };
    v = sha256Hex(canonicalJson(section)).then((h) => h.slice(0, 16));
    VERSIONS.set(view, v);
  }
  return v;
}
