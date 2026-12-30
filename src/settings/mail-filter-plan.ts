// Planning a change of the mail filter (the `mailFilter` section, src/settings/mail-filter-doc.ts): the owner's edits and
// their appliers, the section's change paths, and the filter's half of the PASSKEY RULE (mailFilterNarrower). Used only by
// src/settings/plan.ts. Pure apart from hashing (a rule's digest).
//
// Edits work on the readable view: src/settings/plan.ts refuses every one of them, mf.off included, while the stored section
// cannot be read, so an unreadable filter is never overwritten (an undo is the way out). Summaries and refusals name
// accounts, rule kinds and categories, never a rule's value; change paths carry a rule's index, never its value.
import { canonicalJson } from './canonical';
import type { AccountId, PanelDoc, SettingsProblem, SettingsView } from './doc';
import {
  AI_MODELS, CATEGORY_IDS, MAX_FILTER_ACCOUNTS, MAX_RULES_IN_SECTION, MAX_RULES_PER_POLICY,
  canonicalRuleValue, copyPolicy, hasOwnPolicy, isDailyCalls, isFilterAccountId, isFilterCategory, isThreshold, newMailFilterItems,
  parseMailFilterItems, policyAsksModel, policyFor, ruleDigest,
  type AiModel, type CategoryId, type FilterMode, type FilterPolicy, type FilterRule, type FrozenFilterPolicy, type MailFilterItems,
  type MailFilterView, type ReadyMailFilter, type RuleEffect, type RuleField, type RuleKind,
} from './mail-filter-doc';

/** Whose policy an edit changes: an account's own entry, or `'*'`, the defaults (every account without an entry). */
export type MailFilterTarget = AccountId | '*';
/** A rule as the owner typed it: `value` is brought to its canonical form (canonicalRuleValue). `field`, for an address or a
 *  domain only, defaults to 'any' for a block rule and 'from' for an allow rule. */
export interface FilterRuleInput { kind: RuleKind; value: string; effect: RuleEffect; field?: RuleField }
/**
 * The mail filter's edits. Every edit but mf.off creates the section when there is none (with its defaults). An edit that
 * names an account needs that account's own entry (mf.own creates it), else it is refused with reason 'no_own_entry': an
 * account never stops following the defaults unseen. The account need not exist.
 */
export type MailFilterEdit =
  /** Adds the rule at the end of the list. Refused when the same rule is already there. */
  | { kind: 'mf.rule.add'; account: MailFilterTarget; rule: FilterRuleInput }
  /** Removes the rule at `index` (from 0). `digest`: ruleDigest of the rule the form showed; another rule there now is
   *  `mail_filter_stale`. */
  | { kind: 'mf.rule.remove'; account: MailFilterTarget; index: number; digest: string }
  | { kind: 'mf.mode.set'; account: MailFilterTarget; mode: FilterMode }
  | { kind: 'mf.category.set'; account: MailFilterTarget; category: CategoryId; on: boolean }
  /** AI on (needs a ticked category) or off. `dailyCalls`: this account's own daily cap; null removes it, absent leaves it. */
  | { kind: 'mf.ai.set'; account: MailFilterTarget; on: boolean; dailyCalls?: number | null }
  /** Gives the account its own entry, a copy of the defaults (nothing changes in what is visible). */
  | { kind: 'mf.own'; account: AccountId }
  /** Drops the account's own entry: it follows the defaults again. */
  | { kind: 'mf.defaults'; account: AccountId }
  /** The model, the global daily budget and the threshold; at least one, a member left out is unchanged. */
  | { kind: 'mf.global.set'; model?: AiModel; dailyCalls?: number; threshold?: number }
  /** Removes the whole section: nothing is filtered any more. */
  | { kind: 'mf.off' };

export function isMailFilterEdit(e: { kind: string }): e is MailFilterEdit {
  return typeof e.kind === 'string' && e.kind.startsWith('mf.');
}

/** What an edit gives: the section's next items (null: the section is removed, or stays missing) and the log's summary. */
export type MailFilterEdited = { items: MailFilterItems | null; summary: string } | { refused: SettingsProblem };

const KIND_WORDS: Readonly<Record<RuleKind, string>> = Object.freeze({ address: 'address', domain: 'domain', folder: 'folder', subject: 'subject words' });

/** The keys each edit may have (another key is `edit_invalid`). */
const EDIT_KEYS: Readonly<Record<MailFilterEdit['kind'], readonly string[]>> = Object.freeze({
  'mf.rule.add': ['account', 'rule'], 'mf.rule.remove': ['account', 'index', 'digest'], 'mf.mode.set': ['account', 'mode'],
  'mf.category.set': ['account', 'category', 'on'], 'mf.ai.set': ['account', 'on', 'dailyCalls'], 'mf.own': ['account'],
  'mf.defaults': ['account'], 'mf.global.set': ['model', 'dailyCalls', 'threshold'], 'mf.off': [],
});

type Detail = Omit<SettingsProblem, 'code' | 'section'>;
function invalid(field: string, reason?: string, account?: string): { refused: SettingsProblem } {
  return { refused: { code: 'mail_filter_invalid', section: 'mailFilter', ...where(account), field, ...(reason !== undefined ? { reason } : {}) } };
}
function tooMany(account?: string): { refused: SettingsProblem } {
  return { refused: { code: 'too_many', section: 'mailFilter', ...where(account) } };
}
/** The problem's `account` member: absent for the defaults. */
function where(account: string | undefined): Detail {
  return account !== undefined && account !== '*' ? { account } : {};
}
function subjectOf(account: string): string {
  return account === '*' ? 'the settings for all accounts' : `account ${account}`;
}

function itemsOf(view: ReadyMailFilter | null): MailFilterItems {
  if (view === null) return newMailFilterItems();
  const accounts = Object.create(null) as Record<string, FilterPolicy>;
  for (const id of Object.keys(view.accounts)) accounts[id] = copyPolicy(view.accounts[id]!);
  return { defaults: copyPolicy(view.defaults), accounts, ai: { ...view.ai } };
}
function ruleCount(items: MailFilterItems): number {
  let n = items.defaults.rules.length;
  for (const id of Object.keys(items.accounts)) n += items.accounts[id]!.rules.length;
  return n;
}

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** The rule of an mf.rule.add, canonical, or why it is refused. */
function ruleOf(raw: unknown, account: string): { rule: FilterRule } | { refused: SettingsProblem } {
  if (!isObject(raw)) return invalid('rule', 'shape', account);
  const { kind, effect, field } = raw;
  for (const k of Object.keys(raw)) if (!['kind', 'value', 'effect', 'field'].includes(k)) return invalid('rule', 'shape', account);
  if (effect !== 'block' && effect !== 'allow') return invalid('rule', 'shape', account);
  if (kind === 'address' || kind === 'domain') {
    if (field !== undefined && field !== 'from' && field !== 'any') return invalid('rule', 'shape', account);
    const v = canonicalRuleValue(kind, effect, raw.value);
    if (!v.ok) return invalid('value', v.reason, account);
    return { rule: { kind, value: v.value, effect, field: field ?? (effect === 'block' ? 'any' : 'from') } };
  }
  if (kind === 'folder' || kind === 'subject') {
    if (field !== undefined) return invalid('rule', 'shape', account);
    const v = canonicalRuleValue(kind, effect, raw.value);
    return v.ok ? { rule: { kind, value: v.value, effect } } : invalid('value', v.reason, account);
  }
  return invalid('rule', 'shape', account);
}

/** Applies `edit` to the readable filter `view` (null: no section). Never called with an unreadable section. */
export async function applyMailFilterEdit(view: ReadyMailFilter | null, edit: MailFilterEdit): Promise<MailFilterEdited> {
  const e = edit as unknown as Record<string, unknown>;
  const allowed = Object.hasOwn(EDIT_KEYS, edit.kind) ? EDIT_KEYS[edit.kind] : undefined;
  if (allowed === undefined) return { refused: { code: 'edit_invalid' } };
  for (const k of Object.keys(e)) if (k !== 'kind' && !allowed.includes(k)) return { refused: { code: 'edit_invalid' } };
  if (edit.kind === 'mf.off') return { items: null, summary: 'Mail filter turned off for every account' };

  const items = itemsOf(view);
  const done = (summary: string): MailFilterEdited => {
    // An edit that leaves a section never stored at its defaults stores nothing (then the plan says "no change").
    if (view === null && canonicalJson(items) === canonicalJson(newMailFilterItems())) return { items: null, summary };
    return { items, summary };
  };

  if (edit.kind === 'mf.global.set') {
    // The form always sends all three, so the summary names those that differ (all that were sent when none does).
    const sent: string[] = [];
    const changed: string[] = [];
    const set = <K extends 'model' | 'dailyCalls' | 'threshold'>(key: K, value: MailFilterItems['ai'][K], words: string): void => {
      sent.push(words);
      if (items.ai[key] !== value) changed.push(words);
      items.ai[key] = value;
    };
    if (edit.model !== undefined) {
      if (!AI_MODELS.includes(edit.model)) return invalid('model');
      set('model', edit.model, 'model');
    }
    if (edit.dailyCalls !== undefined) {
      if (!isDailyCalls(edit.dailyCalls)) return invalid('dailyCalls');
      set('dailyCalls', edit.dailyCalls, 'daily AI budget');
    }
    if (edit.threshold !== undefined) {
      if (!isThreshold(edit.threshold)) return invalid('threshold');
      set('threshold', edit.threshold, 'AI threshold');
    }
    return sent.length === 0 ? { refused: { code: 'edit_invalid' } }
      : done(`Mail filter: change the ${(changed.length > 0 ? changed : sent).join(', ')}`);
  }

  const account: unknown = edit.account;
  if (edit.kind === 'mf.own' || edit.kind === 'mf.defaults') {
    if (!isFilterAccountId(account)) return invalid('account');
    const own = Object.hasOwn(items.accounts, account);
    if (edit.kind === 'mf.own') {
      if (own) return invalid('account', 'has_own_entry', account);
      if (Object.keys(items.accounts).length >= MAX_FILTER_ACCOUNTS) return tooMany(account);
      items.accounts[account] = copyPolicy(items.defaults);
      return ruleCount(items) > MAX_RULES_IN_SECTION ? tooMany(account) : done(`Mail filter: account ${account} gets its own settings`);
    }
    if (!own) return invalid('account', 'no_own_entry', account);
    delete items.accounts[account];
    return done(`Mail filter: account ${account} follows the settings for all accounts`);
  }

  if (account !== '*' && !isFilterAccountId(account)) return invalid('account');
  if (account !== '*' && !Object.hasOwn(items.accounts, account)) return invalid('account', 'no_own_entry', account);
  const policy = account === '*' ? items.defaults : items.accounts[account]!;
  const of = subjectOf(account);

  switch (edit.kind) {
    case 'mf.rule.add': {
      const r = ruleOf(edit.rule, account);
      if ('refused' in r) return r;
      const key = canonicalJson(r.rule);
      if (policy.rules.some((x) => canonicalJson(x) === key)) return invalid('rule', 'duplicate', account);
      if (policy.rules.length >= MAX_RULES_PER_POLICY || ruleCount(items) >= MAX_RULES_IN_SECTION) return tooMany(account);
      policy.rules.push(r.rule);
      return done(`Mail filter: add ${r.rule.effect === 'block' ? 'a block' : 'an allow'} rule (${KIND_WORDS[r.rule.kind]}) to ${of}`);
    }
    case 'mf.rule.remove': {
      const i: unknown = edit.index;
      const old = typeof i === 'number' && Number.isInteger(i) && i >= 0 ? policy.rules[i] : undefined;
      if (old === undefined || typeof edit.digest !== 'string' || (await ruleDigest(old)) !== edit.digest) {
        return { refused: { code: 'mail_filter_stale', section: 'mailFilter', ...where(account) } };
      }
      policy.rules.splice(i as number, 1);
      return done(`Mail filter: remove ${old.effect === 'block' ? 'a block' : 'an allow'} rule (${KIND_WORDS[old.kind]}) from ${of}`);
    }
    case 'mf.mode.set': {
      if (edit.mode !== 'block' && edit.mode !== 'allow') return invalid('mode', undefined, account);
      policy.mode = edit.mode;
      return done(`Mail filter: ${of} ${account === '*' ? 'show' : 'shows'} ${edit.mode === 'allow' ? 'only what is allowed' : 'everything except what the filter catches'}`);
    }
    case 'mf.category.set': {
      const c: unknown = edit.category;
      if (!isFilterCategory(c)) return invalid('category', undefined, account);
      if (typeof edit.on !== 'boolean') return invalid('on', undefined, account);
      policy.categories = CATEGORY_IDS.filter((x) => (x === c ? edit.on : policy.categories.includes(x)));
      return done(`Mail filter: category ${c} ${edit.on ? 'on' : 'off'} for ${of}`);
    }
    case 'mf.ai.set': {
      if (typeof edit.on !== 'boolean') return invalid('on', undefined, account);
      if (edit.on && !policyAsksModel({ ...policy, ai: true })) return invalid('on', 'needs_category', account);
      policy.ai = edit.on;
      const cap: unknown = edit.dailyCalls;
      if (cap === null) delete policy.aiDailyCalls;
      else if (cap !== undefined) {
        if (!isDailyCalls(cap)) return invalid('dailyCalls', undefined, account);
        policy.aiDailyCalls = cap;
      }
      return done(`Mail filter: AI checking ${edit.on ? 'on' : 'off'} for ${of}${cap !== undefined ? ', daily limit changed' : ''}`);
    }
    default:
      return { refused: { code: 'edit_invalid' } };
  }
}

// ---------------------------------------------------------------------------------------------
// Change paths

/**
 * The section's items flattened to path → value: `mailFilter/ai/<member>`, `mailFilter/defaults/<member>`,
 * `mailFilter/defaults/rules/<n>`, and the same under `mailFilter/accounts/<id>/` (n from 0). Null when the items cannot be
 * read: the caller then keeps them as one opaque path, so no unchecked key ever becomes a path.
 */
export function flattenMailFilterItems(items: unknown): [path: string, value: unknown][] | null {
  const parsed = parseMailFilterItems(items);
  if (parsed === null) return null;
  const out: [string, unknown][] = [];
  const policy = (prefix: string, p: FilterPolicy): void => {
    out.push([`${prefix}/mode`, p.mode], [`${prefix}/categories`, p.categories], [`${prefix}/ai`, p.ai]);
    if (p.aiDailyCalls !== undefined) out.push([`${prefix}/aiDailyCalls`, p.aiDailyCalls]);
    p.rules.forEach((r, i) => { out.push([`${prefix}/rules/${i}`, r]); });
  };
  policy('mailFilter/defaults', parsed.defaults);
  for (const id of Object.keys(parsed.accounts)) policy(`mailFilter/accounts/${id}`, parsed.accounts[id]!);
  out.push(['mailFilter/ai/model', parsed.ai.model], ['mailFilter/ai/dailyCalls', parsed.ai.dailyCalls], ['mailFilter/ai/threshold', parsed.ai.threshold]);
  return out;
}

// ---------------------------------------------------------------------------------------------
// The passkey rule

/** A rule without its field: address and domain rules with the same key differ at most in 'from' or 'any'. */
function ruleKey(r: Readonly<FilterRule>): string {
  return canonicalJson({ kind: r.kind, value: r.value, effect: r.effect });
}
function readsAny(r: Readonly<FilterRule>): boolean {
  return (r.kind === 'address' || r.kind === 'domain') && r.field === 'any';
}
/** Whether some rule of `rules` matches at least everything `r` matches, by syntax alone: the same kind, value and effect
 *  (stored values are canonical), and the same field or 'any'. A broader rule of another spelling does not count. */
function covered(r: Readonly<FilterRule>, rules: readonly Readonly<FilterRule>[]): boolean {
  const key = ruleKey(r);
  return rules.some((x) => ruleKey(x) === key && (readsAny(x) || !readsAny(r)));
}
function rulesOf(p: FrozenFilterPolicy, effect: RuleEffect): readonly Readonly<FilterRule>[] {
  return p.rules.filter((r) => r.effect === effect);
}

/** Whether the policy `b` (next) shows nothing that `a` (cur) hides. */
function policyNarrower(a: FrozenFilterPolicy, b: FrozenFilterPolicy): boolean {
  if (a.mode === 'allow') {
    if (b.mode !== 'allow') return false;
    const allowed = rulesOf(a, 'allow');
    if (!rulesOf(b, 'allow').every((r) => covered(r, allowed))) return false;
  }
  const blocked = rulesOf(b, 'block');
  if (!rulesOf(a, 'block').every((r) => covered(r, blocked))) return false;
  if (!a.categories.every((c) => b.categories.includes(c))) return false;
  if (a.ai && !b.ai) return false;
  // A lower cap leaves more mail undecided, which is hidden; no cap of its own is the widest.
  return (b.aiDailyCalls ?? Number.POSITIVE_INFINITY) <= (a.aiDailyCalls ?? Number.POSITIVE_INFINITY);
}

/** The stored section as canonical JSON (whatever it holds), or null when there is none. */
function storedSection(doc: PanelDoc): string | null {
  return Object.hasOwn(doc.sections, 'mailFilter') ? canonicalJson(doc.sections.mailFilter) : null;
}

/** One side of a change: the document as stored and its validated view (a ValidatedDoc). */
export interface MailFilterSide { readonly doc: PanelDoc | null; readonly view: Pick<SettingsView, 'mailFilter'> }

/**
 * THE MAIL-FILTER HALF OF THE PASSKEY RULE: whether the document `next` lets Claude see no mail that `cur` hides, judged on
 * the stored documents for every account there is or could be, whatever its switches (so it is latent by construction).
 *  - the same stored section (or none on both sides): true;
 *  - no section to a readable one: true, whatever it holds (nothing was hidden);
 *  - the section removed: false;
 *  - a section either side of which cannot be read, and that differs: FALSE. Two unreadable sections look the same to this code
 *    and may not be the same to another version of it;
 *  - two readable sections: the model is unchanged, the global budget and the threshold do not rise, and policyNarrower holds
 *    for the defaults and for each account with an entry of its own on either side, comparing the policy that applied with
 *    the policy that will (an entry, else the defaults). Every other account, iCloud, switched-off and future ones included,
 *    follows the defaults on both sides, so the defaults stand for it.
 * Rules are compared by syntax, as sets of canonical values: replacing a block rule by a broader one is not narrower here.
 */
export function mailFilterNarrower(cur: MailFilterSide, next: MailFilterSide): boolean {
  if (cur.doc === null || next.doc === null) return false;
  const stored = storedSection(cur.doc);
  const after = storedSection(next.doc);
  if (stored === after) return true;
  const a: MailFilterView | null = cur.view.mailFilter;
  const b: MailFilterView | null = next.view.mailFilter;
  if (after === null || b === null || b.state !== 'ready') return false;
  if (stored === null) return a === null;
  if (a === null || a.state !== 'ready') return false;
  if (a.ai.model !== b.ai.model || b.ai.dailyCalls > a.ai.dailyCalls || b.ai.threshold > a.ai.threshold) return false;
  if (!policyNarrower(a.defaults, b.defaults)) return false;
  for (const id of new Set([...Object.keys(a.accounts), ...Object.keys(b.accounts)])) {
    if (!hasOwnPolicy(a, id) && !hasOwnPolicy(b, id)) continue;
    if (!policyNarrower(policyFor(a, id), policyFor(b, id))) return false;
  }
  return true;
}
