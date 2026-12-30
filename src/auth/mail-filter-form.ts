// The mail-filter forms of the owner panel, as settings edits. A form carries ONE change: it is turned into the planner's
// edit (src/settings/plan.ts, the `mf.*` kinds), which checks everything that matters (the section's bounds, which account
// the change reaches) and decides whether the change needs the passkey. This module only converts what was posted, and
// STRICTLY: each field in its exact grammar, a rule's value through the one canonical form of the settings code, nothing
// guessed and nothing defaulted apart from the one stated default below. A value can hold no control, invisible or
// bidirectional character and no line break (canonicalRuleValue refuses them), so what the confirm page shows is what
// the passkey approves.
//
// Form fields (the confirm page posts the same fields again, normalised, so the apply step plans the very same edit).
// `account` is an account id, or '*' for the settings of every account without its own:
//   mf-rule-add      account, kind (address|domain|folder|subject), value, effect (block|allow),
//                    field (''|from|any: address and domain rules only; '' is `any` for a block rule, `from` for an allow rule)
//   mf-rule-remove   account, index, digest        (the digest of the rule removed, so a stale page cannot remove another)
//   mf-mode          account, mode (block|allow)
//   mf-category      account, category, on (1|0)
//   mf-ai            account, on (1|0)
//   mf-own           account                       (its own settings, a copy of those for all accounts)
//   mf-defaults      account                       (back to the settings for all accounts)
//   mf-global        model, dailyCalls, threshold
//   mf-off           (nothing)
import {
  AI_MODELS, MAX_RULES_PER_POLICY, canonicalRuleValue, isDailyCalls, isFilterAccountId, isFilterCategory, isThreshold,
  type AiModel, type FilterRule, type RuleKind, type RuleValueRefusal,
} from '../settings/mail-filter-doc';
import type { SettingsEdit } from '../settings/plan';

export const MAIL_FILTER_EDITS = [
  'mf-rule-add', 'mf-rule-remove', 'mf-mode', 'mf-category', 'mf-ai', 'mf-own', 'mf-defaults', 'mf-global', 'mf-off',
] as const;
export type MailFilterEditName = (typeof MAIL_FILTER_EDITS)[number];

export function isMailFilterEdit(edit: string): edit is MailFilterEditName {
  return (MAIL_FILTER_EDITS as readonly string[]).includes(edit);
}

/** Where the Mail filter page shows one target ('*' or an account id); no target: the page itself. */
export function mailFilterPagePath(target?: string): string {
  return target === undefined ? '/owner/mail-filter' : `/owner/mail-filter?account=${encodeURIComponent(target)}`;
}

/** The accounts a form may name: the mail accounts of the configuration and the panel, and those with their own settings.
 *  `gmail`: those of them that are Gmail accounts (absent: none). */
export interface MailFilterFormContext { readonly accounts: readonly string[]; readonly gmail?: readonly string[] }

/** A folder rule for `archive` on a Gmail account's own settings: refused, because it would hide nothing. */
export const GMAIL_ARCHIVE_REASON = 'Gmail has no Archive folder: mail you archive there lives only in All Mail, which a rule cannot name. So this rule would hide nothing. Use a rule for a sender or for words in the subject, or a folder rule that names a label.';

export type MailFilterFormResult =
  | { ok: true; edit: SettingsEdit; fields: Record<string, string>; back: string; home: string }
  | { ok: false; reasons: string[]; back: string };

export const ACCOUNT_REASON = 'That account does not exist (any more). Open the Mail filter page and choose one there.';
export const KIND_REASON = 'Choose what kind of rule to add.';
export const EFFECT_REASON = 'Choose whether the rule hides or allows.';
export const FIELD_REASON = 'Who to look at applies only to a sender or a domain rule. Leave it on the usual choice.';
export const STALE_RULE_REASON = 'That rule cannot be removed: the page is out of date. Open the Mail filter page again.';
export const MODE_REASON = 'Choose what Claude sees.';
export const CATEGORY_REASON = 'That is not one of the built-in categories.';
export const SWITCH_REASON = 'That form was not filled in correctly.';
export const MODEL_REASON = 'Choose one of the two models.';
export const DAILY_CALLS_REASON = 'The daily budget is a whole number from 0 to 50,000.';
export const THRESHOLD_REASON = 'Choose how sure the AI must be, from 0.20 to 0.80.';
export const DUPLICATE_FIELD_REASON = 'A field of the form was sent more than once. Nothing was changed. Reload the page and try again.';

/** Why a rule's value was refused, in plain words, by kind. Never quotes the value. */
export function ruleValueReason(kind: RuleKind, why: RuleValueRefusal): string {
  switch (why) {
    case 'too_long': return 'That is too long: at most 254 characters.';
    case 'character':
      return 'It contains something that is not allowed: a line break, a control or invisible character, a character that only looks like a blank (such as a no-break space), or (for words) a space at the start or end. Type it again by hand.';
    case 'folder_path': return 'That is not a folder name. Write it like Finance or Finance/Bank, with a name on both sides of every slash and no space next to a slash.';
    case 'address': return 'That is not one email address. Write it like alice@example.com, without a name or angle brackets.';
    case 'domain': return 'That is not a domain. Write it like example.com.';
    case 'wildcard':
      return kind === 'subject'
        ? 'A star may only stand once, directly at the end of the last word (for example tax*).'
        : 'A star may only stand as “*.” in front of the domain (for example *.example.com).';
    case 'no_word': return 'Words in the subject need at least one letter or number.';
    case 'all_mail': return 'All Mail holds every message, so it cannot be used in a rule.';
    default: return 'Enter the address, domain, folder or words.';
  }
}

// ---------------------------------------------------------------------------------------------
// The test box (POST /owner/mail-filter/test): account, from, subject, text. It changes no setting.

export const TEST_FROM_MAX = 320;
export const TEST_SUBJECT_MAX = 300;
export const TEST_TEXT_MAX = 300;

/** What the test box was given. */
export interface MailFilterTestInput { account: string; from: string; subject: string; text: string }

export const TEST_ACCOUNT_REASON = 'Choose one of your mail accounts.';
export const TEST_FROM_REASON = 'Enter the sender: an email address, or “Name <address>”.';
export const TEST_LONG_REASON = 'That is too long: the sender takes at most 320 characters, the subject and the line of the message 300 each.';
export const TEST_CHARACTER_REASON = 'A field holds a line break or another control character. Type it again.';

/** Control characters and lone surrogates: what a one-line field never holds when a person types into it. */
const UNTYPABLE_RE = /[\p{Cc}\p{Cs}]/u;

/**
 * The test box's fields. `input` is always returned (cut to the limits), so the page can show again what was typed; `reasons`
 * is empty when it can be tested. `accounts`: the mail accounts.
 */
export function parseMailFilterTest(params: URLSearchParams, accounts: readonly string[]): { input: MailFilterTestInput; reasons: string[] } {
  let duplicated = false;
  const get = (n: string): string => {
    const all = params.getAll(n);
    if (all.length > 1) duplicated = true;
    return all[0] ?? '';
  };
  const account = get('account');
  const from = get('from');
  const subject = get('subject');
  const text = get('text');
  const reasons: string[] = [];
  if (!isFilterAccountId(account) || !accounts.includes(account)) reasons.push(TEST_ACCOUNT_REASON);
  if (from.trim() === '') reasons.push(TEST_FROM_REASON);
  if (from.length > TEST_FROM_MAX || subject.length > TEST_SUBJECT_MAX || text.length > TEST_TEXT_MAX) reasons.push(TEST_LONG_REASON);
  if ([from, subject, text].some((v) => UNTYPABLE_RE.test(v))) reasons.push(TEST_CHARACTER_REASON);
  const input = { account, from: from.slice(0, TEST_FROM_MAX), subject: subject.slice(0, TEST_SUBJECT_MAX), text: text.slice(0, TEST_TEXT_MAX) };
  return { input, reasons: duplicated ? [DUPLICATE_FIELD_REASON] : reasons };
}

const INDEX_RE = /^(?:0|[1-9][0-9]{0,2})$/;
const DIGEST_RE = /^[0-9a-f]{16}$/;
const DAILY_RE = /^(?:0|[1-9][0-9]{0,4})$/;
const THRESHOLD_RE = /^0\.[2-8](?:0|5)?$/;
const RULE_KINDS: readonly string[] = ['address', 'domain', 'folder', 'subject'];

/**
 * The edit of one mail-filter form, or null when `edit` names none. A field sent twice refuses the whole form. A refusal
 * carries the reasons in plain words and where "Back" leads; it never carries a value.
 */
export function parseMailFilterEdit(edit: string, params: URLSearchParams, ctx: MailFilterFormContext): MailFilterFormResult | null {
  if (!isMailFilterEdit(edit)) return null;
  let duplicated = false;
  const get = (n: string): string => {
    const all = params.getAll(n);
    if (all.length > 1) duplicated = true;
    return all[0] ?? '';
  };
  const r = convert(edit, get, ctx);
  return duplicated ? { ok: false, reasons: [DUPLICATE_FIELD_REASON], back: r.back } : r;
}

function convert(edit: MailFilterEditName, get: (n: string) => string, ctx: MailFilterFormContext): MailFilterFormResult {
  const home = mailFilterPagePath();
  const done = (e: SettingsEdit, fields: Record<string, string>, target?: string): MailFilterFormResult => {
    const page = mailFilterPagePath(target);
    return { ok: true, edit: e, fields: { edit, ...fields }, back: page, home: page };
  };
  if (edit === 'mf-off') return done({ kind: 'mf.off' }, {});
  if (edit === 'mf-global') {
    const reasons: string[] = [];
    const model = get('model');
    if (!(AI_MODELS as readonly string[]).includes(model)) reasons.push(MODEL_REASON);
    const calls = get('dailyCalls').trim();
    if (!DAILY_RE.test(calls) || !isDailyCalls(Number(calls))) reasons.push(DAILY_CALLS_REASON);
    const threshold = get('threshold');
    if (!THRESHOLD_RE.test(threshold) || !isThreshold(Number(threshold))) reasons.push(THRESHOLD_REASON);
    if (reasons.length > 0) return { ok: false, reasons, back: home };
    return done(
      { kind: 'mf.global.set', model: model as AiModel, dailyCalls: Number(calls), threshold: Number(threshold) },
      { model, dailyCalls: calls, threshold },
    );
  }

  const account = get('account');
  // '*' (all accounts without their own settings) is not an account id, so it can never be mistaken for one.
  const named = account === '*' || (isFilterAccountId(account) && ctx.accounts.includes(account));
  if (!named) return { ok: false, reasons: [ACCOUNT_REASON], back: home };
  const back = mailFilterPagePath(account);
  const bad = (...reasons: string[]): MailFilterFormResult => ({ ok: false, reasons, back });
  const onOff = (): boolean | null => {
    const on = get('on');
    return on === '1' ? true : on === '0' ? false : null;
  };

  switch (edit) {
    case 'mf-rule-add': {
      const kind = get('kind');
      const effect = get('effect');
      const field = get('field');
      const value = get('value');
      if (!RULE_KINDS.includes(kind)) return bad(KIND_REASON);
      if (effect !== 'block' && effect !== 'allow') return bad(EFFECT_REASON);
      if (field !== '' && field !== 'from' && field !== 'any') return bad(SWITCH_REASON);
      const k = kind as RuleKind;
      const looksAtPeople = k === 'address' || k === 'domain';
      if (!looksAtPeople && field !== '') return bad(FIELD_REASON);
      const canonical = canonicalRuleValue(k, effect, value);
      if (!canonical.ok) return bad(ruleValueReason(k, canonical.reason));
      // Only an account's own settings: the settings for all accounts may hold the rule for the accounts it does work for,
      // and the pages then warn about the Gmail accounts that use them (src/auth/owner.ts).
      if (k === 'folder' && canonical.value === 'archive' && ctx.gmail?.includes(account) === true) return bad(GMAIL_ARCHIVE_REASON);
      let rule: FilterRule;
      let chosen = '';
      if (k === 'address' || k === 'domain') {
        // The panel's usual choice: a rule that hides looks at anyone on the message, one that allows at the sender only.
        chosen = field === '' ? (effect === 'block' ? 'any' : 'from') : field;
        rule = { kind: k, value: canonical.value, effect, field: chosen === 'any' ? 'any' : 'from' };
      } else {
        rule = { kind: k, value: canonical.value, effect };
      }
      return done({ kind: 'mf.rule.add', account, rule }, { account, kind: k, value: canonical.value, effect, field: chosen }, account);
    }
    case 'mf-rule-remove': {
      const index = get('index');
      const digest = get('digest');
      if (!INDEX_RE.test(index) || Number(index) >= MAX_RULES_PER_POLICY || !DIGEST_RE.test(digest)) return bad(STALE_RULE_REASON);
      return done({ kind: 'mf.rule.remove', account, index: Number(index), digest }, { account, index, digest }, account);
    }
    case 'mf-mode': {
      const mode = get('mode');
      if (mode !== 'block' && mode !== 'allow') return bad(MODE_REASON);
      return done({ kind: 'mf.mode.set', account, mode }, { account, mode }, account);
    }
    case 'mf-category': {
      const category = get('category');
      const on = onOff();
      if (!isFilterCategory(category)) return bad(CATEGORY_REASON);
      if (on === null) return bad(SWITCH_REASON);
      return done({ kind: 'mf.category.set', account, category, on }, { account, category, on: on ? '1' : '0' }, account);
    }
    case 'mf-ai': {
      const on = onOff();
      if (on === null) return bad(SWITCH_REASON);
      return done({ kind: 'mf.ai.set', account, on }, { account, on: on ? '1' : '0' }, account);
    }
    case 'mf-own':
    case 'mf-defaults': {
      if (account === '*') return bad(ACCOUNT_REASON);
      return done({ kind: edit === 'mf-own' ? 'mf.own' : 'mf.defaults', account }, { account }, account);
    }
    default:
      return bad(SWITCH_REASON);
  }
}
