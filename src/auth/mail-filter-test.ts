// The test box of the Mail filter page: would a message with this sender, subject and line of text be hidden on this
// account, and why? It judges the typed message with the SAME recognisers as real mail: the rules and categories first,
// and only when they do not decide (and AI checking is on) one model call, which the filter's own budget code charges to
// the day's AI budget and to the test box's small limit, so the box cannot be used to send unlimited text to the model.
// Nothing is stored and nothing is logged but those counters; no setting changes. The answer is for the owner only: it
// names rules, categories and scores, which no tool ever does.
import type { BridgeStateApi } from '../core/state';
import { CATEGORIES } from '../gateway/mail-filter/categories';
import { createClassifier } from '../gateway/mail-filter/classifier';
import { classifyInputOf, testFactsOf } from '../gateway/mail-filter/facts';
import { decideFacts } from '../gateway/mail-filter/rules';
import type { AiBinding, FactsDecision, FailReason, FilterRule, FrozenFilterPolicy, Verdict } from '../gateway/mail-filter/types';
import { testVerdict } from '../gateway/mail-filter/verdicts';
import { policyFor, policyIsOff, type MailFilterView } from '../settings/mail-filter-doc';
import { TEST_FROM_REASON, type MailFilterTestInput } from './mail-filter-form';
import type { MailFilterTestResultView } from './pages/types';

export interface TestBoxDeps {
  state: BridgeStateApi;
  now(): number;
  /** The Workers AI binding; undefined: not connected. */
  ai: AiBinding | undefined;
}

/** How long the one model call may take, from now. */
const TEST_DEADLINE_MS = 15_000;

export const NO_FILTER_HEADLINE = 'Would be shown: no mail filter is set up.';
export const NOT_FILTERED_HEADLINE = 'Would be shown: no filter applies to this account.';
export const SHOWN_HEADLINE = 'Would be shown';
export const ALLOW_HEADLINE = 'Would be hidden: no allow rule matches (Claude sees only what you allow here).';
export const UNREADABLE_HEADLINE = 'Could not be checked: the filter’s settings cannot be read, so Claude cannot read mail.';
export const FOLDER_RULES_NOTE = 'Folder and label rules are not tested here: a typed message is in no folder.';
export const STILL_HIDDEN_NOTE = 'A real message like this one would stay hidden until it can be checked.';

/** Why the AI could not judge the message, in plain words. */
export const UNCHECKED_TEXT: Readonly<Record<FailReason, string>> = Object.freeze({
  budget: 'today’s AI budget is used up (the test box also has its own limit of 100 AI checks a day)',
  timeout: 'the AI did not answer in time',
  busy: 'Workers AI is busy just now',
  quota: 'Cloudflare’s daily allowance of AI use is used up',
  model: 'the AI call failed',
  malformed: 'the AI’s answer could not be read',
  binding_missing: 'Workers AI is not connected',
  circuit: 'the AI failed a moment ago and is not being asked for a short while',
  describe_missing: 'the message could not be read',
});

/** A rule named shortly, as the test box's answer does: 'domain bank.example'. */
export function ruleName(rule: Readonly<FilterRule>): string {
  switch (rule.kind) {
    case 'address': return `sender ${rule.value}`;
    case 'domain': return `domain ${rule.value}`;
    case 'folder': return `folder or label ${rule.value}`;
    case 'subject': return `subject words ${rule.value}`;
    default: return 'rule';
  }
}

const categoryLabel = (id: string): string =>
  Object.prototype.hasOwnProperty.call(CATEGORIES, id) ? CATEGORIES[id as keyof typeof CATEGORIES].label : id;

const result = (outcome: MailFilterTestResultView['outcome'], headline: string, notes: readonly string[] = []): MailFilterTestResultView =>
  ({ outcome, headline, notes });

/** What the rules and categories decided, in words (never 'needsModel', which the caller handles). */
function decided(d: Exclude<FactsDecision, { kind: 'needsModel' }>, policy: FrozenFilterPolicy, notes: readonly string[]): MailFilterTestResultView {
  if (d.kind === 'visible') return result('shown', SHOWN_HEADLINE, notes);
  if (d.by === 'allow') return result('hidden', ALLOW_HEADLINE, notes);
  if (d.by === 'rule') {
    const rule = policy.rules[d.index];
    return result('hidden', `Would be hidden: rule ${d.index + 1}${rule === undefined ? '' : ` (${ruleName(rule)})`}`, notes);
  }
  const via = d.via === 'domain' ? 'sender domain' : 'words in the sender’s name, the subject or the line of the message';
  return result('hidden', `Would be hidden: category ${categoryLabel(d.category)} (${via})`, notes);
}

/** The model's answer for a message the rules and categories did not decide, in words. */
function judged(v: Verdict, threshold: number, notes: readonly string[]): MailFilterTestResultView {
  if (v.kind === 'visible') {
    return result('shown', SHOWN_HEADLINE, [`The AI found none of your ticked categories at or above your threshold (${threshold.toFixed(2)}).`, ...notes]);
  }
  if (v.kind === 'undecided') return result('unchecked', `Could not be checked: ${UNCHECKED_TEXT[v.reason] ?? UNCHECKED_TEXT.model}.`, [STILL_HIDDEN_NOTE, ...notes]);
  const score = typeof v.score === 'number' && Number.isFinite(v.score) ? ` (score ${v.score.toFixed(2)})` : '';
  if (v.category === 'instruction_like') return result('hidden', `Would be hidden: AI: the text speaks to an AI or a filter${score}`, notes);
  const what = v.category === undefined ? 'a ticked category' : categoryLabel(v.category);
  return result('hidden', `Would be hidden: AI: ${what}${score}`, notes);
}

/**
 * The answer for one typed message. `view`: SettingsView.mailFilter. A sender that is not an address is refused (reasons),
 * since no sender rule could judge it.
 */
export async function runTestBox(view: MailFilterView | null, input: MailFilterTestInput, deps: TestBoxDeps):
  Promise<{ result: MailFilterTestResultView | null; reasons: string[] }> {
  const facts = testFactsOf({ from: input.from, subject: input.subject, text: input.text });
  if (facts.from.length === 0) return { result: null, reasons: [TEST_FROM_REASON] };
  const done = (r: MailFilterTestResultView): { result: MailFilterTestResultView; reasons: string[] } => ({ result: r, reasons: [] });
  if (view === null) return done(result('shown', NO_FILTER_HEADLINE));
  if (view.state === 'unreadable') return done(result('unchecked', UNREADABLE_HEADLINE));
  const policy = policyFor(view, input.account);
  if (policyIsOff(policy)) return done(result('shown', NOT_FILTERED_HEADLINE));
  const notes = policy.rules.some((r) => r.kind === 'folder') ? [FOLDER_RULES_NOTE] : [];
  const d = decideFacts(policy, facts);
  if (d.kind !== 'needsModel') return done(decided(d, policy, notes));
  const classifier = createClassifier(deps.ai, view.ai.model);
  if (classifier === null) return done(judged({ kind: 'undecided', reason: 'binding_missing' }, view.ai.threshold, notes));
  const verdict = await testVerdict({
    account: input.account,
    policy,
    ai: view.ai,
    runtime: { view, classifier, state: deps.state, now: () => deps.now() },
    deadlineAt: deps.now() + TEST_DEADLINE_MS,
  }, classifyInputOf(facts, policy.categories));
  return done(judged(verdict, view.ai.threshold, notes));
}
