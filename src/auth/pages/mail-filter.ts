// The Mail filter page (GET /owner/mail-filter): which email Claude can see. Per account, or for every account without
// settings of its own: the mode, the rules, the built-in categories and the AI check; then the AI settings that apply to
// every account, a test box and the switch that removes the whole filter. It says plainly what a caught message means and
// what the filter cannot promise. Every change goes through the confirm page (settingsForm); this page never decides
// whether a change needs the passkey. Pure function of its view model; every value is escaped, including rule values,
// folder names and whatever was typed into the test box.
import { badge, esc, fmtInt, hiddenFields, ownerShell, selectField, settingsButton, settingsForm, table, textField, type FormTokens } from './layout';
import type {
  MailFilterAccountView, MailFilterAiView, MailFilterPageView, MailFilterPolicyView, MailFilterRuleView, MailFilterTestView,
} from './types';

// ---------------------------------------------------------------------------------------------
// Fixed texts

export const MAIL_FILTER_PATH = '/owner/mail-filter';
export const MAIL_FILTER_TEST_PATH = '/owner/mail-filter/test';

/** Shown beside the AI switch, word for word (the deploy notes print the same statement). Its figures are those of
 *  src/gateway/mail-filter/facts.ts (the lengths) and verdicts.ts (what is kept, and for how long). */
export const PRIVACY_STATEMENT = 'With AI checking on, Pyramid sends mail text to Cloudflare Workers AI, which runs Cloudflare\'s Clef model and answers with scores only. It does this the first time anything Claude asks for comes across a message that your rules and word lists have not already decided, however old the message is, including sent mail and drafts that a search reaches. It sends the sender\'s name (at most 80 characters) and address, the subject (at most 300 characters) and a short preview of at most 300 characters; for iCloud, Pyramid makes that preview itself from the start of the message. Pyramid keeps the answer and a fingerprint of the text, not the text, for up to 30 days. The message is sent again after that, or sooner if the answer is dropped to make room (Pyramid keeps the newest 4,000 per account) or was not saved, and when you change the model or an update of Pyramid changes what it asks the model. Text you type into the test box is sent too, when your rules and word lists do not decide it. Cloudflare states that it does not keep these requests or use them to train models. Pyramid sends them straight to Workers AI, never through an AI Gateway, which would log them.';

export const CAUGHT_TEXT = 'A message the filter catches does not exist for Claude. It is missing from searches and folder views; Claude cannot open it or its attachments, and cannot move, flag, trash, reply to or forward it. Claude is told that a filter exists and when some mail could not be checked, never which mail. For a filtered account, folder message counts are not shown to Claude.';
export const NOT_A_GUARANTEE_TEXT = 'The filter lowers what Claude can see. It is not a guarantee.';
/** The summary line of the collapsed list below. */
export const LIMITS_SUMMARY = 'What the filter cannot promise';
export const LIMIT_TEXTS: readonly string[] = Object.freeze([
  'Rules match only what they say. A sender can write from another address, or forge the From line.',
  'The word lists of the categories are in English. They miss senders they do not know and mail in other languages, and they sometimes catch harmless mail.',
  'The AI reads only the sender, the subject and a short preview. Sensitive text further down a message, or in an attachment, is not judged, and the AI can be wrong.',
  'The filter covers email only. Calendar events and contacts are not filtered: an appointment or a name there is still visible to Claude.',
  'A message Claude can see may quote, forward or repeat one that is hidden. A visible reply can carry the hidden message’s identifier, and your own replies in Sent stay visible unless a rule catches them too.',
  'iCloud numbers messages in order, so the numbers can show Claude that something is missing and roughly when it arrived.',
  'Claude can work out what your rules catch by writing test drafts and seeing which of them disappear.',
  'If more than about 100 messages from one sender are hidden, Claude can learn that.',
  'A message the filter can never read stays hidden, and asking for it answers “could not be checked”.',
  'A copy of a message in another folder is judged by the folder the copy is in.',
  'If you hide Archive or Trash, Claude can no longer move mail there.',
  'An account with its own settings has a copy: later changes to the settings for all accounts do not reach it.',
  'If the version of Pyramid just before this one is deployed again, it refuses all mail while a filter is stored. Any older version ignores the filter and shows the hidden mail to Claude.',
  'Switching panel settings off (PANEL_SETTINGS=off) does not turn the filter off.',
]);

export const NO_FILTER_TEXT = 'No mail filter is set up: Claude sees all the mail it may read. To start, tick a category or add a rule in the settings for all accounts.';
export const UNREADABLE_TEXT = 'The stored mail filter settings cannot be read by this version of Pyramid, so Claude cannot read mail from any account. Nothing can be changed here until that is fixed: undo the change that broke them on the Changes page (it needs your passkey), or deploy the version that wrote them.';
export const UNAVAILABLE_TEXT = 'The settings could not be read just now, so Claude may not be able to read mail and nothing is shown here. Reload the page to try again.';
/** Under PANEL_SETTINGS=off: this, then one of SWITCHED_OFF_STATE_TEXTS by the filter's real state, then how to change it. */
export const SWITCHED_OFF_TEXT = 'Panel settings are switched off for this deployment (PANEL_SETTINGS=off), so nothing can be changed here. The mail filter is the one setting that still applies: switching panel settings off does not turn it off.';
export const SWITCHED_OFF_STATE_TEXTS: Readonly<Record<MailFilterPageView['settings'], string>> = Object.freeze({
  stored: 'A mail filter is stored and is ON: it works exactly as shown below.',
  none: 'No mail filter is stored, so Claude sees all the mail it may read.',
  unreadable: 'The stored mail filter cannot be read by this version of Pyramid, so Claude cannot read mail from any account.',
  unavailable: 'The settings could not be read just now, so Claude may not be able to read mail. Reload the page to try again.',
});
export const SWITCHED_OFF_CHANGE_TEXT = 'To change or remove the filter, set PANEL_SETTINGS to "on" in wrangler.jsonc, deploy Pyramid again, and then change it here. Removing it needs your passkey.';
export const SWITCHED_OFF_REPAIR_TEXT = 'To fix it, set PANEL_SETTINGS to "on" in wrangler.jsonc and deploy Pyramid again, then undo the change that broke it on the Changes page (it needs your passkey), or deploy the version that wrote it.';

/** A folder rule for `archive` is in the settings of a Gmail account (its own, or those for all accounts). */
export function gmailArchiveWarning(accounts: readonly string[]): string {
  return `A folder rule for “archive” does nothing on Gmail, which has no Archive folder, so it hides nothing there. This affects: ${accounts.join(', ')}. For Gmail use a rule for a sender or for words in the subject, or a folder rule that names a label.`;
}
/** S5a: the accounts at other providers without a filter. */
export function unfilteredProvidersWarning(accounts: readonly string[]): string {
  return `No mail filter applies to ${accounts.length === 1 ? 'this account at another provider' : 'these accounts at other providers'}, so Claude sees all the mail it may read there: ${accounts.join(', ')}. To filter it, tick a category or add a rule in the settings for all accounts, or give the account its own settings.`;
}
/** S5a: what a folder rule cannot hide at some providers. */
export const PROVIDER_FOLDER_TEXT = 'At some providers a combined folder such as “All mail” is not marked as such. A message hidden because of its folder can then still be seen there. Rules for a sender or for words in the subject, and the categories, are not affected. Where the provider uses labels (Fastmail’s labels mode), a message can be in several folders. A folder rule hides it only in the folder you named; use a sender or subject rule as well.';
export const ACCOUNTS_UNKNOWN_TEXT = 'The list of accounts could not be read just now. Reload the page to try again.';
export const NO_MAIL_ACCOUNT_TEXT = 'No account with mail is set up yet. The settings for all accounts apply to every account you add.';
export const NOT_CONNECTED_TEXT = 'Workers AI is not connected. To use AI checking, add this line at the top level of wrangler.jsonc (next to "durable_objects") and deploy. Until then, mail the AI would have to judge stays hidden from Claude.';
/** The line NOT_CONNECTED_TEXT tells the owner to add. */
export const BINDING_LINE = '"ai": { "binding": "AI" },';
/** Beside the AI switch without the binding (both are followed by BINDING_LINE). */
export const NOT_CONNECTED_ON_TEXT = 'Workers AI is not connected, so mail the AI would have to judge stays hidden. To connect it, add this line to wrangler.jsonc and deploy:';
export const NOT_CONNECTED_OFF_TEXT = 'Workers AI is not connected. Before you turn AI checking on, add this line to wrangler.jsonc and deploy; without it, mail the AI would have to judge stays hidden:';

export const DEFAULTS_LABEL = 'All accounts without their own settings';
export const DEFAULTS_HINT = 'These apply to every account that has no settings of its own, including accounts you add later.';
export const USES_DEFAULTS_TEXT = 'This account has no settings of its own: it uses the settings for all accounts, shown below. Give it its own settings to change only this account; they start as a copy, so nothing changes until you change something. After that, changes to the settings for all accounts no longer reach this account.';
/** USES_DEFAULTS_TEXT's place while nothing can be changed. */
export const USES_DEFAULTS_SHOWN_TEXT = 'This account has no settings of its own: it uses the settings for all accounts, shown below.';
export const WITHHELD_HEADING = 'Times a message was kept from Claude today';

export const MODE_TEXTS: Readonly<Record<'block' | 'allow', string>> = Object.freeze({
  block: 'Claude sees everything except what the filter catches',
  allow: 'Claude sees only what I allow',
});
export const ALLOW_NOTHING_TEXT = 'There is no allow rule, so Claude sees no mail at all here. Add a rule that allows something.';
export const ALLOW_IDLE_TEXT = 'Allow rules only matter when Claude sees only what you allow; they have no effect now.';
export const ALLOW_SUBJECT_WARNING = 'Anyone can write these words, so an email from a stranger can get itself allowed.';
export const ALLOW_SENDER_WARNING = 'A sender address can be forged: an allow-list by sender is a convenience, not a lock.';

/** One sentence per kind of rule, saying exactly how it matches. */
export const RULE_KIND_HELP: Readonly<Record<MailFilterRuleView['kind'], { name: string; how: string }>> = Object.freeze({
  address: { name: 'A sender (email address)', how: 'Matches that one address, never the name shown beside it. A rule that hides also catches its plus-addresses (name+anything@example.com); a rule that allows matches the exact address only.' },
  domain: { name: 'A whole domain', how: 'Written like example.com. A rule that hides also covers every subdomain (mail.example.com); a rule that allows covers that domain only, unless you write *.example.com.' },
  folder: { name: 'A folder or label', how: 'inbox, sent, drafts, trash, junk, archive, or a folder name as Claude sees it (for example Finance/Bank). The rule covers that folder and every folder inside it. The one exception is inbox, which means the Inbox itself only. In Gmail a label counts as a folder: a message with that label matches. A rule that names a folder that does not exist hides nothing, so check the spelling against your mail app.' },
  subject: { name: 'Words in the subject', how: 'Matches whole words, ignoring capitals and accents. A star at the end of the last word matches any ending: tax* matches “taxes” (and “taxi”); tax without the star matches only the word “tax”.' },
});
export const RULE_FIELD_HELP = 'For a sender or a domain only. The usual choice looks at anyone on the message when hiding (so your replies in Sent are caught too), and at the sender only when allowing.';

export const NO_RULES_TEXT = 'No rules.';
export const CATEGORIES_LEAD = 'Tick a category to hide the mail it recognises, from word lists and known senders (in English). A ticked category hides mail in both modes, even mail an allow rule lets through.';
export const AI_NEEDS_CATEGORY_TEXT = 'AI checking needs at least one ticked category: the AI is asked only about the categories you tick.';
export const AI_IDLE_TEXT = 'AI checking is on but no category is ticked, so the AI is never asked. Tick a category, or turn AI checking off.';
export const AI_LEAD = 'Ask the AI about mail that your rules and categories did not already catch, and hide it when the AI judges it to be in a ticked category, or when its text speaks to an AI or a filter. Mail the AI has to judge but cannot (not connected, failing, or the day’s budget used up) stays hidden.';
export const TEST_LEAD = 'See whether a message would be hidden. Only the day’s counters change; nothing you type is stored. If the rules and categories do not decide and AI checking is on, what you type is sent to the same model as real mail.';
export const BUDGET_EXCEEDS_TEXT = 'This budget is more than the model’s free daily allowance covers. On the free plan the calls past it fail (mail then stays hidden); on a paid plan they are billed.';
export const BUDGET_ZERO_TEXT = 'With a budget of 0 the AI is never asked, so every message it would have to judge stays hidden.';

export const MODEL_LABELS: Readonly<Record<MailFilterAiView['model'], string>> = Object.freeze({
  'clef-flash': 'Clef-flash (the default)',
  'clef-2': 'Clef 2 (more accurate, about six times the price)',
});

// ---------------------------------------------------------------------------------------------
// A rule in plain words

/** A rule as a sentence in three parts around its value, so a page can mark the value up and a diff can read it as text. */
export function ruleParts(r: Pick<MailFilterRuleView, 'kind' | 'value' | 'effect' | 'field'>): [string, string, string] {
  const verb = r.effect === 'allow' ? 'Allow' : 'Hide';
  switch (r.kind) {
    case 'address':
      return r.field === 'any' ? [`${verb} mail with `, r.value, ' as sender or recipient'] : [`${verb} mail from the sender `, r.value, ''];
    case 'domain':
      return r.field === 'any' ? [`${verb} mail with anyone at `, r.value, ' on it (sender, To or Cc)'] : [`${verb} mail from the domain `, r.value, ''];
    case 'folder':
      return r.value === 'inbox'
        ? [`${verb} the folder `, r.value, ' itself, not the folders inside it']
        : [`${verb} the folder or label `, r.value, ' and every folder inside it'];
    case 'subject':
      return [`${verb} mail with `, r.value, ' in the subject'];
    default:
      return [`${verb} `, r.value, ''];
  }
}

export function ruleSentence(r: Pick<MailFilterRuleView, 'kind' | 'value' | 'effect' | 'field'>): string {
  return ruleParts(r).join('');
}

function ruleMarkup(r: MailFilterRuleView): string {
  const [a, v, b] = ruleParts(r);
  return `${esc(a)}<code>${esc(v)}</code>${esc(b)}`;
}

/** The warning an allow rule carries (it can be had by a stranger), or null. */
export function ruleWarning(r: Pick<MailFilterRuleView, 'kind' | 'effect'>): string | null {
  if (r.effect !== 'allow') return null;
  if (r.kind === 'subject') return ALLOW_SUBJECT_WARNING;
  if (r.kind === 'address' || r.kind === 'domain') return ALLOW_SENDER_WARNING;
  return null;
}

// ---------------------------------------------------------------------------------------------
// Parts of the page

/** The page for one target (markup-safe: the path is fixed, only the id is escaped). `*` stays as it is. */
const filterHref = (target: string): string => `${MAIL_FILTER_PATH}?account=${esc(encodeURIComponent(target))}`;

function count(n: number | null): string {
  return n === null ? '<span class="muted">unavailable</span>' : esc(fmtInt(n));
}

function honestNotes(): string {
  return `<div class="panel" id="filter-notes">
<p id="filter-caught"><strong>What a caught message means.</strong> ${esc(CAUGHT_TEXT)}</p>
<p>${esc(NOT_A_GUARANTEE_TEXT)}</p>
<details id="filter-limits"><summary>${esc(LIMITS_SUMMARY)}</summary>
<ul>${LIMIT_TEXTS.map((t) => `<li>${esc(t)}</li>`).join('')}</ul>
</details>
</div>`;
}

/** Hidden and could-not-be-checked apart, so that an outage never looks like the filter at work. */
function withheldCell(a: MailFilterAccountView): string {
  const total = `<span data-withheld="${esc(a.id)}">${count(a.withheld)}</span>`;
  if (a.withheld === null || a.withheld === 0) return total;
  if (a.unchecked === null) return `${total} <span class="muted">(hidden, or could not be checked)</span>`;
  const unchecked = `<span data-unchecked="${esc(a.id)}">${count(a.unchecked)}</span> could not be checked`;
  return `${total}: ${count(Math.max(0, a.withheld - a.unchecked))} hidden, ${a.unchecked > 0 ? `<strong>${unchecked}</strong>` : unchecked}`;
}

function accountsSection(v: MailFilterPageView): string {
  if (v.accounts === null) return `<p class="warn" id="filter-accounts-unavailable">${esc(ACCOUNTS_UNKNOWN_TEXT)}</p>`;
  const link = (target: string, label: string): string => target === v.target
    ? `<strong data-selected="${esc(target)}">${esc(label)} (shown below)</strong>`
    : `<a href="${filterHref(target)}" data-target="${esc(target)}">${esc(label)}</a>`;
  const rows = v.accounts.map((a: MailFilterAccountView) => [
    `${esc(a.label)} <span class="muted mono">${esc(a.id)}</span>`,
    `${a.state === 'on' ? badge('ok', 'Filter on') : badge('off', 'No filter')} <span data-summary="${esc(a.id)}">${esc(a.summary)}</span> <span class="muted">${esc(a.own ? '(its own settings)' : '(the settings for all accounts)')}</span>`,
    `<span data-ai-used="${esc(a.id)}">${count(a.aiUsed)}</span>`,
    withheldCell(a),
    link(a.id, v.switchedOff === true ? 'Show' : 'Change'),
  ]);
  const list = v.accounts.length === 0
    ? `<p class="muted" id="filter-no-account">${esc(NO_MAIL_ACCOUNT_TEXT)}</p>`
    : table(['Account', 'What applies', 'AI checks today', WITHHELD_HEADING, ''], rows, { id: 'filter-accounts' });
  return `${list}
<p id="filter-defaults-link">${link('*', DEFAULTS_LABEL)}<br><span class="hint">${esc(DEFAULTS_HINT)}</span></p>`;
}

function rulesList(v: FormTokens, target: string, p: MailFilterPolicyView, editable: boolean): string {
  if (p.rules.length === 0) return `<p class="muted" id="rules">${esc(NO_RULES_TEXT)}</p>`;
  const items = p.rules.map((r) => {
    const warning = ruleWarning(r);
    const remove = editable
      ? ` ${settingsButton(v, 'mf-rule-remove', { account: target, index: String(r.index), digest: r.digest }, 'Remove')}` : '';
    return `<li data-rule="${esc(String(r.index))}" data-kind="${esc(r.kind)}" data-effect="${esc(r.effect)}">${ruleMarkup(r)}${remove}${warning !== null ? `<span class="hint" data-rule-warning>${esc(warning)}</span>` : ''}</li>`;
  }).join('');
  return `<ol id="rules">${items}</ol>`;
}

function addRuleForm(t: FormTokens, target: string, mode: 'block' | 'allow'): string {
  const kinds = (Object.keys(RULE_KIND_HELP) as MailFilterRuleView['kind'][]).map((k) => ({ value: k, text: RULE_KIND_HELP[k].name }));
  const help = (Object.keys(RULE_KIND_HELP) as MailFilterRuleView['kind'][])
    .map((k) => `<li data-kind-help="${esc(k)}"><strong>${esc(RULE_KIND_HELP[k].name)}:</strong> ${esc(RULE_KIND_HELP[k].how)}</li>`).join('');
  const inner = [
    selectField('kind', 'What kind of rule', kinds, 'address'),
    textField('value', 'The address, domain, folder or words', '', { maxlength: 254, required: true }),
    selectField('effect', 'What it does', [
      { value: 'block', text: 'Hide it from Claude' }, { value: 'allow', text: 'Allow it (counts when Claude sees only what you allow)' },
    ], mode === 'allow' ? 'allow' : 'block'),
    selectField('field', 'Who to look at', [
      { value: '', text: 'The usual choice' }, { value: 'from', text: 'The sender only' }, { value: 'any', text: 'Anyone on the message: sender, To or Cc' },
    ], '', RULE_FIELD_HELP),
  ].join('');
  return `${settingsForm(t, 'mf-rule-add', { account: target }, inner, 'Review the new rule', { id: 'rule-add' })}
<ul class="hint" id="rule-help">${help}</ul>`;
}

function modeForm(t: FormTokens, target: string, mode: 'block' | 'allow'): string {
  const radios = (['block', 'allow'] as const).map((m) => `<label class="check"><input type="radio" name="mode" value="${m}"${m === mode ? ' checked' : ''}> <span>${esc(MODE_TEXTS[m])}</span></label>`).join('');
  return settingsForm(t, 'mf-mode', { account: target }, `<fieldset>${radios}</fieldset>`, 'Review the change', { id: 'mode-form' });
}

function modeWarnings(p: MailFilterPolicyView): string {
  const allows = p.rules.some((r) => r.effect === 'allow');
  if (p.mode === 'allow' && !allows) return `<p class="warn" id="allow-nothing">${esc(ALLOW_NOTHING_TEXT)}</p>`;
  if (p.mode === 'block' && allows) return `<p class="muted" id="allow-idle">${esc(ALLOW_IDLE_TEXT)}</p>`;
  return '';
}

function categoriesPart(v: MailFilterPageView, t: FormTokens, target: string, p: MailFilterPolicyView, editable: boolean): string {
  const items = v.categories.map((c) => {
    const on = p.categories.includes(c.id);
    const button = !editable ? ''
      : settingsButton(t, 'mf-category', { account: target, category: c.id, on: on ? '0' : '1' }, on ? `Untick ${c.label}` : `Tick ${c.label}`);
    return `<li data-category="${esc(c.id)}" data-on="${on ? '1' : '0'}"><strong>${esc(c.label)}</strong> ${on ? badge('ok', 'Ticked: hidden') : badge('off', 'Not ticked')}<span class="hint">${esc(c.catches)}</span>${button}</li>`;
  }).join('');
  return `<p>${esc(CATEGORIES_LEAD)}</p>
<ul id="categories">${items}</ul>`;
}

function aiPart(v: MailFilterPageView, t: FormTokens, target: string, p: MailFilterPolicyView, editable: boolean): string {
  const connected = v.ai === null || v.ai.connected;
  const state = `<p id="ai-state" data-ai="${p.ai ? 'on' : 'off'}">AI checking is <strong>${p.ai ? 'on' : 'off'}</strong> here.</p>`;
  const own = p.aiDailyCalls === null ? '' : `<p class="muted" id="ai-own-cap">This account has its own limit of ${esc(fmtInt(p.aiDailyCalls))} AI checks a day, within the overall budget.</p>`;
  let button = '';
  if (editable) {
    if (p.ai) button = settingsButton(t, 'mf-ai', { account: target, on: '0' }, 'Turn AI checking off');
    else if (p.categories.length > 0) button = settingsButton(t, 'mf-ai', { account: target, on: '1' }, 'Turn AI checking on');
    else button = `<p class="muted" id="ai-needs-category">${esc(AI_NEEDS_CATEGORY_TEXT)}</p>`;
  }
  const missing = connected ? ''
    : `<p class="warn" id="ai-not-connected-here">${esc(p.ai ? NOT_CONNECTED_ON_TEXT : NOT_CONNECTED_OFF_TEXT)} <code>${esc(BINDING_LINE)}</code></p>`;
  const idle = p.ai && p.categories.length === 0 ? `<p class="warn" id="ai-idle">${esc(AI_IDLE_TEXT)}</p>` : '';
  return `<p>${esc(AI_LEAD)}</p>
<p class="panel" id="privacy-statement">${esc(PRIVACY_STATEMENT)}</p>
${state}${own}${missing}${idle}
${button}`;
}

/** The settings of the selected target: editable, or (an account that uses the settings for all accounts) read-only. */
function editorSection(v: MailFilterPageView): string {
  const account = v.target === '*' ? null : (v.accounts ?? []).find((a) => a.id === v.target) ?? null;
  const title = v.target === '*' ? 'Settings for all accounts without their own' : `Settings for ${account === null ? v.target : account.label}`;
  const heading = `<h2 id="filter-settings" data-target="${esc(v.target)}">${esc(title)}</h2>`;
  const p = v.policy;
  if (p === null) {
    const why = v.target !== '*' && v.accounts !== null && account === null ? 'There is no mail account with that id. Choose one from the list above.' : 'These settings cannot be shown just now.';
    return `${heading}\n<p class="warn" id="filter-unknown-target">${esc(why)}</p>`;
  }
  const locked = v.switchedOff === true;
  const editable = !locked && (v.target === '*' || (account !== null && account.own));
  let intro: string;
  if (v.target === '*') intro = `<p class="muted">${esc(DEFAULTS_HINT)}</p>`;
  else if (locked) intro = account !== null && !account.own ? `<p class="notice" id="uses-defaults">${esc(USES_DEFAULTS_SHOWN_TEXT)}</p>` : '';
  else if (!editable) {
    intro = `<p class="notice" id="uses-defaults">${esc(USES_DEFAULTS_TEXT)}</p>
<div class="actions">${settingsButton(v, 'mf-own', { account: v.target }, 'Give this account its own settings')} <a href="${filterHref('*')}">Change the settings for all accounts</a></div>`;
  } else intro = '';
  const mode = editable ? modeForm(v, v.target, p.mode) : `<p id="mode-shown" data-mode="${esc(p.mode)}">${esc(MODE_TEXTS[p.mode])}.</p>`;
  const back = v.target !== '*' && editable
    ? `<h3>Back to the settings for all accounts</h3>
<p>Drops this account’s own settings, so it uses the settings for all accounts again. The check page shows what changes.</p>
${settingsButton(v, 'mf-defaults', { account: v.target }, 'Use the settings for all accounts again')}` : '';
  return `${heading}
${intro}
<h3>What Claude sees</h3>
${mode}
${modeWarnings(p)}
<h3>Rules</h3>
${rulesList(v, v.target, p, editable)}
${editable ? `<h4>Add a rule</h4>\n${addRuleForm(v, v.target, p.mode)}` : ''}
<h3>Built-in categories</h3>
${categoriesPart(v, v, v.target, p, editable)}
<h3>AI check</h3>
${aiPart(v, v, v.target, p, editable)}
${back}`;
}

function aiSettingsSection(v: MailFilterPageView): string {
  const ai = v.ai;
  if (ai === null) return '';
  const thresholds: { value: string; text: string }[] = [];
  for (let n = 4; n <= 16; n++) {
    const t = (n * 5 / 100).toFixed(2);
    thresholds.push({ value: t, text: t === '0.40' ? `${t} (the default)` : t });
  }
  const inner = [
    selectField('model', 'The model', (Object.keys(MODEL_LABELS) as MailFilterAiView['model'][]).map((m) => ({ value: m, text: MODEL_LABELS[m] })), ai.model),
    textField('dailyCalls', 'Daily budget: at most this many AI checks a day, for all accounts together', String(ai.dailyCalls),
      { type: 'number', min: 0, max: 50_000, required: true, hint: 'Past the budget, mail the AI would have to judge stays hidden until the next day (00:00 UTC).' }),
    selectField('threshold', 'How sure the AI must be before a message is hidden', thresholds, ai.threshold.toFixed(2),
      'From 0 to 1. A lower number hides more; a higher number hides less.'),
  ].join('');
  const used = v.usage.aiTotal === null ? 'unavailable' : `${fmtInt(v.usage.aiTotal)} of ${fmtInt(ai.dailyCalls)}`;
  const test = v.usage.testUsed === null ? 'unavailable' : `${fmtInt(v.usage.testUsed)} of ${fmtInt(v.usage.testCap)}`;
  const cost = ai.cost === null ? '' : `<p id="ai-cost">${esc(ai.cost)}</p>`;
  const warn = ai.dailyCalls === 0 ? `<p class="warn" id="ai-budget-zero">${esc(BUDGET_ZERO_TEXT)}</p>`
    : ai.exceedsFree ? `<p class="warn" id="ai-budget-exceeds">${esc(BUDGET_EXCEEDS_TEXT)}</p>` : '';
  const form = v.switchedOff === true
    ? `<p id="ai-shown">Model: ${esc(MODEL_LABELS[ai.model])}. Daily budget: ${esc(fmtInt(ai.dailyCalls))} AI checks. How sure the AI must be before a message is hidden: ${esc(ai.threshold.toFixed(2))}.</p>`
    : settingsForm(v, 'mf-global', {}, inner, 'Review the change', { id: 'ai-form' });
  return `<h2 id="ai-settings">AI checking: model, budget and threshold</h2>
<p>These apply to every account that has AI checking on.</p>
<p id="ai-usage">AI checks used today (${esc(v.usage.day)}, UTC): <span data-ai-total>${esc(used)}</span>; by the test box: <span data-ai-test>${esc(test)}</span>.</p>
${cost}${warn}
${form}`;
}

function testResult(t: MailFilterTestView): string {
  if (t.reasons.length > 0) {
    return `<div class="warn" id="test-refused"><ul>${t.reasons.map((r) => `<li>${esc(r)}</li>`).join('')}</ul></div>`;
  }
  const r = t.result;
  if (r === null) return '';
  const cls = r.outcome === 'shown' ? 'notice' : 'warn';
  return `<div class="${cls}" id="test-result" data-outcome="${esc(r.outcome)}" role="status"><p><strong>${esc(r.headline)}</strong></p>${r.notes.map((n) => `<p>${esc(n)}</p>`).join('')}</div>`;
}

function testSection(v: MailFilterPageView): string {
  const accounts = v.accounts ?? [];
  if (accounts.length === 0) return '';
  const t = v.test;
  const options = accounts.map((a) => ({ value: a.id, text: a.label === a.id ? a.id : `${a.label} (${a.id})` }));
  const inner = [
    selectField('account', 'Account', options, t.account),
    textField('from', 'Sender', t.from, { maxlength: 320, required: true, hint: 'An email address, or “Name <address>”.' }),
    textField('subject', 'Subject', t.subject, { maxlength: 300 }),
    textField('text', 'A line of the message (optional)', t.text, { maxlength: 300 }),
  ].join('');
  return `<h2 id="test-box">Test box</h2>
<p>${esc(TEST_LEAD)}</p>
${testResult(t)}
<form class="settings" method="post" action="${MAIL_FILTER_TEST_PATH}" id="test-form">${hiddenFields(v, {})}${inner}<button type="submit">Test this message</button></form>`;
}

function turnOffSection(v: MailFilterPageView): string {
  if (v.settings !== 'stored') return '';
  return `<h2 id="filter-off">Turn the whole filter off</h2>
<p>Removes every rule, category and AI setting, for every account. Claude then sees all the mail it may read, so this needs your passkey.</p>
${settingsButton(v, 'mf-off', {}, 'Remove the whole mail filter')}`;
}

/** The banner for the state of the stored settings ('' for a stored, readable filter with the switch on). */
function stateBanner(v: MailFilterPageView): string {
  if (v.switchedOff === true) {
    const how = v.settings === 'unreadable' ? SWITCHED_OFF_REPAIR_TEXT : v.settings === 'unavailable' ? '' : SWITCHED_OFF_CHANGE_TEXT;
    const cls = v.settings === 'unreadable' ? 'danger' : 'warn';
    return `<div class="${cls}" id="filter-state" data-state="${esc(v.settings)}" data-switched-off="1"><p>${esc(SWITCHED_OFF_TEXT)}</p><p><strong>${esc(SWITCHED_OFF_STATE_TEXTS[v.settings])}</strong></p>${how === '' ? '' : `<p>${esc(how)}</p>`}</div>`;
  }
  switch (v.settings) {
    case 'none': return `<p class="notice" id="filter-state" data-state="none">${esc(NO_FILTER_TEXT)}</p>`;
    case 'unreadable': return `<p class="danger" id="filter-state" data-state="unreadable">${esc(UNREADABLE_TEXT)} <a href="/owner/changes">Open the Changes page</a></p>`;
    case 'unavailable': return `<p class="warn" id="filter-state" data-state="unavailable">${esc(UNAVAILABLE_TEXT)}</p>`;
    default: return '';
  }
}

/** AI checking is on somewhere while the deployment has no Workers AI binding. */
function notConnectedBanner(v: MailFilterPageView): string {
  if (v.ai === null || v.ai.connected || !v.ai.inUse) return '';
  return `<div class="warn" id="ai-not-connected"><p>${esc(NOT_CONNECTED_TEXT)}</p><p><code>${esc(BINDING_LINE)}</code></p></div>`;
}

export function mailFilterPage(v: MailFilterPageView, nonce: string): string {
  const problems = v.problems.length === 0 ? ''
    : `<div class="warn" id="settings-problems"><strong>Settings problems:</strong><ul>${v.problems.map((p) => `<li>${esc(p)}</li>`).join('')}</ul></div>`;
  // With the switch off there is something to show only when a filter is stored.
  const shown = v.settings === 'stored' || (v.settings === 'none' && v.switchedOff !== true);
  const gmail = v.gmailArchive ?? [];
  const body = [
    stateBanner(v),
    problems,
    shown ? notConnectedBanner(v) : '',
    shown && gmail.length > 0 ? `<p class="warn" id="gmail-archive">${esc(gmailArchiveWarning(gmail))}</p>` : '',
    // S5a: accounts at other providers: the ones no filter applies to, and what a folder rule cannot hide there.
    shown && v.providerMail !== undefined && v.providerMail.unfiltered.length > 0
      ? `<p class="warn" id="providers-unfiltered">${esc(unfilteredProvidersWarning(v.providerMail.unfiltered))}</p>` : '',
    shown && v.providerMail !== undefined ? `<p class="muted" id="providers-folders">${esc(PROVIDER_FOLDER_TEXT)}</p>` : '',
    honestNotes(),
    shown ? `<h2 id="filter-accounts-heading">Your accounts</h2>\n${accountsSection(v)}` : '',
    shown ? editorSection(v) : '',
    shown ? aiSettingsSection(v) : '',
    shown ? testSection(v) : '',
    shown && v.switchedOff !== true ? turnOffSection(v) : '',
  ].filter((x) => x !== '').join('\n');
  return ownerShell('mail-filter', 'Mail filter', 'Which email Claude can see. What the filter catches, Claude never sees. A change that lets Claude see more needs your passkey.', v, nonce, body);
}
