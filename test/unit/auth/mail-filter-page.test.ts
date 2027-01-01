// The Mail filter page (src/auth/pages/mail-filter.ts) from its view model: no filter, a block list, an allow list, AI on
// with and without the Workers AI binding, unreadable settings, failed reads, and hostile text in every owner-typed field.
// Also the per-account lines of the Accounts and Overview pages. Pure functions of their view models: no I/O.
import { describe, expect, it } from 'vitest';
import {
  ACCOUNTS_UNKNOWN_TEXT, AI_IDLE_TEXT, AI_NEEDS_CATEGORY_TEXT, ALLOW_IDLE_TEXT, ALLOW_NOTHING_TEXT, ALLOW_SENDER_WARNING,
  ALLOW_SUBJECT_WARNING, BINDING_LINE, BUDGET_EXCEEDS_TEXT, BUDGET_ZERO_TEXT, CAUGHT_TEXT, LIMIT_TEXTS, MAIL_FILTER_STATE_TEXT,
  MODE_TEXTS, NOT_A_GUARANTEE_TEXT, NOT_CONNECTED_OFF_TEXT, NOT_CONNECTED_ON_TEXT, NOT_CONNECTED_TEXT, NO_FILTER_TEXT, NO_MAIL_ACCOUNT_TEXT,
  NO_RULES_TEXT, OWNER_SECTIONS,
  PRIVACY_STATEMENT, RULE_KIND_HELP, SWITCHED_OFF_TEXT, UNAVAILABLE_TEXT, UNREADABLE_TEXT, USES_DEFAULTS_TEXT, accountsPage,
  mailFilterHref, mailFilterLine, mailFilterPage, overviewPage, ruleSentence, ruleWarning,
  type AccountCardView, type MailFilterAccountView, type MailFilterPageView, type MailFilterPolicyView, type MailFilterRuleView,
  type OverviewView, type AccountsView,
  LIMITS_SUMMARY, SWITCHED_OFF_CHANGE_TEXT, SWITCHED_OFF_REPAIR_TEXT, SWITCHED_OFF_STATE_TEXTS, WITHHELD_HEADING, gmailArchiveWarning,
  PROVIDER_FOLDER_TEXT, unfilteredProvidersWarning,
} from '../../../src/auth/pages';
import { htmlEscape, newNonce } from '../../../src/core/http';
import { MODEL_NAME_MAX, MODEL_SUBJECT_MAX, PREVIEW_MAX } from '../../../src/gateway/mail-filter/facts';
import { VERDICT_CACHE_MAX, VERDICT_TTL_DAYS } from '../../../src/gateway/mail-filter/verdicts';
import { withoutSiteIcon } from './helpers';

const HOSTILE = '"><script>alert(1)</script><img src=x onerror=alert(2)>&\'';

const rule = (over: Partial<MailFilterRuleView> = {}): MailFilterRuleView => ({
  index: 0, kind: 'domain', value: 'bank.example', effect: 'block', field: 'any', digest: '0123456789abcdef', ...over,
});
const policy = (over: Partial<MailFilterPolicyView> = {}): MailFilterPolicyView => ({
  mode: 'block', rules: [], categories: [], ai: false, aiDailyCalls: null, ...over,
});
const account = (over: Partial<MailFilterAccountView> = {}): MailFilterAccountView => ({
  id: 'work', label: 'Work', own: true, state: 'on', summary: '1 hide rule', aiUsed: 3, withheld: 7, unchecked: 2, ...over,
});

const view = (over: Partial<MailFilterPageView> = {}): MailFilterPageView => ({
  now: 1_700_000_000_000, csrf: 'csrf-token', actionToken: 'action-token', sessionExpiresAt: 1_700_000_600_000, hostname: 'bridge.test',
  notice: null, settings: 'stored', target: '*',
  accounts: [account({ id: 'icloud', label: 'iCloud', own: false }), account()],
  policy: policy(),
  categories: [
    { id: 'financial', label: 'Financial', catches: 'Banks, cards, payments, loans, investments, tax and insurance bills' },
    { id: 'medical', label: 'Medical', catches: 'Doctors, hospitals, pharmacies, lab results, health insurance, therapy' },
  ],
  ai: { model: 'clef-flash', dailyCalls: 2000, threshold: 0.4, connected: true, inUse: false, cost: 'About free.', exceedsFree: false },
  usage: { aiTotal: 12, testUsed: 2, testCap: 100, day: '2026-12-30' },
  problems: [],
  test: { account: 'work', from: '', subject: '', text: '', result: null, reasons: [] },
  ...over,
});
const render = (over: Partial<MailFilterPageView> = {}): string => mailFilterPage(view(over), newNonce());

/** Every form of the page: its action and its hidden fields. */
function forms(html: string): { action: string; fields: Record<string, string> }[] {
  return [...html.matchAll(/<form [^>]*?action="([^"]*)"[^>]*>([\s\S]*?)<\/form>/g)].map((m) => ({
    action: m[1]!,
    fields: Object.fromEntries([...m[2]!.matchAll(/<input type="hidden" name="([^"]*)" value="([^"]*)">/g)].map((f) => [f[1]!, f[2]!])),
  }));
}
const editForms = (html: string): Record<string, string>[] => forms(html).filter((f) => f.action === '/owner/settings/plan').map((f) => f.fields);

describe('the frame', () => {
  it('Mail filter is in the navigation after Tools and Web tools and marked current; forms carry both tokens and post only to fixed paths', () => {
    const ids = OWNER_SECTIONS.map((s) => s.id);
    expect(ids.indexOf('web-tools')).toBe(ids.indexOf('tools') + 1);
    expect(ids.indexOf('mail-filter')).toBe(ids.indexOf('tools') + 2);
    const html = render();
    expect(html).toContain('<a href="/owner/mail-filter" aria-current="page">Mail filter</a>');
    expect(html).toContain('data-section="mail-filter"');
    expect(withoutSiteIcon(html)).not.toMatch(/<link\b|<img\b|<iframe\b|\son[a-z]+=|style="/);
    for (const f of forms(html)) {
      expect(['/owner/settings/plan', '/owner/mail-filter/test', '/owner/action']).toContain(f.action);
      expect(f.fields.csrf).toBe('csrf-token');
      expect(f.fields.at).toBe('action-token');
    }
  });

  it('says plainly what a caught message means and what the filter cannot promise, in every state', () => {
    for (const settings of ['none', 'stored', 'unreadable', 'unavailable'] as const) {
      for (const switchedOff of [false, true]) {
        const html = render({ settings, switchedOff });
        expect(html, settings).toContain(htmlEscape(CAUGHT_TEXT));
        expect(html, settings).toContain(htmlEscape(NOT_A_GUARANTEE_TEXT));
        // The long list is collapsed: a closed block with its own summary line.
        expect(html, settings).toContain(`<details id="filter-limits"><summary>${htmlEscape(LIMITS_SUMMARY)}</summary>`);
        const block = /<details id="filter-limits">([\s\S]*?)<\/details>/.exec(html)?.[1] ?? '';
        for (const t of LIMIT_TEXTS) expect(block, settings).toContain(htmlEscape(t));
      }
    }
    const all = LIMIT_TEXTS.join(' ');
    for (const part of ['not judged', 'in English', 'Calendar events and contacts are not filtered', 'roughly when it arrived', 'identifier', 'replies in Sent',
      'test drafts', 'about 100 messages from one sender', 'could not be checked', 'copy of a message in another folder', 'Archive or Trash',
      'do not reach it', 'the version of Pyramid just before this one', 'Any older version ignores the filter', 'PANEL_SETTINGS=off) does not turn the filter off']) {
      expect(all, part).toContain(part);
    }
    expect(CAUGHT_TEXT).toContain('folder message counts are not shown');
    expect(USES_DEFAULTS_TEXT).toContain('no longer reach this account');
  });
});

describe('the states of the stored settings', () => {
  it('no filter: says Claude sees all mail, and still offers to set one up', () => {
    const html = render({ settings: 'none', policy: policy() });
    expect(html).toContain(`data-state="none">${htmlEscape(NO_FILTER_TEXT)}`);
    expect(html).toContain(`<p class="muted" id="rules">${htmlEscape(NO_RULES_TEXT)}</p>`);
    expect(html).toContain('id="rule-add"');
    expect(html).not.toContain('id="filter-off"');
  });

  it('unreadable: Claude cannot read mail, an undo with the passkey fixes it, and nothing can be edited', () => {
    const html = render({ settings: 'unreadable', policy: null, ai: null });
    expect(html).toContain(htmlEscape(UNREADABLE_TEXT));
    expect(UNREADABLE_TEXT).toContain('passkey');
    expect(html).toContain('<a href="/owner/changes">Open the Changes page</a>');
    expect(editForms(html)).toEqual([]);
    expect(html).not.toContain('id="test-form"');
  });

  it('the settings read failed: the banner and no editor', () => {
    const unavailable = render({ settings: 'unavailable', policy: null, ai: null });
    expect(unavailable).toContain(htmlEscape(UNAVAILABLE_TEXT));
    expect(editForms(unavailable)).toEqual([]);
  });

  it('panel settings switched off with a filter stored: it says the filter is on, shows it, and offers no change', () => {
    for (const target of ['*', 'work', 'icloud']) {
      const html = render({
        switchedOff: true, target, policy: policy({ rules: [rule()], categories: ['medical'], ai: true }),
        accounts: [account({ id: 'icloud', label: 'iCloud', own: false }), account()],
      });
      expect(html).toContain('data-state="stored" data-switched-off="1"');
      expect(html).toContain(htmlEscape(SWITCHED_OFF_TEXT));
      expect(html).toContain(htmlEscape(SWITCHED_OFF_STATE_TEXTS.stored));
      expect(html).toContain(htmlEscape(SWITCHED_OFF_CHANGE_TEXT));
      expect(html).toContain('Hide mail with anyone at <code>bank.example</code>');
      expect(html).toContain('id="ai-shown"');
      expect(editForms(html), target).toEqual([]);
      expect(html).toContain('id="test-form"');
    }
    expect(SWITCHED_OFF_STATE_TEXTS.stored).toContain('ON');
    expect(SWITCHED_OFF_CHANGE_TEXT).toContain('deploy Pyramid again');
  });

  it('panel settings switched off with no filter, an unreadable one or a failed read: the real state, and no editor', () => {
    for (const settings of ['none', 'unreadable', 'unavailable'] as const) {
      const html = render({ settings, switchedOff: true, policy: null, ai: null });
      expect(html, settings).toContain(`data-state="${settings}" data-switched-off="1"`);
      expect(html, settings).toContain(htmlEscape(SWITCHED_OFF_STATE_TEXTS[settings]));
      expect(editForms(html), settings).toEqual([]);
      expect(html, settings).not.toContain('id="test-form"');
    }
    expect(render({ settings: 'unreadable', switchedOff: true, policy: null, ai: null })).toContain(htmlEscape(SWITCHED_OFF_REPAIR_TEXT));
  });

  it('an `archive` folder rule that a Gmail account uses gets a warning naming the account', () => {
    const html = render({ gmailArchive: ['Personal (personal)'] });
    expect(html).toContain(`id="gmail-archive">${htmlEscape(gmailArchiveWarning(['Personal (personal)']))}`);
    expect(gmailArchiveWarning(['Personal (personal)'])).toContain('Personal (personal)');
    expect(render()).not.toContain('id="gmail-archive"');
  });

  it('the withheld count tells hidden messages from ones that could not be checked', () => {
    expect(render()).toContain(htmlEscape(WITHHELD_HEADING));
    const cell = (over: Partial<MailFilterAccountView>): string => /<span data-withheld="work">.*?<\/td>/.exec(render({ accounts: [account(over)] }))![0];
    expect(cell({})).toBe('<span data-withheld="work">7</span>: 5 hidden, <strong><span data-unchecked="work">2</span> could not be checked</strong></td>');
    expect(cell({ unchecked: 0 })).toBe('<span data-withheld="work">7</span>: 7 hidden, <span data-unchecked="work">0</span> could not be checked</td>');
    expect(cell({ unchecked: null })).toContain('(hidden, or could not be checked)');
    expect(cell({ withheld: 0, unchecked: 0 })).toBe('<span data-withheld="work">0</span></td>');
  });

  it('failed reads: counts read "unavailable", an unreadable account list says so', () => {
    const html = render({ accounts: [account({ aiUsed: null, withheld: null })], usage: { aiTotal: null, testUsed: null, testCap: 100, day: '2026-12-30' } });
    expect(html).toContain('<span data-ai-used="work"><span class="muted">unavailable</span></span>');
    expect(html).toContain('<span data-withheld="work"><span class="muted">unavailable</span></span>');
    expect(html).toContain('<span data-ai-total>unavailable</span>');
    expect(html).toContain('<span data-ai-test>unavailable</span>');
    expect(render({ accounts: null })).toContain(htmlEscape(ACCOUNTS_UNKNOWN_TEXT));
    expect(render({ accounts: [] })).toContain(htmlEscape(NO_MAIL_ACCOUNT_TEXT));
    expect(render({ accounts: [] })).not.toContain('id="test-form"');
  });
});

describe('a block list', () => {
  const html = render({
    policy: policy({
      rules: [rule(), rule({ index: 1, kind: 'subject', value: 'tax*', field: null, digest: 'fedcba9876543210' })],
      categories: ['medical'],
    }),
  });

  it('numbers the rules and gives each its Remove form with index and digest', () => {
    expect(html).toContain('<ol id="rules">');
    expect(html).toContain('Hide mail with anyone at <code>bank.example</code> on it (sender, To or Cc)');
    expect(html).toContain('Hide mail with <code>tax*</code> in the subject');
    expect(editForms(html).filter((f) => f.edit === 'mf-rule-remove')).toEqual([
      expect.objectContaining({ account: '*', index: '0', digest: '0123456789abcdef' }),
      expect.objectContaining({ account: '*', index: '1', digest: 'fedcba9876543210' }),
    ]);
  });

  it('the add form offers the four kinds, each with a sentence saying exactly how it matches', () => {
    const add = /<form [^>]*id="rule-add">([\s\S]*?)<\/form>/.exec(html)?.[1] ?? '';
    for (const name of ['kind', 'value', 'effect', 'field']) expect(add).toContain(`name="${name}"`);
    for (const kind of ['address', 'domain', 'folder', 'subject'] as const) {
      expect(add).toContain(`<option value="${kind}"`);
      expect(html).toContain(`<li data-kind-help="${kind}">`);
      expect(html).toContain(htmlEscape(RULE_KIND_HELP[kind].how));
    }
    expect(RULE_KIND_HELP.domain.how).toContain('covers every subdomain');
    expect(RULE_KIND_HELP.subject.how).toContain('tax* matches “taxes”');
    expect(RULE_KIND_HELP.folder.how).toContain('covers that folder and every folder inside it');
    expect(RULE_KIND_HELP.folder.how).toContain('inbox, which means the Inbox itself only');
    expect(RULE_KIND_HELP.folder.how).toContain('does not exist hides nothing');
    expect(RULE_KIND_HELP.folder.how).toContain('Gmail');
  });

  it('categories: each with its description, its state and the button that changes it', () => {
    expect(html).toContain('<li data-category="medical" data-on="1">');
    expect(html).toContain('<li data-category="financial" data-on="0">');
    expect(html).toContain('Banks, cards, payments, loans, investments, tax and insurance bills');
    expect(editForms(html).filter((f) => f.edit === 'mf-category')).toEqual([
      expect.objectContaining({ category: 'financial', on: '1' }), expect.objectContaining({ category: 'medical', on: '0' }),
    ]);
  });

  it('the mode is a plain choice between two sentences, the current one marked', () => {
    expect(html).toContain(`value="block" checked> <span>${htmlEscape(MODE_TEXTS.block)}</span>`);
    expect(html).toContain(`value="allow"> <span>${htmlEscape(MODE_TEXTS.allow)}</span>`);
    expect(MODE_TEXTS.block).toBe('Claude sees everything except what the filter catches');
    expect(MODE_TEXTS.allow).toBe('Claude sees only what I allow');
  });

  it('shows today’s use as numbers and offers to remove the whole filter', () => {
    expect(html).toContain('<span data-ai-total>12 of 2,000</span>');
    expect(html).toContain('<span data-ai-test>2 of 100</span>');
    expect(html).toContain('<span data-withheld="work">7</span>');
    expect(editForms(html)).toContainEqual(expect.objectContaining({ edit: 'mf-off' }));
  });
});

describe('an allow list', () => {
  it('warns that sender allow rules can be forged and subject allow rules can be written by anyone', () => {
    const html = render({
      policy: policy({
        mode: 'allow',
        rules: [
          rule({ effect: 'allow', field: 'from' }),
          rule({ index: 1, kind: 'subject', value: 'invoice', effect: 'allow', field: null }),
          rule({ index: 2, kind: 'folder', value: 'Projects', effect: 'allow', field: null }),
        ],
      }),
    });
    expect(html.match(/data-rule-warning/g)).toHaveLength(2);
    expect(html).toContain(htmlEscape(ALLOW_SENDER_WARNING));
    expect(html).toContain(htmlEscape(ALLOW_SUBJECT_WARNING));
    expect(ruleWarning({ kind: 'address', effect: 'allow' })).toBe(ALLOW_SENDER_WARNING);
    expect(ruleWarning({ kind: 'folder', effect: 'allow' })).toBeNull();
    expect(ruleWarning({ kind: 'domain', effect: 'block' })).toBeNull();
    expect(html).not.toContain('id="allow-nothing"');
  });

  it('allow mode with no allow rule says Claude sees nothing; allow rules in block mode say they have no effect', () => {
    expect(render({ policy: policy({ mode: 'allow' }) })).toContain(htmlEscape(ALLOW_NOTHING_TEXT));
    expect(render({ policy: policy({ rules: [rule({ effect: 'allow', field: 'from' })] }) })).toContain(htmlEscape(ALLOW_IDLE_TEXT));
  });
});

describe('the AI switch', () => {
  const aiOn = policy({ categories: ['medical'], ai: true });

  it('shows the privacy statement word for word beside the switch', () => {
    expect(PRIVACY_STATEMENT).toBe('With AI checking on, Pyramid sends mail text to Cloudflare Workers AI, which runs Cloudflare\'s Clef model and answers with scores only. It does this the first time anything Claude asks for comes across a message that your rules and word lists have not already decided, however old the message is, including sent mail and drafts that a search reaches. It sends the sender\'s name (at most 80 characters) and address, the subject (at most 300 characters) and a short preview of at most 300 characters; for iCloud, Pyramid makes that preview itself from the start of the message. Pyramid keeps the answer and a fingerprint of the text, not the text, for up to 30 days. The message is sent again after that, or sooner if the answer is dropped to make room (Pyramid keeps the newest 4,000 per account) or was not saved, and when you change the model or an update of Pyramid changes what it asks the model. Text you type into the test box is sent too, when your rules and word lists do not decide it. Cloudflare states that it does not keep these requests or use them to train models. Pyramid sends them straight to Workers AI, never through an AI Gateway, which would log them.');
    // The figures are the code's own.
    for (const n of [`at most ${MODEL_NAME_MAX} characters`, `at most ${MODEL_SUBJECT_MAX} characters`, `preview of at most ${PREVIEW_MAX} characters`,
      `up to ${VERDICT_TTL_DAYS} days`, `newest ${VERDICT_CACHE_MAX.toLocaleString('en-US')} per account`]) expect(PRIVACY_STATEMENT).toContain(n);
    for (const p of [policy(), aiOn]) expect(render({ policy: p })).toContain(`<p class="panel" id="privacy-statement">${htmlEscape(PRIVACY_STATEMENT)}</p>`);
  });

  it('needs a ticked category to turn on; with one, it offers on or off', () => {
    const none = render({ policy: policy() });
    expect(none).toContain(htmlEscape(AI_NEEDS_CATEGORY_TEXT));
    expect(editForms(none).filter((f) => f.edit === 'mf-ai')).toEqual([]);
    expect(editForms(render({ policy: policy({ categories: ['medical'] }) })).filter((f) => f.edit === 'mf-ai')).toEqual([expect.objectContaining({ on: '1' })]);
    expect(editForms(render({ policy: aiOn })).filter((f) => f.edit === 'mf-ai')).toEqual([expect.objectContaining({ on: '0' })]);
    expect(render({ policy: policy({ ai: true }) })).toContain(htmlEscape(AI_IDLE_TEXT));
  });

  it('without the binding: says Workers AI is not connected, what to add and that mail stays hidden', () => {
    const missing = { model: 'clef-flash' as const, dailyCalls: 2000, threshold: 0.4, connected: false, inUse: true, cost: null, exceedsFree: false };
    const html = render({ policy: aiOn, ai: missing });
    expect(html).toContain('id="ai-not-connected"');
    expect(html).toContain(htmlEscape(NOT_CONNECTED_TEXT));
    expect(NOT_CONNECTED_TEXT).toContain('Workers AI is not connected');
    expect(NOT_CONNECTED_TEXT).toContain('stays hidden');
    expect(html).toContain(`<code>${htmlEscape(BINDING_LINE)}</code>`);
    expect(html).toContain(`id="ai-not-connected-here">${htmlEscape(NOT_CONNECTED_ON_TEXT)}`);
    // AI checking off everywhere: no page-wide warning, but the switch still says what is missing.
    const unused = render({ ai: { ...missing, inUse: false } });
    expect(unused).not.toContain('id="ai-not-connected"');
    expect(unused).toContain(htmlEscape(NOT_CONNECTED_OFF_TEXT));
    const connected = render({ policy: aiOn });
    expect(connected).not.toContain('id="ai-not-connected"');
    expect(connected).not.toContain('id="ai-not-connected-here"');
  });

  it('the model, budget and threshold, with the cost and the warnings about the free allowance or a budget of 0', () => {
    const html = render({ ai: { model: 'clef-2', dailyCalls: 2000, threshold: 0.55, connected: true, inUse: true, cost: 'About 2 cents a day.', exceedsFree: true } });
    expect(html).toContain('<option value="clef-2" selected>');
    expect(html).toContain('<option value="0.55" selected>');
    expect(html).toContain('<option value="0.20">');
    expect(html).toContain('<option value="0.80">');
    expect(html).toContain('name="dailyCalls" value="2000"');
    expect(html).toContain('<p id="ai-cost">About 2 cents a day.</p>');
    expect(html).toContain(htmlEscape(BUDGET_EXCEEDS_TEXT));
    expect(html).toContain('How sure the AI must be before a message is hidden');
    const zero = render({ ai: { model: 'clef-flash', dailyCalls: 0, threshold: 0.4, connected: true, inUse: false, cost: null, exceedsFree: false } });
    expect(zero).toContain(htmlEscape(BUDGET_ZERO_TEXT));
    expect(zero).not.toContain('id="ai-cost"');
  });
});

describe('per account', () => {
  it('lists every mail account with what applies and a link; the settings for all accounts say they reach new ones', () => {
    const html = render();
    expect(html).toContain('<a href="/owner/mail-filter?account=icloud" data-target="icloud">Change</a>');
    expect(html).toContain('<a href="/owner/mail-filter?account=work" data-target="work">Change</a>');
    expect(html).toContain('accounts you add later');
    expect(html).toContain('<strong data-selected="*">');
  });

  it('an account without its own settings shows the settings for all accounts, read-only, and offers its own', () => {
    const html = render({
      target: 'icloud', policy: policy({ rules: [rule()], categories: ['medical'] }),
      accounts: [account({ id: 'icloud', label: 'iCloud', own: false })],
    });
    expect(html).toContain(htmlEscape(USES_DEFAULTS_TEXT));
    const edits = editForms(html).map((f) => f.edit);
    expect(edits).toContain('mf-own');
    for (const e of ['mf-rule-add', 'mf-rule-remove', 'mf-mode', 'mf-category', 'mf-ai', 'mf-defaults']) expect(edits, e).not.toContain(e);
    expect(html).toContain('Hide mail with anyone at <code>bank.example</code>');
  });

  it('an account with its own settings can edit them or go back to the settings for all accounts', () => {
    const html = render({ target: 'work', policy: policy({ rules: [rule()] }) });
    const edits = editForms(html).map((f) => f.edit);
    for (const e of ['mf-rule-add', 'mf-rule-remove', 'mf-mode', 'mf-category', 'mf-defaults']) expect(edits, e).toContain(e);
    expect(edits).not.toContain('mf-own');
    for (const f of editForms(html).filter((x) => x.edit !== 'mf-global' && x.edit !== 'mf-off')) expect(f.account, f.edit).toBe('work');
  });

  it('an unknown account says so and offers nothing for it', () => {
    const html = render({ target: 'ghost', policy: null });
    expect(html).toContain('id="filter-unknown-target"');
    expect(editForms(html).map((f) => f.edit)).not.toContain('mf-own');
  });
});

describe('the test box answer', () => {
  it('shows the headline, the notes and the outcome; refused input shows the reasons', () => {
    const html = render({ test: { account: 'work', from: 'a@bank.example', subject: 'S', text: 'T', reasons: [],
      result: { outcome: 'hidden', headline: 'Would be hidden: rule 1 (domain bank.example)', notes: ['A note.'] } } });
    expect(html).toContain('data-outcome="hidden"');
    expect(html).toContain('Would be hidden: rule 1 (domain bank.example)');
    expect(html).toContain('<p>A note.</p>');
    expect(html).toContain('name="from" value="a@bank.example"');
    const refused = render({ test: { account: 'work', from: '', subject: '', text: '', result: null, reasons: ['Enter the sender.'] } });
    expect(refused).toContain('id="test-refused"');
    expect(refused).toContain('<li>Enter the sender.</li>');
  });
});

describe('mail accounts at other providers (S5a)', () => {
  it('lists them, warns about those without a filter, and says what a folder rule cannot hide there', () => {
    const html = render({
      accounts: [account({ id: 'icloud', label: 'iCloud', own: false }), account({ id: 'work-mail', label: HOSTILE, own: false, state: 'off' })],
      providerMail: { accounts: [HOSTILE], unfiltered: [HOSTILE] },
    });
    expect(html).toContain('id="providers-unfiltered"');
    expect(html).toContain(htmlEscape(unfilteredProvidersWarning([HOSTILE])));
    expect(html).toContain(htmlEscape(PROVIDER_FOLDER_TEXT));
    expect(PROVIDER_FOLDER_TEXT).toContain('A folder rule hides it only in the folder you named; use a sender or subject rule as well.');
    expect(html).not.toContain('<img src=x');
    const filtered = render({ providerMail: { accounts: ['Work mail'], unfiltered: [] } });
    expect(filtered).not.toContain('id="providers-unfiltered"');
    expect(filtered).toContain('id="providers-folders"');
    expect(render()).not.toContain('id="providers-folders"');
  });
});

describe('hostile text in every owner-typed or mail-derived field is escaped everywhere', () => {
  it('rule values, account labels and ids, problems, costs, test input and test answers', () => {
    const html = render({
      target: 'work',
      accounts: [account({ label: HOSTILE, summary: HOSTILE }), account({ id: 'icloud', label: HOSTILE, own: false })],
      policy: policy({ rules: [rule({ value: HOSTILE }), rule({ index: 1, kind: 'folder', value: HOSTILE, field: null, digest: HOSTILE })] }),
      categories: [{ id: 'medical', label: HOSTILE, catches: HOSTILE }],
      ai: { model: 'clef-flash', dailyCalls: 1, threshold: 0.4, connected: true, inUse: true, cost: HOSTILE, exceedsFree: false },
      usage: { aiTotal: 1, testUsed: 1, testCap: 100, day: HOSTILE },
      problems: [HOSTILE],
      test: { account: HOSTILE, from: HOSTILE, subject: HOSTILE, text: HOSTILE, reasons: [], result: { outcome: 'shown', headline: HOSTILE, notes: [HOSTILE] } },
    });
    expect(html).not.toContain('<script>alert(1)');
    expect(html).not.toContain('<img src=x');
    expect(html).not.toContain('"><script');
    expect(html).toContain(htmlEscape(HOSTILE));
  });

  it('a rule reads as one sentence whose value is exactly what was stored', () => {
    expect(ruleSentence({ kind: 'domain', value: 'bank.example', effect: 'block', field: 'from' })).toBe('Hide mail from the domain bank.example');
    expect(ruleSentence({ kind: 'address', value: 'a@b.example', effect: 'allow', field: 'any' })).toBe('Allow mail with a@b.example as sender or recipient');
    expect(ruleSentence({ kind: 'folder', value: 'Finance', effect: 'block', field: null })).toBe('Hide the folder or label Finance and every folder inside it');
    expect(ruleSentence({ kind: 'folder', value: 'archive', effect: 'allow', field: null })).toBe('Allow the folder or label archive and every folder inside it');
    expect(ruleSentence({ kind: 'folder', value: 'inbox', effect: 'block', field: null })).toBe('Hide the folder inbox itself, not the folders inside it');
  });
});

describe('the Accounts and Overview pages say per account whether a filter applies', () => {
  const card = (over: Partial<AccountCardView> = {}): AccountCardView => ({
    id: 'icloud', label: 'iCloud', tags: [], address: 'owner@icloud.com', status: { state: 'ok', reason: 'Working.' },
    services: [{ category: 'mail', connector: 'iCloud Mail', ops: ['read'] }], readOnly: false, draftOnly: false, usage: [], ...over,
  });
  const frame = { now: 1, csrf: 'c', actionToken: 'a', sessionExpiresAt: 2, hostname: 'bridge.test', notice: null };

  it('one line with a link, by state; an account without mail shows none', () => {
    for (const state of ['on', 'off', 'unreadable', 'unavailable'] as const) {
      expect(mailFilterLine('work', state)).toContain(htmlEscape(MAIL_FILTER_STATE_TEXT[state]));
      expect(mailFilterLine('work', state)).toContain(`<a href="${mailFilterHref('work')}">Mail filter</a>`);
    }
    const accounts: AccountsView = {
      ...frame, accounts: [card({ mailFilter: 'on' }), card({ id: 'cal', services: [] })], usageDay: '2026-12-30', problems: [], families: [],
      allowlist: [], writableSharedCalendars: [], limits: {}, timeZone: 'UTC',
    };
    const html = accountsPage(accounts, newNonce());
    expect(html.match(/data-filter="/g)).toHaveLength(1);
    expect(html).toContain('<p data-filter="icloud"><span data-mail-filter="on">');
    const overview: OverviewView = {
      ...frame, control: { killSwitch: false, circuit: { open: false, openedAt: null, consecutiveFailures: 0 }, connectArmedUntil: null } as never,
      problems: [], passkeyCount: 2, mailFilter: [{ id: 'icloud', label: HOSTILE, state: 'off' }],
    };
    const o = overviewPage(overview, newNonce());
    expect(o).toContain('<ul id="filter-overview">');
    expect(o).toContain(htmlEscape(MAIL_FILTER_STATE_TEXT.off));
    expect(o).not.toContain('<script>alert(1)');
    expect(overviewPage({ ...overview, mailFilter: null }, newNonce())).toContain('id="filter-overview-unavailable"');
    expect(overviewPage({ ...overview, mailFilter: undefined }, newNonce())).not.toContain('Mail filter</h2>');
  });
});
