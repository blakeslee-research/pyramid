// The mail filter on the owner panel, through the real auth front: GET /owner/mail-filter (session, strict query, reads
// only), every mail-filter edit through plan and apply (which of them need the passkey; Origin, CSRF and the single-use
// action token), the change log, the Accounts and Overview lines, and POST /owner/mail-filter/test (every answer kind, the
// day's AI budget and the test box's own cap, no setting changed, nothing kept or logged but counters).
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { PRIVACY_STATEMENT, UNREADABLE_TEXT, WIDEN_TEXT, gmailArchiveWarning } from '../../../src/auth/pages';
import {
  MODEL_AND_MORE_WIDEN_TEXT, MODEL_STEPUP_REQUIRED_MESSAGE, MODEL_WIDEN_TEXT, STEPUP_REQUIRED_MESSAGE, docLinesAll, sectionsOf,
} from '../../../src/auth/owner';
import { GMAIL_ARCHIVE_REASON } from '../../../src/auth/mail-filter-form';
import { panelAccount, panelApps } from '../config/helpers';
import { __setGatewayConfigForTest } from '../../../src/config/load';
import { htmlEscape } from '../../../src/core/http';
import { __closeCircuitForTest } from '../../../src/gateway/mail-filter/classifier';
import { resetSettingsCache } from '../../../src/settings/store';
import { FakeAi } from '../../fakes/fake-ai';
import {
  Browser, ORIGIN, OWNER_IP, actionTokenFrom, confirmChange, csrfFrom, enrollOwner, harness, newAuthenticator, ownerHtml, planChange, unescapeHtml,
  type Harness, type HarnessOptions,
} from './helpers';

beforeEach(() => {
  resetSettingsCache();
  __closeCircuitForTest();
});
afterEach(() => {
  __setGatewayConfigForTest(null);
  resetSettingsCache();
});

const PAGE = '/owner/mail-filter';
const TEST_PATH = '/owner/mail-filter/test';

interface Owned { h: Harness; b: Browser; auth: ReturnType<typeof newAuthenticator> }
async function enrolled(o: HarnessOptions = {}): Promise<Owned> {
  const h = harness(o);
  const b = new Browser(h);
  const auth = newAuthenticator();
  expect((await enrollOwner(b, auth)).status).toBe(200);
  return { h, b, auth };
}

/** The fake Workers AI, scoring every asked question 0.01 unless `scores` says otherwise; its `calls` are what was sent. */
const fakeAi = (scores: Record<string, number> = {}): FakeAi => new FakeAi({ score: (id) => scores[id] ?? 0.01 });
const withAi = (ai: FakeAi): HarnessOptions => ({ env: { AI: ai as never } });

type Policy = { mode: 'block' | 'allow'; rules: unknown[]; categories: string[]; ai: boolean };
const policyOf = (over: Partial<Policy> = {}): Policy => ({ mode: 'block', rules: [], categories: [], ai: false, ...over });
const BANK_RULE = { kind: 'domain', value: 'bank.example', effect: 'block', field: 'any' };
const items = (defaults: Policy, ai: Partial<{ model: string; dailyCalls: number; threshold: number }> = {}, accounts: Record<string, Policy> = {}): unknown =>
  ({ defaults, accounts, ai: { model: 'clef-flash', dailyCalls: 2000, threshold: 0.4, ...ai } });

/** Stores a mail filter as the head of the settings. */
async function seed(t: Owned, value: unknown, minReader = 1): Promise<void> {
  const doc = { v: 1, sections: { mailFilter: { minReader, items: value } } };
  expect((await t.h.state.settingsApply(0, JSON.stringify(doc), 'Seeded by a test', null)).ok).toBe(true);
  resetSettingsCache();
}

interface Stored { rev: number; filter: { defaults: Policy; accounts: Record<string, Policy>; ai: { model: string; dailyCalls: number; threshold: number } } | null }
async function stored(t: Owned): Promise<Stored> {
  resetSettingsCache();
  const head = await t.h.state.settingsGet(-1);
  const doc = 'doc' in head && head.doc !== '' ? JSON.parse(head.doc) as { sections: { mailFilter?: { items: Stored['filter'] } } } : null;
  return { rev: 'rev' in head ? head.rev : 0, filter: doc?.sections.mailFilter?.items ?? null };
}

/** Plans a form from `page`, checks its direction, confirms it (with the passkey when it widens) and expects it saved. */
async function change(t: Owned, fields: Record<string, string>, direction: 'narrow' | 'widen', page = PAGE): Promise<string> {
  const plan = await planChange(t.b, page, fields);
  expect(plan.res.status, `${fields.edit}: ${plan.html.slice(0, 2000)}`).toBe(200);
  expect(plan.direction, `${fields.edit} ${JSON.stringify(fields)}`).toBe(direction);
  expect(plan.stepUp === null, fields.edit).toBe(direction === 'narrow');
  const res = await confirmChange(t.b, plan, direction === 'widen' ? { auth: t.auth } : {});
  expect(res.status, `${fields.edit}: ${res.status}`).toBe(303);
  resetSettingsCache();
  return plan.html;
}

/** A widening change without the passkey answer saves nothing and asks for it. */
async function needsPasskey(t: Owned, fields: Record<string, string>, page = PAGE, message = STEPUP_REQUIRED_MESSAGE): Promise<void> {
  const before = (await stored(t)).rev;
  const plan = await planChange(t.b, page, fields);
  expect(plan.direction, `${fields.edit} ${JSON.stringify(fields)}`).toBe('widen');
  const res = await confirmChange(t.b, plan, { drop: ['stepup'] });
  expect(await res.text(), fields.edit).toContain(htmlEscape(message));
  expect((await stored(t)).rev, fields.edit).toBe(before);
}

/** The refused page of a form that cannot be planned: its reasons. */
async function refusal(t: Owned, fields: Record<string, string>): Promise<string> {
  const plan = await planChange(t.b, PAGE, fields);
  expect(plan.res.status, fields.edit).toBe(422);
  expect(plan.html).toContain('id="plan-refused"');
  return unescapeHtml(plan.html);
}

const add = (account: string, value = 'bank.example', over: Record<string, string> = {}): Record<string, string> =>
  ({ edit: 'mf-rule-add', account, kind: 'domain', value, effect: 'block', field: '', ...over });

/** The Remove form of rule `index` as the page renders it. */
function removeFields(html: string, index: number): Record<string, string> {
  const forms = [...html.matchAll(/<form class="inline" method="post" action="\/owner\/settings\/plan">([\s\S]*?)<\/form>/g)]
    .map((m) => Object.fromEntries([...m[1]!.matchAll(/<input type="hidden" name="([^"]*)" value="([^"]*)">/g)].map((f) => [f[1]!, unescapeHtml(f[2]!)])));
  const found = forms.find((f) => f.edit === 'mf-rule-remove' && f.index === String(index));
  if (found === undefined) throw new Error(`no remove form for rule ${index}`);
  const { csrf: _c, at: _a, ...fields } = found;
  return fields;
}

// ---------------------------------------------------------------------------------------------
describe('GET /owner/mail-filter', () => {
  it('without a session sends to sign-in; with one, renders the page', async () => {
    const h = harness();
    const stranger = new Browser(h);
    const res = await stranger.get(PAGE);
    expect(res.status).toBe(303);
    expect(res.headers.get('Location')).toBe(`${ORIGIN}/owner/login`);
    const t = await enrolled();
    const html = await ownerHtml(t.b, PAGE);
    expect(html).toContain('data-section="mail-filter"');
    expect(html).toContain('data-state="none"');
    expect(html).toContain('data-target="icloud"');
    expect(html).toContain(htmlEscape(PRIVACY_STATEMENT));
  });

  it('takes ?account=<id> or * and the notice code; anything else about the query is refused', async () => {
    const t = await enrolled();
    for (const q of ['?account=icloud', '?account=*', '?account=icloud&notice=settings-applied']) expect((await t.b.get(`${PAGE}${q}`)).status, q).toBe(200);
    for (const q of ['?account=', '?account=a&account=b', '?account=Bad%20Id', '?account=%3Cscript%3E', '?other=1', '?notice=a&notice=b', `?account=${'a'.repeat(600)}`]) {
      expect((await t.b.get(`${PAGE}${q}`)).status, q).toBe(400);
    }
    expect(await ownerHtml(t.b, `${PAGE}?account=ghost`)).toContain('id="filter-unknown-target"');
  });

  it('only reads, and asks the counters with amount 0', async () => {
    const t = await enrolled();
    await seed(t, items(policyOf({ rules: [BANK_RULE] })));
    t.h.state.calls.length = 0;
    await ownerHtml(t.b, PAGE);
    const methods = [...new Set(t.h.state.calls.map((c) => c.method as string))];
    expect(methods.filter((m) => !['getSession', 'getControl', 'settingsGet', 'consumeQuotas', 'linkList', 'healthFor'].includes(m))).toEqual([]);
    for (const c of t.h.state.calls.filter((x) => x.method === 'consumeQuotas')) {
      for (const it of c.args[0] as { amount: number }[]) expect(it.amount).toBe(0);
    }
  });

  it('unreadable settings: says Claude cannot read mail and offers no form for the filter', async () => {
    const t = await enrolled();
    await seed(t, { rules: [] }, 2);
    const html = await ownerHtml(t.b, PAGE);
    expect(html).toContain(htmlEscape(UNREADABLE_TEXT));
    expect(html).not.toContain('name="edit" value="mf-');
    for (const path of ['/owner', '/owner/accounts']) {
      const other = await ownerHtml(t.b, path);
      expect(other, path).toContain('id="mail-filter-unreadable"');
      expect(other, path).toContain('data-mail-filter="unreadable"');
    }
  });

  it('PANEL_SETTINGS=off: the stored filter is shown as on, and nothing can be changed', async () => {
    const t = await enrolled({ env: { PANEL_SETTINGS: 'off' } });
    await seed(t, items(policyOf({ rules: [BANK_RULE] })));
    const html = await ownerHtml(t.b, PAGE);
    expect(html).toContain('data-state="stored" data-switched-off="1"');
    expect(html).toContain('<code>bank.example</code>');
    expect(html).not.toContain('name="edit" value="mf-');
    expect(await ownerHtml(t.b, '/owner/accounts')).toContain('data-mail-filter="on"');
    const none = await enrolled({ env: { PANEL_SETTINGS: 'off' } });
    expect(await ownerHtml(none.b, PAGE)).toContain('data-state="none" data-switched-off="1"');
  });

  it('the Accounts page and Overview say per account whether a filter applies', async () => {
    const t = await enrolled();
    expect(await ownerHtml(t.b, '/owner/accounts')).toContain('data-mail-filter="off"');
    await seed(t, items(policyOf({ rules: [BANK_RULE] })));
    for (const path of ['/owner', '/owner/accounts']) {
      const html = await ownerHtml(t.b, path);
      expect(html, path).toContain('data-mail-filter="on"');
      expect(html, path).toContain('<a href="/owner/mail-filter?account=icloud">Mail filter</a>');
      expect(html, path).not.toContain('id="mail-filter-unreadable"');
    }
  });
});

// ---------------------------------------------------------------------------------------------
describe('changes through plan and apply', () => {
  it('adding a hide rule needs no passkey, shows the rule in full and leads back to the page', async () => {
    const t = await enrolled();
    const plan = await planChange(t.b, PAGE, add('*'));
    expect(plan.direction).toBe('narrow');
    expect(plan.stepUp).toBeNull();
    expect(plan.html).toContain('Mail filter for all accounts without their own settings');
    expect(plan.html).toContain('Hide mail with anyone at bank.example on it (sender, To or Cc)');
    const res = await confirmChange(t.b, plan);
    expect(res.status).toBe(303);
    expect(res.headers.get('Location')).toBe(`${ORIGIN}${PAGE}?account=*&notice=settings-applied`);
    expect((await stored(t)).filter?.defaults.rules).toEqual([BANK_RULE]);
    const page = await ownerHtml(t.b, PAGE);
    expect(page).toContain('<code>bank.example</code>');
    const log = await ownerHtml(t.b, '/owner/changes?rev=1');
    expect(log).toContain('Hide mail with anyone at bank.example on it');
  });

  it('removing a rule needs the passkey; a stale digest removes nothing', async () => {
    const t = await enrolled();
    await change(t, add('*'), 'narrow');
    await change(t, add('*', 'clinic.example'), 'narrow');
    const page = await ownerHtml(t.b, PAGE);
    const remove = removeFields(page, 0);
    await needsPasskey(t, remove);
    // The page is old: the rule at that place is another one now.
    await change(t, remove, 'widen');
    expect(await refusal(t, remove)).toContain('nothing was removed');
    expect((await stored(t)).filter?.defaults.rules).toEqual([{ ...BANK_RULE, value: 'clinic.example' }]);
  });

  it('a rule cannot be added twice, and a value of the wrong shape is refused', async () => {
    const t = await enrolled();
    await change(t, add('*'), 'narrow');
    expect(await refusal(t, add('*'))).toContain('already in the list');
    expect(await refusal(t, add('*', 'not a domain'))).toContain('That is not a domain');
    expect((await stored(t)).rev).toBe(1);
  });

  it('ticking a category and turning AI on need no passkey; unticking and turning AI off do', async () => {
    const t = await enrolled();
    const ai = { edit: 'mf-ai', account: '*', on: '1' };
    await change(t, { edit: 'mf-category', account: '*', category: 'medical', on: '1' }, 'narrow');
    await change(t, ai, 'narrow');
    expect((await stored(t)).filter?.defaults).toMatchObject({ categories: ['medical'], ai: true });
    await needsPasskey(t, { ...ai, on: '0' });
    await needsPasskey(t, { edit: 'mf-category', account: '*', category: 'medical', on: '0' });
    await change(t, { ...ai, on: '0' }, 'widen');
    await change(t, { edit: 'mf-category', account: '*', category: 'medical', on: '0' }, 'widen');
    // AI checking needs a ticked category.
    expect(await refusal(t, ai)).toContain('at least one ticked category');
  });

  it('switching to "only what I allow" needs no passkey; adding an allow rule then does, and so does switching back', async () => {
    const t = await enrolled();
    await change(t, add('*'), 'narrow');
    await change(t, { edit: 'mf-mode', account: '*', mode: 'allow' }, 'narrow');
    await needsPasskey(t, add('*', 'work.example', { effect: 'allow' }));
    await needsPasskey(t, { edit: 'mf-mode', account: '*', mode: 'block' });
    await change(t, add('*', 'work.example', { effect: 'allow' }), 'widen');
    expect((await stored(t)).filter?.defaults.rules).toContainEqual({ kind: 'domain', value: 'work.example', effect: 'allow', field: 'from' });
  });

  it('an account is changed only after it has its own settings; going back to the settings for all needs the passkey when it shows more', async () => {
    const t = await enrolled();
    const page = `${PAGE}?account=icloud`;
    expect(await refusal(t, add('icloud'))).toContain('Give it its own settings first');
    await change(t, { edit: 'mf-own', account: 'icloud' }, 'narrow', page);
    await change(t, add('icloud'), 'narrow', page);
    expect((await stored(t)).filter).toMatchObject({ defaults: { rules: [] }, accounts: { icloud: { rules: [BANK_RULE] } } });
    await needsPasskey(t, { edit: 'mf-defaults', account: 'icloud' }, page);
    await change(t, { edit: 'mf-defaults', account: 'icloud' }, 'widen', page);
    expect(Object.keys((await stored(t)).filter?.accounts ?? {})).toEqual([]);
  });

  it('raising the budget or the threshold or changing the model needs the passkey; lowering does not', async () => {
    const t = await enrolled();
    await change(t, add('*'), 'narrow');
    const global = { edit: 'mf-global', model: 'clef-flash', dailyCalls: '2000', threshold: '0.40' };
    await needsPasskey(t, { ...global, dailyCalls: '2001' });
    await needsPasskey(t, { ...global, threshold: '0.45' });
    await needsPasskey(t, { ...global, model: 'clef-2' }, PAGE, MODEL_STEPUP_REQUIRED_MESSAGE);
    await change(t, { ...global, dailyCalls: '100', threshold: '0.35' }, 'narrow');
    expect((await stored(t)).filter?.ai).toEqual({ model: 'clef-flash', dailyCalls: 100, threshold: 0.35 });
  });

  it('turning the whole filter off needs the passkey', async () => {
    const t = await enrolled();
    await change(t, add('*'), 'narrow');
    await needsPasskey(t, { edit: 'mf-off' });
    await change(t, { edit: 'mf-off' }, 'widen');
    expect((await stored(t)).filter).toBeNull();
  });

  it('every step refuses a wrong Origin, a wrong CSRF token and a used action token', async () => {
    const t = await enrolled();
    const html = await ownerHtml(t.b, PAGE);
    const fields = { csrf: csrfFrom(html), at: actionTokenFrom(html), ...add('*') };
    for (const origin of ['https://evil.test', null]) {
      expect((await t.b.postForm('/owner/settings/plan', fields, { origin })).status).toBe(403);
    }
    expect((await t.b.postForm('/owner/settings/plan', { ...fields, csrf: 'nope' })).status).toBe(403);
    expect((await t.b.postForm('/owner/settings/plan', fields)).status).toBe(200);
    expect((await t.b.postForm('/owner/settings/plan', fields)).status).toBe(409);
    const plan = await planChange(t.b, PAGE, add('*'));
    expect((await confirmChange(t.b, plan, { origin: 'https://evil.test' })).status).toBe(403);
    expect((await t.b.postForm('/owner/settings/apply', { ...plan.fields, csrf: 'nope' })).status).toBe(403);
    expect((await stored(t)).rev).toBe(0);
    expect((await confirmChange(t.b, plan)).status).toBe(303);
    expect((await confirmChange(t.b, plan)).status).toBe(409);
  });
});

// ---------------------------------------------------------------------------------------------
describe('what the confirm page says beside the lines', () => {
  it('switching to "only what I allow" lists the allow rules that will take effect, or warns that there are none', async () => {
    const t = await enrolled();
    const mode = { edit: 'mf-mode', account: '*', mode: 'allow' };
    await change(t, add('*'), 'narrow');
    const none = await planChange(t.b, PAGE, mode);
    expect(unescapeHtml(none.html)).toContain('There is no allow rule, so Claude will see no mail from the accounts without their own settings until an allow rule is added.');
    await change(t, add('*', 'work.example', { effect: 'allow' }), 'narrow');
    const some = await planChange(t.b, PAGE, mode);
    expect(some.html).toContain('data-plan-warning');
    expect(some.html).toContain('<li>Allow mail from the domain work.example</li>');
    expect(some.html).not.toContain('There is no allow rule');
    // A change that switches nothing over says nothing of the kind.
    expect((await planChange(t.b, PAGE, add('*', 'clinic.example'))).html).not.toContain('data-plan-warning');
  });

  it('changing the AI model has its own sentence, alone or beside another change that shows more', async () => {
    const t = await enrolled();
    await change(t, add('*'), 'narrow');
    const global = { edit: 'mf-global', model: 'clef-2', dailyCalls: '2000', threshold: '0.40' };
    const alone = await planChange(t.b, PAGE, global);
    expect(alone.html).toContain(htmlEscape(MODEL_WIDEN_TEXT));
    expect(alone.html).not.toContain(htmlEscape(WIDEN_TEXT));
    expect(MODEL_WIDEN_TEXT).toContain('hidden today could become visible');
    const more = await planChange(t.b, PAGE, { ...global, threshold: '0.45' });
    expect(more.html).toContain(htmlEscape(MODEL_AND_MORE_WIDEN_TEXT));
  });

  it('`archive` is refused for a Gmail account’s own settings; in the settings for all accounts it is warned about by name', async () => {
    const t = await enrolled();
    const doc = { v: 1, sections: {
      apps: { minReader: 1, items: await panelApps() },
      accounts: { minReader: 1, items: [panelAccount('personal', 'google'), panelAccount('second', 'google')] },
      mailFilter: { minReader: 1, items: items(policyOf(), {}, { personal: policyOf() }) },
    } };
    expect((await t.h.state.settingsApply(0, JSON.stringify(doc), 'Seeded by a test', null)).ok).toBe(true);
    resetSettingsCache();
    const archive = { kind: 'folder' };
    expect(await refusal(t, add('personal', 'Archive', archive))).toContain(GMAIL_ARCHIVE_REASON);
    const warning = gmailArchiveWarning(['SECOND (second)']);
    const plan = await planChange(t.b, PAGE, add('*', 'archive', archive));
    expect(unescapeHtml(plan.html)).toContain(warning);
    expect((await confirmChange(t.b, plan, plan.direction === 'widen' ? { auth: t.auth } : {})).status).toBe(303);
    resetSettingsCache();
    expect(unescapeHtml(await ownerHtml(t.b, PAGE))).toContain(warning);
  });

  it('two different settings that cannot be read are a visible difference', () => {
    const unreadable = (items: unknown): unknown => ({ v: 1, sections: { mailFilter: { minReader: 2, items } } });
    const lines = (a: unknown, b: unknown) => docLinesAll(sectionsOf(a), sectionsOf(b), new Set(), null);
    expect(lines(unreadable({ one: 1 }), unreadable({ two: 2 }))).toEqual([{
      what: 'Mail filter', before: 'settings that cannot be read (Claude cannot read mail)',
      after: 'different settings that cannot be read either (Claude still cannot read mail)',
    }]);
    expect(lines(unreadable({ one: 1 }), unreadable({ one: 1 }))).toEqual([]);
  });
});

// ---------------------------------------------------------------------------------------------
describe('the test box', () => {
  const message = { account: 'icloud', from: 'Alerts <alerts@bank.example>', subject: 'Your statement', text: 'canary-testbox-text is ready' };

  async function ask(t: Owned, over: Partial<typeof message> = {}): Promise<{ res: Response; html: string; outcome: string | null; headline: string | null }> {
    const page = await ownerHtml(t.b, PAGE);
    const res = await t.b.postForm(TEST_PATH, { csrf: csrfFrom(page), at: actionTokenFrom(page), ...message, ...over });
    const html = await res.text();
    const outcome = /id="test-result" data-outcome="([^"]*)"/.exec(html)?.[1] ?? null;
    const headline = /id="test-result"[^>]*><p><strong>([^<]*)<\/strong>/.exec(html)?.[1] ?? null;
    return { res, html, outcome, headline: headline === null ? null : unescapeHtml(headline) };
  }

  it('passes the checks of every owner form and is routed for POST only', async () => {
    const t = await enrolled();
    const page = await ownerHtml(t.b, PAGE);
    const fields = { csrf: csrfFrom(page), at: actionTokenFrom(page), ...message };
    expect((await t.b.postForm(TEST_PATH, fields, { origin: 'https://evil.test' })).status).toBe(403);
    expect((await t.b.postForm(TEST_PATH, fields, { origin: null })).status).toBe(403);
    expect((await t.b.postForm(TEST_PATH, { ...fields, csrf: 'nope' })).status).toBe(403);
    expect((await t.b.postForm(TEST_PATH, fields, { contentType: 'text/plain' })).status).toBe(400);
    expect((await t.b.postForm(TEST_PATH, { ...fields, text: 'x'.repeat(5000) })).status).toBe(400);
    expect((await t.b.postForm(TEST_PATH, fields)).status).toBe(200);
    expect((await t.b.postForm(TEST_PATH, fields)).status).toBe(409);
    expect((await t.b.get(TEST_PATH)).status).toBe(405);
    const stranger = await t.h.send(new Request(ORIGIN + TEST_PATH, {
      method: 'POST', headers: { Origin: ORIGIN, 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(fields).toString(),
    }), { ip: OWNER_IP });
    expect(stranger.status).toBe(303);
  });

  it('refuses a sender that is not an address and an unknown account, keeping what was typed', async () => {
    const t = await enrolled();
    const bad = await ask(t, { from: 'just a name' });
    expect(bad.res.status).toBe(422);
    expect(bad.html).toContain('id="test-refused"');
    expect(bad.html).toContain('name="from" value="just a name"');
    expect((await ask(t, { account: 'ghost' })).res.status).toBe(422);
  });

  it('answers each kind: no filter, shown, a rule, a category by domain and by words, allow mode', async () => {
    const none = await enrolled();
    expect((await ask(none)).headline).toBe('Would be shown: no mail filter is set up.');

    const rules = await enrolled();
    await seed(rules, items(policyOf({ rules: [{ kind: 'subject', value: 'lottery', effect: 'block' }, BANK_RULE] })));
    expect(await ask(rules)).toMatchObject({ outcome: 'hidden', headline: 'Would be hidden: rule 2 (domain bank.example)' });
    expect(await ask(rules, { from: 'a@friend.example', subject: 'Lunch on Friday?' })).toMatchObject({ outcome: 'shown', headline: 'Would be shown' });

    const categories = await enrolled();
    await seed(categories, items(policyOf({ categories: ['financial'] })));
    expect((await ask(categories, { from: 'a@paypal.com', subject: 'Hello' })).headline).toBe('Would be hidden: category Financial (sender domain)');
    expect((await ask(categories, { from: 'a@friend.example', subject: 'Your bank statement' })).headline)
      .toContain('Would be hidden: category Financial (words in');

    const allow = await enrolled();
    await seed(allow, items(policyOf({ mode: 'allow', rules: [{ kind: 'folder', value: 'inbox', effect: 'allow' }] })));
    const hidden = await ask(allow);
    expect(hidden.headline).toContain('no allow rule matches');
    expect(hidden.html).toContain('Folder and label rules are not tested here');
  });

  it('asks the AI only when the rules and categories do not decide, shows the category and score, and changes no setting', async () => {
    const ai = fakeAi({ medical: 0.83 });
    const t = await enrolled(withAi(ai));
    await seed(t, items(policyOf({ rules: [BANK_RULE], categories: ['medical'], ai: true })));
    expect((await ask(t)).headline).toBe('Would be hidden: rule 1 (domain bank.example)');
    expect(ai.calls).toHaveLength(0);
    const before = await stored(t);
    const r = await ask(t, { from: 'someone@friend.example', subject: 'canary-testbox-subject', text: 'canary-testbox-text' });
    expect(r).toMatchObject({ outcome: 'hidden', headline: 'Would be hidden: AI: Medical (score 0.83)' });
    expect(ai.calls).toHaveLength(1);
    expect(ai.calls[0]!.input.state.subject).toContain('canary-testbox-subject');
    expect(await stored(t)).toEqual(before);
    // Nothing logged or kept but counters.
    expect(t.h.logs.join('\n')).not.toMatch(/canary-testbox|friend\.example/);
    expect([...t.h.state.quotas.keys()].filter((k) => k.includes('canary') || k.includes('friend'))).toEqual([]);
    expect(t.h.state.callCount('cachePut')).toBe(0);
  });

  it('a low score is shown; without the binding it could not be checked', async () => {
    const low = fakeAi({ medical: 0.1 });
    const t = await enrolled(withAi(low));
    await seed(t, items(policyOf({ categories: ['medical'], ai: true })));
    const shown = await ask(t, { from: 'a@friend.example', subject: 'Lunch on Friday?', text: '' });
    expect(shown).toMatchObject({ outcome: 'shown', headline: 'Would be shown' });
    expect(shown.html).toContain('threshold (0.40)');

    const bare = await enrolled();
    await seed(bare, items(policyOf({ categories: ['medical'], ai: true })));
    const r = await ask(bare, { from: 'a@friend.example', subject: 'Lunch on Friday?', text: '' });
    expect(r).toMatchObject({ outcome: 'unchecked' });
    expect(r.headline).toContain('Workers AI is not connected');
  });

  it('charges the day’s budget and its own limit of 100; a spent one is a refusal and no call', async () => {
    const ai = fakeAi();
    const spent = await enrolled(withAi(ai));
    await seed(spent, items(policyOf({ categories: ['medical'], ai: true }), { dailyCalls: 0 }));
    const msg = { from: 'a@friend.example', subject: 'Lunch', text: '' };
    const refused = await ask(spent, msg);
    expect(refused.outcome).toBe('unchecked');
    expect(refused.headline).toContain('today’s AI budget is used up');
    expect(ai.calls).toHaveLength(0);

    const t = await enrolled(withAi(ai));
    await seed(t, items(policyOf({ categories: ['medical'], ai: true })));
    expect((await ask(t, msg)).outcome).toBe('shown');
    const after = await ownerHtml(t.b, PAGE);
    expect(after).toContain('<span data-ai-total>1 of 2,000</span>');
    expect(after).toContain('<span data-ai-test>1 of 100</span>');
    expect((await t.h.state.consumeQuotas([{ key: 'mf-test@g', amount: 99, limit: null }])).allowed).toBe(true);
    const calls = ai.calls.length;
    const over = await ask(t, msg);
    expect(over.outcome).toBe('unchecked');
    expect(over.headline).toContain('today’s AI budget is used up');
    expect(ai.calls).toHaveLength(calls);
    // The refused one was not charged to the real-mail budget either.
    expect(await ownerHtml(t.b, PAGE)).toContain('<span data-ai-total>1 of 2,000</span>');
  });

  it('shows hostile typed text escaped', async () => {
    const t = await enrolled();
    const hostile = '"><script>alert(1)</script>';
    const r = await ask(t, { subject: hostile, text: hostile, from: `x@y.example` });
    expect(r.html).not.toContain('<script>alert(1)');
    expect(r.html).toContain(htmlEscape(hostile));
  });
});
