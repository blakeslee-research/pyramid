// Validation of the stored settings document (Run 2, S2): missing sections are null, unreadable ones fail closed on their
// own, a document that is not version 1 fails closed everywhere, and nothing ever throws.
import { describe, expect, it } from 'vitest';
import { DEFAULT_SWITCHES, EMPTY_VIEW, FAIL_CLOSED } from '../../../src/settings/doc';
import { failClosedFor, parseStoredDoc, storedSignInIds, validateDoc } from '../../../src/settings/validate';
import { panelAccount, panelApps, panelDoc } from '../config/helpers';

const POLICY = { outboundAllowlist: ['boss@example.com'], dailyCaps: { send: 5 }, writableSharedCalendars: [] };

describe('parseStoredDoc', () => {
  it("'' (nothing ever written): every section missing, no problem", () => {
    const v = parseStoredDoc('');
    expect(v.doc).toBeNull();
    expect(v.view).toBe(EMPTY_VIEW);
    expect(v.problems).toEqual([]);
  });

  it('text that does not parse, or a document that is not version 1: all four sections fail closed', () => {
    for (const t of ['{', '[]', 'null', '{"v":2,"sections":{}}', '{"v":1}', '{"v":1,"sections":[]}', '"x"']) {
      const v = parseStoredDoc(t);
      expect(v.doc, t).toBeNull();
      // F1: the mail filter included (whether one is stored cannot be known).
      expect(v.view, t).toEqual(FAIL_CLOSED);
      expect(v.problems, t).toEqual([{ code: 'settings_doc_invalid' }]);
    }
  });

  it('a valid document: the view holds the sections, the doc is the stored one, frozen', async () => {
    const doc = panelDoc({ apps: await panelApps(), accounts: [panelAccount('work', 'ms')], icloud: { ...DEFAULT_SWITCHES }, policy: POLICY });
    const v = parseStoredDoc(JSON.stringify(doc));
    expect(v.problems).toEqual([]);
    expect(v.view.apps!.ms!.provider).toBe('microsoft');
    expect(v.view.accounts!.map((a) => a.id)).toEqual(['work']);
    expect(v.view.icloud).toEqual(DEFAULT_SWITCHES);
    expect(v.view.policy).toEqual(POLICY);
    expect(v.doc).toEqual(doc);
    expect(Object.isFrozen(v.view)).toBe(true);
    expect(Object.isFrozen(v.doc!.sections)).toBe(true);
    expect([...v.present].sort()).toEqual(['accounts', 'apps', 'icloud', 'policy']);
  });
});

describe('the section rule', () => {
  it('a missing section is null: the deployment values apply', () => {
    const v = validateDoc(panelDoc({ policy: POLICY }));
    expect(v.view.apps).toBeNull();
    expect(v.view.accounts).toBeNull();
    expect(v.view.icloud).toBeNull();
    expect(v.view.policy).toEqual(POLICY);
  });

  it('a section whose minReader is above this code gets its default and one problem, the others are kept', () => {
    const v = validateDoc(panelDoc({ policy: POLICY, extra: { icloud: { minReader: 2, items: { ...DEFAULT_SWITCHES } } } }));
    expect(v.view.icloud).toEqual(FAIL_CLOSED.icloud);
    expect(v.view.policy).toEqual(POLICY);
    expect(v.problems).toEqual([{ code: 'settings_section_unreadable', section: 'icloud' }]);
  });

  it.each([
    ['apps', { ms: { provider: 'microsoft' } }],
    ['apps', []],
    ['accounts', [{ id: 'icloud', label: 'x', app: 'ms', ...DEFAULT_SWITCHES }]],
    ['accounts', [panelAccount('dup', 'ms'), panelAccount('dup', 'ms')]],
    ['accounts', {}],
    ['icloud', { ...DEFAULT_SWITCHES, extra: true }],
    ['policy', { outboundAllowlist: ['NOT AN ADDRESS'], dailyCaps: {}, writableSharedCalendars: [] }],
    ['policy', { ...POLICY, dailyCaps: { send: 501 } }],
  ] as const)('an invalid %s section fails closed on its own', async (section, items) => {
    // panelDoc's `apps` overrides an `extra.apps`, so the valid apps are given only when another section is the invalid one.
    const apps = section === 'apps' ? undefined : await panelApps();
    const v = validateDoc(panelDoc({ apps, extra: { [section]: { minReader: 1, items } } }));
    expect(v.view[section]).toEqual(FAIL_CLOSED[section]);
    expect(v.problems).toContainEqual({ code: 'settings_section_unreadable', section });
  });

  it('a section wrapper with extra keys, a bad minReader or no items fails closed', () => {
    for (const sec of [{ minReader: 1, items: POLICY, x: 1 }, { minReader: 0, items: POLICY }, { minReader: 1.5, items: POLICY }, { items: POLICY }, 'x', null]) {
      const v = validateDoc({ v: 1, sections: { policy: sec } });
      expect(v.view.policy, JSON.stringify(sec)).toEqual(FAIL_CLOSED.policy);
    }
  });

  it.each(['apps', 'accounts', 'icloud', 'policy', 'tools', 'mailFilter', 'web', 'providers'] as const)(
    'A-5: a valid shell whose items is null or absent makes %s unreadable, with its problem (never fail-closed silently)', (section) => {
      for (const sec of [{ minReader: 1, items: null }, { minReader: 1 }]) {
        const v = validateDoc({ v: 1, sections: { [section]: sec } });
        expect(v.view[section], JSON.stringify(sec)).toEqual(FAIL_CLOSED[section]);
        expect(v.problems, JSON.stringify(sec)).toEqual([{ code: 'settings_section_unreadable', section }]);
        expect(v.present.has(section)).toBe(true);
      }
    });

  it('an app whose secret ref names another app fails the apps section', async () => {
    const apps = await panelApps();
    const v = validateDoc(panelDoc({ apps: { ...apps, other: { ...apps.ms! } } }));
    expect(v.view.apps).toEqual(FAIL_CLOSED.apps);
  });

  it('an account naming an unknown app is dropped on its own (account_app_unknown); the others stay', async () => {
    const v = validateDoc(panelDoc({ apps: await panelApps(), accounts: [panelAccount('a1', 'ms'), panelAccount('a2', 'nope')] }));
    expect(v.view.accounts!.map((a) => a.id)).toEqual(['a1']);
    expect(v.problems).toEqual([{ code: 'account_app_unknown', section: 'accounts', account: 'a2', app: 'nope' }]);
    // With no apps section at all, every account is dropped.
    const none = validateDoc(panelDoc({ accounts: [panelAccount('a1', 'ms')] }));
    expect(none.view.accounts).toEqual([]);
  });

  it('S5a: a bad provider account is dropped alone; an unreadable providers section leaves the rest and gives no account', () => {
    const v = validateDoc(panelDoc({ policy: POLICY, extra: { providers: { minReader: 1, items: { accounts: { box: { broken: true } }, icloudPassword: null } } } }));
    expect(v.view.providers).toEqual({ accounts: [], icloudPassword: false, failClosed: false });
    expect(v.problems).toEqual([{ code: 'provider_account_dropped', section: 'providers', account: 'box', field: 'label', reason: 'shape' }]);
    expect(v.view.policy).toEqual(POLICY);
    const none = validateDoc(panelDoc({ policy: POLICY, extra: { providers: { minReader: 2, items: { accounts: {}, icloudPassword: null } } } }));
    expect(none.view.providers).toEqual(FAIL_CLOSED.providers);
    expect(none.view.policy).toEqual(POLICY);
    expect([...none.present].sort()).toEqual(['policy', 'providers']);
  });

  it('S5a: storedSignInIds reads every id leniently, whatever else is wrong with the section', () => {
    expect([...storedSignInIds({ minReader: 9, items: [{ id: 'a1' }, { id: 5 }, null, { id: 'a2', app: 'gone' }] })]).toEqual(['a1', 'a2']);
    for (const sec of [undefined, null, 'x', {}, { items: {} }]) expect(storedSignInIds(sec).size).toBe(0);
  });

  it('unknown sections are kept in the doc and ignored in the view', () => {
    // S3: `tools` became a known section (tools-validate.test.ts), so the unknown section here is another name.
    const v = validateDoc(panelDoc({ extra: { future: { minReader: 3, items: { anything: true } } } }));
    expect(v.view).toBe(EMPTY_VIEW);
    expect(v.problems).toEqual([]);
    expect(v.doc!.sections.future).toEqual({ minReader: 3, items: { anything: true } });
  });
});

describe('never throws', () => {
  it('hostile inputs: getters that throw, proxies, prototypes, deep nesting', () => {
    const hostile: unknown[] = [
      new Proxy({}, { get: () => { throw new Error('x'); } }),
      { v: 1, sections: new Proxy({}, { ownKeys: () => { throw new Error('y'); } }) },
      Object.create({ v: 1, sections: {} }),
      { v: 1, sections: { policy: { minReader: 1, get items() { throw new Error('z'); } } } },
      { v: 1, sections: { apps: { minReader: 1, items: { __proto__: { evil: 1 } } } } },
      new Map(), 5, undefined,
    ];
    for (const h of hostile) {
      expect(() => validateDoc(h)).not.toThrow();
      const v = validateDoc(h);
      expect(v.problems.length).toBeGreaterThanOrEqual(0);
    }
  });

  it('failClosedFor gives the default of each named section only', () => {
    // F1: the mail filter is a section like the others; `cause` says why it cannot be applied.
    expect(failClosedFor(['icloud'])).toEqual({ apps: null, accounts: null, icloud: FAIL_CLOSED.icloud, policy: null, tools: null, mailFilter: null, web: null, providers: null, basics: null });
    expect(failClosedFor([])).toEqual(EMPTY_VIEW);
    expect(failClosedFor(['providers'], 'settings')).toEqual({ ...EMPTY_VIEW, providers: FAIL_CLOSED.providers });
    // S5b: an unreadable basics section switches all seven switches off (R14).
    expect(failClosedFor(['basics'], 'settings')).toEqual({ ...EMPTY_VIEW, basics: FAIL_CLOSED.basics });
    expect(Object.values(FAIL_CLOSED.basics?.switches ?? {})).toEqual(Array<boolean>(7).fill(false));
    expect(failClosedFor(['mailFilter'])).toEqual({ ...EMPTY_VIEW, mailFilter: { state: 'unreadable', cause: 'section' } });
    expect(failClosedFor(['mailFilter'], 'settings')).toEqual({ ...EMPTY_VIEW, mailFilter: { state: 'unreadable', cause: 'settings' } });
    expect(failClosedFor([], 'settings')).toEqual(EMPTY_VIEW);
  });
});
