// Planning mail-filter edits (src/settings/mail-filter-plan.ts through planChange): each `mf.*` edit, its refusals, the
// identifier-only summaries, the change paths (indexes, never values), and THE PASSKEY RULE: a change that could let
// Claude see mail it could not see before is 'widen', one that only hides more is 'narrow'. Every row of the rule's table
// has a named probe, and so has every way two documents can look alike without being alike.
import { describe, expect, it } from 'vitest';
import { parseConfig, type Config } from '../../../src/core/config';
import type { Env } from '../../../src/core/env';
import { LOG_SETTINGS_PATH_RE } from '../../../src/core/log';
import type { SettingsRevision } from '../../../src/core/state';
import { DEFAULT_SWITCHES, MAX_DOC_BYTES, canonicalJson, type PanelDoc } from '../../../src/settings/doc';
import {
  DEFAULT_FILTER_AI, MAX_FILTER_ACCOUNTS, MAX_RULES_PER_POLICY, newFilterPolicy, ruleDigest,
  type FilterPolicy, type FilterRule, type MailFilterItems,
} from '../../../src/settings/mail-filter-doc';
import { mailFilterNarrower } from '../../../src/settings/mail-filter-plan';
import { classifyChange, flattenDoc, planChange, type PlannedChange, type SettingsEdit } from '../../../src/settings/plan';
import { validateDoc } from '../../../src/settings/validate';
import { testEnv } from '../../fakes/test-deps';
import { panelAccount, panelApps, panelDoc, panelSnapshot, STRONG_KEY } from '../config/helpers';

const ENV: Env = testEnv({ LINKED_TOKEN_KEY: STRONG_KEY, OUTBOUND_ALLOWLIST: undefined });
const CFG: Config = parseConfig(ENV);

const EMPTY: PanelDoc = { v: 1, sections: {} } as PanelDoc;
const domain = (value: string, effect: 'block' | 'allow' = 'block', field: 'from' | 'any' = effect === 'block' ? 'any' : 'from'): FilterRule => ({ kind: 'domain', value, effect, field });
const folder = (value: string, effect: 'block' | 'allow' = 'block'): FilterRule => ({ kind: 'folder', value, effect });
const subject = (value: string, effect: 'block' | 'allow' = 'block'): FilterRule => ({ kind: 'subject', value, effect });
const policy = (over: Partial<FilterPolicy> = {}): FilterPolicy => ({ ...newFilterPolicy(), ...over });
function filter(over: Partial<MailFilterItems> = {}, rest: Record<string, unknown> = {}): PanelDoc {
  return { v: 1, sections: { ...rest, mailFilter: { minReader: 1, items: { defaults: policy(), accounts: {}, ai: { ...DEFAULT_FILTER_AI }, ...over } } } } as unknown as PanelDoc;
}
/** A filter whose defaults are `p`. */
const defaults = (p: Partial<FilterPolicy>, over: Partial<MailFilterItems> = {}): PanelDoc => filter({ defaults: policy(p), ...over });
const UNREADABLE_A = { v: 1, sections: { mailFilter: { minReader: 2, items: { rules: ['a'] } } } } as unknown as PanelDoc;
const UNREADABLE_B = { v: 1, sections: { mailFilter: { minReader: 2, items: { rules: ['b'] } } } } as unknown as PanelDoc;

async function plan(doc: PanelDoc | null, edit: SettingsEdit, o: { rev?: number; prior?: SettingsRevision } = {}) {
  return planChange(panelSnapshot(doc, o.rev ?? 5), edit, ENV, CFG, o.prior);
}
async function ok(doc: PanelDoc | null, edit: SettingsEdit, o: Parameters<typeof plan>[2] = {}): Promise<PlannedChange> {
  const r = await plan(doc, edit, o);
  if ('refused' in r) throw new Error(`refused: ${JSON.stringify(r.refused)}`);
  return r;
}
async function refusedWith(doc: PanelDoc | null, edit: SettingsEdit, o: Parameters<typeof plan>[2] = {}) {
  const r = await plan(doc, edit, o);
  if (!('refused' in r)) throw new Error(`planned: ${r.summary}`);
  return r.refused;
}
const itemsOf = (p: PlannedChange): MailFilterItems => p.next.sections.mailFilter!.items;
/** The classifier on two whole documents, both ways round given by the caller. */
const classify = (cur: PanelDoc, next: PanelDoc): 'narrow' | 'widen' => classifyChange(ENV, CFG, validateDoc(cur), validateDoc(next));
const undoOf = (rev: number, before: PanelDoc): { edit: SettingsEdit; prior: SettingsRevision } =>
  ({ edit: { kind: 'undo', rev }, prior: { rev: rev - 1, at: 1, doc: canonicalJson(before), summary: 's', undoOf: null } });
const bad = (f: Record<string, unknown>): unknown[] => [{ code: 'mail_filter_invalid', section: 'mailFilter', ...f }];

describe('mf.rule.add', () => {
  it('the first rule creates the section with its defaults; the value is stored canonical, the field by the effect', async () => {
    const p = await ok(null, { kind: 'mf.rule.add', account: '*', rule: { kind: 'domain', value: ' Bank.Example ', effect: 'block' } });
    expect(p.next.sections.mailFilter).toEqual({ minReader: 1, items: { defaults: policy({ rules: [domain('bank.example')] }), accounts: {}, ai: { ...DEFAULT_FILTER_AI } } });
    expect(p.direction).toBe('narrow');
    expect(p.changedPaths).toContain('mailFilter/defaults/rules/0');
    const q = await ok(p.next, { kind: 'mf.rule.add', account: '*', rule: { kind: 'address', value: 'Boss@Example.com', effect: 'allow' } });
    expect(itemsOf(q).defaults.rules).toEqual([domain('bank.example'), { kind: 'address', value: 'boss@example.com', effect: 'allow', field: 'from' }]);
    expect(q.changedPaths).toEqual(['mailFilter/defaults/rules/1']);
    const f = await ok(q.next, { kind: 'mf.rule.add', account: '*', rule: { kind: 'domain', value: 'x.example', effect: 'block', field: 'from' } });
    expect(itemsOf(f).defaults.rules[2]).toEqual(domain('x.example', 'block', 'from'));
  });

  it('refuses a bad value with its code and never the value, a bad shape, and a repeat', async () => {
    const add = (rule: unknown): SettingsEdit => ({ kind: 'mf.rule.add', account: '*', rule } as SettingsEdit);
    expect(await refusedWith(null, add({ kind: 'domain', value: 'not a domain', effect: 'block' }))).toEqual(bad({ field: 'value', reason: 'domain' }));
    expect(await refusedWith(null, add({ kind: 'subject', value: 'two\nlines', effect: 'block' }))).toEqual(bad({ field: 'value', reason: 'character' }));
    expect(await refusedWith(null, add({ kind: 'subject', value: '', effect: 'block' }))).toEqual(bad({ field: 'value', reason: 'empty' }));
    expect(await refusedWith(null, add({ kind: 'folder', value: 'Finance//Bank', effect: 'block' }))).toEqual(bad({ field: 'value', reason: 'folder_path' }));
    for (const rule of [null, 'x', { kind: 'regex', value: 'x', effect: 'block' }, { kind: 'subject', value: 'x', effect: 'hide' }, { kind: 'subject', value: 'x', effect: 'block', field: 'any' },
      { kind: 'domain', value: 'x.example', effect: 'block', field: 'to' }, { kind: 'subject', value: 'x', effect: 'block', note: 'y' }]) {
      expect(await refusedWith(null, add(rule)), JSON.stringify(rule)).toEqual(bad({ field: 'rule', reason: 'shape' }));
    }
    expect(await refusedWith(defaults({ rules: [domain('bank.example')] }), add({ kind: 'domain', value: 'BANK.example', effect: 'block' }))).toEqual(bad({ field: 'rule', reason: 'duplicate' }));
  });

  it('at most 200 rules in one policy', async () => {
    const full = defaults({ rules: Array.from({ length: MAX_RULES_PER_POLICY }, (_, i) => subject(`w${i}`)) });
    expect(await refusedWith(full, { kind: 'mf.rule.add', account: '*', rule: subject('one more') })).toEqual([{ code: 'too_many', section: 'mailFilter' }]);
  });

  it('a section that would grow past 64 KiB is refused by its budget, and may still shrink', async () => {
    const long = (n: number, tag: string): FilterRule[] => Array.from({ length: n }, (_, i) => folder(`${tag}${i}`.padEnd(254, 'x')));
    const near = filter({ defaults: policy({ rules: long(190, 'd') }), accounts: { work: policy({ rules: long(26, 'w') }) } });
    expect(validateDoc(near).view.mailFilter!.state).toBe('ready');
    let doc = near;
    let refused: readonly unknown[] | null = null;
    for (let i = 0; i < 8 && refused === null; i++) {
      const r = await plan(doc, { kind: 'mf.rule.add', account: 'work', rule: folder(`n${i}`.padEnd(254, 'y')) });
      if ('refused' in r) refused = r.refused;
      else doc = r.next;
    }
    expect(refused).toEqual([{ code: 'section_budget', section: 'mailFilter' }]);
    const first = validateDoc(doc).view.mailFilter;
    if (first === null || first.state !== 'ready') throw new Error('not readable');
    expect((await ok(doc, { kind: 'mf.rule.remove', account: 'work', index: 0, digest: await ruleDigest(first.accounts.work!.rules[0]!) })).direction).toBe('widen');
    expect(canonicalJson(doc).length).toBeLessThan(MAX_DOC_BYTES);
  });
});

describe('mf.rule.remove', () => {
  const doc = defaults({ rules: [domain('a.example'), domain('b.example'), domain('c.example')] });
  it('removes the rule the form showed; the following rules move up', async () => {
    const p = await ok(doc, { kind: 'mf.rule.remove', account: '*', index: 1, digest: await ruleDigest(domain('b.example')) });
    expect(itemsOf(p).defaults.rules.map((r) => r.value)).toEqual(['a.example', 'c.example']);
    expect(p.changedPaths).toEqual(['mailFilter/defaults/rules/1', 'mailFilter/defaults/rules/2']);
    expect(p.direction).toBe('widen');
  });

  it('a stale form cannot remove another rule: a wrong digest, or no rule at the index', async () => {
    const stale = [{ code: 'mail_filter_stale', section: 'mailFilter' }];
    const digest = await ruleDigest(domain('b.example'));
    // The list changed since the form was shown: index 1 now holds another rule.
    const now = defaults({ rules: [domain('b.example'), domain('c.example')] });
    expect(await refusedWith(now, { kind: 'mf.rule.remove', account: '*', index: 1, digest })).toEqual(stale);
    for (const e of [{ index: 3, digest }, { index: -1, digest }, { index: 0.5, digest }, { index: '1', digest }, { index: 1, digest: '' }, { index: 1 }]) {
      expect(await refusedWith(doc, { kind: 'mf.rule.remove', account: '*', ...e } as unknown as SettingsEdit), JSON.stringify(e)).toEqual(stale);
    }
    expect(await refusedWith(null, { kind: 'mf.rule.remove', account: '*', index: 0, digest })).toEqual(stale);
    const own = filter({ accounts: { work: policy() } });
    expect(await refusedWith(own, { kind: 'mf.rule.remove', account: 'work', index: 0, digest })).toEqual([{ code: 'mail_filter_stale', section: 'mailFilter', account: 'work' }]);
  });
});

describe('the other edits', () => {
  it('mf.mode.set, mf.category.set (kept in the fixed order) and mf.ai.set', async () => {
    let p = await ok(null, { kind: 'mf.category.set', account: '*', category: 'security', on: true });
    p = await ok(p.next, { kind: 'mf.category.set', account: '*', category: 'financial', on: true });
    expect(itemsOf(p).defaults.categories).toEqual(['financial', 'security']);
    p = await ok(p.next, { kind: 'mf.ai.set', account: '*', on: true, dailyCalls: 300 });
    expect(itemsOf(p).defaults).toMatchObject({ ai: true, aiDailyCalls: 300 });
    p = await ok(p.next, { kind: 'mf.ai.set', account: '*', on: true, dailyCalls: null });
    expect(Object.hasOwn(itemsOf(p).defaults, 'aiDailyCalls')).toBe(false);
    expect(p.direction).toBe('widen');   // its own cap removed
    p = await ok(p.next, { kind: 'mf.mode.set', account: '*', mode: 'allow' });
    expect(itemsOf(p).defaults.mode).toBe('allow');
    p = await ok(p.next, { kind: 'mf.category.set', account: '*', category: 'security', on: false });
    expect(itemsOf(p).defaults.categories).toEqual(['financial']);
  });

  it('AI needs a ticked category to be turned on', async () => {
    expect(await refusedWith(null, { kind: 'mf.ai.set', account: '*', on: true })).toEqual(bad({ field: 'on', reason: 'needs_category' }));
  });

  it('mf.own copies the defaults (nothing changes in what is visible) and mf.defaults drops the entry', async () => {
    const doc = defaults({ rules: [domain('bank.example')], categories: ['legal'], ai: true, aiDailyCalls: 9 });
    const own = await ok(doc, { kind: 'mf.own', account: 'work' });
    expect(itemsOf(own).accounts).toEqual({ work: itemsOf(own).defaults });
    expect(own.direction).toBe('narrow');
    expect(await refusedWith(own.next, { kind: 'mf.own', account: 'work' })).toEqual(bad({ account: 'work', field: 'account', reason: 'has_own_entry' }));
    const back = await ok(own.next, { kind: 'mf.defaults', account: 'work' });
    expect(back.next).toEqual(doc);
    expect(back.direction).toBe('narrow');
    expect(await refusedWith(doc, { kind: 'mf.defaults', account: 'work' })).toEqual(bad({ account: 'work', field: 'account', reason: 'no_own_entry' }));
  });

  it('an account without its own entry is never edited by mistake, and the account need not exist', async () => {
    const edits: SettingsEdit[] = [
      { kind: 'mf.rule.add', account: 'work', rule: domain('x.example') }, { kind: 'mf.rule.remove', account: 'work', index: 0, digest: 'x' },
      { kind: 'mf.mode.set', account: 'work', mode: 'allow' }, { kind: 'mf.category.set', account: 'work', category: 'legal', on: true }, { kind: 'mf.ai.set', account: 'work', on: false },
    ];
    for (const e of edits) expect(await refusedWith(filter(), e), e.kind).toEqual(bad({ account: 'work', field: 'account', reason: 'no_own_entry' }));
    const p = await ok(filter({ accounts: { 'later-one': policy() } }), { kind: 'mf.mode.set', account: 'later-one', mode: 'allow' });
    expect(itemsOf(p).accounts['later-one']!.mode).toBe('allow');
    expect(itemsOf(p).defaults).toEqual(policy());
    const c = await ok(null, { kind: 'mf.own', account: 'constructor' });
    expect(Object.keys(itemsOf(c).accounts)).toEqual(['constructor']);
  });

  it('at most 33 own entries', async () => {
    const accounts = Object.fromEntries(Array.from({ length: MAX_FILTER_ACCOUNTS }, (_, i) => [`acct${i}`, policy()]));
    expect(await refusedWith(filter({ accounts }), { kind: 'mf.own', account: 'one-more' })).toEqual([{ code: 'too_many', section: 'mailFilter', account: 'one-more' }]);
  });

  it('mf.global.set changes only what it names; mf.off removes the section', async () => {
    const p = await ok(defaults({ rules: [domain('bank.example')] }), { kind: 'mf.global.set', threshold: 0.35 });
    expect(itemsOf(p).ai).toEqual({ ...DEFAULT_FILTER_AI, threshold: 0.35 });
    expect(p.changedPaths).toEqual(['mailFilter/ai/threshold']);
    // The panel's form sends all three members; the log's summary names only what differs.
    const all = await ok(p.next, { kind: 'mf.global.set', model: 'clef-2', dailyCalls: DEFAULT_FILTER_AI.dailyCalls, threshold: 0.35 });
    expect(all.summary).toBe('Mail filter: change the model');
    const off = await ok(p.next, { kind: 'mf.off' });
    expect(off.next).toEqual(EMPTY);
    expect(off.direction).toBe('widen');
  });

  it('hostile or incomplete edits are refused, never thrown', async () => {
    const cases: [unknown, unknown[]][] = [
      [{ kind: 'mf.mode.set', account: '*', mode: 'both' }, bad({ field: 'mode' })],
      [{ kind: 'mf.category.set', account: '*', category: 'constructor', on: true }, bad({ field: 'category' })],
      [{ kind: 'mf.category.set', account: '*', category: 'legal', on: 'yes' }, bad({ field: 'on' })],
      [{ kind: 'mf.ai.set', account: '*', on: false, dailyCalls: -1 }, bad({ field: 'dailyCalls' })],
      [{ kind: 'mf.global.set', model: 'clef' }, bad({ field: 'model' })],
      [{ kind: 'mf.global.set', dailyCalls: 50_001 }, bad({ field: 'dailyCalls' })],
      [{ kind: 'mf.global.set', threshold: 0.41 }, bad({ field: 'threshold' })],
      [{ kind: 'mf.global.set' }, [{ code: 'edit_invalid' }]],
      [{ kind: 'mf.own', account: '*' }, bad({ field: 'account' })],
      [{ kind: 'mf.own', account: 'Not An Id' }, bad({ field: 'account' })],
      [{ kind: 'mf.mode.set', account: 7, mode: 'allow' }, bad({ field: 'account' })],
      [{ kind: 'mf.off', extra: 1 }, [{ code: 'edit_invalid' }]],
      [{ kind: 'mf.nope' }, [{ code: 'edit_invalid' }]],
      [{ kind: 'mf.constructor' }, [{ code: 'edit_invalid' }]],
    ];
    for (const [edit, want] of cases) expect(await refusedWith(filter(), edit as SettingsEdit), JSON.stringify(edit)).toEqual(want);
  });

  it('an edit that changes nothing says so, also when no section is stored', async () => {
    for (const e of [{ kind: 'mf.off' }, { kind: 'mf.mode.set', account: '*', mode: 'block' }, { kind: 'mf.global.set', model: 'clef-flash' }] as SettingsEdit[]) {
      expect(await refusedWith(null, e), e.kind).toEqual([{ code: 'settings_no_change' }]);
    }
    expect(await refusedWith(filter(), { kind: 'mf.category.set', account: '*', category: 'legal', on: false })).toEqual([{ code: 'settings_no_change' }]);
  });

  it('every mf edit of an unreadable section is refused, mf.off included; an undo is the way out and needs the passkey', async () => {
    const edits: SettingsEdit[] = [
      { kind: 'mf.rule.add', account: '*', rule: domain('x.example') }, { kind: 'mf.mode.set', account: '*', mode: 'allow' }, { kind: 'mf.own', account: 'work' },
      { kind: 'mf.global.set', threshold: 0.2 }, { kind: 'mf.off' },
    ];
    for (const e of edits) expect(await refusedWith(UNREADABLE_A, e), e.kind).toEqual([{ code: 'settings_section_unreadable', section: 'mailFilter' }]);
    const { edit, prior } = undoOf(5, defaults({ mode: 'allow' }));
    expect((await ok(UNREADABLE_A, edit, { prior })).direction).toBe('widen');
  });
});

describe('summaries and paths name identifiers, never a value', () => {
  it('for every kind of rule and every edit', async () => {
    const secret = 'plantedvalue';
    const rules: SettingsEdit[] = [
      { kind: 'mf.rule.add', account: 'work', rule: { kind: 'domain', value: `${secret}.example`, effect: 'block' } },
      { kind: 'mf.rule.add', account: 'work', rule: { kind: 'address', value: `${secret}@example.com`, effect: 'allow' } },
      { kind: 'mf.rule.add', account: 'work', rule: { kind: 'folder', value: `Private/${secret}`, effect: 'block' } },
      { kind: 'mf.rule.add', account: 'work', rule: { kind: 'subject', value: `${secret}*`, effect: 'block' } },
    ];
    let doc = filter({ accounts: { work: policy() } });
    const summaries: string[] = [];
    for (const e of rules) {
      const p = await ok(doc, e);
      doc = p.next;
      summaries.push(p.summary);
      expect(p.summary + p.changedPaths.join(' ')).not.toContain(secret);
      for (const path of p.changedPaths) expect(path).toMatch(LOG_SETTINGS_PATH_RE);
    }
    expect(summaries).toEqual(['Mail filter: add a block rule (domain) to account work', 'Mail filter: add an allow rule (address) to account work',
      'Mail filter: add a block rule (folder) to account work', 'Mail filter: add a block rule (subject words) to account work']);
    for (const path of flattenDoc(doc).keys()) expect(path).not.toContain(secret);
    const gone = await ok(doc, { kind: 'mf.rule.remove', account: 'work', index: 0, digest: await ruleDigest(domain(`${secret}.example`)) });
    expect(gone.summary).toBe('Mail filter: remove a block rule (domain) from account work');
    expect(gone.changedPaths.join(' ')).not.toContain(secret);
  });

  it('the defaults are called what the panel calls them: the settings for all accounts', async () => {
    const doc = filter({ accounts: { work: policy() } });
    const summaryOf = async (e: SettingsEdit): Promise<string> => (await ok(doc, e)).summary;
    expect(await summaryOf({ kind: 'mf.rule.add', account: '*', rule: { kind: 'domain', value: 'bank.example', effect: 'block' } }))
      .toBe('Mail filter: add a block rule (domain) to the settings for all accounts');
    expect(await summaryOf({ kind: 'mf.mode.set', account: '*', mode: 'allow' })).toBe('Mail filter: the settings for all accounts show only what is allowed');
    expect(await summaryOf({ kind: 'mf.mode.set', account: 'work', mode: 'allow' })).toBe('Mail filter: account work shows only what is allowed');
    expect(await summaryOf({ kind: 'mf.defaults', account: 'work' })).toBe('Mail filter: account work follows the settings for all accounts');
  });

  it('the paths of a whole filter; an unreadable one is one opaque path, whatever its keys', () => {
    const doc = filter({ defaults: policy({ rules: [domain('a.example')] }), accounts: { work: policy({ aiDailyCalls: 4 }) } });
    expect([...flattenDoc(doc).keys()].sort()).toEqual([
      'mailFilter/accounts/work/ai', 'mailFilter/accounts/work/aiDailyCalls', 'mailFilter/accounts/work/categories', 'mailFilter/accounts/work/mode',
      'mailFilter/ai/dailyCalls', 'mailFilter/ai/model', 'mailFilter/ai/threshold',
      'mailFilter/defaults/ai', 'mailFilter/defaults/categories', 'mailFilter/defaults/mode', 'mailFilter/defaults/rules/0', 'mailFilter/minReader',
    ]);
    const odd = { v: 1, sections: { mailFilter: { minReader: 1, items: { 'secret key': 1 } } } } as unknown as PanelDoc;
    expect([...flattenDoc(odd).keys()].sort()).toEqual(['mailFilter/items', 'mailFilter/minReader']);
  });
});

describe('THE PASSKEY RULE: one probe per row', () => {
  const bank = domain('bank.example');
  const rich: Partial<FilterPolicy> = { rules: [bank, folder('Finance'), subject('tax*')], categories: ['financial', 'medical'], ai: true, aiDailyCalls: 100 };
  const allowed: Partial<FilterPolicy> = { mode: 'allow', rules: [folder('Shared', 'allow'), domain('work.example', 'allow'), bank], categories: ['financial'], ai: true };
  const cur = defaults(rich);
  const cur2 = defaults(allowed);
  const without = <T,>(l: readonly T[], i: number): T[] => l.filter((_, k) => k !== i);
  const withAi = (over: Partial<MailFilterItems['ai']>, p: Partial<FilterPolicy> = rich): PanelDoc => defaults(p, { ai: { ...DEFAULT_FILTER_AI, ...over } });

  const narrow: [string, PanelDoc, PanelDoc][] = [
    ['no section to a section', EMPTY, cur],
    ['no section to a section that catches nothing', EMPTY, filter()],
    ['no section to a section with the widest AI settings', EMPTY, withAi({ model: 'clef-2', dailyCalls: 50_000, threshold: 0.8 })],
    ['a block rule added', cur, defaults({ ...rich, rules: [...rich.rules!, domain('other.example')] })],
    ['a block rule added in allow mode', cur2, defaults({ ...allowed, rules: [...allowed.rules!, subject('secret')] })],
    ['a category ticked', cur, defaults({ ...rich, categories: ['financial', 'medical', 'legal'] })],
    ['AI off to on', defaults({ ...rich, ai: false }), cur],
    ['block to allow with the block parts kept', cur, defaults({ ...rich, mode: 'allow', rules: [...rich.rules!, folder('Shared', 'allow')] })],
    ['block to allow with no allow rule', cur, defaults({ ...rich, mode: 'allow' })],
    ['an allow rule removed in allow mode', cur2, defaults({ ...allowed, rules: without(allowed.rules!, 0) })],
    ['every allow rule removed in allow mode', cur2, defaults({ ...allowed, rules: [bank] })],
    ['an allow rule added in block mode, where it has no effect', cur, defaults({ ...rich, rules: [...rich.rules!, folder('Shared', 'allow')] })],
    ['the global budget lowered', cur, withAi({ dailyCalls: 1_999 })],
    ['an account budget lowered', cur, defaults({ ...rich, aiDailyCalls: 99 })],
    ['an account budget set where there was none', defaults({ ...rich, aiDailyCalls: undefined }), cur],
    ['the threshold lowered', cur, withAi({ threshold: 0.35 })],
    ['a block rule widened from the sender to any address field', defaults({ rules: [domain('bank.example', 'block', 'from')] }), defaults({ rules: [bank] })],
    ['an allow rule narrowed from any address field to the sender', defaults({ mode: 'allow', rules: [domain('work.example', 'allow', 'any')] }), defaults({ mode: 'allow', rules: [domain('work.example', 'allow')] })],
    ['the rules reordered', cur, defaults({ ...rich, rules: [...rich.rules!].reverse() })],
    ['one of two equal block rules removed', defaults({ rules: [bank, bank] }), defaults({ rules: [bank] })],
    ['an own entry equal to the defaults', cur, defaults(rich, { accounts: { work: policy(rich) } })],
    ['an own entry that hides more than the defaults', cur, defaults(rich, { accounts: { work: policy({ ...rich, categories: ['financial', 'medical', 'security'] }) } })],
    ['an own entry removed where the defaults hide at least as much', defaults(rich, { accounts: { work: policy({ rules: [bank] }) } }), cur],
    ['the defaults tightened, accounts with their own entry untouched', defaults(rich, { accounts: { work: policy() } }),
      defaults({ ...rich, categories: ['financial', 'medical', 'legal'] }, { accounts: { work: policy() } })],
  ];
  for (const [what, a, b] of narrow) it(`narrow: ${what}`, () => { expect(classify(a, b)).toBe('narrow'); });

  const widen: [string, PanelDoc, PanelDoc][] = [
    ['the section removed', cur, EMPTY],
    ['the section removed although it caught nothing', filter(), EMPTY],
    ['a block rule removed', cur, defaults({ ...rich, rules: without(rich.rules!, 0) })],
    ['a block rule removed in allow mode', cur2, defaults({ ...allowed, rules: without(allowed.rules!, 2) })],
    ['a block rule changed to another value', cur, defaults({ ...rich, rules: [domain('other.example'), ...without(rich.rules!, 0)] })],
    ['a block rule replaced by a broader one (the comparison is by syntax)', defaults({ rules: [domain('mail.bank.example')] }), defaults({ rules: [bank] })],
    ['a block rule narrowed to the sender only', cur, defaults({ ...rich, rules: [domain('bank.example', 'block', 'from'), ...without(rich.rules!, 0)] })],
    ['a block rule turned into an allow rule', cur, defaults({ ...rich, rules: [domain('bank.example', 'allow', 'any'), ...without(rich.rules!, 0)] })],
    ['a folder rule respelled in another letter case', defaults({ rules: [folder('Finance')] }), defaults({ rules: [folder('finance')] })],
    ['a category unticked', cur, defaults({ ...rich, categories: ['financial'] })],
    ['one category swapped for another', cur, defaults({ ...rich, categories: ['financial', 'legal'] })],
    ['AI on to off', cur, defaults({ ...rich, ai: false })],
    ['allow to block', cur2, defaults({ ...allowed, mode: 'block' })],
    ['an allow rule added in allow mode', cur2, defaults({ ...allowed, rules: [...allowed.rules!, folder('More', 'allow')] })],
    ['the first allow rule in allow mode', defaults({ mode: 'allow' }), defaults({ mode: 'allow', rules: [folder('Shared', 'allow')] })],
    ['an allow rule changed in allow mode', cur2, defaults({ ...allowed, rules: [folder('Other', 'allow'), ...without(allowed.rules!, 0)] })],
    ['an allow rule widened from the sender to any address field', defaults({ mode: 'allow', rules: [domain('work.example', 'allow')] }), defaults({ mode: 'allow', rules: [domain('work.example', 'allow', 'any')] })],
    ['an allow rule widened to the subdomains', defaults({ mode: 'allow', rules: [domain('work.example', 'allow')] }), defaults({ mode: 'allow', rules: [domain('*.work.example', 'allow')] })],
    ['the global budget raised', cur, withAi({ dailyCalls: 2_001 })],
    ['an account budget raised', cur, defaults({ ...rich, aiDailyCalls: 101 })],
    ['an account budget removed', cur, defaults({ ...rich, aiDailyCalls: undefined })],
    ['the threshold raised', cur, withAi({ threshold: 0.45 })],
    ['the model changed', cur, withAi({ model: 'clef-2' })],
    ['the model changed back', withAi({ model: 'clef-2' }), cur],
    ['an own entry that hides less than the defaults', cur, defaults(rich, { accounts: { work: policy() } })],
    ['an own entry removed where the defaults hide less', defaults({}, { accounts: { work: policy(rich) } }), filter()],
    ['the defaults loosened', cur, defaults({ ...rich, rules: [] })],
    ['the defaults loosened, every known account protected by its own entry: a future account is not',
      defaults(rich, { accounts: { icloud: policy(rich), work: policy(rich) } }), defaults({}, { accounts: { icloud: policy(rich), work: policy(rich) } })],
    ['the defaults and an own entry change places', defaults(rich, { accounts: { work: policy() } }), defaults({}, { accounts: { work: policy(rich) } })],
    ['one account tightened and another loosened', filter({ accounts: { a1: policy(), a2: policy({ rules: [bank] }) } }), filter({ accounts: { a1: policy({ rules: [bank] }), a2: policy() } })],
    ['a block rule removed while a category is ticked', cur, defaults({ ...rich, rules: without(rich.rules!, 0), categories: ['financial', 'medical', 'legal'] })],
  ];
  for (const [what, a, b] of widen) it(`widen: ${what}`, () => { expect(classify(a, b)).toBe('widen'); });

  it('every probe is a readable document, and the same document is always narrow', () => {
    for (const [what, a, b] of [...narrow, ...widen]) {
      for (const d of [a, b]) {
        expect(validateDoc(d).problems, what).toEqual([]);
        expect(classify(d, d), what).toBe('narrow');
      }
    }
  });

  it('two different stored filters of which either cannot be read are never narrow, although both read alike', () => {
    expect(validateDoc(UNREADABLE_A).view).toEqual(validateDoc(UNREADABLE_B).view);
    for (const [a, b] of [[UNREADABLE_A, UNREADABLE_B], [UNREADABLE_A, cur], [cur, UNREADABLE_A], [UNREADABLE_A, EMPTY], [EMPTY, UNREADABLE_A]] as const) {
      expect(classify(a, b)).toBe('widen');
      expect(mailFilterNarrower(validateDoc(a), validateDoc(b))).toBe(false);
    }
    expect(classify(UNREADABLE_A, UNREADABLE_A)).toBe('narrow');
  });

  it('two filters that both hide everything but differ in what they hold are judged by what they hold', () => {
    // Allow mode with no allow rule hides all mail either way; dropping its block rules is still a widening.
    expect(classify(defaults({ mode: 'allow', rules: [bank] }), defaults({ mode: 'allow' }))).toBe('widen');
    expect(classify(defaults({ mode: 'allow', categories: ['legal'] }), defaults({ mode: 'allow' }))).toBe('widen');
  });

  it('a document that is no version-1 document, on either side, is never narrow', () => {
    const none = validateDoc({ v: 2, sections: {} });
    expect(mailFilterNarrower(none, validateDoc(cur))).toBe(false);
    expect(mailFilterNarrower(validateDoc(cur), none)).toBe(false);
  });

  it('a switched-off account is judged as if it were on, and the other sections still need their own approval', async () => {
    const apps = await panelApps();
    const offAccount = { ...panelAccount('work', 'ms'), ...DEFAULT_SWITCHES, enabled: false };
    const base = panelDoc({ apps, accounts: [offAccount] }).sections;
    const hidden = filter({ accounts: { work: policy(rich) } }, base);
    expect(classify(hidden, filter({ accounts: { work: policy() } }, base))).toBe('widen');
    // Hiding more mail does not carry a widening of another section with it, nor the reverse.
    const onAgain = panelDoc({ apps, accounts: [{ ...offAccount, enabled: true }] }).sections;
    expect(classify(filter({}, base), filter({ accounts: { work: policy(rich) } }, base))).toBe('narrow');
    expect(classify(filter({}, base), filter({ accounts: { work: policy(rich) } }, onAgain))).toBe('widen');
    expect(classify(filter({ accounts: { work: policy(rich) } }, onAgain), filter({ accounts: { work: policy() } }, base))).toBe('widen');
  });

  it('removing an account keeps its filter entry, so adding it again finds it protected', async () => {
    const doc = filter({ accounts: { work: policy(rich) } }, panelDoc({ apps: await panelApps(), accounts: [panelAccount('work', 'ms')] }).sections);
    const p = await ok(doc, { kind: 'account.remove', id: 'work' });
    expect(p.next.sections.mailFilter).toEqual(doc.sections.mailFilter);
    expect(p.direction).toBe('narrow');
  });
});

describe('undo across filter changes: the whole jump is judged', () => {
  const tight = defaults({ rules: [domain('bank.example'), folder('Finance')], categories: ['financial'] });
  it('back to no filter, or to a looser one: widen', async () => {
    const first = undoOf(1, EMPTY);
    expect((await ok(tight, first.edit, { rev: 1 })).direction).toBe('widen');
    const looser = undoOf(3, defaults({ rules: [domain('bank.example')], categories: ['financial'] }));
    const p = await ok(tight, looser.edit, { prior: looser.prior });
    expect(p.direction).toBe('widen');
    expect(p.undoOf).toBe(3);
  });

  it('back to a tighter one: narrow; tighter in one place and looser in another: widen', async () => {
    const tighter = undoOf(3, defaults({ rules: [domain('bank.example'), folder('Finance')], categories: ['financial', 'medical'] }));
    expect((await ok(tight, tighter.edit, { prior: tighter.prior })).direction).toBe('narrow');
    const mixed = undoOf(3, defaults({ rules: [domain('bank.example')], categories: ['financial', 'medical'] }));
    expect((await ok(tight, mixed.edit, { prior: mixed.prior })).direction).toBe('widen');
  });

  it('to a filter this code cannot read: widen', async () => {
    const u = undoOf(3, UNREADABLE_A);
    expect((await ok(tight, u.edit, { prior: u.prior })).direction).toBe('widen');
    expect((await ok(EMPTY, u.edit, { prior: u.prior })).direction).toBe('widen');
  });
});
