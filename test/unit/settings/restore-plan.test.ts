// The `restore` edit of the planner (Run 2, S5b; src/settings/plan.ts applyRestore, partVerdicts): one planned change with one hash,
// always with the passkey, one revision, undoable (R6); whatever a single edit refuses, the same content in a file is refused, the
// whole file or nothing (R4); the mail filter changes in the same revision as everything else (R8); the verdict per part is the
// classifier's (R7). Reading and writing the file itself: test/unit/settings/transfer.test.ts.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../src/auth/stepup', () => ({ verifyStepUp: vi.fn(async () => true) }));

import { verifyStepUp, type StepUpProof } from '../../../src/auth/stepup';
import type { OwnerSession } from '../../../src/auth/session';
import { __setGatewayConfigForTest } from '../../../src/config/load';
import { parseConfig, type Config } from '../../../src/core/config';
import type { Env } from '../../../src/core/env';
import { accountPasswordRefOf, webKeyRefOf } from '../../../src/core/secrets';
import type { SettingsRevision } from '../../../src/core/state';
import {
  ALL_SECTION_NAMES, canonicalJson, changeHash, type PanelDoc, type SectionName, type SettingsProblem, type SettingsSnapshot,
} from '../../../src/settings/doc';
import { classifyChange, partVerdicts, planChange, type PlannedChange, type SettingsEdit } from '../../../src/settings/plan';
import { providerOwner, type ProviderAccountDef } from '../../../src/settings/provider-doc';
import { applyChange, loadSettings, resetSettingsCache } from '../../../src/settings/store';
import { buildSettingsFile, finishSettingsFile } from '../../../src/settings/transfer';
import { parseStoredDoc, validateDoc } from '../../../src/settings/validate';
import type { WebToolDef } from '../../../src/settings/web-doc';
import { createTestDeps, testEnv } from '../../fakes/test-deps';
import { clone, mulberry32, panelAccount, panelApps, panelSnapshot, STRONG_KEY } from '../config/helpers';

const ENV: Env = testEnv({ LINKED_TOKEN_KEY: STRONG_KEY, OUTBOUND_ALLOWLIST: undefined });
const CFG: Config = parseConfig(ENV);
const MADE = Date.UTC(2026, 11, 30, 9, 15);
const WEB = 'w_abcdefghi1';
/** Planted in every bad value: it must be in no reason. */
const PLANT = 'PLANT';

type Obj = Record<string, any>;
type Draft = Omit<ProviderAccountDef, 'passwordRef'>;
const box = (over: Partial<Draft> = {}): Draft => ({
  label: 'Box', kind: 'standard', tag: 'personal', address: 'me@example.org', aliases: [], user: 'me@example.org', smtpUser: null,
  enabled: true, readOnly: false, draftOnly: false,
  mail: { imapHost: 'imap.example.org', smtpHost: 'smtp.example.org', smtpPort: 465, ops: { read: true, write: true, send: true }, folders: {}, serverSavesSent: false },
  calendar: null, contacts: null, ...over,
});
const apple = (user: string): Draft => box({ label: 'Second', kind: 'icloud', address: user, user, mail: null,
  contacts: { root: 'https://contacts.icloud.com/', hosts: [], ops: { read: true, write: false }, book: null } });
const stored = async (id: string, d: Draft): Promise<ProviderAccountDef> => ({ ...d, passwordRef: await accountPasswordRefOf(providerOwner(id, d)) });
const WEB_TOOL: Omit<WebToolDef, 'keyRef'> = {
  name: 'city_weather', description: 'The weather in a city.', enabled: true, effect: 'read', method: 'GET', host: 'api.example.com',
  path: '/v1/places', query: [], headers: [], body: null, args: [], auth: { kind: 'bearer' }, dailyLimit: 100, perMinute: 10, maxChars: 20_000,
};
const RULE = { kind: 'domain', value: 'bank.example', effect: 'block', field: 'any' };
const sec = (items: unknown): { minReader: number; items: unknown } => ({ minReader: 1, items });
const docOf = (sections: Record<string, unknown>): PanelDoc => ({ v: 1, sections }) as unknown as PanelDoc;

/** A document with all nine sections. */
async function full(): Promise<PanelDoc> {
  return docOf({
    apps: sec(await panelApps()), accounts: sec([panelAccount('work', 'ms', { dailyCaps: { send: 5 } })]),
    icloud: sec({ enabled: true, ops: { read: true, write: true, send: false }, readOnly: false, draftOnly: false }),
    policy: sec({ outboundAllowlist: ['friend@example.org'], dailyCaps: { send: 20 }, writableSharedCalendars: [] }),
    tools: sec({ builtin: { mail_search: { hidden: true } }, presets: { quick_send: { base: 'mail_send', description: 'Send.', fixed: {}, blocked: ['bcc'] } } }),
    mailFilter: sec({ defaults: { mode: 'block', rules: [RULE], categories: [], ai: false }, accounts: {}, ai: { model: 'clef-flash', dailyCalls: 10, threshold: 0.4 } }),
    web: sec({ tools: { [WEB]: { ...WEB_TOOL, keyRef: await webKeyRefOf({ id: WEB, host: WEB_TOOL.host }) } }, dailyCalls: 50 }),
    providers: sec({ accounts: { box: await stored('box', box()) }, icloudPassword: null }),
    basics: sec({ icloud: { address: 'me@icloud.com', mailUser: null, calendarUser: 'id@example.org', aliases: [] }, folders: null, connections: 1,
      timeZone: 'Europe/Berlin', switches: { 'contacts.write': false } }),
  });
}

/** The file this gateway would serve for `doc`, changed by `change` (its JSON). */
async function fileOf(doc: PanelDoc | null, change?: (file: Obj) => void): Promise<string> {
  const { unmarked } = await buildSettingsFile(panelSnapshot(doc, 5), MADE, CFG.hostname);
  const o = JSON.parse(finishSettingsFile(unmarked, null)) as Obj;
  change?.(o);
  return JSON.stringify(o);
}
const restore = (file: string): SettingsEdit => ({ kind: 'restore', file });
/** `file` speaks only for `names`. */
const only = (...names: SectionName[]) => (o: Obj): void => {
  o.covers = o.covers.filter((s: SectionName) => names.includes(s));
  for (const s of Object.keys(o.sections)) if (!names.includes(s as SectionName)) delete o.sections[s];
};

async function planOn(snap: SettingsSnapshot, edit: SettingsEdit, prior?: SettingsRevision) {
  return planChange(snap, edit, ENV, CFG, prior);
}
async function ok(doc: PanelDoc | null, edit: SettingsEdit, prior?: SettingsRevision): Promise<PlannedChange> {
  const r = await planOn(panelSnapshot(doc, 5), edit, prior);
  if ('refused' in r) throw new Error(`refused: ${JSON.stringify(r.refused)}`);
  return r;
}
async function refused(doc: PanelDoc | null, edit: unknown): Promise<readonly SettingsProblem[]> {
  const r = await planOn(panelSnapshot(doc, 5), edit as SettingsEdit);
  if (!('refused' in r)) throw new Error(`planned: ${r.summary}`);
  return r.refused;
}
const text = (doc: PanelDoc, name: string): string | null => (Object.hasOwn(doc.sections, name) ? canonicalJson(doc.sections[name]) : null);

afterEach(() => { __setGatewayConfigForTest(null); });

describe('a restore is one planned change', () => {
  it('replaces every section at once: one hash over the whole document, widen, no secret, the file\'s time in the summary', async () => {
    const want = await full();
    const p = await ok(docOf({ icloud: sec({ enabled: false, ops: { read: false, write: false, send: false }, readOnly: true, draftOnly: true }) }), restore(await fileOf(want)));
    expect(canonicalJson(p.next)).toBe(canonicalJson(want));
    expect(p).toMatchObject({ base: 5, direction: 'widen', secretPuts: [], undoOf: null,
      summary: 'Restore settings from a file made 2026-12-30 09:15 UTC, change #5 there' });
    expect(p.hash).toBe(await changeHash(5, want, {}));
    for (const s of ALL_SECTION_NAMES) expect(p.changedPaths.some((x) => x.startsWith(`${s}/`)), s).toBe(true);
  });

  it('needs the passkey by rule, also when it only narrows', async () => {
    const doc = await full();
    const file = await fileOf(doc, (o) => { o.sections.policy.dailyCaps.send = 1; });
    const p = await ok(doc, restore(file));
    expect(p.changedPaths).toEqual(['policy/dailyCaps/send']);
    expect(classifyChange(ENV, CFG, validateDoc(doc), validateDoc(p.next))).toBe('narrow');
    expect(p.direction).toBe('widen');
  });

  it('a covered section the file does not have goes; one it does not cover, and an unknown one, stay word for word', async () => {
    const cur = await full();
    cur.sections.later = { minReader: 9, items: { x: [1] } };
    const p = await ok(cur, restore(await fileOf(docOf({ policy: sec({ outboundAllowlist: [], dailyCaps: {}, writableSharedCalendars: [] }) }),
      only('policy', 'web', 'basics'))));
    expect(Object.hasOwn(p.next.sections, 'web')).toBe(false);
    expect(Object.hasOwn(p.next.sections, 'basics')).toBe(false);
    for (const s of ['apps', 'accounts', 'icloud', 'tools', 'mailFilter', 'providers', 'later']) expect(text(p.next, s), s).toBe(text(cur, s));
  });

  it('what is stored already changes nothing', async () => {
    const doc = await full();
    expect(await refused(doc, restore(await fileOf(doc)))).toEqual([{ code: 'settings_no_change' }]);
  });

  it('is the one edit besides an undo that replaces a stored text this code cannot read', async () => {
    const v = parseStoredDoc('[]');
    const broken: SettingsSnapshot = { rev: 7, doc: v.doc, problems: v.problems, source: 'store', view: v.view, at: 1 };
    expect(await planOn(broken, { kind: 'mf.off' })).toEqual({ refused: [{ code: 'settings_doc_invalid' }] });
    const want = await full();
    const p = await planOn(broken, restore(await fileOf(want)));
    if ('refused' in p) throw new Error(JSON.stringify(p.refused));
    expect(canonicalJson(p.next)).toBe(canonicalJson(want));
    expect(p).toMatchObject({ base: 7, direction: 'widen' });
    for (const s of ALL_SECTION_NAMES) expect(partVerdicts(ENV, CFG, v, validateDoc(p.next))[s]).toBe('widen');
  });

  it('over a stored text this code cannot read, a file that leaves a part out is refused: it would drop it, not keep it', async () => {
    const v = parseStoredDoc('[]');
    const broken: SettingsSnapshot = { rev: 7, doc: v.doc, problems: v.problems, source: 'store', view: v.view, at: 1 };
    const why = { refused: [{ code: 'restore_invalid', field: 'covers', reason: 'not_all_covered' }] };
    for (const left of ALL_SECTION_NAMES) {
      const file = await fileOf(await full(), only(...ALL_SECTION_NAMES.filter((s) => s !== left)));
      expect(await planOn(broken, restore(file)), left).toEqual(why);
    }
    // Over settings that can be read, the same file is planned and keeps what it leaves out.
    const file = await fileOf(await full(), (o) => { only('policy')(o); o.sections.policy.dailyCaps.send = 1; });
    await ok(await full(), restore(file));
  });

  it('is refused while the settings are off or cannot be read', async () => {
    const snap = panelSnapshot(await full(), 5);
    const file = await fileOf(await full());
    expect(await planOn({ ...snap, source: 'off' }, restore(file))).toEqual({ refused: [{ code: 'settings_off' }] });
    expect(await planOn({ ...snap, source: 'unavailable' }, restore(file))).toEqual({ refused: [{ code: 'settings_unavailable' }] });
  });

  it('its undo brings the previous document back whole, and is judged by the classifier like every undo', async () => {
    const before = await full();
    const wide = await ok(before, restore(await fileOf(before, (o) => { o.sections.policy.dailyCaps = {}; })));
    const tight = await ok(before, restore(await fileOf(before, (o) => { o.sections.policy.dailyCaps.send = 1; })));
    const prior: SettingsRevision = { rev: 4, at: 1, doc: canonicalJson(before), summary: 's', undoOf: null };
    for (const [p, direction] of [[wide, 'narrow'], [tight, 'widen']] as const) {
      const undo = await ok(p.next, { kind: 'undo', rev: 5 }, prior);
      expect(canonicalJson(undo.next)).toBe(canonicalJson(before));
      expect(undo.direction).toBe(direction);
      expect(undo.direction).toBe(classifyChange(ENV, CFG, validateDoc(p.next), validateDoc(before)));
    }
  });
});

describe('whatever a single edit refuses, a restore refuses (R4)', () => {
  // name, the edit, the same content in the file. Both start from full().
  const rows: readonly (readonly [string, unknown, (s: Obj) => void])[] = [
    ['an app with a bad authority', { kind: 'app.put', id: 'ms', app: { provider: 'microsoft', label: 'M', clientId: 'abc', authority: 'bad_PLANT' }, secret: 'fake-secret-1' },
      (s) => { s.apps.ms.authority = 'bad_PLANT'; }],
    ['an app with a bad id', { kind: 'app.put', id: 'PLANT', app: { provider: 'google', label: 'M', clientId: 'abc', authority: 'google' }, secret: 'fake-secret-1' },
      (s) => { s.apps.PLANT = clone(s.apps.google); }],
    ['an account whose app is not there', { kind: 'account.add', account: panelAccount('extra', 'nope') }, (s) => { s.accounts.push(panelAccount('extra', 'nope')); }],
    ['an app that is still in use', { kind: 'app.remove', id: 'ms' }, (s) => { delete s.apps.ms; }],
    ['an account named icloud', { kind: 'account.add', account: panelAccount('icloud', 'ms') }, (s) => { s.accounts.push(panelAccount('icloud', 'ms')); }],
    ['one id twice', { kind: 'account.add', account: panelAccount('work', 'ms') }, (s) => { s.accounts.push(panelAccount('work', 'ms')); }],
    ['the id of an account at another provider', { kind: 'account.add', account: panelAccount('box', 'ms') }, (s) => { s.accounts.push(panelAccount('box', 'ms')); }],
    ['an account limit out of range', { kind: 'account.update', id: 'work', patch: { dailyCaps: { send: 1e6 } } }, (s) => { s.accounts[0].dailyCaps.send = 1e6; }],
    ['bad iCloud switches', { kind: 'icloud.set', switches: { enabled: 'PLANT' } }, (s) => { s.icloud = { enabled: 'PLANT' }; }],
    ['a send list entry that is no address', { kind: 'policy.set', patch: { outboundAllowlist: ['PLANT'] } }, (s) => { s.policy.outboundAllowlist = ['PLANT']; }],
    ['a shared calendar that is no id', { kind: 'policy.set', patch: { writableSharedCalendars: ['PLANT'] } }, (s) => { s.policy.writableSharedCalendars = ['PLANT']; }],
    ['a tool name that is taken', { kind: 'tool.set', base: 'mail_get', name: 'quick_send' }, (s) => { s.tools.builtin.mail_get = { name: 'quick_send' }; }],
    ['a tool with the name of a web tool', { kind: 'tool.set', base: 'mail_get', name: 'city_weather' }, (s) => { s.tools.builtin.mail_get = { name: 'city_weather' }; }],
    ['a description that is refused', { kind: 'tool.set', base: 'mail_get', description: 'a\u0000PLANT' }, (s) => { s.tools.builtin.mail_get = { description: 'a\u0000PLANT' }; }],
    ['a preset with a key its tool has not', { kind: 'preset.put', name: 'other_send', preset: { base: 'mail_send', description: 'Send.', fixed: { nope: 1 }, blocked: [] } },
      (s) => { s.tools.presets.other_send = { base: 'mail_send', description: 'Send.', fixed: { nope: 1 }, blocked: [] }; }],
    ['a filter rule that matches nothing', { kind: 'mf.rule.add', account: '*', rule: { kind: 'domain', value: 'not a PLANT', effect: 'block' } },
      (s) => { s.mailFilter.defaults.rules.push({ kind: 'domain', value: 'not a PLANT', effect: 'block', field: 'any' }); }],
    ...['All Mail', 'a//b', 'a /b', 'a/ /b'].map((value) => [`a block rule for the folder “${value}”`,
      { kind: 'mf.rule.add', account: '*', rule: { kind: 'folder', value, effect: 'block' } },
      (s: Obj) => { s.mailFilter.defaults.rules.push({ kind: 'folder', value, effect: 'block' }); }] as const),
    ['a rule for “All Mail” in one account\'s own filter',
      { kind: 'mf.rule.add', account: '*', rule: { kind: 'folder', value: 'All Mail', effect: 'block' } },
      (s) => { s.mailFilter.accounts.work = { mode: 'block', rules: [{ kind: 'folder', value: 'All Mail', effect: 'block' }], categories: [], ai: false }; }],
    ['a filter budget out of range', { kind: 'mf.global.set', dailyCalls: 1e9 }, (s) => { s.mailFilter.ai.dailyCalls = 1e9; }],
    ['a web tool for this gateway itself', { kind: 'web.put', id: WEB, create: false, tool: { ...WEB_TOOL, host: 'bridge.test' }, key: 'fake-key-123' },
      (s) => { s.web.tools[WEB].host = 'bridge.test'; }],
    ['a web tool with the name of a built-in tool', { kind: 'web.put', id: WEB, create: false, tool: { ...WEB_TOOL, name: 'mail_send' } }, (s) => { s.web.tools[WEB].name = 'mail_send'; }],
    ['a web limit out of range', { kind: 'web.global', dailyCalls: -1 }, (s) => { s.web.dailyCalls = -1; }],
    ['an account at this gateway itself', { kind: 'provider.put', id: 'box', create: false, account: box({ mail: { ...box().mail!, imapHost: 'bridge.test' } }), password: 'fake pass' },
      (s) => { s.providers.accounts.box.mail.imapHost = 'bridge.test'; }],
    ['one mailbox twice', { kind: 'provider.put', id: 'two', create: true, account: box(), password: 'fake pass' }, (s) => { s.providers.accounts.two = clone(s.providers.accounts.box); }],
    ['the own iCloud account as a second one', { kind: 'provider.put', id: 'two', create: true, account: apple('me@me.com'), password: 'fake pass' },
      (s) => { s.providers.accounts.two = apple('me@me.com'); }],
    ['an iCloud address that is none', { kind: 'basics.icloud', identity: { address: 'PLANT', mailUser: null, calendarUser: null, aliases: [] } }, (s) => { s.basics.icloud.address = 'PLANT'; }],
    ['four connections', { kind: 'basics.connections', connections: 4 }, (s) => { s.basics.connections = 4; }],
    ['a time zone that is none', { kind: 'basics.timeZone', timeZone: 'PLANT/Zone' }, (s) => { s.basics.timeZone = 'PLANT/Zone'; }],
    ['a switch that is none', { kind: 'basics.switch', name: 'mail.PLANT', on: true }, (s) => { s.basics.switches['mail.PLANT'] = true; }],
  ];

  it.each(rows)('%s', async (_name, edit, change) => {
    const doc = await full();
    await refused(doc, edit);
    // Over the same document, over nothing, and beside other good changes.
    for (const cur of [doc, null]) {
      const why = await refused(cur, restore(await fileOf(doc, (o) => { o.sections.icloud.enabled = false; change(o.sections); })));
      expect(why.length).toBeGreaterThan(0);
      expect(why.length).toBeLessThanOrEqual(20);
      expect(why.map((p) => p.code)).not.toContain('settings_no_change');
      expect(JSON.stringify(why)).not.toContain(PLANT);
      expect(new Set(why.map((p) => canonicalJson(p))).size).toBe(why.length);
    }
  });

  it('a filter rule that is stored already stays, although the form would refuse it now', async () => {
    const doc = await full();
    (doc.sections as Obj).mailFilter.items.defaults.rules.push({ kind: 'folder', value: 'a//b', effect: 'block' });
    await ok(doc, restore(await fileOf(doc, (o) => { o.sections.policy.dailyCaps.send = 1; })));
    // An account that gets its own copy of what applies to it brings no new rule.
    await ok(doc, restore(await fileOf(doc, (o) => { o.sections.mailFilter.accounts.work = clone(o.sections.mailFilter.defaults); })));
    const why = await refused(await full(), restore(await fileOf(doc)));
    expect(why).toEqual([{ code: 'mail_filter_invalid', section: 'mailFilter', field: 'value', reason: 'folder_path' }]);
  });

  it('a dropped entry in a covered section is a reason even when the very same one is stored', async () => {
    const doc = await full();
    const items = (doc.sections as Obj).web.items;
    items.tools.w_abcdefghi2 = { ...items.tools[WEB], name: 'mail_send' };
    expect(validateDoc(clone(doc)).problems.map((p) => p.code)).toEqual(['web_tool_dropped']);
    // Kept, it is no reason; brought by the file, it is.
    await ok(doc, restore(await fileOf(await full(), (o) => { only('policy')(o); o.sections.policy.dailyCaps.send = 1; })));
    const why = await refused(doc, restore(await fileOf(await full(), (o) => {
      o.sections.web.tools.w_abcdefghi2 = { ...o.sections.web.tools[WEB], name: 'mail_send' };
    })));
    expect(why.some((p) => p.code === 'web_tool_dropped' && p.webTool === 'w_abcdefghi2')).toBe(true);
  });

  it('a kept section may not get worse: a web tool that would lose its name to a restored preset', async () => {
    const why = await refused(await full(), restore(await fileOf(await full(), (o) => {
      only('tools')(o);
      o.sections.tools.presets.city_weather = o.sections.tools.presets.quick_send;
    })));
    expect(why).toEqual([expect.objectContaining({ code: 'web_tool_dropped', webTool: WEB })]);
  });

  it('one mailbox stays one account, whichever part the file covers (R13)', async () => {
    const cur = await full();
    (cur.sections as Obj).providers.items.accounts.two = await stored('two', apple('second@icloud.com'));
    const own = { code: 'provider_duplicate', section: 'providers', account: 'two', field: 'user', reason: 'own_icloud' };
    expect(await refused(cur, restore(await fileOf(cur, (o) => { only('basics')(o); o.sections.basics.icloud.address = 'second@mac.com'; })))).toEqual([own]);
    expect(await refused(await full(), restore(await fileOf(cur, (o) => {
      only('providers')(o);
      o.sections.providers.accounts.two = apple('me@icloud.com');
    })))).toEqual([own]);
    // Without a panel identity the config file's counts (owner@icloud.com).
    const file = await fileOf(cur, (o) => { delete o.sections.basics; o.sections.providers.accounts.two = apple('owner@icloud.com'); });
    expect(await refused(cur, restore(file))).toEqual([own]);
  });

  it('a kept section that cannot be read stops a change of what is judged together with it', async () => {
    const cur = await full();
    (cur.sections as Obj).providers = { minReader: 2, items: {} };
    const change = async (section: SectionName, f: (s: Obj) => void) => fileOf(await full(), (o) => { only(section)(o); f(o.sections); });
    expect(await refused(cur, restore(await change('accounts', (s) => { s.accounts.push(panelAccount('extra', 'ms')); }))))
      .toEqual([{ code: 'settings_section_unreadable', section: 'providers' }]);
    expect(await refused(cur, restore(await change('basics', (s) => { s.basics.connections = 3; }))))
      .toEqual([{ code: 'settings_section_unreadable', section: 'providers' }]);
    const p = await ok(cur, restore(await change('policy', (s) => { s.policy.dailyCaps.send = 1; })));
    expect(p.next.sections.providers).toEqual({ minReader: 2, items: {} });
  });

  it('the budgets hold absolutely, also when the restore makes the group smaller', async () => {
    const list = Array.from({ length: 200 }, (_, n) => `${'a'.repeat(50)}${n}@${'b'.repeat(60)}.example.org`);
    const accounts = (n: number) => Array.from({ length: n }, (_, i) => panelAccount(`acct${i}`, 'ms', { outboundAllowlist: list }));
    const doc = (n: number): PanelDoc => docOf({ apps: sec(apps), accounts: sec(accounts(n)) });
    const apps = await panelApps();
    expect(await refused(null, restore(await fileOf(doc(20))))).toEqual([{ code: 'section_budget', section: 'accounts' }]);
    expect(await refused(doc(22), restore(await fileOf(doc(20))))).toEqual([{ code: 'section_budget', section: 'accounts' }]);
    await ok(null, restore(await fileOf(doc(5))));
  });

  it('a result no set of accounts can be built from is refused', async () => {
    const file = await fileOf(await full());
    __setGatewayConfigForTest({ version: 'broken' });
    expect(await refused(null, restore(file))).toEqual([{ code: 'restore_invalid', field: '', reason: 'model_invalid' }]);
  });

  it('text that is no settings file is refused as a file', async () => {
    for (const bad of ['', '{', '[]', '{}', 'PLANT', 7, undefined]) {
      const why = await refused(await full(), { kind: 'restore', file: bad });
      expect(why.every((p) => p.code === 'restore_invalid'), String(bad)).toBe(true);
      expect(JSON.stringify(why)).not.toContain(PLANT);
    }
  });
});

describe('partVerdicts (R7)', () => {
  it('PROPERTY: each part\'s verdict is the classifier\'s on that part alone; no loosening hides from all of them', async () => {
    const f = clone(await full()).sections as Obj;
    const vary = (name: SectionName, change: (items: any) => void): unknown => { const s = clone(f[name]) as Obj; change(s.items); return s; };
    const variants: Readonly<Record<SectionName, readonly unknown[]>> = {
      apps: [undefined, f.apps, vary('apps', (i) => { i.ms.label = 'Other'; }), vary('apps', (i) => { delete i.google; })],
      accounts: [undefined, f.accounts, vary('accounts', (i) => { i[0].enabled = false; }), vary('accounts', (i) => { delete i[0].dailyCaps; })],
      icloud: [undefined, f.icloud, vary('icloud', (i) => { i.readOnly = true; }), vary('icloud', (i) => { i.ops.send = true; })],
      policy: [undefined, f.policy, vary('policy', (i) => { i.outboundAllowlist = []; }), vary('policy', (i) => { i.dailyCaps.send = 99; })],
      tools: [undefined, f.tools, vary('tools', (i) => { i.builtin = {}; }), vary('tools', (i) => { i.presets = {}; })],
      mailFilter: [undefined, f.mailFilter, vary('mailFilter', (i) => { i.defaults.rules.push({ kind: 'subject', value: 'invoice', effect: 'block' }); })],
      web: [undefined, f.web, vary('web', (i) => { i.tools[WEB].enabled = false; }), vary('web', (i) => { i.dailyCalls = 500; })],
      providers: [undefined, f.providers, vary('providers', (i) => { i.accounts.box.draftOnly = true; }), vary('providers', (i) => { i.accounts.box.address = 'x@example.org'; })],
      basics: [undefined, f.basics, vary('basics', (i) => { i.timeZone = 'UTC'; }), vary('basics', (i) => { i.switches = {}; }), { minReader: 2, items: {} }],
    };
    const rng = mulberry32(34);
    const pick = (name: SectionName): unknown => variants[name][Math.floor(rng() * variants[name].length)];
    const random = (from?: PanelDoc): PanelDoc => {
      const s: Record<string, unknown> = {};
      for (const name of ALL_SECTION_NAMES) {
        const v = from !== undefined && rng() < 0.6 ? from.sections[name] : pick(name);
        if (v !== undefined) s[name] = clone(v);
      }
      return docOf(s);
    };
    const seen = { same: 0, narrow: 0, widen: 0 };
    for (let i = 0; i < 150; i++) {
      const a = random();
      const b = random(a);
      const cur = validateDoc(clone(a));
      const next = validateDoc(clone(b));
      const verdicts = partVerdicts(ENV, CFG, cur, next);
      for (const name of ALL_SECTION_NAMES) {
        const x = text(a, name);
        const y = text(b, name);
        const one = clone(a);
        if (y === null) delete (one.sections as Obj)[name];
        else (one.sections as Obj)[name] = clone(b.sections[name]);
        const want = x === null && y === null ? undefined : x === y ? 'same' : classifyChange(ENV, CFG, validateDoc(clone(a)), validateDoc(one));
        expect(verdicts[name], `${name} ${i}`).toBe(want);
        if (want !== undefined) seen[want]++;
      }
      if (classifyChange(ENV, CFG, cur, next) === 'widen') expect(Object.values(verdicts), canonicalJson({ a, b })).toContain('widen');
    }
    for (const n of Object.values(seen)) expect(n).toBeGreaterThan(20);
  });

  it('from an empty store, and with an overlay Config', async () => {
    const next = validateDoc(await full());
    const v = partVerdicts(ENV, CFG, parseStoredDoc(''), next);
    expect(v).toMatchObject({ accounts: 'widen', apps: 'widen', providers: 'widen', web: 'widen', basics: 'widen', mailFilter: 'narrow' });
    expect(partVerdicts(ENV, CFG, next, next)).toEqual(Object.fromEntries(ALL_SECTION_NAMES.map((s) => [s, 'same'])));
  });
});

describe('applying a restore', () => {
  const SESSION: OwnerSession = { csrf: 'c', tokenHash: 'h'.repeat(64), expiresAt: 0, actionKey: 'k' };
  const PROOF = { challenge: 'x', assertion: {}, ipKey: 'ip' } as unknown as StepUpProof;
  beforeEach(() => { resetSettingsCache(); vi.mocked(verifyStepUp).mockClear(); });
  afterEach(() => { resetSettingsCache(); });

  it('one compare-and-set revision, the passkey bound to its hash; a reader sees the old filter until then, the new one after (R8)', async () => {
    const t = createTestDeps({ env: { LINKED_TOKEN_KEY: STRONG_KEY, OUTBOUND_ALLOWLIST: undefined } });
    expect((await t.state.settingsApply(0, canonicalJson(await full()), 'seed', null)).ok).toBe(true);
    const file = await fileOf(await full(), (o) => { o.sections.mailFilter.defaults.rules[0].value = 'other.example'; o.sections.policy.dailyCaps.send = 30; });
    const filter = async (): Promise<string> => canonicalJson((await loadSettings(t.deps, 'cid')).view.mailFilter);
    const p = await planChange(await loadSettings(t.deps, 'cid'), restore(file), t.deps.env, t.deps.cfg);
    if ('refused' in p) throw new Error(JSON.stringify(p.refused));
    expect(await filter()).toContain('bank.example');

    expect(await applyChange(t.deps, p, null, SESSION)).toEqual({ refused: 'stepup_required' });
    t.state.calls.length = 0;
    expect(await applyChange(t.deps, p, PROOF, SESSION)).toEqual({ rev: 2 });
    expect(vi.mocked(verifyStepUp).mock.calls.at(-1)?.[2]).toBe(p.hash);
    expect(t.state.calls.filter((c) => c.method === 'settingsApply')).toHaveLength(1);
    expect(t.state.calls.filter((c) => c.method === 'secretPut')).toHaveLength(0);
    expect(await filter()).toContain('other.example');
    expect(await filter()).not.toContain('bank.example');
    const line = JSON.stringify(t.records().filter((r) => r.event === 'owner_settings'));
    expect(line).toContain('policy/dailyCaps/send');
    expect(line).not.toMatch(/other\.example|pyramid-settings/);
  });

  it('a change made in between is a conflict: the confirmed hash is for another base', async () => {
    const t = createTestDeps({ env: { LINKED_TOKEN_KEY: STRONG_KEY, OUTBOUND_ALLOWLIST: undefined } });
    await t.state.settingsApply(0, canonicalJson(await full()), 'seed', null);
    const p = await planChange(await loadSettings(t.deps, 'cid'), restore(await fileOf(null)), t.deps.env, t.deps.cfg);
    if ('refused' in p) throw new Error(JSON.stringify(p.refused));
    const other = await full();
    (other.sections as Obj).policy.items.dailyCaps.send = 2;
    expect((await t.state.settingsApply(1, canonicalJson(other), 'other', null)).ok).toBe(true);
    expect(await applyChange(t.deps, p, PROOF, SESSION)).toEqual({ conflict: 2 });
  });
});
