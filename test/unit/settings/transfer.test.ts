// The settings file (Run 2, S5b; src/settings/transfer.ts). DOWNLOAD: what is in it, what is left out and named, and that
// restoring it gives the same document (a fixed one with every section, and random sub-sets). UPLOAD: hostile input is refused by
// codes alone (R3, R9), whatever a single edit refuses is refused in a file (R4), and a secret's name is computed from the entry's
// own destination, never read from the file (R5). THE MARK (R10): settingsFileMark. Fake names and secrets only.
import { describe, expect, it } from 'vitest';
import type { Env } from '../../../src/core/env';
import { ICLOUD_PANEL_LOGIN } from '../../../src/core/provider-endpoints';
import { accountPasswordRefOf, settingsFileMark, webKeyRefOf } from '../../../src/core/secrets';
import { ALL_SECTION_NAMES, canonicalJson, emptyDoc, type PanelDoc, type SettingsProblem } from '../../../src/settings/doc';
import { providerOwner, type ProviderAccountDef } from '../../../src/settings/provider-doc';
import {
  MAX_SETTINGS_FILE_BYTES, buildSettingsFile, finishSettingsFile, needsOf, parseSettingsFile, restoreProblems, restoredDoc,
  type SettingsFile,
} from '../../../src/settings/transfer';
import { validateDoc } from '../../../src/settings/validate';
import { providerDef } from '../../fakes/fake-providers';
import { webToolOf } from '../../fakes/fake-web';
import { testEnv } from '../../fakes/test-deps';
import { GOOGLE_CLIENT_ID, mulberry32, panelAccount, panelApps, panelDoc, panelSnapshot, STRONG_KEY } from '../config/helpers';

const HOST = 'bridge.test';
const NOW = Date.UTC(2026, 11, 31, 12, 0, 0);
const WEB = 'w_aaaaaaaaaa';
type Obj = Record<string, unknown>;

async function webDef(id: string, over: Obj = {}): Promise<Obj> {
  const { id: _id, ...def } = webToolOf({ id });
  return { ...def, auth: { kind: 'bearer' }, keyRef: await webKeyRefOf({ id, host: String(over.host ?? def.host) }), ...over };
}
async function accountDef(id: string, over: Partial<ProviderAccountDef> = {}): Promise<ProviderAccountDef> {
  const def = providerDef(over);
  return { ...def, passwordRef: await accountPasswordRefOf(providerOwner(id, def)) };
}

/** A stored document with something in every section. */
async function fullDoc(): Promise<PanelDoc> {
  const sec = (items: unknown): unknown => ({ minReader: 1, items });
  return panelDoc({
    apps: await panelApps(), accounts: [panelAccount('work', 'ms', { dailyCaps: { send: 5 } }), panelAccount('gmail', 'google', { enabled: false })],
    icloud: { enabled: true, ops: { read: true, write: true, send: false }, readOnly: false, draftOnly: true },
    policy: { outboundAllowlist: ['friend@example.org'], dailyCaps: { send: 20 }, writableSharedCalendars: [] },
    extra: {
      tools: sec({ builtin: { mail_search: { name: 'find_mail', formerNames: ['look_mail'] }, mail_send: { hidden: true } },
        presets: { find_bills: { base: 'mail_search', description: 'Finds bills.', fixed: { subject: 'bill' }, blocked: [] } } }),
      mailFilter: sec({ defaults: { mode: 'block', rules: [{ kind: 'domain', value: 'bank.example', effect: 'block', field: 'from' }], categories: ['medical'], ai: false },
        accounts: { work: { mode: 'block', rules: [], categories: [], ai: false } }, ai: { model: 'clef-flash', dailyCalls: 2_000, threshold: 0.4 } }),
      web: sec({ tools: { [WEB]: await webDef(WEB), w_bbbbbbbbbb: await webDef('w_bbbbbbbbbb', { name: 'open_info', auth: { kind: 'none' }, keyRef: null }) }, dailyCalls: null }),
      providers: sec({ accounts: { fastmail: await accountDef('fastmail') }, icloudPassword: { ref: await accountPasswordRefOf(ICLOUD_PANEL_LOGIN) } }),
      basics: sec({ icloud: { address: 'panel@icloud.com', mailUser: 'panel', calendarUser: null, aliases: [] }, folders: {}, connections: 3,
        timeZone: 'Europe/Berlin', switches: { 'contacts.write': false } }),
    },
  });
}

async function download(doc: PanelDoc | null, rev = 7): Promise<{ text: string; json: Obj; unmarked: string; leftOut: { sections: string[]; entries: string[] } }> {
  const { unmarked, leftOut } = await buildSettingsFile(panelSnapshot(doc, rev), NOW, HOST);
  const text = finishSettingsFile(unmarked, null);
  return { text, json: JSON.parse(text) as Obj, unmarked, leftOut };
}
function parsed(text: string): { file: SettingsFile; canonical: string; unmarked: string } {
  const r = parseSettingsFile(text);
  if ('refused' in r) throw new Error(`refused: ${JSON.stringify(r.refused)}`);
  return r;
}
function refusal(v: unknown): SettingsProblem[] {
  const r = parseSettingsFile(typeof v === 'string' ? v : JSON.stringify(v));
  if (!('refused' in r)) throw new Error('not refused');
  expect(r.refused.length).toBeGreaterThan(0);
  return r.refused;
}
const code = (reason: string, field = ''): SettingsProblem => ({ code: 'restore_invalid', field, reason });
/** A file with these sections, covering them. */
const fileOf = (sections: Obj, over: Obj = {}): Obj => ({
  format: 'pyramid-settings', version: 1, exportedAt: '2026-12-31T12:00:00.000Z', from: { hostname: HOST, revision: 7 }, covers: Object.keys(sections), sections, ...over,
});
const CTX = { publicHostname: HOST, icloudUsers: ['owner@icloud.com'], deploymentIds: new Set(['icloud']) };
/** The problems of restoring `f` over `cur`. */
async function judged(f: Obj, cur: PanelDoc = emptyDoc(), ctx: Partial<typeof CTX> = {}): Promise<SettingsProblem[]> {
  const { file } = parsed(JSON.stringify(f));
  return restoreProblems(file, validateDoc(cur), validateDoc(await restoredDoc(file, cur)), { ...CTX, ...ctx });
}
const without = (o: Obj, k: string): Obj => Object.fromEntries(Object.entries(o).filter(([x]) => x !== k));

describe('download', () => {
  it('has every section, no reference and no secret\'s name, and says what is needed', async () => {
    const doc = await fullDoc();
    expect(validateDoc(doc).problems).toEqual([]);
    const { text, json, leftOut } = await download(doc);
    expect(leftOut).toEqual({ sections: [], entries: [] });
    expect(Object.keys(json)).toEqual(['format', 'version', 'about', 'exportedAt', 'from', 'covers', 'sections', 'needs', 'mark']);
    expect(json).toMatchObject({ format: 'pyramid-settings', version: 1, exportedAt: '2026-12-31T12:00:00.000Z', from: { hostname: HOST, revision: 7 }, mark: null });
    expect(json.covers).toEqual([...ALL_SECTION_NAMES]);
    expect(Object.keys(json.sections as Obj).sort()).toEqual([...ALL_SECTION_NAMES].sort());
    expect(text).not.toMatch(/secretRef|keyRef|passwordRef|minReader|"(?:app|tool|acct):[a-z]/);
    expect(((json.sections as Obj).providers as Obj).icloudPassword).toBe(true);
    expect(json.needs).toEqual([
      { kind: 'app-secret', id: 'ms', label: 'Microsoft' }, { kind: 'app-secret', id: 'google', label: 'Google' },
      { kind: 'sign-in', id: 'work', label: 'WORK' }, { kind: 'sign-in', id: 'gmail', label: 'GMAIL' },
      { kind: 'icloud-password', id: 'icloud', label: 'iCloud' }, { kind: 'account-password', id: 'fastmail', label: 'Fastmail' },
      { kind: 'web-key', id: WEB, label: 'place_info' },
    ]);
    expect(text.endsWith('}\n')).toBe(true);
  });

  it('restoring it gives the same document: over itself, over nothing, and over another one', async () => {
    const doc = await fullDoc();
    const { text } = await download(doc);
    for (const cur of [doc, emptyDoc(), panelDoc({ policy: { outboundAllowlist: [], dailyCaps: {}, writableSharedCalendars: [] } })]) {
      const next = await restoredDoc(parsed(text).file, cur);
      expect(canonicalJson(next)).toBe(canonicalJson(doc));
      expect(restoreProblems(parsed(text).file, validateDoc(cur), validateDoc(next), CTX)).toEqual([]);
    }
  });

  it('for random sets of sections; a missing one is covered, so restoring removes it', async () => {
    const full = await fullDoc();
    const rng = mulberry32(0x5b30);
    for (let n = 0; n < 60; n++) {
      const sections = Object.fromEntries(Object.entries(full.sections).filter(([name]) => name !== 'accounts' && rng() < 0.5));
      if (sections.apps !== undefined && rng() < 0.5) sections.accounts = full.sections.accounts;
      const doc = { v: 1, sections } as PanelDoc;
      const { text, json } = await download(doc);
      expect(json.covers).toEqual([...ALL_SECTION_NAMES]);
      expect(canonicalJson(await restoredDoc(parsed(text).file, full))).toBe(canonicalJson(doc));
    }
    const { json } = await download(null);
    expect(json).toMatchObject({ covers: [...ALL_SECTION_NAMES], sections: {}, needs: [], from: { revision: 0 } });
  });

  it('leaves out and names what this version cannot use; it stays stored after a restore of the sections it cannot read', async () => {
    const doc = await fullDoc();
    const s = doc.sections as Record<string, { minReader: number; items: Obj }>;
    (s.web!.items.tools as Obj).w_cccccccccc = await webDef('w_cccccccccc', { name: 'home_info', host: HOST });
    (s.web!.items.tools as Obj).w_dddddddddd = { ...(await webDef('w_dddddddddd', { name: 'bad_info' })), method: 'BREW' };
    (s.providers!.items.accounts as Obj).broken = { ...(await accountDef('broken')), mail: 'x' };
    (s.accounts!.items as unknown as unknown[]).push(panelAccount('lost', 'noapp'));
    s.mailFilter = { minReader: 2, items: { later: 'canary-later' } };
    (doc.sections as Obj).future = { minReader: 1, items: { x: 'canary-future' } };
    const { text, json, leftOut } = await download(doc);
    expect(leftOut.sections).toEqual(['mailFilter', 'future']);
    expect(leftOut.entries.sort()).toEqual(['Account broken', 'Account lost', 'Web tool w_cccccccccc', 'Web tool w_dddddddddd']);
    expect(json.covers).not.toContain('mailFilter');
    expect(text).not.toMatch(/canary|w_cccccccccc|w_dddddddddd|broken|"lost"/);
    const next = await restoredDoc(parsed(text).file, doc);
    expect(next.sections.mailFilter).toEqual(s.mailFilter);
    expect((next.sections as Obj).future).toEqual((doc.sections as Obj).future);
  });

  it('without readable apps the sign-in accounts are not covered, so a restore does not remove them', async () => {
    const doc = await fullDoc();
    (doc.sections.apps as { minReader: number }).minReader = 9;
    const { json, leftOut } = await download(doc);
    expect(leftOut.sections).toEqual(['apps', 'accounts']);
    expect(json.covers).toEqual(ALL_SECTION_NAMES.filter((x) => x !== 'apps' && x !== 'accounts'));
    expect((json.needs as { kind: string }[]).map((n) => n.kind)).not.toContain('sign-in');
  });

  it('is refused unless the store answered', async () => {
    const snap = panelSnapshot(await fullDoc());
    for (const source of ['off', 'unavailable'] as const) await expect(buildSettingsFile({ ...snap, source }, NOW, HOST)).rejects.toMatchObject({ code: 'internal' });
  });

  it('a large document still fits: less indentation, the same content', async () => {
    const list = Array.from({ length: 200 }, (_, i) => `someone.number.${i}@a-rather-long-name.example.org`);
    const accounts = Array.from({ length: 32 }, (_, i) => panelAccount(`acct-${i}`, 'ms', { outboundAllowlist: list }));
    const { unmarked } = await buildSettingsFile(panelSnapshot(panelDoc({ apps: await panelApps(), accounts })), NOW, HOST);
    const big = JSON.parse(unmarked) as Obj;
    big.needs = Array.from({ length: 200_000 }, () => 1);
    const text = finishSettingsFile(canonicalJson(big), 'ab'.repeat(32));
    expect(new TextEncoder().encode(text).length).toBeLessThanOrEqual(MAX_SETTINGS_FILE_BYTES);
    expect(parsed(text).unmarked).toBe(canonicalJson(big));
  });
});

describe('the mark', () => {
  it('is of the canonical text: white space and member order do not change it, any value does', async () => {
    const env = testEnv({ LINKED_TOKEN_KEY: STRONG_KEY });
    const { unmarked } = await download(await fullDoc());
    const mark = await settingsFileMark(env, unmarked);
    expect(mark).toMatch(/^[0-9a-f]{64}$/);
    const text = finishSettingsFile(unmarked, mark);
    const p = parsed(text);
    expect(p.file.mark).toBe(mark);
    expect(p.unmarked).toBe(unmarked);
    expect(parsed(p.canonical)).toEqual(p);
    expect(parsed(`\uFEFF${JSON.stringify(JSON.parse(text), null, 7)}`)).toEqual(p);
    const changed = parsed(text.replace('Europe/Berlin', 'Europe/Paris'));
    expect(await settingsFileMark(env, changed.unmarked)).not.toBe(mark);
    expect(await settingsFileMark(testEnv({ LINKED_TOKEN_KEY: `${STRONG_KEY}x` }), unmarked)).not.toBe(mark);
    for (const key of [undefined, '', 'weak']) expect(await settingsFileMark(testEnv({ LINKED_TOKEN_KEY: key } as Partial<Env>), unmarked)).toBeNull();
  });
});

describe('a file that is none', () => {
  it('is refused by a code: size, JSON, depth, format, version, sections, members', () => {
    expect(refusal(`"${'x'.repeat(MAX_SETTINGS_FILE_BYTES)}"`)).toEqual([code('too_large')]);
    // Within the limit in characters, over it in bytes.
    expect(refusal(`"${'é'.repeat(MAX_SETTINGS_FILE_BYTES / 2)}"`)).toEqual([code('too_large')]);
    for (const t of ['', '{', 'nope', `${JSON.stringify(fileOf({}))} x`]) expect(refusal(t), t).toEqual([code('not_json')]);
    expect(refusal(`${'['.repeat(70)}${']'.repeat(70)}`)).toEqual([code('too_deep')]);
    for (const v of [null, [], 7, '"x"', {}, { format: 'other' }]) expect(refusal(v)).toEqual([code('not_settings_file')]);
    expect(refusal(fileOf({}, { version: 2, later: true }))).toEqual([code('newer_version')]);
    for (const version of [0, 1.5, '1', null]) expect(refusal(fileOf({}, { version }))).toEqual([code('shape', 'version')]);
    expect(refusal(fileOf({}, { covers: ['apps', 'canary-section'] }))).toEqual([code('unknown_section')]);
    expect(refusal(fileOf({ 'canary-section': {} }))).toEqual([code('unknown_section')]);
    expect(refusal(fileOf({}, { 'canary-member': 1 }))).toEqual([code('unknown_member')]);
    expect(refusal(fileOf({ policy: {} }, { covers: [] }))).toEqual([{ ...code('not_covered', 'covers'), section: 'policy' }]);
    expect(refusal(fileOf({ policy: null }))).toEqual([{ ...code('shape', 'sections'), section: 'policy' }]);
    for (const [k, v] of [['exportedAt', 'yesterday'], ['exportedAt', '2026-13-45T99:00:00Z'], ['from', { hostname: '<b>', revision: 1 }], ['from', { hostname: HOST, revision: -1 }],
      ['from', { hostname: HOST, revision: 1, x: 1 }], ['covers', 'apps'], ['covers', ['apps', 'apps']], ['sections', []], ['mark', 'zz'], ['needs', {}], ['about', 1]] as const) {
      expect(refusal(fileOf({}, { [k]: v })), `${k} ${JSON.stringify(v)}`).toContainEqual(code('shape', k));
    }
  });

  it('never echoes a text of it', () => {
    const c = 'canary-text-9';
    const all = [
      ...refusal({ [c]: c, format: 'pyramid-settings', version: 1, exportedAt: c, from: c, covers: [c], sections: { [c]: c, web: { tools: { [c]: c } }, providers: c } }),
      ...refusal(c), ...refusal({ format: c }),
    ];
    expect(JSON.stringify(all)).not.toContain(c);
  });

  it('members named after Object.prototype stay plain data', async () => {
    const text = JSON.stringify(fileOf({ apps: {} })).replace('"apps":{}', '"apps":{"__proto__":{"provider":"google","polluted":1},"constructor":{"x":1}}');
    const { file } = parsed(text);
    const next = await restoredDoc(file, emptyDoc());
    expect(({} as Obj).polluted).toBeUndefined();
    expect(Object.keys(next.sections.apps!.items).sort()).toEqual(['__proto__', 'constructor']);
    expect(restoreProblems(file, validateDoc(emptyDoc()), validateDoc(next), CTX).map((p) => p.code)).toContain('app_invalid');
  });
});

describe('references are computed, never read (R5)', () => {
  it('a file that names one is refused, whatever it names', async () => {
    const f = (await download(await fullDoc())).json;
    const s = (): Record<string, Obj> => JSON.parse(JSON.stringify(f.sections)) as Record<string, Obj>;
    const own = await accountPasswordRefOf(ICLOUD_PANEL_LOGIN);
    const a = s();
    (a.apps!.google as Obj).secretRef = 'app:google:000000000000';
    expect(refusal({ ...f, sections: a })).toEqual([{ ...code('unknown_member', 'secretRef'), section: 'apps', app: 'google' }]);
    const b = s();
    ((b.web!.tools as Obj)[WEB] as Obj).keyRef = own;
    expect(refusal({ ...f, sections: b })).toEqual([{ ...code('unknown_member', 'keyRef'), section: 'web', webTool: WEB }]);
    const c = s();
    ((c.providers!.accounts as Obj).fastmail as Obj).passwordRef = own;
    expect(refusal({ ...f, sections: c })).toEqual([{ ...code('unknown_member', 'passwordRef'), section: 'providers', account: 'fastmail' }]);
    const d = s();
    d.providers!.icloudPassword = { ref: own };
    expect(refusal({ ...f, sections: d })).toEqual([{ ...code('shape', 'sections'), section: 'providers' }]);
  });

  it('the same destination keeps its name; any change of it gives another, so the stored secret is not used', async () => {
    const doc = await fullDoc();
    const names = async (change: (s: Record<string, Obj>) => void): Promise<Record<string, string | null>> => {
      const f = (await download(doc)).json;
      change(f.sections as Record<string, Obj>);
      const next = validateDoc(await restoredDoc(parsed(JSON.stringify(f)).file, doc));
      expect(next.problems).toEqual([]);
      return Object.fromEntries(needsOf(next.view).map((n) => [`${n.kind} ${n.id}`, n.ref]));
    };
    const before = Object.fromEntries(needsOf(validateDoc(doc).view).map((n) => [`${n.kind} ${n.id}`, n.ref]));
    expect(before['sign-in work']).toBeNull();
    expect(before['icloud-password icloud']).toBe(await accountPasswordRefOf(ICLOUD_PANEL_LOGIN));
    const web = (s: Record<string, Obj>): Obj => (s.web!.tools as Obj)[WEB] as Obj;
    const box = (s: Record<string, Obj>): Obj => (s.providers!.accounts as Obj).fastmail as Obj;
    // Not part of the destination: the name.
    expect(await names((s) => { web(s).description = 'Other words.'; box(s).label = 'Post'; (s.apps!.ms as Obj).label = 'M'; })).toEqual(before);
    const cases: [string, (s: Record<string, Obj>) => void][] = [
      ['app-secret ms', (s) => { (s.apps!.ms as Obj).clientId = '22222222-2222-2222-2222-222222222222'; }],
      [`web-key ${WEB}`, (s) => { web(s).host = 'api2.example.com'; }],
      ['account-password fastmail', (s) => { box(s).user = 'bob@example.org'; }],
      ['account-password fastmail', (s) => { box(s).smtpUser = 'bob'; }],
      ['account-password fastmail', (s) => { (box(s).mail as Obj).imapHost = 'mail2.example.org'; }],
      ['account-password fastmail', (s) => { (box(s).mail as Obj).smtpPort = 587; }],
      ['account-password fastmail', (s) => { box(s).calendar = { root: 'https://dav.example.net/', hosts: [], ops: { read: true, write: false }, shared: [] }; }],
    ];
    for (const [key, change] of cases) {
      const after = await names(change);
      expect(after[key], key).not.toBe(before[key]);
      expect(without(after, key), key).toEqual(without(before, key));
    }
    // Another tool id, and another account id, are other destinations.
    const moved = await names((s) => { const t = s.web!.tools as Obj; t.w_eeeeeeeeee = { ...(t[WEB] as Obj), name: 'moved_info' }; });
    expect(moved['web-key w_eeeeeeeeee']).not.toBe(before[`web-key ${WEB}`]);
    expect((await names((s) => { s.providers!.icloudPassword = false; }))['icloud-password icloud']).toBeUndefined();
  });
});

describe('what a single edit refuses, a file is refused for (R4)', () => {
  it('per section, naming the entry by its id', async () => {
    const good = (await download(await fullDoc())).json.sections as Record<string, Obj>;
    const s = (): Record<string, Obj> => JSON.parse(JSON.stringify(good)) as Record<string, Obj>;
    const tool = s().web!.tools as Obj;
    const box = (s().providers!.accounts as Obj).fastmail as Obj;
    const web = (over: Obj): Obj => ({ web: { tools: { [WEB]: { ...(tool[WEB] as Obj), ...over } }, dailyCalls: null } });
    const providers = (over: Obj, id = 'fastmail'): Obj => ({ providers: { accounts: { [id]: { ...box, ...over } }, icloudPassword: false } });
    const apps = s().apps!;
    const work = { ...panelAccount('work', 'ms') } as unknown as Obj;
    const basics = s().basics!;
    const table: [string, Obj, Partial<SettingsProblem>][] = [
      ['an app without a client id', { apps: { google: without(apps.google as Obj, 'clientId') } }, { code: 'app_invalid', app: 'google' }],
      ['an authority Google has not', { apps: { google: { ...(apps.google as Obj), authority: 'common' } } }, { code: 'app_invalid', app: 'google' }],
      ['an account of an unknown app', { apps: {}, accounts: [work] }, { code: 'account_app_unknown', account: 'work', app: 'ms' }],
      ['an account named icloud', { apps, accounts: [{ ...work, id: 'icloud' }] }, { code: 'account_reserved' }],
      ['an account twice', { apps, accounts: [work, work] }, { code: 'account_duplicate', account: 'work' }],
      ['an account with an unknown member', { apps, accounts: [{ ...work, admin: true }] }, { code: 'account_invalid', account: 'work' }],
      ['iCloud switches', { icloud: { enabled: 'yes' } }, { code: 'icloud_invalid' }],
      ['a send list with a wildcard', { policy: { outboundAllowlist: ['*'], dailyCaps: {}, writableSharedCalendars: [] } }, { code: 'policy_invalid' }],
      ['a negative limit', { policy: { outboundAllowlist: [], dailyCaps: { send: -1 }, writableSharedCalendars: [] } }, { code: 'policy_invalid' }],
      ['an unknown built-in tool', { tools: { builtin: { mail_wipe: { hidden: true } }, presets: {} } }, { code: 'tool_invalid' }],
      ['a tool name twice', { tools: { builtin: { mail_search: { name: 'my_name' }, mail_get: { name: 'my_name' } }, presets: {} } }, { code: 'tool_name_taken' }],
      ['a preset without a description', { tools: { builtin: {}, presets: { my_tool: { base: 'mail_search', fixed: {}, blocked: ['from'] } } } }, { code: 'preset_invalid', preset: 'my_tool' }],
      ['a preset of an argument that is none', { tools: { builtin: {}, presets: { my_tool: { base: 'mail_search', description: 'x', fixed: { nothing: 1 }, blocked: [] } } } }, { code: 'preset_dropped', preset: 'my_tool' }],
      ['a filter rule not in its stored form', { mailFilter: { ...s().mailFilter!, defaults: { mode: 'block', rules: [{ kind: 'domain', value: 'Bank.Example', effect: 'block', field: 'from' }], categories: [], ai: false } } }, { code: 'mail_filter_invalid' }],
      ['a web tool of plain http', web({ host: 'http://api.example.com' }), { code: 'web_tool_dropped', webTool: WEB, field: 'host' }],
      ['a web tool of this gateway', web({ host: HOST }), { code: 'web_tool_invalid', webTool: WEB, field: 'host' }],
      ['a web tool that changes but says it reads', web({ method: 'DELETE' }), { code: 'web_tool_dropped', webTool: WEB, reason: 'effect_method' }],
      ['a web tool named as a built-in', web({ name: 'mail_send' }), { code: 'web_tool_dropped', webTool: WEB, field: 'name' }],
      ['a web limit', { web: { tools: {}, dailyCalls: -4 } }, { code: 'web_limit_invalid' }],
      ['an account at an address in the local network', providers({ mail: { ...(box.mail as Obj), imapHost: 'localhost' } }), { code: 'provider_account_dropped', account: 'fastmail', field: 'mail/imapHost' }],
      ['an account at this gateway', providers({ mail: { ...(box.mail as Obj), smtpHost: HOST } }), { code: 'provider_invalid', account: 'fastmail', field: 'mail/smtpHost' }],
      ['an unencrypted port', providers({ mail: { ...(box.mail as Obj), smtpPort: 25 } }), { code: 'provider_account_dropped', account: 'fastmail', field: 'mail/smtpPort' }],
      ['an account named icloud at a provider', providers({}, 'icloud'), { code: 'provider_account_dropped', field: 'id' }],
      ['a time zone that is none', { basics: { ...basics, timeZone: 'Mars/Base' } }, { code: 'basics_dropped', field: 'timeZone' }],
      ['an address that is none', { basics: { ...basics, icloud: { address: 'nope', mailUser: null, calendarUser: null, aliases: [] } } }, { code: 'basics_invalid', field: 'address', reason: 'address_invalid' }],
      ['a switch there is not', { basics: { ...basics, switches: { 'kill.switch': false } } }, { code: 'basics_invalid', field: 'switches' }],
      ['a control character in a folder name', { basics: { ...basics, folders: { sent: 'a\nb' } } }, { code: 'basics_invalid', field: 'folders/sent', reason: 'character' }],
    ];
    for (const [what, sections, want] of table) expect(await judged(fileOf(sections)), what).toContainEqual(expect.objectContaining(want));
    // The control: the good parts have no problem.
    expect(await judged(fileOf(good))).toEqual([]);
  });

  it('the deployment\'s own mailbox and ids, which only the caller knows', async () => {
    const mailOnly = providerDef({ kind: 'icloud', address: 'owner@me.com', user: 'owner@me.com',
      mail: { ...providerDef().mail!, imapHost: 'imap.mail.me.com', smtpHost: 'smtp.mail.me.com', smtpPort: 587 } }) as unknown as Obj;
    const f = fileOf({ providers: { accounts: { second: without(mailOnly, 'passwordRef') }, icloudPassword: false } });
    expect(await judged(f)).toEqual([{ code: 'provider_duplicate', section: 'providers', account: 'second', field: 'user', reason: 'own_icloud' }]);
    expect(await judged(f, emptyDoc(), { icloudUsers: ['someone@icloud.com'] })).toEqual([]);
    const taken = { icloudUsers: [], deploymentIds: new Set(['icloud', 'second']) };
    expect(await judged(f, emptyDoc(), taken)).toEqual([{ code: 'provider_duplicate', section: 'providers', account: 'second', field: 'id', reason: 'id_taken' }]);
    // An account that is stored here under that id already is no news.
    const { file } = parsed(JSON.stringify(f));
    expect(await judged(f, await restoredDoc(file, emptyDoc()), taken)).toEqual([]);
  });

  it('problems of a section the file does not cover are not its business, and that section stays as it is', async () => {
    const cur = panelDoc({ extra: { web: { minReader: 9, items: 'later' }, future: { a: 1 } } });
    const f = fileOf({ icloud: { enabled: true, ops: { read: true, write: true, send: true }, readOnly: false, draftOnly: false } });
    expect(await judged(f, cur)).toEqual([]);
    const next = await restoredDoc(parsed(JSON.stringify(f)).file, cur);
    expect(Object.keys(next.sections).sort()).toEqual(['future', 'icloud', 'web']);
    expect(next.sections.web).toEqual(cur.sections.web);
    expect(cur.sections.icloud).toBeUndefined();
  });
});

describe('needsOf', () => {
  it('names nothing for a tool without a key, the deployment\'s iCloud password or an empty document', async () => {
    expect(needsOf(validateDoc(emptyDoc()).view)).toEqual([]);
    const web = { web: { minReader: 1, items: { tools: { [WEB]: await webDef(WEB, { auth: { kind: 'none' }, keyRef: null }) }, dailyCalls: null } },
      providers: { minReader: 1, items: { accounts: {}, icloudPassword: null } } };
    expect(needsOf(validateDoc(panelDoc({ extra: web })).view)).toEqual([]);
    const apps = await panelApps();
    expect(needsOf(validateDoc(panelDoc({ apps: { google: apps.google! } })).view)).toEqual([{ kind: 'app-secret', id: 'google', label: 'Google', ref: apps.google!.secretRef }]);
    expect(apps.google!.clientId).toBe(GOOGLE_CLIENT_ID);
  });
});
