// Planning web-tool edits (Run 2, S4; src/settings/web-plan.ts and planChange): web.put, web.switch, web.remove, web.global,
// the key (when it is needed, that it is in no summary, path or document), name collisions with the other tools in both
// directions, and the PASSKEY RULE (webNarrower inside classifyChange): only switching off, removing and lowering a limit are
// narrow, and never a change that wakes a web tool, a freed name included. The apply path (sealing) is at the end.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../src/auth/stepup', () => ({ verifyStepUp: vi.fn(async () => true) }));

import { verifyStepUp, type StepUpProof } from '../../../src/auth/stepup';
import type { OwnerSession } from '../../../src/auth/session';
import { parseConfig, type Config } from '../../../src/core/config';
import type { Env } from '../../../src/core/env';
import { webKeyRefOf } from '../../../src/core/secrets';
import type { SettingsRevision } from '../../../src/core/state';
import { canonicalJson, type PanelDoc, type SettingsProblem } from '../../../src/settings/doc';
import { classifyChange, planChange, type PlannedChange, type SettingsEdit } from '../../../src/settings/plan';
import { applyChange, forgetUnusedSecrets, loadSettings, resetSettingsCache, unusedSecretNames } from '../../../src/settings/store';
import { validateDoc } from '../../../src/settings/validate';
import type { WebArg, WebToolDef } from '../../../src/settings/web-doc';
import { flattenWebItems, webNarrower, type WebEdit } from '../../../src/settings/web-plan';
import { createTestDeps, testEnv, type TestDeps } from '../../fakes/test-deps';
import { panelSnapshot, STRONG_KEY } from '../config/helpers';

const ENV: Env = testEnv({ LINKED_TOKEN_KEY: STRONG_KEY, OUTBOUND_ALLOWLIST: undefined });
const CFG: Config = parseConfig(ENV);
const ID = 'w_abcdefghi1';
const ID2 = 'w_abcdefghi2';
const KEY = 'service-key-PLANT-77';
const HOST = 'api.example.com';

const CITY: WebArg = { key: 'city', description: 'The city.', required: true, type: 'text', maxLength: 200, format: 'any' };
type Draft = Omit<WebToolDef, 'keyRef'>;
function draft(over: Partial<Draft> = {}): Draft {
  return {
    name: 'city_weather', description: 'The weather in a city.', enabled: true, effect: 'read', method: 'GET', host: HOST,
    path: '/v1/places/{city}', query: [], headers: [], body: null, args: [CITY], auth: { kind: 'none' },
    dailyLimit: 100, perMinute: 10, maxChars: 20_000, ...over,
  };
}
const stored = (over: Partial<WebToolDef> = {}): WebToolDef => ({ ...draft(), keyRef: null, ...over });
async function keyed(over: Partial<WebToolDef> = {}, id = ID): Promise<WebToolDef> {
  const host = over.host ?? HOST;
  return stored({ auth: { kind: 'bearer' }, keyRef: await webKeyRefOf({ id, host }), ...over });
}
function webDoc(tools: Record<string, unknown>, dailyCalls: number | null = 1_000, rest: Record<string, unknown> = {}): PanelDoc {
  return { v: 1, sections: { ...rest, web: { minReader: 1, items: { tools, dailyCalls } } } } as unknown as PanelDoc;
}
const PRESET = { base: 'mail_send', description: 'Send.', fixed: {}, blocked: ['bcc'] };
const toolsSec = (items: Record<string, unknown>): Record<string, unknown> => ({ tools: { minReader: 1, items: { builtin: {}, presets: {}, ...items } } });

async function plan(doc: PanelDoc | null, edit: SettingsEdit, prior?: SettingsRevision) {
  return planChange(panelSnapshot(doc, 5), edit, ENV, CFG, prior);
}
async function ok(doc: PanelDoc | null, edit: SettingsEdit, prior?: SettingsRevision): Promise<PlannedChange> {
  const r = await plan(doc, edit, prior);
  if ('refused' in r) throw new Error(`refused: ${JSON.stringify(r.refused)}`);
  return r;
}
async function refused(doc: PanelDoc | null, edit: unknown): Promise<readonly SettingsProblem[]> {
  const r = await plan(doc, edit as SettingsEdit);
  if (!('refused' in r)) throw new Error(`planned: ${r.summary}`);
  return r.refused;
}
const itemsOf = (p: PlannedChange): unknown => (p.next.sections.web as { items?: unknown } | undefined)?.items;
const create = (tool: Draft, o: { id?: string; key?: string } = {}): WebEdit =>
  ({ kind: 'web.put', id: o.id ?? ID, create: true, tool, ...(o.key !== undefined ? { key: o.key } : {}) });
const change = (tool: Draft, o: { id?: string; key?: string } = {}): WebEdit => ({ ...create(tool, o), create: false } as WebEdit);
const sw = (on: boolean, id = ID): WebEdit => ({ kind: 'web.switch', id, on });
const undoTo = (doc: PanelDoc): { edit: SettingsEdit; prior: SettingsRevision } =>
  ({ edit: { kind: 'undo', rev: 5 }, prior: { rev: 4, at: 1, doc: canonicalJson(doc), summary: 's', undoOf: null } });

describe('web.put', () => {
  it('creates a tool; the section starts with the global limit; paths name members only', async () => {
    const p = await ok(null, create(draft()));
    expect(p.summary).toBe(`Web tool city_weather (${ID}) added: GET ${HOST}`);
    expect(p.next.sections.web).toEqual({ minReader: 1, items: { tools: { [ID]: stored() }, dailyCalls: 1_000 } });
    expect(p.changedPaths).toContain(`web/tools/${ID}/host`);
    expect(p.changedPaths).toContain('web/dailyCalls');
    expect(p.changedPaths.every((x) => /^web\/(minReader|dailyCalls|tools\/w_[a-z0-9]{10}\/[a-zA-Z]+)$/.test(x))).toBe(true);
    expect(p.secretPuts).toEqual([]);
    expect(p.direction).toBe('widen');
  });

  it('the key: needed for a new tool that sends one and for a changed host, kept otherwise', async () => {
    const bearer = draft({ auth: { kind: 'bearer' } });
    const need = [{ code: 'web_key_required', section: 'web', webTool: ID }];
    expect(await refused(null, create(bearer))).toEqual(need);
    const p = await ok(null, create(bearer, { key: KEY }));
    const ref = await webKeyRefOf({ id: ID, host: HOST });
    expect(p.secretPuts).toEqual([{ name: ref, plain: KEY }]);
    expect(itemsOf(p)).toEqual({ tools: { [ID]: await keyed() }, dailyCalls: 1_000 });
    expect(p.changedPaths).toContain(`web/tools/${ID}/key`);
    for (const s of [p.summary, canonicalJson(p.next), JSON.stringify(p.changedPaths)]) expect(s).not.toContain(KEY);

    const doc = p.next;
    const same = await ok(doc, change({ ...bearer, description: 'Other words.' }));
    expect(same.secretPuts).toEqual([]);
    expect((itemsOf(same) as { tools: Record<string, WebToolDef> }).tools[ID]!.keyRef).toBe(ref);
    expect((await ok(doc, change({ ...bearer, auth: { kind: 'header', name: 'X-Api-Key' } }))).secretPuts).toEqual([]);
    expect(await refused(doc, change({ ...bearer, host: 'api.example.net' }))).toEqual(need);
    const moved = await ok(doc, change({ ...bearer, host: 'api.example.net' }, { key: KEY }));
    expect(moved.secretPuts[0]!.name).toBe(await webKeyRefOf({ id: ID, host: 'api.example.net' }));
    expect(moved.secretPuts[0]!.name).not.toBe(ref);
    // No key any more, then one again: it has to be entered.
    const none = await ok(doc, change(draft()));
    expect((itemsOf(none) as { tools: Record<string, WebToolDef> }).tools[ID]!.keyRef).toBeNull();
    expect(await refused(none.next, change(bearer))).toEqual(need);
  });

  it('a new key alone is a change, always with the passkey, and the hash pins it', async () => {
    const doc = webDoc({ [ID]: await keyed() });
    const bearer = draft({ auth: { kind: 'bearer' } });
    const a = await ok(doc, change(bearer, { key: KEY }));
    expect(a.direction).toBe('widen');
    expect(a.changedPaths).toEqual([`web/tools/${ID}/key`]);
    expect(a.summary).toBe(`Web tool city_weather (${ID}) changed: GET ${HOST}, new key`);
    expect((await ok(doc, change(bearer, { key: `${KEY}x` }))).hash).not.toBe(a.hash);
    // With a lower limit too: still the passkey.
    expect((await ok(doc, change({ ...bearer, dailyLimit: 1 }, { key: KEY }))).direction).toBe('widen');
  });

  it('refusals name the tool, the field and a reason, never a value', async () => {
    const bad = (field: string, reason: string): unknown => [{ code: 'web_tool_invalid', section: 'web', webTool: ID, field, reason }];
    const doc = webDoc({ [ID]: stored() });
    expect(await refused(doc, create(draft({ name: 'other_tool' })))).toEqual(bad('id', 'duplicate'));
    expect(await refused(null, change(draft()))).toEqual([{ code: 'web_tool_unknown', section: 'web', webTool: ID }]);
    expect(await refused(null, create(draft(), { id: 'weather' }))).toEqual([{ code: 'web_tool_invalid', section: 'web', field: 'id' }]);
    expect(await refused(null, { ...create(draft()), force: true })).toEqual([{ code: 'edit_invalid' }]);
    expect(await refused(null, { ...create(draft()), tool: { ...draft(), keyRef: null } })).toEqual(bad('', 'shape'));
    expect(await refused(null, create(draft({ host: 'bridge.test' })))).toEqual(bad('host', 'host_forbidden'));   // PUBLIC_HOSTNAME
    expect(await refused(null, create(draft({ host: 'p1.icloud.com' })))).toEqual(bad('host', 'host_denied'));
    expect(await refused(null, create(draft({ args: [] })))).toEqual(bad('args/city', 'placeholder_undeclared'));
    const badKey = [{ code: 'web_key_invalid', section: 'web', webTool: ID }];
    for (const key of ['short', 'has a space in it', '', 'x'.repeat(2_049)]) expect(await refused(null, create(draft({ auth: { kind: 'bearer' } }), { key }))).toEqual(badKey);
    expect(await refused(null, create(draft(), { key: KEY }))).toEqual(badKey);
    const many = Object.fromEntries(Array.from({ length: 32 }, (_, i) => [`w_${String(i).padStart(10, '0')}`, stored({ name: `tool_${i}` })]));
    expect(await refused(webDoc(many), create(draft()))).toEqual([{ code: 'too_many', section: 'web' }]);
  });

  it('an unreadable web section is never overwritten', async () => {
    const doc = { v: 1, sections: { web: { minReader: 2, items: { future: true } } } } as unknown as PanelDoc;
    for (const e of [create(draft()), sw(false), { kind: 'web.remove', id: ID }, { kind: 'web.global', dailyCalls: 1 }] as WebEdit[]) {
      expect(await refused(doc, e), e.kind).toEqual([{ code: 'settings_section_unreadable', section: 'web' }]);
    }
  });
});

describe('names, in both directions', () => {
  it('a web tool cannot take the name of another tool', async () => {
    const taken = [{ code: 'tool_name_taken', section: 'web', webTool: ID, field: 'name' }];
    const rest = { sections: toolsSec({ builtin: { mail_search: { name: 'find_mail', formerNames: ['search_mail'] } }, presets: { mail_accountant: PRESET } }) };
    const doc = { v: 1, ...rest } as unknown as PanelDoc;
    for (const name of ['mail_get', 'mail_search', 'find_mail', 'search_mail', 'mail_accountant']) {
      expect(await refused(doc, create(draft({ name }))), name).toEqual(taken);
    }
    expect(await refused(webDoc({ [ID2]: stored() }), create(draft()))).toEqual(taken);
    // A dropped web tool keeps its name too.
    expect(await refused(webDoc({ [ID2]: stored({ host: 'api.cloudflare.com' }) }), create(draft()))).toEqual(taken);
  });

  it('a built-in or a preset cannot take the name of a stored web tool, dropped or not', async () => {
    for (const tool of [stored(), stored({ enabled: false }), stored({ host: 'api.cloudflare.com' })]) {
      const doc = webDoc({ [ID]: tool });
      expect(await refused(doc, { kind: 'tool.set', base: 'mail_get', name: 'city_weather' }))
        .toEqual([{ code: 'tool_name_taken', section: 'tools', tool: 'mail_get', field: 'name' }]);
      expect(await refused(doc, { kind: 'preset.put', name: 'city_weather', preset: PRESET }))
        .toEqual([{ code: 'tool_name_taken', section: 'tools', preset: 'city_weather', field: 'name' }]);
    }
    // A preset that has the name already (made by an older version) can still be changed.
    const both = webDoc({ [ID]: stored() }, 1_000, toolsSec({ presets: { city_weather: PRESET } }));
    const p = await ok(both, { kind: 'preset.put', name: 'city_weather', previous: 'city_weather', preset: { ...PRESET, description: 'Send it.' } } as SettingsEdit);
    expect(p.next.sections.web).toEqual(both.sections.web);
  });
});

describe('web.switch, web.remove, web.global', () => {
  it('switch and remove; the empty section with the default limit goes, an own limit stays', async () => {
    const doc = webDoc({ [ID]: stored() });
    const off = await ok(doc, sw(false));
    expect(itemsOf(off)).toEqual({ tools: { [ID]: stored({ enabled: false }) }, dailyCalls: 1_000 });
    expect(off.summary).toBe(`Web tool city_weather (${ID}) switched off`);
    expect(off.changedPaths).toEqual([`web/tools/${ID}/enabled`]);
    expect(await refused(off.next, sw(false))).toEqual([{ code: 'settings_no_change' }]);
    const gone = await ok(doc, { kind: 'web.remove', id: ID });
    expect(gone.next.sections).toEqual({});
    expect(gone.summary).toBe(`Web tool city_weather (${ID}) removed`);
    expect((await ok(webDoc({ [ID]: stored() }, 50), { kind: 'web.remove', id: ID })).next.sections.web).toEqual({ minReader: 1, items: { tools: {}, dailyCalls: 50 } });
    for (const e of [sw(true, ID2), { kind: 'web.remove', id: ID2 }] as WebEdit[]) expect((await refused(doc, e))[0]!.code).toBe('web_tool_unknown');
  });

  it('a dropped entry stays as stored through other edits, cannot be switched, and can be removed or repaired', async () => {
    const bad = stored({ name: 'old_tool', host: 'api.cloudflare.com' });
    const doc = webDoc({ [ID]: stored(), [ID2]: bad });
    expect((itemsOf(await ok(doc, sw(false))) as { tools: Record<string, unknown> }).tools[ID2]).toEqual(bad);
    expect(await refused(doc, sw(false, ID2))).toEqual([{ code: 'web_tool_unknown', section: 'web', webTool: ID2 }]);
    const p = await ok(doc, { kind: 'web.remove', id: ID2 });
    expect(p.direction).toBe('narrow');
    expect(itemsOf(p)).toEqual({ tools: { [ID]: stored() }, dailyCalls: 1_000 });
    expect((await ok(doc, change(draft({ name: 'old_tool' }), { id: ID2 }))).direction).toBe('widen');
  });

  it('web.global: bounds and wording', async () => {
    const doc = webDoc({ [ID]: stored() });
    for (const dailyCalls of [-1, 320_001, 1.5, '5', undefined]) {
      expect(await refused(doc, { kind: 'web.global', dailyCalls }), String(dailyCalls)).toEqual([{ code: 'web_limit_invalid', section: 'web', field: 'dailyCalls' }]);
    }
    const p = await ok(doc, { kind: 'web.global', dailyCalls: 20 });
    expect(p.summary).toBe('Web tools: at most 20 calls a day for all of them together');
    expect(p.changedPaths).toEqual(['web/dailyCalls']);
    expect(await refused(null, { kind: 'web.global', dailyCalls: 1_000 })).toEqual([{ code: 'settings_no_change' }]);
  });
});

describe('the passkey rule', () => {
  const direction = async (doc: PanelDoc | null, edit: SettingsEdit, prior?: SettingsRevision): Promise<string> => (await ok(doc, edit, prior)).direction;

  it('narrow: switching off, removing, lowering a limit', async () => {
    const doc = webDoc({ [ID]: stored() });
    expect(await direction(doc, sw(false))).toBe('narrow');
    expect(await direction(doc, { kind: 'web.remove', id: ID })).toBe('narrow');
    for (const over of [{ dailyLimit: 99 }, { dailyLimit: 0 }, { perMinute: 9 }, { enabled: false, dailyLimit: 5, perMinute: 1 }]) {
      expect(await direction(doc, change(draft(over))), JSON.stringify(over)).toBe('narrow');
    }
    expect(await direction(webDoc({ [ID]: stored({ dailyLimit: null }) }), change(draft({ dailyLimit: 10_000 })))).toBe('narrow');
    expect(await direction(doc, { kind: 'web.global', dailyCalls: 999 })).toBe('narrow');
    expect(await direction(webDoc({ [ID]: stored() }, null), { kind: 'web.global', dailyCalls: 320_000 })).toBe('narrow');
  });

  it('widen: creating, any other change of any tool, switching on, a higher or removed limit', async () => {
    const doc = webDoc({ [ID]: stored() });
    const off = webDoc({ [ID]: stored({ enabled: false }) });
    expect(await direction(null, create(draft()))).toBe('widen');
    expect(await direction(null, create(draft({ enabled: false })))).toBe('widen');
    expect(await direction(doc, create(draft({ name: 'other_tool' }), { id: ID2 }))).toBe('widen');
    expect(await direction(off, sw(true))).toBe('widen');
    const changes: Partial<Draft>[] = [
      { name: 'town_weather' }, { description: 'Other.' }, { effect: 'change' }, { host: 'api.example.net' }, { path: '/v2/places/{city}' },
      { method: 'DELETE', effect: 'change' }, { query: [{ name: 'a', value: 'b' }] }, { headers: [{ name: 'X-A', value: 'b' }] },
      { args: [{ ...CITY, maxLength: 100 } as WebArg] }, { args: [{ ...CITY, description: 'A city.' }] },
      { dailyLimit: 101 }, { dailyLimit: null }, { perMinute: 11 }, { maxChars: 20_001 }, { maxChars: 19_999 },
    ];
    for (const over of changes) {
      expect(await direction(doc, change(draft(over))), JSON.stringify(over)).toBe('widen');
      expect(await direction(off, change(draft({ enabled: false, ...over }))), `off ${JSON.stringify(over)}`).toBe('widen');
      // Switching it off in the same change does not hide the rest.
      expect(await direction(doc, change(draft({ ...over, enabled: false }))), `to off ${JSON.stringify(over)}`).toBe('widen');
    }
    expect(await direction(doc, { kind: 'web.global', dailyCalls: 1_001 })).toBe('widen');
    expect(await direction(doc, { kind: 'web.global', dailyCalls: null })).toBe('widen');
    // A missing section counts as its default limit.
    expect(await direction(null, { kind: 'web.global', dailyCalls: null })).toBe('widen');
    expect(await direction(null, { kind: 'web.global', dailyCalls: 10 })).toBe('narrow');
  });

  it('an undo is judged the same way against the current head', async () => {
    const on = webDoc({ [ID]: stored() });
    const off = webDoc({ [ID]: stored({ enabled: false }) });
    const empty = { v: 1, sections: {} } as PanelDoc;
    const u = (cur: PanelDoc, before: PanelDoc): Promise<string> => { const { edit, prior } = undoTo(before); return direction(cur, edit, prior); };
    expect(await u(off, on)).toBe('widen');
    expect(await u(empty, on)).toBe('widen');
    expect(await u(on, off)).toBe('narrow');
    expect(await u(on, empty)).toBe('narrow');
    // The section gone would raise an own, lower limit back to the default.
    expect(await u(webDoc({ [ID]: stored() }, 50), empty)).toBe('widen');
  });

  it('THE FREED NAME: removing a preset that holds a web tool\'s name needs the passkey, because the web tool wakes', async () => {
    const presets = { city_weather: PRESET, other_preset: PRESET };
    const doc = webDoc({ [ID]: stored() }, 1_000, toolsSec({ presets }));
    expect(validateDoc(doc).view.web!.tools).toEqual([]);
    const p = await ok(doc, { kind: 'preset.remove', name: 'city_weather' });
    expect(validateDoc(p.next).view.web!.tools.map((t) => t.id)).toEqual([ID]);
    expect(p.direction).toBe('widen');
    expect(await direction(doc, { kind: 'preset.remove', name: 'other_preset' })).toBe('narrow');
    // Switched off, or bad for another reason, the web tool does not wake: removing the preset is narrow as before.
    for (const tool of [stored({ enabled: false }), stored({ host: 'api.cloudflare.com' })]) {
      expect(await direction(webDoc({ [ID]: tool }, 1_000, toolsSec({ presets })), { kind: 'preset.remove', name: 'city_weather' })).toBe('narrow');
    }
  });

  it('freed in other ways: a dropped preset, a preset\'s former name, one of two web tools with one name, an undo', async () => {
    const dropped = webDoc({ [ID]: stored() }, 1_000, toolsSec({ presets: { city_weather: { ...PRESET, base: 'no_such_tool' } } }));
    expect(await direction(dropped, { kind: 'preset.remove', name: 'city_weather' })).toBe('widen');
    const former = webDoc({ [ID]: stored() }, 1_000, toolsSec({ presets: { new_name: { ...PRESET, formerNames: ['city_weather'] } } }));
    expect(await direction(former, { kind: 'preset.remove', name: 'new_name' })).toBe('widen');
    expect(await direction(webDoc({ [ID]: stored(), [ID2]: stored() }), { kind: 'web.remove', id: ID2 })).toBe('widen');
    const { edit, prior } = undoTo(webDoc({ [ID]: stored() }));
    expect(await direction(webDoc({ [ID]: stored() }, 1_000, toolsSec({ presets: { city_weather: PRESET } })), edit, prior)).toBe('widen');
  });

  it('restoring a built-in\'s own name keeps the old name reserved, so nothing wakes', async () => {
    const doc = webDoc({ [ID]: stored() }, 1_000, toolsSec({ builtin: { mail_get: { name: 'city_weather' } } }));
    const p = await ok(doc, { kind: 'tool.set', base: 'mail_get', name: null });
    expect(p.direction).toBe('narrow');
    expect(validateDoc(p.next).view.web!.tools).toEqual([]);
  });

  it('stored content this code does not apply may not change without the passkey', () => {
    const cls = (a: PanelDoc, b: PanelDoc): string => classifyChange(ENV, CFG, validateDoc(a), validateDoc(b));
    const bad = (path: string): WebToolDef => stored({ host: 'api.cloudflare.com', path, args: [] });
    expect(cls(webDoc({ [ID]: bad('/a') }), webDoc({ [ID]: bad('/b') }))).toBe('widen');
    expect(cls(webDoc({ [ID]: bad('/a') }), webDoc({}))).toBe('narrow');
    expect(cls(webDoc({}), webDoc({ [ID]: bad('/a') }))).toBe('widen');
    const future = (n: number): PanelDoc => ({ v: 1, sections: { web: { minReader: 2, items: { n } } } } as unknown as PanelDoc);
    expect(cls(future(1), future(2))).toBe('widen');
    expect(cls(future(1), webDoc({}))).toBe('widen');
    expect(cls(webDoc({ [ID]: stored() }), future(1))).toBe('widen');
    expect(webNarrower({ doc: null, view: { web: null } }, validateDoc(webDoc({})))).toBe(false);
  });

  it('flattenWebItems gives no path for an unchecked key', () => {
    expect(flattenWebItems({ tools: { [ID]: stored() }, dailyCalls: 1 })!.map(([p]) => p)).toContain(`web/tools/${ID}/host`);
    for (const items of [null, {}, { tools: { 'bad/id': stored() }, dailyCalls: 1 }, { tools: { [ID]: { 'my secret': 1 } }, dailyCalls: 1 }, { tools: { [ID]: 7 }, dailyCalls: 1 }]) {
      expect(flattenWebItems(items)).toBeNull();
    }
  });
});

describe('applying: the key is sealed under its reference and never stored in the document', () => {
  const SESSION: OwnerSession = { csrf: 'c', tokenHash: 'h'.repeat(64), expiresAt: 0, actionKey: 'k' };
  const PROOF = { challenge: 'x', assertion: {}, ipKey: 'ip' } as unknown as StepUpProof;
  let clock = 1_000_000;
  const deps = (): TestDeps => createTestDeps({ env: { LINKED_TOKEN_KEY: STRONG_KEY, OUTBOUND_ALLOWLIST: undefined }, now: () => ++clock });
  async function planned(t: TestDeps, edit: SettingsEdit): Promise<PlannedChange> {
    const p = await planChange(await loadSettings(t.deps, 'cid'), edit, t.deps.env, t.deps.cfg);
    if ('refused' in p) throw new Error(`refused ${JSON.stringify(p.refused)}`);
    return p;
  }
  beforeEach(() => { resetSettingsCache(); vi.mocked(verifyStepUp).mockResolvedValue(true); });
  afterEach(() => vi.restoreAllMocks());

  it('needs the passkey, seals the key, stores only the reference; the log has paths and no value', async () => {
    const t = deps();
    const p = await planned(t, create(draft({ auth: { kind: 'bearer' } }), { key: KEY }));
    expect(await applyChange(t.deps, p, null, SESSION)).toEqual({ refused: 'stepup_required' });
    expect(await t.state.secretList()).toEqual([]);
    expect(await applyChange(t.deps, p, PROOF, SESSION)).toEqual({ rev: 1 });
    const ref = await webKeyRefOf({ id: ID, host: HOST });
    expect((await t.state.secretList()).map((s) => s.name)).toEqual([ref]);
    const row = await t.state.secretGet(ref);
    expect(row!.sealed.startsWith('s1.')).toBe(true);
    expect(row!.sealed).not.toContain(KEY);
    const head = await loadSettings(t.deps, 'cid');
    expect(head.view.web!.tools[0]!.keyRef).toBe(ref);
    expect(JSON.stringify(head.doc)).not.toContain(KEY);
    expect(JSON.stringify(t.records())).not.toContain(KEY);
  });

  it('a removed tool\'s key is unused; one a stored tool names, even a dropped one, is not', async () => {
    const t = deps();
    await applyChange(t.deps, await planned(t, create(draft({ auth: { kind: 'bearer' } }), { key: KEY })), PROOF, SESSION);
    const ref = await webKeyRefOf({ id: ID, host: HOST });
    const list = await t.state.secretList();
    expect(unusedSecretNames(list, (await loadSettings(t.deps, 'cid')).doc)).toEqual([]);
    expect(unusedSecretNames(list, webDoc({ [ID]: { ...(await keyed()), method: 'HEAD' } }))).toEqual([]);
    expect(unusedSecretNames(list, { v: 1, sections: { web: { minReader: 2, items: {} } } } as unknown as PanelDoc)).toEqual([]);
    expect(await forgetUnusedSecrets(t.deps)).toEqual({ deleted: 0 });
    expect(await applyChange(t.deps, await planned(t, { kind: 'web.remove', id: ID }), null, SESSION)).toEqual({ rev: 2 });
    expect(unusedSecretNames(list, (await loadSettings(t.deps, 'cid')).doc)).toEqual([ref]);
    expect(await forgetUnusedSecrets(t.deps)).toEqual({ deleted: 1 });
    expect(await t.state.secretList()).toEqual([]);
  });
});
