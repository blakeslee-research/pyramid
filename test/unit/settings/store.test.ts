// The settings store (Run 2, S2): loadSettings (one settingsGet per request, reused by revision for at most 60 s, fail
// closed when the store is unavailable), applyChange (re-plan, step-up for widening, seal and put secrets, compare-and-set,
// one log line of paths), undo, and the unused-secret clean-up. The passkey verifier is stubbed here (its own tests are
// test/unit/auth/stepup.test.ts); sealing is the real secrets broker.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../src/auth/stepup', () => ({ verifyStepUp: vi.fn(async () => false) }));

import { verifyStepUp, type StepUpProof } from '../../../src/auth/stepup';
import type { OwnerSession } from '../../../src/auth/session';
import { DEFAULT_SWITCHES, EMPTY_VIEW, FAIL_CLOSED, canonicalJson, secretRefOf } from '../../../src/settings/doc';
import { planChange, type PlannedChange, type SettingsEdit } from '../../../src/settings/plan';
import {
  SETTINGS_CACHE_TTL_MS, SETTINGS_HISTORY_PAGE, applyChange, forgetUnusedSecrets, isUndoable, loadSettings, resetSettingsCache, undoPrior,
  unusedSecretNames,
} from '../../../src/settings/store';
import { FakeState } from '../../fakes/fake-state';
import { createTestDeps, type TestDeps } from '../../fakes/test-deps';
import { MS_CLIENT_ID, panelAccount, panelApps, panelDoc, STRONG_KEY } from '../config/helpers';

const SECRET = 'client-secret-PLANT-55';
const SESSION: OwnerSession = { csrf: 'c', tokenHash: 'h'.repeat(64), expiresAt: 0, actionKey: 'k' };
const PROOF = { challenge: 'x', assertion: {}, ipKey: 'ip' } as unknown as StepUpProof;
const verify = vi.mocked(verifyStepUp);

let clock = 1_000_000;
function deps(): TestDeps {
  return createTestDeps({ env: { LINKED_TOKEN_KEY: STRONG_KEY, OUTBOUND_ALLOWLIST: undefined }, now: () => ++clock });
}
async function seed(t: TestDeps, doc: unknown): Promise<number> {
  const head = await t.state.settingsGet(-1);
  const r = await t.state.settingsApply(head.rev, canonicalJson(doc), 'seed', null);
  if (!r.ok) throw new Error('seed lost');
  // The seed's own head read and apply are not the store's calls: forget them so the assertions see only loadSettings.
  t.state.calls.length = 0;
  return r.rev;
}
async function planned(t: TestDeps, edit: SettingsEdit): Promise<PlannedChange> {
  const snap = await loadSettings(t.deps, 'cid-test');
  const prior = edit.kind === 'undo' ? await undoPrior(t.deps, edit.rev) : undefined;
  const p = await planChange(snap, edit, t.deps.env, t.deps.cfg, prior);
  if ('refused' in p) throw new Error(`refused ${JSON.stringify(p.refused)}`);
  return p;
}

beforeEach(() => {
  resetSettingsCache();
  verify.mockReset();
  verify.mockResolvedValue(false);
});
afterEach(() => vi.restoreAllMocks());

describe('loadSettings', () => {
  it('PANEL_SETTINGS=off with no mail filter stored: deployment values only; one read, to see whether there is one', async () => {
    const t = createTestDeps({ env: { PANEL_SETTINGS: ' OFF ' } });
    const s = await loadSettings(t.deps, 'cid');
    expect(s).toMatchObject({ rev: -1, doc: null, source: 'off', problems: [] });
    expect(s.view).toBe(EMPTY_VIEW);
    expect(t.state.calls.filter((c) => c.method === 'settingsGet').map((c) => c.args)).toEqual([[-1]]);
  });

  it('an empty store: rev 0, no document, every section missing; one settingsGet', async () => {
    const t = deps();
    const s = await loadSettings(t.deps, 'cid');
    expect(s).toMatchObject({ rev: 0, doc: null, source: 'store', problems: [] });
    expect(s.view).toBe(EMPTY_VIEW);
    expect(t.state.calls.filter((c) => c.method === 'settingsGet').map((c) => c.args)).toEqual([[-1]]);
  });

  it('reuses the parsed head by revision (the same snapshot object), and reads the new head after a change', async () => {
    const t = deps();
    await seed(t, panelDoc({ policy: { outboundAllowlist: [], dailyCaps: {}, writableSharedCalendars: [] } }));
    const a = await loadSettings(t.deps, 'cid');
    const b = await loadSettings(t.deps, 'cid');
    expect(b).toBe(a);
    expect(t.state.calls.filter((c) => c.method === 'settingsGet').map((c) => c.args)).toEqual([[-1], [1]]);
    await seed(t, panelDoc());
    const c = await loadSettings(t.deps, 'cid');
    expect(c.rev).toBe(2);
    expect(c.view).toBe(EMPTY_VIEW);
  });

  it('expires the cached head after 60 s: the head is read in full again (a restored store could reissue a revision)', async () => {
    const t = deps();
    await seed(t, panelDoc());
    let now = 5_000_000;
    vi.spyOn(Date, 'now').mockImplementation(() => now);
    await loadSettings(t.deps, 'cid');
    now += SETTINGS_CACHE_TTL_MS - 1;
    await loadSettings(t.deps, 'cid');
    now += 2;
    await loadSettings(t.deps, 'cid');
    expect(t.state.calls.filter((c) => c.method === 'settingsGet').map((c) => c.args)).toEqual([[-1], [1], [-1]]);
  });

  it('a state failure with nothing known: all four sections fail closed, one config error line without a value', async () => {
    const t = deps();
    t.state.failNext('settingsGet');
    const s = await loadSettings(t.deps, 'cid-x');
    expect(s.source).toBe('unavailable');
    // F1: with nothing known a mail filter may be stored, so it fails closed too (cause: the settings, not the section).
    expect(s.view).toEqual({ ...FAIL_CLOSED, mailFilter: { state: 'unreadable', cause: 'settings' } });
    // S5b (R14): with nothing known all seven switches for every account are off.
    expect(Object.values(s.view.basics?.switches ?? {})).toEqual(Array<boolean>(7).fill(false));
    expect(s.view.basics?.failClosed).toBe(true);
    expect(s.problems).toEqual([{ code: 'settings_unavailable' }]);
    const lines = t.records().filter((r) => r.event === 'config');
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatchObject({ level: 'error', reason: 'settings_unavailable', errName: 'Error', cid: 'cid-x' });
  });

  it('a state failure after a known head: only the sections that head had fail closed', async () => {
    const t = deps();
    await seed(t, panelDoc({ icloud: { ...DEFAULT_SWITCHES } }));
    await loadSettings(t.deps, 'cid');
    t.state.failNext('settingsGet');
    const s = await loadSettings(t.deps, 'cid');
    expect(s.source).toBe('unavailable');
    // F1: the young head had no mail filter: still none.
    expect(s.view).toEqual({ apps: null, accounts: null, icloud: FAIL_CLOSED.icloud, policy: null, tools: null, mailFilter: null, web: null, providers: null, basics: null });
    // The same unavailable snapshot is reused while the outage lasts (the overlay memo keeps hitting).
    t.state.failNext('settingsGet');
    expect(await loadSettings(t.deps, 'cid')).toBe(s);
  });

  it('a state failure after a head older than 60 s: all four sections fail closed, not only the ones that head had (A-5)', async () => {
    const t = deps();
    await seed(t, panelDoc({ icloud: { ...DEFAULT_SWITCHES } }));
    let now = 7_000_000;
    vi.spyOn(Date, 'now').mockImplementation(() => now);
    await loadSettings(t.deps, 'cid');
    // Still young: the sections that head lacked keep the deployment's values.
    now += SETTINGS_CACHE_TTL_MS - 1;
    t.state.failNext('settingsGet');
    // F1: no mail filter while the head is young; one that cannot be applied past its lifetime.
    expect((await loadSettings(t.deps, 'cid')).view).toEqual({ apps: null, accounts: null, icloud: FAIL_CLOSED.icloud, policy: null, tools: null, mailFilter: null, web: null, providers: null, basics: null });
    // Past the lifetime: the stored document may have gained a policy or accounts since, so nothing falls back.
    now += 2;
    t.state.failNext('settingsGet');
    const s = await loadSettings(t.deps, 'cid');
    expect(s.source).toBe('unavailable');
    expect(s.view).toEqual({ ...FAIL_CLOSED, mailFilter: { state: 'unreadable', cause: 'settings' } });
    expect(s.problems).toContainEqual({ code: 'settings_unavailable' });
  });

  it('a missing Durable Object method (deploy skew) fails closed the same way', async () => {
    const t = deps();
    const state = new Proxy(t.state, { get: (o, k) => (k === 'settingsGet' ? undefined : Reflect.get(o, k)) });
    const s = await loadSettings({ ...t.deps, state }, 'cid');
    expect(s.source).toBe('unavailable');
  });

  it('S5a: the providers section: ignored under PANEL_SETTINGS=off, fail closed while the store is unavailable', async () => {
    const stored = panelDoc({ extra: { providers: { minReader: 1, items: { accounts: {}, icloudPassword: { ref: 'acct:icloud:0123456789ab' } } } } });
    const off = createTestDeps({ env: { PANEL_SETTINGS: 'off', LINKED_TOKEN_KEY: STRONG_KEY } });
    await seed(off, stored);
    expect((await loadSettings(off.deps, 'cid')).view).toBe(EMPTY_VIEW);   // iCloud then uses the Worker secret
    resetSettingsCache();
    const t = deps();
    await seed(t, stored);
    expect((await loadSettings(t.deps, 'cid')).view.providers).toEqual({ accounts: [], icloudPassword: true, failClosed: false });
    t.state.failNext('settingsGet');
    expect((await loadSettings(t.deps, 'cid')).view).toEqual({ ...EMPTY_VIEW, providers: FAIL_CLOSED.providers });
  });
});

describe('applyChange', () => {
  it('a narrowing change applies with session only: compare-and-set on the base, one owner log line of paths', async () => {
    const t = deps();
    await seed(t, panelDoc({ policy: { outboundAllowlist: ['boss@corp.example'], dailyCaps: {}, writableSharedCalendars: [] } }));
    const p = await planned(t, { kind: 'policy.set', patch: { outboundAllowlist: [] } });
    expect(p.direction).toBe('narrow');
    expect(await applyChange(t.deps, p, null, SESSION)).toEqual({ rev: 2 });
    expect(verify).not.toHaveBeenCalled();
    const apply = t.state.calls.find((c) => c.method === 'settingsApply' && c.args[2] !== 'seed')!;
    expect(apply.args).toEqual([1, canonicalJson(p.next), p.summary, null]);
    const line = t.records().find((r) => r.event === 'owner_settings')!;
    expect(line).toMatchObject({ rev: 2, direction: 'narrow', paths: 'policy/outboundAllowlist' });
    expect(JSON.stringify(t.records())).not.toContain('boss@corp.example');
    // The next load sees the new head.
    expect((await loadSettings(t.deps, 'cid')).rev).toBe(2);
  });

  it('a widening change needs the step-up bound to its hash; nothing is written before it verifies', async () => {
    const t = deps();
    const p = await planned(t, { kind: 'app.put', id: 'ms', app: { provider: 'microsoft', label: 'M', clientId: MS_CLIENT_ID, authority: 'common' }, secret: SECRET });
    expect(p.direction).toBe('widen');
    expect(await applyChange(t.deps, p, null, SESSION)).toEqual({ refused: 'stepup_required' });
    expect(await applyChange(t.deps, p, PROOF, SESSION)).toEqual({ refused: 'stepup_invalid' });
    expect(verify).toHaveBeenCalledWith(t.deps, SESSION, p.hash, PROOF);
    expect(t.state.callCount('secretPut')).toBe(0);
    expect(t.state.callCount('settingsApply')).toBe(0);

    verify.mockResolvedValue(true);
    expect(await applyChange(t.deps, p, PROOF, SESSION)).toEqual({ rev: 1 });
    const ref = await secretRefOf({ id: 'ms', clientId: MS_CLIENT_ID });
    const stored = t.state.sealedSecrets.get(ref)!;
    expect(stored.sealed.startsWith('s1.')).toBe(true);
    expect(stored.sealed).not.toContain(SECRET);
    // The document, the summary and every log line hold the ref, never the secret.
    expect(t.state.settingsRevs[0]!.doc).toContain(ref);
    expect(t.state.settingsRevs[0]!.doc).not.toContain(SECRET);
    expect(t.state.settingsRevs[0]!.summary).not.toContain(SECRET);
    expect(t.logs.join('\n')).not.toContain(SECRET);
  });

  it('the re-plan from fresh state: a moved head or a tampered hash is a conflict, with nothing written', async () => {
    const t = deps();
    await seed(t, panelDoc({ apps: await panelApps(), accounts: [panelAccount('work', 'ms')] }));
    const p = await planned(t, { kind: 'account.update', id: 'work', patch: { readOnly: true } });
    expect(await applyChange(t.deps, { ...p, hash: '0'.repeat(64) }, null, SESSION)).toEqual({ conflict: 1 });
    await seed(t, panelDoc({ apps: await panelApps(), accounts: [panelAccount('work', 'ms', { label: 'Other' })] }));
    expect(await applyChange(t.deps, p, null, SESSION)).toEqual({ conflict: 2 });
    expect(t.state.settingsRevs).toHaveLength(2);
  });

  it('a lost compare-and-set after the secret was put answers conflict (the secret is then an orphan for the clean-up)', async () => {
    const t = deps();
    verify.mockResolvedValue(true);
    const p = await planned(t, { kind: 'app.put', id: 'ms', app: { provider: 'microsoft', label: 'M', clientId: MS_CLIENT_ID, authority: 'common' }, secret: SECRET });
    const realPut = t.state.secretPut.bind(t.state);
    vi.spyOn(t.state, 'secretPut').mockImplementation(async (name, sealed) => {
      const r = await realPut(name, sealed);
      await t.state.settingsApply(0, canonicalJson(panelDoc()), 'racing apply', null);
      return r;
    });
    expect(await applyChange(t.deps, p, PROOF, SESSION)).toEqual({ conflict: 1 });
    expect(t.state.sealedSecrets.size).toBe(1);
  });

  it('a lost compare-and-set after REPLACING the secret an app already uses says so: conflict with secretWritten (A-4)', async () => {
    const t = deps();
    verify.mockResolvedValue(true);
    const app = { provider: 'microsoft', label: 'M', clientId: MS_CLIENT_ID, authority: 'common' } as const;
    expect(await applyChange(t.deps, await planned(t, { kind: 'app.put', id: 'ms', app, secret: SECRET }), PROOF, SESSION)).toEqual({ rev: 1 });
    const ref = await secretRefOf({ id: 'ms', clientId: MS_CLIENT_ID });
    const first = t.state.sealedSecrets.get(ref)!.sealed;
    // The same client id, a new secret: the same secret name, so the put replaces the live secret.
    const p = await planned(t, { kind: 'app.put', id: 'ms', app, secret: `${SECRET}-new` });
    const realPut = t.state.secretPut.bind(t.state);
    vi.spyOn(t.state, 'secretPut').mockImplementation(async (name, sealed) => {
      const r = await realPut(name, sealed);
      await t.state.settingsApply(1, canonicalJson(panelDoc({ apps: (await panelApps()) })), 'racing apply', null);
      return r;
    });
    expect(await applyChange(t.deps, p, PROOF, SESSION)).toEqual({ conflict: 2, secretWritten: true });
    expect(t.state.sealedSecrets.get(ref)!.sealed).not.toBe(first);
  });

  it('an argument the object refuses (an undo target pruned meanwhile) is a conflict and one error line', async () => {
    const t = deps();
    await seed(t, panelDoc({ policy: { outboundAllowlist: ['boss@corp.example'], dailyCaps: {}, writableSharedCalendars: [] } }));
    const p = await planned(t, { kind: 'policy.set', patch: { outboundAllowlist: [] } });
    t.state.failNext('settingsApply');
    expect(await applyChange(t.deps, p, null, SESSION)).toEqual({ conflict: 1 });
    expect(t.records().some((r) => r.event === 'config' && r.reason === 'settings_apply_failed')).toBe(true);
  });

  it('undo: restores the document before the revision, recorded with undoOf; widening undo needs the step-up', async () => {
    const t = deps();
    const before = panelDoc({ policy: { outboundAllowlist: ['boss@corp.example'], dailyCaps: {}, writableSharedCalendars: [] } });
    await seed(t, before);
    await applyChange(t.deps, await planned(t, { kind: 'policy.set', patch: { outboundAllowlist: [] } }), null, SESSION);
    const undo = await planned(t, { kind: 'undo', rev: 2 });
    expect(undo.direction).toBe('widen');
    expect(await applyChange(t.deps, undo, null, SESSION)).toEqual({ refused: 'stepup_required' });
    verify.mockResolvedValue(true);
    expect(await applyChange(t.deps, undo, PROOF, SESSION)).toEqual({ rev: 3 });
    const head = t.state.settingsRevs[2]!;
    expect(head.undoOf).toBe(2);
    expect(head.doc).toBe(canonicalJson(before));
  });
});

describe('undo helpers', () => {
  it('undoPrior: rev 1 is the empty document; rev - 1 when kept; undefined when pruned or not a revision', async () => {
    const t = deps();
    expect(await undoPrior(t.deps, 1)).toEqual({ rev: 0, at: 0, doc: '', summary: '', undoOf: null });
    await seed(t, panelDoc());
    await seed(t, panelDoc({ icloud: { ...DEFAULT_SWITCHES } }));
    expect((await undoPrior(t.deps, 2))!.rev).toBe(1);
    t.state.settingsRevs.splice(0, 1);
    expect(await undoPrior(t.deps, 2)).toBeUndefined();
    expect(await undoPrior(t.deps, 0)).toBeUndefined();
    expect(await undoPrior(t.deps, 1.5)).toBeUndefined();
  });

  it('isUndoable: never the oldest kept revision (its predecessor is gone), except revision 1', () => {
    const kept = new Set([5, 6, 7]);
    expect(isUndoable(5, kept)).toBe(false);
    expect(isUndoable(6, kept)).toBe(true);
    expect(isUndoable(1, new Set([1]))).toBe(true);
    expect(isUndoable(0, kept)).toBe(false);
  });

  it('history pages are small (settingsHistory reads every document to size it)', () => {
    expect(SETTINGS_HISTORY_PAGE).toBeGreaterThanOrEqual(25);
    expect(SETTINGS_HISTORY_PAGE).toBeLessThanOrEqual(50);
  });
});

describe('unused secrets', () => {
  it('unusedSecretNames: app: secrets no app references and tool: keys no stored web tool does; acct: passwords no stored account names; none when the apps section is unreadable', async () => {
    const apps = await panelApps();
    const list = [{ name: apps.ms!.secretRef, at: 1 }, { name: 'app:ms:000000000000', at: 1 }, { name: 'acct:work', at: 1 }, { name: 'tool:x', at: 1 }];
    expect(unusedSecretNames(list, panelDoc({ apps }))).toEqual(['app:ms:000000000000', 'acct:work', 'tool:x']);
    expect(unusedSecretNames(list, panelDoc())).toEqual([apps.ms!.secretRef, 'app:ms:000000000000', 'acct:work', 'tool:x']);
    expect(unusedSecretNames(list, panelDoc({ extra: { apps: { minReader: 2, items: {} } } }))).toEqual([]);
    expect(unusedSecretNames(list, null)).toEqual([]);
    // S4: a key a stored web tool references is in use, a dropped entry's too (this one is no tool at all); with a web section
    // that cannot be read, no key is listed.
    const web = (items: unknown, minReader = 1): string[] => unusedSecretNames(list, panelDoc({ apps, extra: { web: { minReader, items } } }));
    expect(web({ tools: { w_abcdefghij: { keyRef: 'tool:x', host: 'api.example.com' } }, dailyCalls: null })).toEqual(['app:ms:000000000000', 'acct:work']);
    expect(web({ tools: {}, dailyCalls: null })).toEqual(['app:ms:000000000000', 'acct:work', 'tool:x']);
    for (const items of [{ tools: [] }, {}, null]) expect(web(items), JSON.stringify(items)).toEqual(['app:ms:000000000000', 'acct:work']);
    expect(web({ tools: {}, dailyCalls: null }, 2)).toEqual(['app:ms:000000000000', 'acct:work']);
  });

  it('S5a: an account password is in use while a stored account names it (a dropped one too), and iCloud\'s while its reference is stored', () => {
    const list = [{ name: 'acct:work:0123456789ab', at: 1 }, { name: 'acct:work:ffffffffffff', at: 1 }, { name: 'acct:icloud:0123456789ab', at: 1 }];
    const names = (items: unknown, minReader = 1): string[] => unusedSecretNames(list, panelDoc({ extra: { providers: { minReader, items } } }));
    expect(names({ accounts: { work: { passwordRef: 'acct:work:0123456789ab' } }, icloudPassword: { ref: 'acct:icloud:0123456789ab' } })).toEqual(['acct:work:ffffffffffff']);
    expect(names({ accounts: {}, icloudPassword: null })).toEqual(list.map((s) => s.name));
    expect(unusedSecretNames(list, panelDoc())).toEqual(list.map((s) => s.name));
    // A section that cannot be read: a password that might be in use is never listed.
    expect(names({ accounts: {}, icloudPassword: null }, 2)).toEqual([]);
    for (const items of [{ accounts: [] }, {}, null]) expect(names(items), JSON.stringify(items)).toEqual([]);
  });

  it('forgetUnusedSecrets deletes only unreferenced app secrets put before the head was written', async () => {
    const t = deps();
    verify.mockResolvedValue(true);
    const app = { provider: 'microsoft', label: 'M', clientId: MS_CLIENT_ID, authority: 'common' } as const;
    await applyChange(t.deps, await planned(t, { kind: 'app.put', id: 'ms', app, secret: SECRET }), PROOF, SESSION);
    const oldRef = await secretRefOf({ id: 'ms', clientId: MS_CLIENT_ID });
    const newId = '33333333-3333-3333-3333-333333333333';
    await applyChange(t.deps, await planned(t, { kind: 'app.put', id: 'ms', app: { ...app, clientId: newId }, secret: `${SECRET}2` }), PROOF, SESSION);
    const newRef = await secretRefOf({ id: 'ms', clientId: newId });
    // A secret put after the head (an apply still in flight) is kept even though nothing references it yet.
    await t.state.secretPut('app:ms:ffffffffffff', 's1.AAAA.BBBB');
    expect(await forgetUnusedSecrets(t.deps)).toEqual({ deleted: 1 });
    expect([...t.state.sealedSecrets.keys()].sort()).toEqual(['app:ms:ffffffffffff', newRef].sort());
    expect(t.state.sealedSecrets.has(oldRef)).toBe(false);
  });
});

describe('a fake state for every test', () => {
  it('FakeState mirrors the ten methods this module uses', () => {
    const s = new FakeState();
    for (const m of ['settingsGet', 'settingsApply', 'settingsRevision', 'secretPut', 'secretDelete', 'secretList'] as const) expect(typeof s[m]).toBe('function');
  });
});
