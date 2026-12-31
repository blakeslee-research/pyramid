// planChange (Run 2, S2): the edit vocabulary, its refusals, the summary, the changed paths, the hash, and the
// narrow/widen classifier on the production effective model (the passkey boundary). The randomized proof is
// plan-property.test.ts; the named probes of the plan are kept here as plain tests too.
import { describe, expect, it } from 'vitest';
import { parseConfig, type Config } from '../../../src/core/config';
import type { Env } from '../../../src/core/env';
import type { SettingsRevision } from '../../../src/core/state';
import { DEFAULT_SWITCHES, EMPTY_VIEW, UNPRINTABLE_RE, canonicalJson, secretRefOf, type PanelDoc, type SettingsSnapshot } from '../../../src/settings/doc';
import { liftedConfig, planChange, type PlannedChange, type SettingsEdit } from '../../../src/settings/plan';
import { testEnv } from '../../fakes/test-deps';
import { GOOGLE_CLIENT_ID, MS_CLIENT_ID, panelAccount, panelApps, panelDoc, panelSnapshot, STRONG_KEY } from '../config/helpers';

/** No OUTBOUND_ALLOWLIST and no CALENDAR_WRITE_SHARED: the panel's lists apply alone. */
const ENV: Env = testEnv({ LINKED_TOKEN_KEY: STRONG_KEY, OUTBOUND_ALLOWLIST: undefined });
const CFG: Config = parseConfig(ENV);
const SECRET = 'client-secret-PLANT-91';

async function plan(doc: PanelDoc | null, edit: SettingsEdit, o: { rev?: number; prior?: SettingsRevision; env?: Env; cfg?: Config } = {}) {
  return planChange(panelSnapshot(doc, o.rev ?? 5), edit, o.env ?? ENV, o.cfg ?? CFG, o.prior);
}
async function ok(doc: PanelDoc | null, edit: SettingsEdit, o: Parameters<typeof plan>[2] = {}): Promise<PlannedChange> {
  const r = await plan(doc, edit, o);
  if ('refused' in r) throw new Error(`refused: ${JSON.stringify(r.refused)}`);
  return r;
}
async function refused(doc: PanelDoc | null, edit: SettingsEdit, o: Parameters<typeof plan>[2] = {}): Promise<string[]> {
  const r = await plan(doc, edit, o);
  if (!('refused' in r)) throw new Error(`planned: ${r.summary}`);
  return r.refused.map((p) => p.code);
}
async function base(): Promise<PanelDoc> {
  return panelDoc({ apps: await panelApps(), accounts: [panelAccount('work', 'ms', { dailyCaps: { send: 10 }, outboundAllowlist: ['boss@corp.example'] })],
    policy: { outboundAllowlist: ['boss@corp.example', 'team@corp.example'], dailyCaps: { send: 20 }, writableSharedCalendars: ['k1.L2NhbC9hLw'] } });
}
const update = (patch: Record<string, unknown>, id = 'work'): SettingsEdit => ({ kind: 'account.update', id, patch } as SettingsEdit);

describe('refusals (never a throw)', () => {
  it('PANEL_SETTINGS off and an unavailable store refuse every edit', async () => {
    const off: SettingsSnapshot = { rev: -1, doc: null, problems: [], source: 'off', view: EMPTY_VIEW, at: 0 };
    expect(await planChange(off, { kind: 'account.remove', id: 'work' }, ENV, CFG)).toEqual({ refused: [{ code: 'settings_off' }] });
    expect(await planChange({ ...off, source: 'unavailable' }, { kind: 'account.remove', id: 'work' }, ENV, CFG))
      .toEqual({ refused: [{ code: 'settings_unavailable' }] });
  });

  it('an edit of a section this code cannot read is refused; the section is never overwritten', async () => {
    const doc = panelDoc({ extra: { icloud: { minReader: 2, items: { future: true } } } });
    expect(await refused(doc, { kind: 'icloud.set', switches: { ...DEFAULT_SWITCHES } })).toEqual(['settings_section_unreadable']);
    const p = await ok(doc, { kind: 'policy.set', patch: { outboundAllowlist: [] } });
    expect(p.next.sections.icloud).toEqual({ minReader: 2, items: { future: true } });
  });

  it('apps: invalid fields, a missing or invalid secret, an app in use, an unknown app', async () => {
    const doc = await base();
    expect(await refused(null, { kind: 'app.put', id: 'ms', app: { provider: 'microsoft', label: 'M', clientId: MS_CLIENT_ID, authority: 'common' } })).toEqual(['secret_required']);
    expect(await refused(null, { kind: 'app.put', id: 'ms', app: { provider: 'microsoft', label: 'M', clientId: MS_CLIENT_ID, authority: 'common' }, secret: 'short' })).toEqual(['secret_invalid']);
    expect(await refused(null, { kind: 'app.put', id: 'Bad', app: { provider: 'microsoft', label: 'M', clientId: MS_CLIENT_ID, authority: 'common' }, secret: SECRET })).toEqual(['app_invalid']);
    expect(await refused(null, { kind: 'app.put', id: 'ms', app: { provider: 'microsoft', label: 'M', clientId: MS_CLIENT_ID, authority: 'nope' }, secret: SECRET })).toEqual(['app_invalid']);
    expect(await refused(null, { kind: 'app.put', id: 'ms', app: { provider: 'microsoft', label: ' M', clientId: MS_CLIENT_ID, authority: 'common' }, secret: SECRET })).toEqual(['app_invalid']);
    expect(await refused(doc, { kind: 'app.remove', id: 'ms' })).toEqual(['app_in_use']);
    expect(await refused(doc, { kind: 'app.remove', id: 'nope' })).toEqual(['app_unknown']);
    expect(await refused(doc, { kind: 'app.put', id: 'ms', app: { provider: 'google', label: 'G', clientId: GOOGLE_CLIENT_ID, authority: 'google' }, secret: SECRET })).toEqual(['app_provider_changed']);
  });

  it('accounts: icloud is reserved; duplicates, unknown apps and unknown accounts are refused', async () => {
    const doc = await base();
    expect(await refused(doc, { kind: 'account.add', account: panelAccount('icloud', 'ms') })).toEqual(['account_reserved']);
    expect(await refused(doc, { kind: 'account.add', account: panelAccount('work', 'ms') })).toEqual(['account_duplicate']);
    expect(await refused(doc, { kind: 'account.add', account: panelAccount('new', 'nope') })).toEqual(['account_app_unknown']);
    expect(await refused(doc, { kind: 'account.remove', id: 'nope' })).toEqual(['account_unknown']);
    expect(await refused(doc, update({ app: 'nope' }))).toEqual(['account_app_unknown']);
    expect(await refused(doc, update({ label: '' }))).toEqual(['account_invalid']);
  });

  it('a change that changes nothing, and a document over 1,048,576 bytes', async () => {
    const doc = await base();
    expect(await refused(doc, update({ label: 'WORK' }))).toEqual(['settings_no_change']);
    const huge = panelDoc({ extra: { future: { minReader: 9, items: 'x'.repeat(1_048_600) } } });
    expect(await refused(huge, { kind: 'policy.set', patch: { outboundAllowlist: [] } })).toEqual(['settings_too_large']);
  });

  it('an undo whose predecessor is gone (the oldest kept revision), or of a revision that does not exist', async () => {
    const doc = await base();
    expect(await refused(doc, { kind: 'undo', rev: 4 })).toEqual(['undo_unavailable']);
    expect(await refused(doc, { kind: 'undo', rev: 4 }, { prior: { rev: 2, at: 0, doc: '{"v":1,"sections":{}}', summary: 's', undoOf: null } })).toEqual(['undo_unavailable']);
    expect(await refused(doc, { kind: 'undo', rev: 6 })).toEqual(['undo_unavailable']);
    expect(await refused(doc, { kind: 'undo', rev: 0 })).toEqual(['undo_unavailable']);
  });
});

describe('the plan itself', () => {
  it('a new app: its secret is put under app:<id>:<hash12>, the document holds only the ref; widen', async () => {
    const p = await ok(null, { kind: 'app.put', id: 'ms', app: { provider: 'microsoft', label: 'Microsoft \u200Dwork', clientId: MS_CLIENT_ID, authority: 'COMMON' }, secret: SECRET }, { rev: 0 });
    const ref = await secretRefOf({ id: 'ms', clientId: MS_CLIENT_ID });
    expect(p.secretPuts).toEqual([{ name: ref, plain: SECRET }]);
    expect(p.next.sections.apps).toEqual({ minReader: 1, items: { ms: { provider: 'microsoft', label: 'Microsoft \u200Dwork', clientId: MS_CLIENT_ID, authority: 'common', secretRef: ref } } });
    expect(p.direction).toBe('widen');
    expect(p.base).toBe(0);
    expect(p.undoOf).toBeNull();
    expect(p.changedPaths).toEqual(['apps/minReader', 'apps/ms/authority', 'apps/ms/clientId', 'apps/ms/label', 'apps/ms/provider', 'apps/ms/secret', 'apps/ms/secretRef']);
    expect(UNPRINTABLE_RE.test(p.summary)).toBe(false);
    expect(p.summary).toBe('Add provider app Microsoft work (ms)');
    // The secret is in secretPuts (and the edit) only: never in the document, the summary, the paths or the hash.
    const { secretPuts: _s, edit: _e, ...rest } = p;
    expect(JSON.stringify(rest)).not.toContain(SECRET);
  });

  it('a replaced client secret under the same client id is always widen (the document does not change)', async () => {
    const doc = await base();
    const p = await ok(doc, { kind: 'app.put', id: 'ms', app: { provider: 'microsoft', label: 'Microsoft', clientId: MS_CLIENT_ID, authority: 'common' }, secret: SECRET });
    expect(canonicalJson(p.next)).toBe(canonicalJson(doc));
    expect(p.direction).toBe('widen');
    expect(p.changedPaths).toEqual(['apps/ms/secret']);
  });

  it('the hash is deterministic, and differs with the base revision and the secret', async () => {
    const doc = await base();
    const a = await ok(doc, update({ label: 'Renamed' }));
    const b = await ok(doc, update({ label: 'Renamed' }));
    expect(a.hash).toBe(b.hash);
    expect((await ok(doc, update({ label: 'Renamed' }), { rev: 6 })).hash).not.toBe(a.hash);
    const app = { provider: 'microsoft', label: 'Microsoft', clientId: MS_CLIENT_ID, authority: 'common' } as const;
    expect((await ok(doc, { kind: 'app.put', id: 'ms', app, secret: SECRET })).hash).not.toBe((await ok(doc, { kind: 'app.put', id: 'ms', app, secret: `${SECRET}x` })).hash);
  });

  it('account.add fills the defaults: everything on', async () => {
    const doc = await base();
    const p = await ok(doc, { kind: 'account.add', account: { id: 'new', label: 'New', app: 'google', outboundAllowlist: ['Friend@Example.org'] } as never });
    const items = (p.next.sections.accounts as unknown as { items: Record<string, unknown>[] }).items;
    expect(items[1]).toEqual({ id: 'new', label: 'New', app: 'google', ...DEFAULT_SWITCHES, outboundAllowlist: ['friend@example.org'] });
    expect(p.direction).toBe('widen');
    expect(p.summary).toBe('Add account New (new)');
  });

  it('unknown sections are kept verbatim', async () => {
    const b = await base();
    // S4: `web` became a known section (as `tools` did in S3), so the still-unknown S5 name `providers` stands in for "a
    // section this code does not know".
    const doc: PanelDoc = { v: 1, sections: { ...b.sections, providers: { minReader: 2, items: { x: [1, 2] } } } };
    const p = await ok(doc, update({ label: 'Renamed' }));
    expect(p.next.sections.providers).toEqual({ minReader: 2, items: { x: [1, 2] } });
  });

  it('a first policy section starts from what the deployment applies, so a partial patch changes only what it names', async () => {
    const env = testEnv({ LINKED_TOKEN_KEY: STRONG_KEY, CALENDAR_WRITE_SHARED: 'k1.L2NhbC9hLw' });
    const p = await ok(null, { kind: 'policy.set', patch: { dailyCaps: { send: 3 } } }, { rev: 0, env, cfg: parseConfig(env) });
    expect(p.next.sections.policy).toEqual({ minReader: 1, items: {
      outboundAllowlist: ['owner@icloud.com', 'friend@example.org'], dailyCaps: { send: 3 }, writableSharedCalendars: ['k1.L2NhbC9hLw'] } });
    expect(p.direction).toBe('narrow');   // adding a cap with every list unchanged
  });
});

describe('the classifier: narrow only when provably narrower', () => {
  it('restricting edits are narrow', async () => {
    const doc = await base();
    for (const patch of [{ ops: { write: false } }, { ops: { send: false } }, { ops: { read: false } }, { readOnly: true }, { draftOnly: true },
      { enabled: false }, { label: 'Renamed' }, { dailyCaps: { send: 1 } }, { outboundAllowlist: [] }]) {
      expect((await ok(doc, update(patch))).direction, JSON.stringify(patch)).toBe('narrow');
    }
    expect((await ok(doc, { kind: 'account.remove', id: 'work' })).direction).toBe('narrow');
    expect((await ok(doc, { kind: 'policy.set', patch: { outboundAllowlist: ['boss@corp.example'] } })).direction).toBe('narrow');
    expect((await ok(doc, { kind: 'policy.set', patch: { writableSharedCalendars: [] } })).direction).toBe('narrow');
    expect((await ok(doc, { kind: 'policy.set', patch: { dailyCaps: { send: 5, drafts: 1 } } })).direction).toBe('narrow');
    expect((await ok(doc, { kind: 'app.put', id: 'ms', app: { provider: 'microsoft', label: 'New label', clientId: MS_CLIENT_ID, authority: 'common' } })).direction).toBe('narrow');
    expect((await ok(doc, { kind: 'icloud.set', switches: { enabled: true, ops: { read: true, write: false, send: false }, readOnly: true, draftOnly: true } })).direction).toBe('narrow');
  });

  it('widening edits are widen', async () => {
    const narrowed = await base();
    const acct = (narrowed.sections.accounts as unknown as { items: Record<string, unknown>[] }).items[0]!;
    Object.assign(acct, { ops: { read: true, write: false, send: false }, readOnly: true, draftOnly: true });
    for (const patch of [{ ops: { send: true } }, { readOnly: false }, { draftOnly: false }, { dailyCaps: {} }, { dailyCaps: { send: 11 } },
      { outboundAllowlist: undefined }, { loginHint: 'me@corp.example' }, { app: 'google' }]) {
      expect((await ok(narrowed, update(patch))).direction, JSON.stringify(patch)).toBe('widen');
    }
    expect((await ok(narrowed, { kind: 'policy.set', patch: { outboundAllowlist: ['boss@corp.example', 'team@corp.example', 'new@corp.example'] } })).direction).toBe('widen');
    expect((await ok(narrowed, { kind: 'policy.set', patch: { writableSharedCalendars: ['k1.L2NhbC9hLw', 'k1.L2NhbC9iLw'] } })).direction).toBe('widen');
    expect((await ok(narrowed, { kind: 'policy.set', patch: { dailyCaps: {} } })).direction).toBe('widen');
    expect((await ok(narrowed, { kind: 'account.add', account: panelAccount('off', 'ms', { enabled: false }) })).direction).toBe('widen');
  });

  it('PROBE: re-adding a removed account is widen', async () => {
    const doc = await base();
    const removed = await ok(doc, { kind: 'account.remove', id: 'work' });
    expect(removed.direction).toBe('narrow');
    const readd = await ok(removed.next, { kind: 'account.add', account: panelAccount('work', 'ms', { dailyCaps: { send: 10 }, outboundAllowlist: ['boss@corp.example'] }) }, { rev: 6 });
    expect(readd.direction).toBe('widen');
  });

  it("PROBE: swapping an app's client id is widen", async () => {
    const doc = await base();
    const p = await ok(doc, { kind: 'app.put', id: 'ms', app: { provider: 'microsoft', label: 'Microsoft', clientId: '22222222-2222-2222-2222-222222222222', authority: 'common' }, secret: SECRET });
    expect(p.direction).toBe('widen');
    const authority = await ok(doc, { kind: 'app.put', id: 'ms', app: { provider: 'microsoft', label: 'Microsoft', clientId: MS_CLIENT_ID, authority: 'organizations' } }).catch(() => null);
    // Another authority keeps the client id (and ref), so no secret is needed; it is still widen.
    expect(authority?.direction).toBe('widen');
  });

  it('PROBE: removing a cap (unlimited) is widen, at the account and at the global level', async () => {
    const doc = await base();
    expect((await ok(doc, update({ dailyCaps: {} }))).direction).toBe('widen');
    expect((await ok(doc, { kind: 'policy.set', patch: { dailyCaps: {} } })).direction).toBe('widen');
  });

  it('PROBE: raising a per-account allowlist under an unchanged global list is widen', async () => {
    const doc = await base();
    expect((await ok(doc, update({ outboundAllowlist: ['boss@corp.example', 'team@corp.example'] }))).direction).toBe('widen');
    // Dropping the account list entirely (the global list alone) is also widen.
    expect((await ok(doc, update({ outboundAllowlist: undefined }))).direction).toBe('widen');
  });

  it('PROBE: the undo of a narrowing change is widen; the undo of a widening change is narrow', async () => {
    const doc = await base();
    const narrowing = await ok(doc, update({ ops: { send: false } }));
    expect(narrowing.direction).toBe('narrow');
    const prior: SettingsRevision = { rev: 5, at: 1, doc: canonicalJson(doc), summary: 's', undoOf: null };
    const undo = await ok(narrowing.next, { kind: 'undo', rev: 6 }, { rev: 6, prior });
    expect(undo.direction).toBe('widen');
    expect(undo.undoOf).toBe(6);
    expect(undo.summary).toBe('Undo an earlier change');
    expect(canonicalJson(undo.next)).toBe(canonicalJson(doc));
    const widening = await ok(doc, update({ readOnly: false, draftOnly: false, dailyCaps: {} }));
    expect(widening.direction).toBe('widen');
    const undoWiden = await ok(widening.next, { kind: 'undo', rev: 6 }, { rev: 6, prior });
    expect(undoWiden.direction).toBe('narrow');
  });

  it('the undo of revision 1 restores the empty document', async () => {
    const doc = await base();
    const p = await ok(doc, { kind: 'undo', rev: 1 }, { rev: 1 });
    expect(p.next).toEqual({ v: 1, sections: {} });
    expect(p.direction).toBe('widen');   // the panel accounts go, but the policy (nobody, caps) goes too
  });

  it('iCloud: the switches only restrict, so a first section mirroring the deployment is narrow; turning write back on is widen', async () => {
    const all = await ok(null, { kind: 'icloud.set', switches: { ...DEFAULT_SWITCHES } }, { rev: 0 });
    expect(all.direction).toBe('narrow');
    const off = await ok(null, { kind: 'icloud.set', switches: { ...DEFAULT_SWITCHES, ops: { read: true, write: false, send: true } } }, { rev: 0 });
    expect(off.direction).toBe('narrow');
    const back = await ok(off.next, { kind: 'icloud.set', switches: { ...DEFAULT_SWITCHES } }, { rev: 1 });
    expect(back.direction).toBe('widen');
  });

  it('a first policy section that only removes (from the deployment’s lists) stays narrow under a ceiling; an addition is widen', async () => {
    const env = testEnv({ LINKED_TOKEN_KEY: STRONG_KEY });   // OUTBOUND_ALLOWLIST = owner@icloud.com, friend@example.org
    const cfg = parseConfig(env);
    expect((await ok(null, { kind: 'policy.set', patch: { outboundAllowlist: ['owner@icloud.com'] } }, { rev: 0, env, cfg })).direction).toBe('narrow');
    expect((await ok(null, { kind: 'policy.set', patch: { outboundAllowlist: ['owner@icloud.com', 'friend@example.org', 'x@example.net'] } }, { rev: 0, env, cfg })).direction).toBe('widen');
  });

  it('draft-only never hides a wider account list: dropping or growing it under draft-only is still widen', async () => {
    const doc = await base();
    const acct = (doc.sections.accounts as unknown as { items: Record<string, unknown>[] }).items[0]!;
    acct.draftOnly = true;
    expect((await ok(doc, update({ outboundAllowlist: undefined }))).direction).toBe('widen');
    expect((await ok(doc, update({ outboundAllowlist: ['boss@corp.example', 'team@corp.example'] }))).direction).toBe('widen');
    expect((await ok(doc, update({ outboundAllowlist: [] }))).direction).toBe('narrow');
  });
});

describe('the latent model (S2 fix pass A-1): narrow only if narrower under ANY deployment setting and ANY on/off state', () => {
  const items = (doc: PanelDoc): Record<string, unknown>[] => (doc.sections.accounts as unknown as { items: Record<string, unknown>[] }).items;
  /** base() with the account switched off and restricted every way (read only, read-only, draft-only, its own list and limit). */
  async function switchedOff(): Promise<PanelDoc> {
    const doc = await base();
    Object.assign(items(doc)[0]!, { enabled: false, ops: { read: true, write: false, send: false }, readOnly: true, draftOnly: true });
    return doc;
  }
  const ICLOUD_OFF = { enabled: false, ops: { read: true, write: false, send: false }, readOnly: true, draftOnly: true };

  it('PROBE: the reviewer’s scenario: switched off (narrow), then everything opened while off (widen)', async () => {
    const doc = await base();
    const off = await ok(doc, update({ enabled: false }));
    expect(off.direction).toBe('narrow');
    const opened = await ok(off.next, update({ ops: { write: true, send: true }, readOnly: false, draftOnly: false, outboundAllowlist: undefined, dailyCaps: undefined }), { rev: 6 });
    expect(opened.direction).toBe('widen');
  });

  it('PROBE: a switched-off account gaining write or send is widen', async () => {
    const doc = await switchedOff();
    expect((await ok(doc, update({ ops: { write: true } }))).direction).toBe('widen');
    expect((await ok(doc, update({ ops: { send: true } }))).direction).toBe('widen');
  });

  it('PROBE: a switched-off account dropping read-only or draft-only is widen', async () => {
    const doc = await switchedOff();
    expect((await ok(doc, update({ readOnly: false }))).direction).toBe('widen');
    expect((await ok(doc, update({ draftOnly: false }))).direction).toBe('widen');
  });

  it('PROBE: a switched-off account dropping or growing its own allowlist is widen', async () => {
    const doc = await switchedOff();
    expect((await ok(doc, update({ outboundAllowlist: undefined }))).direction).toBe('widen');
    expect((await ok(doc, update({ outboundAllowlist: ['boss@corp.example', 'team@corp.example'] }))).direction).toBe('widen');
  });

  it('PROBE: a switched-off account dropping or raising a limit is widen', async () => {
    const doc = await switchedOff();
    expect((await ok(doc, update({ dailyCaps: undefined }))).direction).toBe('widen');
    expect((await ok(doc, update({ dailyCaps: {} }))).direction).toBe('widen');
    expect((await ok(doc, update({ dailyCaps: { send: 11 } }))).direction).toBe('widen');
  });

  it('a switched-off account that is restricted further, renamed or removed is still narrow', async () => {
    const doc = await switchedOff();
    expect((await ok(doc, update({ ops: { read: false } }))).direction).toBe('narrow');
    expect((await ok(doc, update({ dailyCaps: { send: 1 } }))).direction).toBe('narrow');
    expect((await ok(doc, update({ label: 'Renamed' }))).direction).toBe('narrow');
    expect((await ok(doc, { kind: 'account.remove', id: 'work' })).direction).toBe('narrow');
  });

  it('PROBE: switched-off iCloud gaining write (or anything) is widen; switching it off and restricting it is narrow', async () => {
    const doc = panelDoc({ icloud: { ...ICLOUD_OFF, ops: { ...ICLOUD_OFF.ops } } });
    expect((await ok(doc, { kind: 'icloud.set', switches: { ...ICLOUD_OFF, ops: { read: true, write: true, send: false } } })).direction).toBe('widen');
    expect((await ok(doc, { kind: 'icloud.set', switches: { enabled: false, ops: { read: true, write: true, send: true }, readOnly: false, draftOnly: false } })).direction).toBe('widen');
    expect((await ok(doc, { kind: 'icloud.set', switches: { ...ICLOUD_OFF, readOnly: false } })).direction).toBe('widen');
    expect((await ok(doc, { kind: 'icloud.set', switches: { ...ICLOUD_OFF, ops: { read: false, write: false, send: false } } })).direction).toBe('narrow');
    expect((await ok(null, { kind: 'icloud.set', switches: { ...ICLOUD_OFF, ops: { ...ICLOUD_OFF.ops } } }, { rev: 0 })).direction).toBe('narrow');
  });

  it('PROBE: an address added to an account’s own list but outside the global list is widen', async () => {
    const doc = await base();   // global: boss, team; the account's own: boss
    expect((await ok(doc, update({ outboundAllowlist: ['boss@corp.example', 'x@example.net'] }))).direction).toBe('widen');
  });

  it('PROBE: an entry a deployment ceiling keeps out is widen (OUTBOUND_ALLOWLIST and CALENDAR_WRITE_SHARED)', async () => {
    const env = testEnv({ LINKED_TOKEN_KEY: STRONG_KEY, CALENDAR_WRITE_SHARED: 'k1.L2NhbC9hLw' });
    const cfg = parseConfig(env);
    const doc = panelDoc({ policy: { outboundAllowlist: ['owner@icloud.com'], dailyCaps: {}, writableSharedCalendars: ['k1.L2NhbC9hLw'] } });
    expect((await ok(doc, { kind: 'policy.set', patch: { outboundAllowlist: ['owner@icloud.com', 'stranger@example.net'] } }, { env, cfg })).direction).toBe('widen');
    expect((await ok(doc, { kind: 'policy.set', patch: { writableSharedCalendars: ['k1.L2NhbC9hLw', 'k1.L2NhbC9iLw'] } }, { env, cfg })).direction).toBe('widen');
    // Present and empty is a ceiling too (A-3): still widen.
    const emptyEnv = testEnv({ LINKED_TOKEN_KEY: STRONG_KEY, OUTBOUND_ALLOWLIST: '', CALENDAR_WRITE_SHARED: '' });
    expect((await ok(doc, { kind: 'policy.set', patch: { outboundAllowlist: ['owner@icloud.com', 'stranger@example.net'] } }, { env: emptyEnv, cfg: parseConfig(emptyEnv) })).direction).toBe('widen');
  });

  it('PROBE: an iCloud switch turned on above a CAP_* switch that is off is widen', async () => {
    const env = testEnv({ LINKED_TOKEN_KEY: STRONG_KEY, OUTBOUND_ALLOWLIST: undefined, CAP_MAIL_SEND: 'false' });
    const cfg = parseConfig(env);
    const doc = panelDoc({ icloud: { enabled: true, ops: { read: true, write: true, send: false }, readOnly: false, draftOnly: false } });
    expect((await ok(doc, { kind: 'icloud.set', switches: { enabled: true, ops: { read: true, write: true, send: true }, readOnly: false, draftOnly: false } }, { env, cfg })).direction).toBe('widen');
  });

  it('liftedConfig: every CAP_* on, no list or ceiling, no LIMIT_* cap, the key counted strong; identities kept', () => {
    const cfg = parseConfig(testEnv({ LINKED_TOKEN_KEY: 'weak', CAP_MAIL_SEND: 'false', CALENDAR_WRITE_SHARED: 'k1.L2NhbC9hLw', LIMIT_SEND_PER_DAY: '3' }));
    const l = liftedConfig(cfg);
    expect(l).toBe(liftedConfig(cfg));   // one object per Config (the memos downstream)
    expect(l.flags['mail.send']).toBe(true);
    expect(l.effective['mail.send']).toBe(true);
    expect(l.legacyCeilings).toEqual({ outboundAllowlist: null, writableSharedCalendars: null });
    expect([...l.allowlist]).toEqual([]);
    expect(l.limits.sendPerDay).toBeNull();
    expect(l.linkedTokenKeyStrong).toBe(true);
    expect(l.mail).toEqual(cfg.mail);
  });
});
