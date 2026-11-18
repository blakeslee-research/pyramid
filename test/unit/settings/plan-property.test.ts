// PROPERTY (Run 2, S2): the classifier is the passkey boundary. Whenever planChange says 'narrow', the next document must be
// no wider than the current one on the PRODUCTION effective model: the judge below projects both documents through
// withSettings, getGatewayConfigFor (buildGatewayConfig), visibleBindings (grant '*') and policyForBinding, independently
// of src/settings/plan.ts, and checks every binding's ops (visible and configured), read-only, draft-only, allowlist
// (also with draft-only off), daily caps and app identity, the global allowlist, the shared calendars and the apps.
// Seeded random documents and edits (CASES), plus every single-field edit of a rich document, over several deployments.
// The named probes of the plan are plain tests in plan.test.ts.
//
// INTEGRATOR: CASES is the full budget of the plan (20,000). Run it with the machine to itself (I4); lower it locally
// while iterating, never in the committed file.
import { describe, expect, it } from 'vitest';
import { getGatewayConfigFor } from '../../../src/config/load';
import type { GatewayConfig, GatewayPolicy } from '../../../src/config/schema';
import { parseConfig, withSettings, type Config } from '../../../src/core/config';
import type { Env } from '../../../src/core/env';
import { policyForBinding, type EffectivePolicy } from '../../../src/core/policy';
import type { SettingsRevision } from '../../../src/core/state';
import { visibleBindings } from '../../../src/gateway/accounts';
import { canonicalJson, secretRefOf, type AccountSwitches, type PanelAccount, type PanelApp, type PanelDoc,
  type PanelPolicy, type SettingsSnapshot } from '../../../src/settings/doc';
import { planChange, type SettingsEdit } from '../../../src/settings/plan';
import { testEnv } from '../../fakes/test-deps';
import { GOOGLE_CLIENT_ID, mulberry32, MS_CLIENT_ID, panelSnapshot, STRONG_KEY } from '../config/helpers';

const CASES = 20_000;
const TIMEOUT_MS = 1_800_000;

// ---------------------------------------------------------------------------------------------
// Deployments

const DEPLOYMENTS: readonly { name: string; env: Env }[] = [
  { name: 'no ceilings', env: testEnv({ LINKED_TOKEN_KEY: STRONG_KEY, OUTBOUND_ALLOWLIST: undefined }) },
  { name: 'unit env (allowlist ceiling)', env: testEnv({ LINKED_TOKEN_KEY: STRONG_KEY, CALENDAR_WRITE_SHARED: 'k1.L2NhbC9hLw' }) },
  { name: 'send off, weak key', env: testEnv({ LINKED_TOKEN_KEY: 'weak', CAP_MAIL_SEND: 'false', OUTBOUND_ALLOWLIST: '' }) },
  { name: 'daily limits set', env: testEnv({ LINKED_TOKEN_KEY: STRONG_KEY, OUTBOUND_ALLOWLIST: undefined, LIMIT_SEND_PER_DAY: '7', LIMIT_DRAFTS_PER_DAY: '3' }) },
];

// ---------------------------------------------------------------------------------------------
// The judge (independent of src/settings/plan.ts)
//
// S2 fix pass (A-1): every judged dimension must hold on the effective model AND on the latent model, built here from
// the environment through the production parser and overlay: every CAP_* switch on, no OUTBOUND_ALLOWLIST or
// CALENDAR_WRITE_SHARED, no LIMIT_*, a strong LINKED_TOKEN_KEY; every panel account and iCloud switched on; a missing
// policy section = the deployment's lists as they apply now. Both projections also judge each policy level as configured
// (each account's own and the global one: read-only, draft-only, its own list as a list, its caps), and the panel's iCloud
// switches as stored.

const CAP_VARS = ['CAP_MAIL_READ', 'CAP_MAIL_WRITE', 'CAP_MAIL_SEND', 'CAP_CALENDAR_READ', 'CAP_CALENDAR_WRITE', 'CAP_CONTACTS_READ', 'CAP_CONTACTS_WRITE'] as const;
const LIMIT_VARS = ['LIMIT_SEND_PER_DAY', 'LIMIT_DRAFTS_PER_DAY', 'LIMIT_MAIL_UPDATES_PER_DAY', 'LIMIT_MAIL_TRASH_PER_DAY', 'LIMIT_CALENDAR_WRITES_PER_DAY',
  'LIMIT_CONTACT_WRITES_PER_DAY', 'LIMIT_DELETES_PER_DAY'] as const;

/** `env` with every deployment ceiling lifted. */
function liftedEnv(env: Env): Env {
  const e: Record<string, unknown> = { ...(env as unknown as Record<string, unknown>), OUTBOUND_ALLOWLIST: undefined, CALENDAR_WRITE_SHARED: undefined, LINKED_TOKEN_KEY: STRONG_KEY };
  for (const v of CAP_VARS) e[v] = 'true';
  for (const v of LIMIT_VARS) e[v] = undefined;
  return e as unknown as Env;
}

/** The latent snapshot of `doc` under the deployment `base` (see above). */
function latentSnapshot(base: Config, doc: PanelDoc): SettingsSnapshot {
  const s = panelSnapshot(doc);
  const v = s.view;
  return { ...s, view: {
    apps: v.apps,
    accounts: v.accounts === null ? null : v.accounts.map((a) => ({ ...a, enabled: true })),
    icloud: v.icloud === null ? null : { ...v.icloud, enabled: true },
    policy: v.policy ?? { outboundAllowlist: [...base.allowlist], dailyCaps: {}, writableSharedCalendars: [...base.calendarWriteShared] },
  } };
}

interface Projected {
  cfg: Config;
  model: GatewayConfig;
  bindings: Map<string, { ops: Record<string, boolean>; configured: Record<string, boolean>; policy: EffectivePolicy; latent: EffectivePolicy; app: string }>;
  /** Each account's own policy level and the global one ('*global'), as the overlay built them. */
  levels: Map<string, GatewayPolicy>;
}

function project(rawEnv: Env, rawBase: Config, doc: PanelDoc, lifted = false): Projected {
  const env = lifted ? liftedEnv(rawEnv) : rawEnv;
  const base = lifted ? parseConfig(env) : rawBase;
  const cfg = withSettings(base, lifted ? latentSnapshot(rawBase, doc) : panelSnapshot(doc));
  const model = getGatewayConfigFor(env, cfg);
  const latentModel: GatewayConfig = { ...model,
    global: { ...model.global, policy: { ...model.global.policy, draftOnly: false } },
    accounts: model.accounts.map((a) => ({ ...a, policy: { ...a.policy, draftOnly: false } })) };
  const bindings: Projected['bindings'] = new Map();
  for (const vb of visibleBindings({ env, cfg }, { tags: '*' })) {
    const policy = policyForBinding(model, vb.account, vb.category);
    const latent = policyForBinding(latentModel, vb.account, vb.category);
    expect(policy).not.toBeNull();
    const acct = model.accounts.find((a) => a.id === vb.account)!;
    const app = acct.auth.kind === 'oauth2' ? model.oauthApps[acct.auth.app] : undefined;
    const { label: _l, ...appId } = (app ?? {}) as Record<string, unknown>;
    bindings.set(`${vb.account}/${vb.category}`, {
      ops: { ...vb.ops }, configured: { ...vb.binding.ops }, policy: policy!, latent: latent!, app: canonicalJson(appId),
    });
  }
  const levels = new Map<string, GatewayPolicy>([['*global', model.global.policy]]);
  for (const a of model.accounts) levels.set(a.id, a.policy);
  return { cfg, model, bindings, levels };
}

function capsOf(p: EffectivePolicy): Map<string, number> {
  return new Map(p.caps.map((c) => [`${c.scope} ${c.action}`, c.limit]));
}

/** The panel's iCloud switches as stored; a missing section is everything on. */
function storedSwitches(doc: PanelDoc): AccountSwitches {
  return panelSnapshot(doc).view.icloud ?? { enabled: true, ops: { read: true, write: true, send: true }, readOnly: false, draftOnly: false };
}

/** Throws (an expect failure) when `next` is wider than `cur` in any judged dimension, effective or latent. */
function judgeNarrower(env: Env, base: Config, cur: PanelDoc, next: PanelDoc, why: string): void {
  judgeProjected(project(env, base, cur), project(env, base, next), why);
  judgeProjected(project(env, base, cur, true), project(env, base, next, true), `${why} [latent]`);
  const sa = storedSwitches(cur);
  const sb = storedSwitches(next);
  if (sb.enabled) expect(sa.enabled, `${why}: iCloud switched on`).toBe(true);
  for (const op of ['read', 'write', 'send'] as const) if (sb.ops[op]) expect(sa.ops[op], `${why}: iCloud switch ${op}`).toBe(true);
  if (sa.readOnly) expect(sb.readOnly, `${why}: iCloud read-only`).toBe(true);
  if (sa.draftOnly) expect(sb.draftOnly, `${why}: iCloud draft-only`).toBe(true);
}

function judgeProjected(a: Projected, b: Projected, why: string): void {
  expect(b.model.mode, why).toBe(a.model.mode);
  for (const [id, lb] of b.levels) {
    const la = a.levels.get(id);
    expect(la, `${why}: new policy level ${id}`).toBeDefined();
    if (la!.readOnly) expect(lb.readOnly, `${why}: ${id} own read-only`).toBe(true);
    if (la!.draftOnly) expect(lb.draftOnly, `${why}: ${id} own draft-only`).toBe(true);
    const listA = la!.outboundAllowlistInvalid ? [] : la!.outboundAllowlist;
    const listB = lb.outboundAllowlistInvalid ? [] : lb.outboundAllowlist;
    if (listA !== null) {
      expect(listB, `${why}: ${id} own list dropped`).not.toBeNull();
      for (const x of listB ?? []) expect(listA.includes(x), `${why}: ${id} own list ${x}`).toBe(true);
    }
    for (const k of new Set([...Object.keys(la!.dailyCaps), ...Object.keys(lb.dailyCaps)])) {
      const ca = (la!.dailyCaps as Record<string, number | undefined>)[k] ?? Infinity;
      const cb = (lb.dailyCaps as Record<string, number | undefined>)[k] ?? Infinity;
      expect(cb, `${why}: ${id} own cap ${k}`).toBeLessThanOrEqual(ca);
    }
  }
  for (const [key, nb] of b.bindings) {
    const na = a.bindings.get(key);
    expect(na, `${why}: new binding ${key}`).toBeDefined();
    for (const op of ['read', 'write', 'send']) {
      if (nb.ops[op] === true) expect(na!.ops[op], `${why}: ${key} ${op}`).toBe(true);
      if (nb.configured[op] === true) expect(na!.configured[op], `${why}: ${key} configured ${op}`).toBe(true);
    }
    if (na!.policy.readOnly) expect(nb.policy.readOnly, `${why}: ${key} readOnly`).toBe(true);
    if (na!.policy.draftOnly) expect(nb.policy.draftOnly, `${why}: ${key} draftOnly`).toBe(true);
    for (const x of nb.policy.allowlist.set) expect(na!.policy.allowlist.set.has(x), `${why}: ${key} allowlist ${x}`).toBe(true);
    for (const x of nb.latent.allowlist.set) expect(na!.latent.allowlist.set.has(x), `${why}: ${key} latent allowlist ${x}`).toBe(true);
    const ca = capsOf(na!.policy);
    const cb = capsOf(nb.policy);
    for (const k of new Set([...ca.keys(), ...cb.keys()])) {
      expect(cb.get(k) ?? Infinity, `${why}: ${key} cap ${k}`).toBeLessThanOrEqual(ca.get(k) ?? Infinity);
    }
    expect(nb.app, `${why}: ${key} app identity`).toBe(na!.app);
  }
  for (const x of b.cfg.allowlist) expect(a.cfg.allowlist.has(x), `${why}: global allowlist ${x}`).toBe(true);
  for (const x of b.cfg.calendarWriteShared) expect(a.cfg.calendarWriteShared.has(x), `${why}: calendar ${x}`).toBe(true);
  for (const id of Object.keys(b.model.oauthApps)) expect(Object.hasOwn(a.model.oauthApps, id), `${why}: new app ${id}`).toBe(true);
  for (const acct of b.model.accounts) expect(a.model.accounts.some((x) => x.id === acct.id), `${why}: new account ${acct.id}`).toBe(true);
}

// ---------------------------------------------------------------------------------------------
// Generators

type Rng = () => number;
const pick = <T>(r: Rng, xs: readonly T[]): T => xs[Math.floor(r() * xs.length)]!;
const chance = (r: Rng, p: number): boolean => r() < p;
const subset = <T>(r: Rng, xs: readonly T[]): T[] => xs.filter(() => chance(r, 0.5));

const ADDRS = ['boss@corp.example', 'team@corp.example', 'friend@example.org', 'owner@icloud.com', 'x@example.net'] as const;
const CALS = ['k1.L2NhbC9hLw', 'k1.L2NhbC9iLw', 'k1.L2NhbC9jLw'] as const;
const ACTIONS = ['send', 'drafts', 'mail-updates', 'mail-trash'] as const;
const ACCOUNT_IDS = ['a1', 'a2', 'a3', 'work'] as const;
const LABELS = ['L', 'Label two', 'Family \u{1F468}\u200D\u{1F469}'] as const;

interface AppSeed { id: string; app: Omit<PanelApp, 'secretRef'> }
const APP_SEEDS: readonly AppSeed[] = [
  { id: 'ms', app: { provider: 'microsoft', label: 'Microsoft', clientId: MS_CLIENT_ID, authority: 'common' } },
  { id: 'ms', app: { provider: 'microsoft', label: 'Microsoft', clientId: '22222222-2222-2222-2222-222222222222', authority: 'common' } },
  { id: 'ms', app: { provider: 'microsoft', label: 'Other label', clientId: MS_CLIENT_ID, authority: 'organizations' } },
  { id: 'google', app: { provider: 'google', label: 'Google', clientId: GOOGLE_CLIENT_ID, authority: 'google' } },
  { id: 'ms2', app: { provider: 'microsoft', label: 'Tenant', clientId: MS_CLIENT_ID, authority: '9188040d-6c67-4c5b-b112-36a304b66dad' } },
];
let REFS: Map<string, string> | null = null;
async function refs(): Promise<Map<string, string>> {
  if (REFS !== null) return REFS;
  const m = new Map<string, string>();
  for (const s of APP_SEEDS) m.set(`${s.id} ${s.app.clientId}`, await secretRefOf({ id: s.id, clientId: s.app.clientId }));
  REFS = m;
  return m;
}

function caps(r: Rng): Partial<Record<(typeof ACTIONS)[number], number>> {
  const c: Partial<Record<(typeof ACTIONS)[number], number>> = {};
  for (const a of ACTIONS) if (chance(r, 0.35)) c[a] = pick(r, [0, 1, 5, 20, 100]);
  return c;
}
function switches(r: Rng): AccountSwitches {
  return { enabled: chance(r, 0.85), ops: { read: chance(r, 0.85), write: chance(r, 0.6), send: chance(r, 0.5) },
    readOnly: chance(r, 0.25), draftOnly: chance(r, 0.3) };
}
function account(r: Rng, id: string, apps: readonly string[]): PanelAccount {
  const a: PanelAccount = { id, label: pick(r, LABELS), app: pick(r, apps), ...switches(r) };
  if (chance(r, 0.4)) a.outboundAllowlist = subset(r, ADDRS);
  if (chance(r, 0.4)) a.dailyCaps = caps(r);
  if (chance(r, 0.15)) a.loginHint = 'me@corp.example';
  return a;
}
function policy(r: Rng): PanelPolicy {
  return { outboundAllowlist: subset(r, ADDRS), dailyCaps: caps(r), writableSharedCalendars: subset(r, CALS) };
}

async function randomDoc(r: Rng): Promise<PanelDoc> {
  const ref = await refs();
  const sections: Record<string, unknown> = {};
  const apps: Record<string, PanelApp> = {};
  for (const s of APP_SEEDS) if (!Object.hasOwn(apps, s.id) && chance(r, 0.55)) apps[s.id] = { ...s.app, secretRef: ref.get(`${s.id} ${s.app.clientId}`)! as PanelApp['secretRef'] };
  if (Object.keys(apps).length > 0 || chance(r, 0.2)) sections.apps = { minReader: 1, items: apps };
  const appIds = Object.keys(apps);
  if (appIds.length > 0 && chance(r, 0.85)) {
    sections.accounts = { minReader: 1, items: ACCOUNT_IDS.filter(() => chance(r, 0.45)).map((id) => account(r, id, appIds)) };
  }
  if (chance(r, 0.4)) sections.icloud = { minReader: chance(r, 0.05) ? 2 : 1, items: switches(r) };
  if (chance(r, 0.5)) sections.policy = { minReader: 1, items: chance(r, 0.04) ? { outboundAllowlist: 'bad' } : policy(r) };
  if (chance(r, 0.05)) sections.tools = { minReader: 2, items: { anything: true } };
  return { v: 1, sections } as PanelDoc;
}

function randomPatch(r: Rng, apps: readonly string[]): Record<string, unknown> {
  const p: Record<string, unknown> = {};
  const n = 1 + Math.floor(r() * 3);
  for (let i = 0; i < n; i++) {
    switch (pick(r, ['label', 'enabled', 'ops', 'readOnly', 'draftOnly', 'allowlist', 'caps', 'loginHint', 'app'] as const)) {
      case 'label': p.label = pick(r, LABELS); break;
      case 'enabled': p.enabled = chance(r, 0.5); break;
      case 'ops': p.ops = { [pick(r, ['read', 'write', 'send'])]: chance(r, 0.5) }; break;
      case 'readOnly': p.readOnly = chance(r, 0.5); break;
      case 'draftOnly': p.draftOnly = chance(r, 0.5); break;
      case 'allowlist': p.outboundAllowlist = chance(r, 0.2) ? undefined : subset(r, ADDRS); break;
      case 'caps': p.dailyCaps = chance(r, 0.2) ? undefined : caps(r); break;
      case 'loginHint': p.loginHint = chance(r, 0.5) ? undefined : 'other@corp.example'; break;
      case 'app': p.app = apps.length > 0 ? pick(r, apps) : 'ms'; break;
    }
  }
  return p;
}

async function randomEdit(r: Rng, doc: PanelDoc): Promise<{ edit: SettingsEdit; prior?: SettingsRevision }> {
  const apps = Object.keys(((doc.sections.apps as { items?: Record<string, unknown> } | undefined)?.items) ?? {});
  const accounts = (((doc.sections.accounts as { items?: { id: string }[] } | undefined)?.items) ?? []).map((a) => a.id);
  switch (pick(r, ['app.put', 'app.remove', 'account.add', 'account.update', 'account.update', 'account.update', 'account.remove',
    'icloud.set', 'policy.set', 'policy.set', 'undo'] as const)) {
    case 'app.put': {
      const s = pick(r, APP_SEEDS);
      return { edit: { kind: 'app.put', id: s.id, app: { ...s.app, label: pick(r, LABELS) }, ...(chance(r, 0.5) ? { secret: 'client-secret-xyz-1' } : {}) } };
    }
    case 'app.remove': return { edit: { kind: 'app.remove', id: pick(r, [...apps, 'nope']) } };
    case 'account.add': return { edit: { kind: 'account.add', account: account(r, pick(r, ACCOUNT_IDS), apps.length > 0 ? apps : ['ms']) } };
    case 'account.update': return { edit: { kind: 'account.update', id: pick(r, [...accounts, 'a1']), patch: randomPatch(r, apps) } as SettingsEdit };
    case 'account.remove': return { edit: { kind: 'account.remove', id: pick(r, [...accounts, 'a1']) } };
    case 'icloud.set': return { edit: { kind: 'icloud.set', switches: switches(r) } };
    case 'policy.set': {
      const patch: Partial<PanelPolicy> = {};
      if (chance(r, 0.6)) patch.outboundAllowlist = subset(r, ADDRS);
      if (chance(r, 0.4)) patch.dailyCaps = caps(r);
      if (chance(r, 0.4)) patch.writableSharedCalendars = subset(r, CALS);
      return { edit: { kind: 'policy.set', patch } };
    }
    case 'undo': {
      const rev = 1 + Math.floor(r() * 5);
      const prior = chance(r, 0.9) ? { rev: rev - 1, at: 1, doc: canonicalJson(await randomDoc(r)), summary: 's', undoOf: null } : undefined;
      return { edit: { kind: 'undo', rev }, ...(prior !== undefined ? { prior } : {}) };
    }
  }
}

// ---------------------------------------------------------------------------------------------

describe('PROPERTY: a narrow plan is never wider on the production effective model', () => {
  it(`${CASES} seeded random documents and edits over ${DEPLOYMENTS.length} deployments`, async () => {
    const r = mulberry32(0x5e771265);
    const bases = DEPLOYMENTS.map((d) => ({ ...d, cfg: parseConfig(d.env) }));
    const counts = { narrow: 0, widen: 0, refused: 0, narrowWithSomethingOff: 0 };
    for (let i = 0; i < CASES; i++) {
      const d = bases[i % bases.length]!;
      const doc = await randomDoc(r);
      const { edit, prior } = await randomEdit(r, doc);
      const p = await planChange(panelSnapshot(doc, 5), edit, d.env, d.cfg, prior);
      if ('refused' in p) { counts.refused++; continue; }
      if (p.direction === 'widen') { counts.widen++; continue; }
      counts.narrow++;
      const view = panelSnapshot(doc).view;
      if ((view.accounts ?? []).some((a) => !a.enabled) || view.icloud?.enabled === false) counts.narrowWithSomethingOff++;
      judgeNarrower(d.env, d.cfg, doc, p.next, `case ${i} (${d.name}) ${edit.kind}`);
      expect(p.secretPuts).toEqual([]);
    }
    // Not vacuous: each outcome occurs often, and the latent model (something switched off) is exercised.
    expect(counts.narrow).toBeGreaterThan(CASES / 20);
    expect(counts.widen).toBeGreaterThan(CASES / 20);
    expect(counts.refused).toBeGreaterThan(CASES / 50);
    expect(counts.narrowWithSomethingOff).toBeGreaterThan(CASES / 200);
  }, TIMEOUT_MS);

  it('every single-field edit of a rich document, in both directions', async () => {
    const ref = await refs();
    const apps: Record<string, PanelApp> = {
      ms: { ...APP_SEEDS[0]!.app, secretRef: ref.get(`ms ${MS_CLIENT_ID}`)! as PanelApp['secretRef'] },
      google: { ...APP_SEEDS[3]!.app, secretRef: ref.get(`google ${GOOGLE_CLIENT_ID}`)! as PanelApp['secretRef'] },
    };
    const accts: PanelAccount[] = [
      { id: 'a1', label: 'L', app: 'ms', enabled: true, ops: { read: true, write: true, send: true }, readOnly: false, draftOnly: false,
        outboundAllowlist: ['boss@corp.example'], dailyCaps: { send: 5 } },
      { id: 'a2', label: 'L', app: 'google', enabled: true, ops: { read: true, write: false, send: false }, readOnly: true, draftOnly: true },
      // Switched off and restricted every way (S2 fix pass A-1: judged on the latent model).
      { id: 'a3', label: 'L', app: 'ms', enabled: false, ops: { read: true, write: false, send: false }, readOnly: true, draftOnly: true,
        outboundAllowlist: ['boss@corp.example'], dailyCaps: { send: 5 } },
    ];
    const rich: PanelDoc = { v: 1, sections: {
      apps: { minReader: 1, items: apps }, accounts: { minReader: 1, items: accts },
      icloud: { minReader: 1, items: { enabled: true, ops: { read: true, write: false, send: true }, readOnly: false, draftOnly: true } },
      policy: { minReader: 1, items: { outboundAllowlist: ['boss@corp.example', 'team@corp.example'], dailyCaps: { send: 20 }, writableSharedCalendars: ['k1.L2NhbC9hLw'] } },
    } };
    const edits: SettingsEdit[] = [];
    for (const id of ['a1', 'a2', 'a3']) {
      for (const v of [true, false]) {
        edits.push({ kind: 'account.update', id, patch: { enabled: v } }, { kind: 'account.update', id, patch: { readOnly: v } },
          { kind: 'account.update', id, patch: { draftOnly: v } });
        for (const op of ['read', 'write', 'send'] as const) edits.push({ kind: 'account.update', id, patch: { ops: { [op]: v } } } as SettingsEdit);
      }
      for (const l of [[], ['boss@corp.example'], ['boss@corp.example', 'team@corp.example'], ['x@example.net']]) edits.push({ kind: 'account.update', id, patch: { outboundAllowlist: l } });
      edits.push({ kind: 'account.update', id, patch: { outboundAllowlist: undefined } } as SettingsEdit);
      for (const c of [{}, { send: 0 }, { send: 5 }, { send: 6 }, { drafts: 1 }]) edits.push({ kind: 'account.update', id, patch: { dailyCaps: c } });
      edits.push({ kind: 'account.update', id, patch: { label: 'Renamed' } }, { kind: 'account.update', id, patch: { app: id === 'a1' ? 'google' : 'ms' } },
        { kind: 'account.update', id, patch: { loginHint: 'me@corp.example' } }, { kind: 'account.remove', id });
    }
    for (const v of [true, false]) {
      for (const k of ['enabled', 'readOnly', 'draftOnly'] as const) edits.push({ kind: 'icloud.set', switches: { enabled: true, ops: { read: true, write: false, send: true }, readOnly: false, draftOnly: true, [k]: v } });
      for (const op of ['read', 'write', 'send'] as const) {
        edits.push({ kind: 'icloud.set', switches: { enabled: true, ops: { read: true, write: false, send: true, [op]: v }, readOnly: false, draftOnly: true } });
      }
    }
    for (const l of [[], ['boss@corp.example'], ['boss@corp.example', 'team@corp.example', 'x@example.net']]) edits.push({ kind: 'policy.set', patch: { outboundAllowlist: l } });
    for (const c of [[], ['k1.L2NhbC9hLw', 'k1.L2NhbC9iLw']]) edits.push({ kind: 'policy.set', patch: { writableSharedCalendars: c } });
    for (const c of [{}, { send: 19 }, { send: 21 }, { send: 20, drafts: 0 }]) edits.push({ kind: 'policy.set', patch: { dailyCaps: c } });
    edits.push({ kind: 'app.put', id: 'ms', app: { ...APP_SEEDS[0]!.app, label: 'Renamed' } });
    edits.push({ kind: 'app.put', id: 'ms', app: { ...APP_SEEDS[2]!.app } });

    const seen = { narrow: 0, widen: 0 };
    for (const d of DEPLOYMENTS) {
      const base = parseConfig(d.env);
      for (const edit of edits) {
        const p = await planChange(panelSnapshot(rich, 5), edit, d.env, base);
        if ('refused' in p) continue;
        seen[p.direction]++;
        if (p.direction === 'narrow') judgeNarrower(d.env, base, rich, p.next, `${d.name} ${JSON.stringify(edit)}`);
      }
    }
    expect(seen.narrow).toBeGreaterThan(40);
    expect(seen.widen).toBeGreaterThan(40);
  }, TIMEOUT_MS);
});
