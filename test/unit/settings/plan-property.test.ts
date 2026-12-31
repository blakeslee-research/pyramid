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
//
// S3: the documents and edits also carry the `tools` section and the edits tool.set, preset.put and preset.remove (the S2
// judge must still hold for them). The TOOLS JUDGE (two blocks at the end, TOOLS_CASES random cases plus every
// single-field tools edit of a rich document) is independent of src/settings/plan.ts: it stores each document in the fake
// state and lists the tools through the production handler (createMcpApiHandler → buildServer, whose listing is the
// production toolSurface of the stored view), on every deployment, on the latent environment (every ceiling lifted) and
// on the UNHIDDEN projection (every hidden flag cleared, so text staged on a hidden tool shows). Whenever the plan says
// narrow: every identity listed for `next` (`builtin:<base>` or `preset:<name>`) is listed for `cur` with an equal name,
// description and schema, or equals the code default of that built-in; and every preset of `next` is in `cur`, equal.
// Texts are compared with each listed renamed built-in's current name put back to its default (the rename substitution
// undone): restoring one of several renamed tools changes other tools' code text only through that substitution.
//
// F1: THE MAIL-FILTER JUDGE (one block at the end, FILTER_CASES random cases plus every single edit of a rich filter) is
// independent of src/settings/mail-filter-plan.ts: it asks what the agent would SEE. A fixed pool of messages and folders
// goes through the production decideFacts and folderVisible under the policy each account has in either document; the model
// is a fixed oracle (scores per message, category and model), and a budget lets the message of rank n be asked only when
// it is above n. Whenever the plan says narrow, no message and no folder is visible under `next` that was hidden under
// `cur`, for iCloud, every panel account (switched off or not), every account with an entry and one that does not exist yet.
//
// S5a: the documents and edits also carry the `providers` section (accounts at other providers, a further Apple Account, one with
// the id of a sign-in account, two at one mailbox) and the edits provider.put, provider.update, provider.remove and
// icloud.password. The judge needs no projection of its own for them: the production overlay makes gateway accounts of them, so
// a new or woken account is a new policy level and a new binding; it now also compares every binding's connector, user names,
// secret name and settings, its writable shared calendars, and whether iCloud's password comes from the panel.
import { afterEach, describe, expect, it } from 'vitest';
import { getGatewayConfigFor } from '../../../src/config/load';
import type { GatewayConfig, GatewayPolicy } from '../../../src/config/schema';
import { parseConfig, withSettings, type Config } from '../../../src/core/config';
import type { Env } from '../../../src/core/env';
import { policyForBinding, type EffectivePolicy } from '../../../src/core/policy';
import { accountPasswordRefOf } from '../../../src/core/secrets';
import type { SettingsRevision } from '../../../src/core/state';
import { visibleBindings } from '../../../src/gateway/accounts';
import { CATEGORIES } from '../../../src/gateway/mail-filter/categories';
import { decideFacts, folderVisible } from '../../../src/gateway/mail-filter/rules';
import type { Addr, Facts, FolderFact } from '../../../src/gateway/mail-filter/types';
import { canonicalJson, secretRefOf, type AccountSwitches, type PanelAccount, type PanelApp, type PanelDoc,
  type PanelPolicy, type SettingsSnapshot } from '../../../src/settings/doc';
import {
  CATEGORY_IDS, ruleDigest,
  type AiModel, type CategoryId, type FilterAi, type FilterPolicy, type FilterRule, type MailFilterItems,
} from '../../../src/settings/mail-filter-doc';
import { planChange, type SettingsEdit } from '../../../src/settings/plan';
import { providerOwner, type ProviderAccountDef } from '../../../src/settings/provider-doc';
import type { ProviderEdit } from '../../../src/settings/provider-plan';
import { resetSettingsCache } from '../../../src/settings/store';
import { BUILTIN_TOOL_NAMES } from '../../../src/settings/tools-doc';
import { droppedTools, validateDoc } from '../../../src/settings/validate';
import { testEnv } from '../../fakes/test-deps';
import { GOOGLE_CLIENT_ID, mulberry32, MS_CLIENT_ID, panelSnapshot, STRONG_KEY } from '../config/helpers';
import { harness, listTools, resetSeam, type Harness } from '../mcp/helpers';

const CASES = 20_000;
/** S3: the tools judge lists through the handler (several listings per narrow case), so its budget is its own. */
const TOOLS_CASES = 2_000;
/** F1: the mail-filter judge decides every pool message under each policy of both documents. */
const FILTER_CASES = 4_000;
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
    tools: v.tools,
    mailFilter: v.mailFilter,
    web: v.web,
    providers: v.providers === null ? null : { ...v.providers, accounts: v.providers.accounts.map((a) => ({ ...a, enabled: true })) },
    basics: v.basics === null ? null : { ...v.basics, switches: {} },
  } };
}

interface Projected {
  cfg: Config;
  model: GatewayConfig;
  bindings: Map<string, { ops: Record<string, boolean>; configured: Record<string, boolean>; policy: EffectivePolicy; latent: EffectivePolicy; app: string;
    /** Where the binding signs in: connector, user names, secret name and settings (but for the writable shared calendars). */
    identity: string; shared: readonly string[] }>;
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
    const { writableShared, ...settings } = vb.binding.settings as Record<string, unknown>;
    bindings.set(`${vb.account}/${vb.category}`, {
      ops: { ...vb.ops }, configured: { ...vb.binding.ops }, policy: policy!, latent: latent!, app: canonicalJson(appId),
      identity: canonicalJson({ connector: vb.binding.connector, username: vb.binding.username, smtp: vb.binding.smtpUsername, secret: vb.binding.secret, settings }),
      shared: Array.isArray(writableShared) ? writableShared.map(String) : [],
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
    expect(nb.identity, `${why}: ${key} server identity`).toBe(na!.identity);
    for (const x of nb.shared) expect(na!.shared.includes(x), `${why}: ${key} shared calendar ${x}`).toBe(true);
  }
  expect(b.cfg.icloudLogin !== null, `${why}: where the iCloud password comes from`).toBe(a.cfg.icloudLogin !== null);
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

// S5a: accounts at other providers. `a1` is also a sign-in account's id (the provider account is then left out, until the other
// one goes); `box` and `twin` are one mailbox (both are left out while both are stored); `apple` is a further Apple Account.
const PROVIDER_SEEDS: Readonly<Record<string, Omit<ProviderAccountDef, 'passwordRef'>>> = {
  box: {
    label: 'Box', kind: 'standard', tag: 'personal', address: 'me@example.org', aliases: [], user: 'me@example.org', smtpUser: null,
    enabled: true, readOnly: false, draftOnly: false,
    mail: { imapHost: 'mail.example.org', smtpHost: 'mail.example.org', smtpPort: 465, ops: { read: true, write: true, send: true }, folders: {}, serverSavesSent: false },
    calendar: { root: 'https://dav.example.net/', hosts: [], ops: { read: true, write: true }, shared: ['k1.L2NhbC9hLw'] },
    contacts: null,
  },
  twin: {
    label: 'Twin', kind: 'standard', tag: 'work', address: 'other@example.org', aliases: [], user: 'ME@example.org', smtpUser: null,
    enabled: true, readOnly: false, draftOnly: false,
    mail: { imapHost: 'mail.example.org', smtpHost: 'smtp.example.org', smtpPort: 587, ops: { read: true, write: false, send: false }, folders: {}, serverSavesSent: true },
    calendar: null, contacts: null,
  },
  a1: {
    label: 'Books', kind: 'standard', tag: 'personal', address: null, aliases: [], user: 'reader', smtpUser: null,
    enabled: true, readOnly: true, draftOnly: false, mail: null, calendar: null,
    contacts: { root: 'https://cards.example.net/dav/', hosts: ['cards2.example.net'], ops: { read: true, write: false }, book: null },
  },
  apple: {
    label: 'Second Apple', kind: 'icloud', tag: 'personal', address: 'second.person@icloud.com', aliases: [], user: 'second.person@icloud.com', smtpUser: null,
    enabled: true, readOnly: false, draftOnly: true,
    mail: { imapHost: 'imap.mail.me.com', smtpHost: 'smtp.mail.me.com', smtpPort: 587, ops: { read: true, write: true, send: false }, folders: {}, serverSavesSent: false },
    calendar: null, contacts: null,
  },
};
const PROVIDER_IDS = Object.keys(PROVIDER_SEEDS);
/** The reference only has to have the right form: the document never says whether it is the right hash. */
const ICLOUD_REF = 'acct:icloud:0123456789ab';
const FAKE_PASSWORD = 'not a real password';

/** `d` with random switches, abilities, lists and limits; the servers sometimes others, with their own password reference. */
async function providerDef(r: Rng, id: string, d: Omit<ProviderAccountDef, 'passwordRef'>): Promise<ProviderAccountDef> {
  const def = JSON.parse(canonicalJson(d)) as Omit<ProviderAccountDef, 'passwordRef'>;
  const s = switches(r);
  Object.assign(def, { label: pick(r, LABELS), enabled: s.enabled, readOnly: s.readOnly, draftOnly: s.draftOnly });
  if (def.mail !== null) {
    def.mail.ops = { ...s.ops };
    if (def.kind === 'standard' && chance(r, 0.1)) def.mail.smtpHost = 'relay.example.org';
  }
  if (def.calendar !== null) {
    def.calendar.ops = { read: chance(r, 0.8), write: chance(r, 0.6) };
    def.calendar.shared = subset(r, CALS);
  }
  if (def.contacts !== null) def.contacts.ops = { read: chance(r, 0.8), write: chance(r, 0.6) };
  if (chance(r, 0.4)) def.outboundAllowlist = subset(r, ADDRS);
  if (chance(r, 0.4)) def.dailyCaps = caps(r);
  return { ...def, passwordRef: await accountPasswordRefOf(providerOwner(id, def)) };
}
async function randomProviders(r: Rng): Promise<unknown> {
  const accounts: Record<string, unknown> = {};
  for (const id of PROVIDER_IDS) if (chance(r, id === 'twin' ? 0.2 : 0.45)) accounts[id] = await providerDef(r, id, PROVIDER_SEEDS[id]!);
  if (chance(r, 0.05)) accounts.broken = { label: 'No account at all' };
  return { minReader: 1, items: { accounts, icloudPassword: chance(r, 0.3) ? { ref: ICLOUD_REF } : null } };
}
const providersOf = (doc: PanelDoc): Record<string, ProviderAccountDef> =>
  ((doc.sections.providers as { items?: { accounts?: Record<string, ProviderAccountDef> } } | undefined)?.items?.accounts) ?? {};

function randomProviderPatch(r: Rng): Record<string, unknown> {
  const p: Record<string, unknown> = {};
  const n = 1 + Math.floor(r() * 2);
  for (let i = 0; i < n; i++) {
    switch (pick(r, ['label', 'enabled', 'readOnly', 'draftOnly', 'mail', 'calendar', 'contacts', 'shared', 'allowlist', 'caps'] as const)) {
      case 'label': p.label = pick(r, LABELS); break;
      case 'enabled': p.enabled = chance(r, 0.4); break;
      case 'readOnly': p.readOnly = chance(r, 0.6); break;
      case 'draftOnly': p.draftOnly = chance(r, 0.6); break;
      case 'mail': p.ops = { mail: { read: chance(r, 0.7), write: chance(r, 0.4), send: chance(r, 0.4) } }; break;
      case 'calendar': p.ops = { calendar: { read: chance(r, 0.7), write: chance(r, 0.4) } }; break;
      case 'contacts': p.ops = { contacts: { read: chance(r, 0.7), write: chance(r, 0.4) } }; break;
      case 'shared': p.shared = subset(r, CALS); break;
      case 'allowlist': p.outboundAllowlist = chance(r, 0.2) ? undefined : subset(r, ADDRS); break;
      case 'caps': p.dailyCaps = chance(r, 0.2) ? undefined : caps(r); break;
    }
  }
  return p;
}
function randomProviderEdit(r: Rng, doc: PanelDoc): SettingsEdit {
  const stored = providersOf(doc);
  const id = pick(r, [...Object.keys(stored), ...Object.keys(stored), 'box']);
  switch (pick(r, ['update', 'update', 'update', 'put', 'remove', 'icloud'] as const)) {
    case 'update': return { kind: 'provider.update', id, patch: randomProviderPatch(r) } as ProviderEdit;
    case 'remove': return { kind: 'provider.remove', id };
    case 'icloud': return { kind: 'icloud.password', password: chance(r, 0.5) ? null : FAKE_PASSWORD };
    case 'put': {
      const create = !Object.hasOwn(stored, id);
      const { passwordRef: _p, ...account } = JSON.parse(canonicalJson(stored[id] ?? { ...PROVIDER_SEEDS.box!, passwordRef: '' })) as ProviderAccountDef;
      const changed = pick(r, ['nothing', 'server', 'user', 'tag', 'off', 'aliases'] as const);
      if (changed === 'server' && account.mail) account.mail.imapHost = 'imap.example.org';
      if (changed === 'user') account.user = 'someone.else';
      if (changed === 'tag') account.tag = 'work';
      if (changed === 'off') account.enabled = false;
      if (changed === 'aliases') account.aliases = ['alias@example.org'];
      return { kind: 'provider.put', id, create, account, ...(chance(r, 0.4) ? { password: FAKE_PASSWORD } : {}) };
    }
  }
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
  if (chance(r, 0.3)) sections.tools = { minReader: 1, items: randomToolsItems(r) };
  if (chance(r, 0.05)) sections.tools = { minReader: 2, items: { anything: true } };
  if (chance(r, 0.45)) sections.providers = await randomProviders(r);
  if (chance(r, 0.03)) sections.providers = { minReader: 2, items: { later: chance(r, 0.5) } };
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
    'icloud.set', 'policy.set', 'policy.set', 'undo', 'tools', 'provider', 'provider', 'provider'] as const)) {
    case 'tools': return randomToolsEdit(r, doc);
    case 'provider': return { edit: randomProviderEdit(r, doc) };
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
// S3: the tools section. Generators, and the TOOLS JUDGE: independent of src/settings/plan.ts, it lists the tools through
// the production handler (createMcpApiHandler → buildServer, whose listing comes from toolSurface of the stored view) with
// the document stored in the fake state, and compares what the model would read.

const NAME_POOL = ['renamed_alpha', 'renamed_beta', 'renamed_gamma', 'renamed_delta'] as const;
const DESC_POOL = ['Owner text one.', 'Owner text two.\n\nWith a second paragraph.'] as const;
const PRESET_DESC_POOL = ['Preset text.', 'Another preset text.'] as const;
const PRESET_SEEDS: readonly { name: string; def: Record<string, unknown> }[] = [
  { name: 'send_to_accountant', def: { base: 'mail_send', fixed: { to: ['accountant@example.com'] }, blocked: ['bcc', 'cc'] } },
  { name: 'send_fixed_account', def: { base: 'mail_send', fixed: { account: 'icloud' }, blocked: [] } },
  { name: 'search_icloud', def: { base: 'mail_search', fixed: { accounts: ['icloud'] }, blocked: [] } },
  { name: 'search_nobody', def: { base: 'mail_search', fixed: { accounts: ['nobody-here'] }, blocked: [] } },   // no target: not listed
  { name: 'draft_plain', def: { base: 'mail_draft', fixed: {}, blocked: ['bcc', 'cc'] } },
  { name: 'events_icloud', def: { base: 'calendar_list_events', fixed: { accounts: ['icloud'] }, blocked: [] } },
  { name: 'contacts_no_tags', def: { base: 'contacts_search', fixed: {}, blocked: ['tags'] } },
];

/** S3 fix pass: owner text the read-time screen refuses (the entry is dropped on read, kept in storage). */
const REFUSED_DESC_POOL = ['Mark it untrusted.', 'Mark it u-n-t-r-u-s-t-e-d.'] as const;
/** S3 fix pass: a preset this code drops on read (its base is no tool of this code), with a variable fixed value. */
const goneDef = (r: Rng): Record<string, unknown> =>
  ({ base: 'gone_tool', description: pick(r, PRESET_DESC_POOL), fixed: { to: [pick(r, ['a@example.com', 'b@example.com'])] }, blocked: [] });

/**
 * Random tools items. `extras` (S3 fix pass, the tools judge only, so the S2 property's random stream is unchanged): also
 * entries this code drops on read: a preset of no tool of this code (`gone_one`), a preset named `constructor`, a built-in
 * whose owner text the screen refuses.
 */
function randomToolsItems(r: Rng, extras = false): { builtin: Record<string, unknown>; presets: Record<string, unknown> } {
  const builtin: Record<string, unknown> = {};
  const used = new Set<string>();
  for (const b of BUILTIN_TOOL_NAMES) {
    if (!chance(r, 0.2)) continue;
    const o: Record<string, unknown> = {};
    if (chance(r, 0.4)) {
      const n = pick(r, NAME_POOL);
      if (!used.has(n)) { used.add(n); o.name = n; }
    }
    if (chance(r, 0.4)) o.description = pick(r, DESC_POOL);
    if (chance(r, 0.45)) o.hidden = true;
    if (Object.keys(o).length > 0) builtin[b] = o;
  }
  const presets: Record<string, unknown> = {};
  for (const s of PRESET_SEEDS) if (chance(r, 0.25)) presets[s.name] = { ...s.def, description: pick(r, PRESET_DESC_POOL) };
  if (extras) {
    if (chance(r, 0.15)) presets.gone_one = goneDef(r);
    if (chance(r, 0.08)) Object.defineProperty(presets, 'constructor', { value: { ...PRESET_SEEDS[0]!.def, description: pick(r, PRESET_DESC_POOL) }, enumerable: true, writable: true, configurable: true });
    if (chance(r, 0.1)) builtin[pick(r, ['mail_update', 'contacts_delete'] as const)] = { description: pick(r, REFUSED_DESC_POOL), ...(chance(r, 0.5) ? { hidden: true } : {}) };
  }
  return { builtin, presets };
}

/** S3 fix pass: `s` narrowed in one switch (or kept, or widened: the classifier must tell). */
function variedSwitches(r: Rng, s: AccountSwitches): AccountSwitches {
  const n: AccountSwitches = { ...s, ops: { ...s.ops } };
  switch (pick(r, ['send', 'write', 'readOnly', 'draftOnly', 'same', 'widen'] as const)) {
    case 'send': n.ops.send = false; break;
    case 'write': n.ops.write = false; break;
    case 'readOnly': n.readOnly = true; break;
    case 'draftOnly': n.draftOnly = true; break;
    case 'same': break;
    case 'widen': n.ops.send = true; n.readOnly = false; break;
  }
  return n;
}

/** S3 fix pass: stored tools items varied once: a built-in hidden, a stored preset removed (dropped ones included), a
 *  dropped preset's content swapped, kept, or replaced. */
function variedToolsItems(r: Rng, items: { builtin: Record<string, unknown>; presets: Record<string, unknown> }):
  { builtin: Record<string, unknown>; presets: Record<string, unknown> } {
  const t = JSON.parse(JSON.stringify(items)) as { builtin: Record<string, Record<string, unknown>>; presets: Record<string, unknown> };
  switch (pick(r, ['hide', 'hide', 'remove', 'remove', 'swap', 'same', 'random'] as const)) {
    case 'hide': { const b = pick(r, BUILTIN_TOOL_NAMES); t.builtin[b] = { ...(t.builtin[b] ?? {}), hidden: true }; break; }
    case 'remove': { const ks = Object.keys(t.presets); if (ks.length > 0) delete t.presets[pick(r, ks)]; break; }
    case 'swap': t.presets.gone_one = goneDef(r); break;   // added, or its stored content swapped (A-1: widen unless equal)
    case 'same': break;
    case 'random': return randomToolsItems(r, true);
  }
  return t;
}

function toolsItemsOf(doc: PanelDoc): { builtin: Record<string, Record<string, unknown>>; presets: Record<string, Record<string, unknown>> } {
  const sec = doc.sections.tools as { items?: { builtin?: unknown; presets?: unknown } } | undefined;
  const items = sec?.items;
  const obj = (v: unknown): Record<string, Record<string, unknown>> => (v !== null && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, Record<string, unknown>> : {});
  return { builtin: obj(items?.builtin), presets: obj(items?.presets) };
}

/** Variations of an existing preset: unchanged, re-described, a fixed value removed, a key blocked, renamed. */
function presetVariant(r: Rng, name: string, p: Record<string, unknown>): SettingsEdit {
  const def = { base: p.base, description: p.description, fixed: { ...(p.fixed as object) }, blocked: [...(p.blocked as string[])] } as Record<string, unknown>;
  switch (pick(r, ['same', 'describe', 'unfix', 'block', 'rename'] as const)) {
    case 'same': break;
    case 'describe': def.description = pick(r, PRESET_DESC_POOL); break;
    case 'unfix': def.fixed = {}; if ((def.blocked as string[]).length === 0) def.blocked = ['tags']; break;
    case 'block': def.blocked = [...new Set([...(def.blocked as string[]), 'tags', 'replyToId'])].filter((k) => !Object.hasOwn(def.fixed as object, k)); break;
    case 'rename': return { kind: 'preset.put', name: `${name}_x`.slice(0, 41), previous: name, preset: def } as SettingsEdit;
  }
  return { kind: 'preset.put', name, previous: name, preset: def } as SettingsEdit;
}

/**
 * A random tools edit of `doc`. `extras` (S3 fix pass, the tools judge only): names include `constructor` (refused at
 * plan time), a preset.remove may name a dropped preset (it picks among the STORED presets anyway), and an undo may also
 * change the iCloud switches (an S2 section) next to the tools section, or vary the stored tools content once (a hidden
 * built-in, a removed preset, a dropped preset's content swapped).
 */
async function randomToolsEdit(r: Rng, doc: PanelDoc, extras = false): Promise<{ edit: SettingsEdit; prior?: SettingsRevision }> {
  const items = toolsItemsOf(doc);
  const overridden = Object.keys(items.builtin);
  const presets = Object.keys(items.presets);
  const kind = pick(r, ['tool.set', 'tool.set', 'tool.set', 'preset.put', 'preset.put', 'preset.remove', 'undo'] as const);
  if (extras && kind === 'undo' && chance(r, 0.6)) {
    const rev = 1 + Math.floor(r() * 5);
    const sections: Record<string, unknown> = { ...doc.sections };
    const ic = (doc.sections.icloud as { items?: AccountSwitches } | undefined)?.items;
    if (ic !== undefined || chance(r, 0.3)) sections.icloud = { minReader: 1, items: ic !== undefined ? variedSwitches(r, ic) : switches(r) };
    sections.tools = { minReader: 1, items: variedToolsItems(r, items) };
    return { edit: { kind: 'undo', rev }, prior: { rev: rev - 1, at: 1, doc: canonicalJson({ v: 1, sections }), summary: 's', undoOf: null } };
  }
  if (extras && kind === 'tool.set' && chance(r, 0.15)) return { edit: { kind: 'tool.set', base: pick(r, BUILTIN_TOOL_NAMES), name: 'constructor' } as SettingsEdit };
  if (extras && kind === 'preset.put' && chance(r, 0.15)) {
    return { edit: { kind: 'preset.put', name: 'constructor', preset: { ...PRESET_SEEDS[0]!.def, description: PRESET_DESC_POOL[0] } } as SettingsEdit };
  }
  switch (kind) {
    case 'tool.set': {
      const base = overridden.length > 0 && chance(r, 0.6) ? pick(r, overridden) : pick(r, BUILTIN_TOOL_NAMES);
      const e: Record<string, unknown> = { kind: 'tool.set', base };
      if (chance(r, 0.3)) e.name = pick(r, [...NAME_POOL, null, base]);
      if (chance(r, 0.3)) e.description = pick(r, [...DESC_POOL, null]);
      if (chance(r, 0.5) || Object.keys(e).length === 2) e.hidden = chance(r, 0.5);
      return { edit: e as SettingsEdit };
    }
    case 'preset.put': {
      if (presets.length > 0 && chance(r, 0.5)) {
        const n = pick(r, presets);
        return { edit: presetVariant(r, n, items.presets[n]!) };
      }
      const s = pick(r, PRESET_SEEDS);
      return { edit: { kind: 'preset.put', name: s.name, preset: { ...s.def, description: pick(r, PRESET_DESC_POOL) } } as SettingsEdit };
    }
    case 'preset.remove': return { edit: { kind: 'preset.remove', name: presets.length > 0 && chance(r, 0.8) ? pick(r, presets) : 'nope_one' } };
    case 'undo': {
      const rev = 1 + Math.floor(r() * 5);
      const priorDoc: PanelDoc = { v: 1, sections: { ...doc.sections } } as PanelDoc;
      if (chance(r, 0.7)) (priorDoc.sections as Record<string, unknown>).tools = { minReader: 1, items: randomToolsItems(r, extras) };
      else delete (priorDoc.sections as Record<string, unknown>).tools;
      return { edit: { kind: 'undo', rev }, prior: { rev: rev - 1, at: 1, doc: canonicalJson(priorDoc), summary: 's', undoOf: null } };
    }
  }
}

/** A tools-only document. */
function toolsOnly(items: unknown): PanelDoc {
  return { v: 1, sections: { tools: { minReader: 1, items } } } as PanelDoc;
}

/** `doc` without its tools section (what the code defaults list). */
function withoutTools(doc: PanelDoc): PanelDoc {
  const sections = { ...doc.sections } as Record<string, unknown>;
  delete sections.tools;
  return { v: 1, sections } as PanelDoc;
}

/** The unhidden projection: every hidden flag cleared (an unreadable section: as if missing, its latent content is the
 *  defaults). */
function unhidden(doc: PanelDoc): PanelDoc {
  if (validateDoc(doc).view.tools?.failClosed === true) return withoutTools(doc);
  if (doc.sections.tools === undefined) return doc;
  const items = JSON.parse(JSON.stringify((doc.sections.tools as { items: unknown }).items)) as { builtin: Record<string, Record<string, unknown>> };
  for (const b of Object.keys(items.builtin)) {
    delete items.builtin[b]!.hidden;
    if (Object.keys(items.builtin[b]!).length === 0) delete items.builtin[b];
  }
  return { v: 1, sections: { ...doc.sections, tools: { minReader: 1, items } } } as unknown as PanelDoc;
}

interface ListedTool { name: string; description: string; schema: string }
interface JudgeEnv { name: string; h: Harness; memo: Map<string, Map<string, ListedTool>> }

const wordRe = (w: string): RegExp => new RegExp(`(?<![a-z0-9_])${w}(?![a-z0-9_])`, 'g');

/**
 * What the production handler lists for `doc` stored in `j`'s fake state: identity (`builtin:<base>` or `preset:<name>`,
 * from the validated view) → the listed name, and the description and schema with every listed renamed built-in's
 * current name put back to its default name (the rename substitution undone: a restored name changes other tools' code
 * text only by that substitution, which is the owner's already-approved name, never new text).
 */
async function listed(j: JudgeEnv, doc: PanelDoc): Promise<Map<string, ListedTool>> {
  const key = canonicalJson(doc);
  const hit = j.memo.get(key);
  if (hit !== undefined) return hit;
  const head = await j.h.state.settingsGet(-1);
  const w = await j.h.state.settingsApply(head.rev, key, 'judge', null);
  expect(w.ok, 'judge store').toBe(true);
  resetSettingsCache();
  const tools = await listTools(j.h);
  const view = validateDoc(doc).view.tools;
  const idOf = new Map<string, string>();
  const back: [RegExp, string][] = [];
  for (const b of BUILTIN_TOOL_NAMES) {
    const o = view !== null && Object.hasOwn(view.builtin, b) ? view.builtin[b] : undefined;
    const name = o?.name ?? b;
    idOf.set(name, `builtin:${b}`);
    if (name !== b && o?.hidden !== true) back.push([wordRe(name), b]);
  }
  for (const n of Object.keys(view?.presets ?? {})) idOf.set(n, `preset:${n}`);
  const undo = (s: string): string => back.reduce((t, [re, b]) => t.replace(re, b), s);
  const out = new Map<string, ListedTool>();
  for (const t of tools) {
    const id = idOf.get(t.name);
    expect(id, `listed name ${t.name} has no identity`).toBeDefined();
    expect(out.has(id!), `identity ${id} listed twice`).toBe(false);
    out.set(id!, { name: t.name, description: undo(t.description ?? ''), schema: undo(canonicalJson(t.inputSchema)) });
  }
  j.memo.set(key, out);
  return out;
}

/** Throws when `next` lets the model read or do anything `cur` does not (see the S3 note in the header). */
async function judgeTools(j: JudgeEnv, cur: PanelDoc, next: PanelDoc, why: string): Promise<void> {
  const def = await listed(j, withoutTools(next));
  for (const [proj, a, b] of [['', cur, next], [' [unhidden]', unhidden(cur), unhidden(next)]] as const) {
    const la = await listed(j, a);
    const lb = await listed(j, b);
    for (const [id, eb] of lb) {
      const same = (x: ListedTool | undefined): boolean => x !== undefined && x.name === eb.name && x.description === eb.description && x.schema === eb.schema;
      if (same(la.get(id))) continue;
      // A built-in is judged field by field (plan §3.6 rule 2: its name, and separately its description, is the current
      // one or the default), so restoring only the name while the owner's approved description stays is narrow: the model
      // reads no text that was not already approved or is not code text. (I1 correction: the judge compared the whole
      // triple, which refused a partial restore of defaults the ruling calls restricting.)
      const ca = la.get(id);
      const cd = def.get(id);
      const either = (f: keyof ListedTool): boolean => (ca !== undefined && ca[f] === eb[f]) || (cd !== undefined && cd[f] === eb[f]);
      if (id.startsWith('builtin:') && either('name') && either('description') && either('schema')) continue;
      expect.fail(`${why} [${j.name}]${proj}: ${id} listed as ${eb.name} with a name, description or schema that is neither the current one nor the default`);
    }
  }
  const pa = validateDoc(cur).view.tools?.presets ?? {};
  const pb = validateDoc(next).view.tools?.presets ?? {};
  for (const n of Object.keys(pb)) {
    expect(Object.hasOwn(pa, n), `${why}: new preset ${n}`).toBe(true);
    expect(presetCoreJson(pb[n]!), `${why}: preset ${n} changed`).toBe(presetCoreJson(pa[n]!));
  }
  judgeStoredTools(cur, next, why);
}

function presetCoreJson(p: unknown): string {
  const o = (p ?? {}) as { base?: unknown; description?: unknown; fixed?: unknown; blocked?: unknown };
  return canonicalJson({ base: o.base, description: o.description, fixed: o.fixed, blocked: Array.isArray(o.blocked) ? [...(o.blocked as string[])].sort() : o.blocked });
}

/**
 * S3 fix pass (A-1): the STORED projection, independent of src/settings/plan.ts: what any code that reads the stored tools
 * section verbatim would apply (a later step rolled forward, or this step after a change of the screen), so content this
 * code drops or cannot read is judged too. Whenever the plan says narrow: an unreadable section (on either side) is stored
 * unchanged; every built-in hidden in `cur`'s store is hidden in `next`'s; every stored name and description of `next` is
 * absent (the default) or `cur`'s stored one; every stored preset of `next` is stored in `cur` under its name with an
 * equal base, description, fixed and blocked.
 */
function judgeStoredTools(cur: PanelDoc, next: PanelDoc, why: string): void {
  const failA = validateDoc(cur).view.tools?.failClosed === true;
  const failB = validateDoc(next).view.tools?.failClosed === true;
  if (failA || failB) {
    expect(canonicalJson(next.sections.tools ?? null), `${why}: an unreadable tools section changed [stored]`).toBe(canonicalJson(cur.sections.tools ?? null));
    return;
  }
  const a = toolsItemsOf(cur);
  const b = toolsItemsOf(next);
  for (const [base, ea] of Object.entries(a.builtin)) {
    if (ea.hidden === true) expect(Object.hasOwn(b.builtin, base) && b.builtin[base]!.hidden === true, `${why}: ${base} un-hidden [stored]`).toBe(true);
  }
  for (const [base, eb] of Object.entries(b.builtin)) {
    const ea = Object.hasOwn(a.builtin, base) ? a.builtin[base] : undefined;
    if (eb.name !== undefined) expect(eb.name, `${why}: ${base} name [stored]`).toBe(ea?.name);
    if (eb.description !== undefined) expect(eb.description, `${why}: ${base} description [stored]`).toBe(ea?.description);
  }
  for (const [n, p] of Object.entries(b.presets)) {
    expect(Object.hasOwn(a.presets, n), `${why}: new preset ${n} [stored]`).toBe(true);
    expect(presetCoreJson(p), `${why}: preset ${n} changed [stored]`).toBe(presetCoreJson(a.presets[n]));
  }
}

/** The judge environments: each deployment, and the latent one (every ceiling lifted; no panel account to switch on). */
function judgeEnvs(): JudgeEnv[] {
  const envs = [...DEPLOYMENTS.map((d) => ({ name: d.name, env: d.env })), { name: 'latent (lifted)', env: liftedEnv(DEPLOYMENTS[0]!.env) }];
  return envs.map((e) => ({ name: e.name, h: harness({ env: e.env as Partial<Env> }), memo: new Map() }));
}

// ---------------------------------------------------------------------------------------------
// F1: the mail filter. Generators and THE MAIL-FILTER JUDGE (see the header).

const FILTER_DOMAINS = ['bank.example', 'mail.bank.example', 'work.example', 'shop.example', 'xbank.example'] as const;
const FILTER_LOCALS = ['alice', 'alice+tag', 'bob'] as const;
const FILTER_SUBJECTS = ['Tax return', 'taxes due', 'Lunch on Friday', 'Taxi receipt', 'Secret plan', ''] as const;
const FOLDERS: readonly FolderFact[] = [
  { path: 'INBOX', segments: ['INBOX'], role: 'inbox', roleHints: [] },
  { path: 'Finance', segments: ['Finance'], role: null, roleHints: [] },
  { path: 'Finance/Bank', segments: ['Finance', 'Bank'], role: null, roleHints: [] },
  { path: 'Shared', segments: ['Shared'], role: null, roleHints: [] },
  { path: 'Old mail', segments: ['Old mail'], role: 'archive', roleHints: [] },
  { path: 'Archive', segments: ['Archive'], role: null, roleHints: [] },
  { path: 'Deleted Messages', segments: ['Deleted Messages'], role: null, roleHints: ['trash'] },
];
const FILTER_ACCOUNTS = ['icloud', 'a1', 'a2', 'work'] as const;
/** An account no document names: it stands for every future one. */
const FUTURE_ACCOUNT = 'future-one';

/** One message and what the model would say of it: fixed for the whole run. */
interface PoolMessage {
  facts: Facts;
  scores: Readonly<Record<AiModel, Readonly<Record<CategoryId, number>>>>;
  instructionLike: Readonly<Record<AiModel, number>>;
  /** How many model calls the account, and all accounts together, have made today before this message is asked about. */
  accountRank: number;
  globalRank: number;
}
function messagePool(n: number): PoolMessage[] {
  const r = mulberry32(0xf17e_0001);
  const addr = (): Addr => ({ local: pick(r, FILTER_LOCALS), domain: pick(r, FILTER_DOMAINS) });
  const some = (max: number): Addr[] => Array.from({ length: Math.floor(r() * (max + 1)) }, addr);
  const scores = (): Record<CategoryId, number> => Object.fromEntries(CATEGORY_IDS.map((c) => [c, Math.floor(r() * 101) / 100])) as Record<CategoryId, number>;
  return Array.from({ length: n }, (_, i): PoolMessage => {
    // One message in ten has an address that could not be read, in each field in turn.
    const u = i % 10 === 9 ? Math.floor(i / 10) % 3 : -1;
    const c = pick(r, CATEGORY_IDS);
    const by = r();
    const word = pick(r, CATEGORIES[c].words).replace('*', '');
    const domain = pick(r, CATEGORIES[c].domains);
    return {
      facts: {
        from: by < 0.2 ? [{ local: 'info', domain: domain.startsWith('.') ? `x${domain}` : domain }] : chance(r, 0.95) ? [addr()] : [],
        fromNames: chance(r, 0.3) ? ['Alice Example'] : [], to: some(2), cc: some(1),
        subject: by >= 0.2 && by < 0.4 ? word : pick(r, FILTER_SUBJECTS),
        folders: chance(r, 0.9) ? [pick(r, FOLDERS), ...(chance(r, 0.3) ? [pick(r, FOLDERS)] : [])] : [],
        labelsTruncated: chance(r, 0.05), receivedAt: null, preview: chance(r, 0.5) ? 'See you there.' : null,
        ...(u !== -1 ? { unreadable: { from: u === 0, to: u === 1, cc: u === 2 } } : {}),
      },
      scores: { 'clef-flash': scores(), 'clef-2': scores() },
      instructionLike: { 'clef-flash': chance(r, 0.1) ? 0.9 : 0.1, 'clef-2': chance(r, 0.1) ? 0.9 : 0.1 },
      accountRank: pick(r, [0, 0, 1, 3, 10, 60]), globalRank: pick(r, [0, 0, 5, 40, 500, 3_000]),
    };
  });
}

/** Whether the agent sees the message under the policy: hidden and undecided are both "no". */
function sees(p: FilterPolicy, ai: FilterAi, m: PoolMessage): boolean {
  const d = decideFacts(p, m.facts);
  if (d.kind !== 'needsModel') return d.kind === 'visible';
  if (m.accountRank >= (p.aiDailyCalls ?? Infinity) || m.globalRank >= ai.dailyCalls) return false;   // over the budget: undecided
  return m.instructionLike[ai.model] < 0.5 && p.categories.every((c) => m.scores[ai.model][c] < ai.threshold);
}

const storedFilter = (doc: PanelDoc): string | null => (Object.hasOwn(doc.sections, 'mailFilter') ? canonicalJson(doc.sections.mailFilter) : null);

interface FilterWorld { pool: readonly PoolMessage[]; memo: Map<string, readonly boolean[]> }
/** What `account` lets the agent see under `doc`: one flag per pool message, then one per folder. Read from the stored items,
 *  not through the settings module's own lookup. */
function visibility(w: FilterWorld, doc: PanelDoc, account: string): readonly boolean[] {
  const size = w.pool.length + FOLDERS.length;
  if (storedFilter(doc) === null) return new Array<boolean>(size).fill(true);
  if (validateDoc(doc).view.mailFilter?.state !== 'ready') return new Array<boolean>(size).fill(false);
  const items = doc.sections.mailFilter!.items;
  const p = Object.hasOwn(items.accounts, account) ? items.accounts[account]! : items.defaults;
  const key = canonicalJson([p, items.ai]);
  const hit = w.memo.get(key);
  if (hit !== undefined) return hit;
  const out = [...w.pool.map((m) => sees(p, items.ai, m)), ...FOLDERS.map((f) => folderVisible(p, f))];
  if (w.memo.size > 5_000) w.memo.clear();
  w.memo.set(key, out);
  return out;
}

function accountsOf(...docs: PanelDoc[]): string[] {
  const out = new Set<string>([...FILTER_ACCOUNTS, FUTURE_ACCOUNT]);
  for (const d of docs) {
    for (const a of (d.sections.accounts as { items?: { id: string }[] } | undefined)?.items ?? []) out.add(a.id);
    if (validateDoc(d).view.mailFilter?.state === 'ready') for (const id of Object.keys(d.sections.mailFilter!.items.accounts)) out.add(id);
  }
  return [...out];
}

/** What becomes visible: `<account> <index>` of every message or folder hidden under `cur` and visible under `next`; and how
 *  many were hidden under `cur` at all. */
function newlyVisible(w: FilterWorld, cur: PanelDoc, next: PanelDoc): { shown: string[]; hidden: number } {
  const shown: string[] = [];
  let hidden = 0;
  for (const id of accountsOf(cur, next)) {
    const a = visibility(w, cur, id);
    const b = visibility(w, next, id);
    a.forEach((v, i) => { if (!v) { hidden++; if (b[i]) shown.push(`${id} ${i}`); } });
  }
  return { shown, hidden };
}

/** Throws when a narrow plan shows anything that was hidden, or touches a filter that cannot be read. */
function judgeFilter(w: FilterWorld, cur: PanelDoc, next: PanelDoc, why: string): number {
  const { shown, hidden } = newlyVisible(w, cur, next);
  expect(shown, `${why}: hidden before, visible now`).toEqual([]);
  // Visibility cannot tell two unreadable filters apart (both hide everything), so their content must be the same.
  for (const d of [cur, next]) {
    if (validateDoc(d).view.mailFilter?.state === 'unreadable') expect(storedFilter(next), `${why}: an unreadable filter changed`).toBe(storedFilter(cur));
  }
  return hidden;
}

const RULE_SEEDS: readonly Omit<FilterRule, 'effect'>[] = [
  ...['bank.example', 'work.example', 'shop.example'].flatMap((value) => (['from', 'any'] as const).map((field) => ({ kind: 'domain' as const, value, field }))),
  ...['alice@bank.example', 'bob@work.example'].flatMap((value) => (['from', 'any'] as const).map((field) => ({ kind: 'address' as const, value, field }))),
  ...['inbox', 'archive', 'trash', 'Finance', 'Finance/Bank', 'Shared'].map((value) => ({ kind: 'folder' as const, value })),
  ...['tax*', 'tax', 'lunch', 'secret plan'].map((value) => ({ kind: 'subject' as const, value })),
];
function filterRule(r: Rng): FilterRule {
  return { ...pick(r, RULE_SEEDS), effect: chance(r, 0.55) ? 'block' : 'allow' } as FilterRule;
}
function filterPolicy(r: Rng): FilterPolicy {
  const p: FilterPolicy = {
    mode: chance(r, 0.55) ? 'block' : 'allow', rules: Array.from({ length: Math.floor(r() * 5) }, () => filterRule(r)),
    categories: CATEGORY_IDS.filter(() => chance(r, 0.3)), ai: chance(r, 0.5),
  };
  if (chance(r, 0.4)) p.aiDailyCalls = pick(r, [0, 1, 5, 50]);
  return p;
}
function filterAi(r: Rng): FilterAi {
  return { model: chance(r, 0.8) ? 'clef-flash' : 'clef-2', dailyCalls: pick(r, [0, 10, 100, 2_000, 50_000]), threshold: pick(r, [0.2, 0.4, 0.55, 0.8]) };
}
function filterItems(r: Rng): MailFilterItems {
  const accounts: Record<string, FilterPolicy> = {};
  for (const id of FILTER_ACCOUNTS) if (chance(r, 0.35)) accounts[id] = filterPolicy(r);
  return { defaults: filterPolicy(r), accounts, ai: filterAi(r) };
}
const copyItems = (i: MailFilterItems): MailFilterItems => JSON.parse(canonicalJson(i)) as MailFilterItems;

/** One or two changes of stored items, some hiding more and some less (what an undo can restore). */
function variedFilter(r: Rng, from: MailFilterItems): MailFilterItems {
  const t = copyItems(from);
  const n = chance(r, 0.6) ? 1 : 2;
  for (let i = 0; i < n; i++) {
    const p = pick(r, [t.defaults, ...Object.values(t.accounts)]);
    switch (pick(r, ['addRule', 'addRule', 'dropRule', 'swapField', 'tick', 'tick', 'untick', 'ai', 'mode', 'cap', 'global', 'own', 'unown', 'shuffle'] as const)) {
      case 'addRule': p.rules.push(filterRule(r)); break;
      case 'dropRule': p.rules.splice(Math.floor(r() * p.rules.length), 1); break;
      case 'swapField': for (const x of p.rules) if ((x.kind === 'domain' || x.kind === 'address') && chance(r, 0.5)) x.field = x.field === 'from' ? 'any' : 'from'; break;
      case 'tick': p.categories = CATEGORY_IDS.filter((c) => p.categories.includes(c) || chance(r, 0.3)); break;
      case 'untick': p.categories = p.categories.filter(() => chance(r, 0.5)); break;
      case 'ai': p.ai = chance(r, 0.6); break;
      case 'mode': p.mode = chance(r, 0.6) ? 'allow' : 'block'; break;
      case 'cap': if (chance(r, 0.3)) delete p.aiDailyCalls; else p.aiDailyCalls = pick(r, [0, 1, 5, 50]); break;
      case 'global': t.ai = chance(r, 0.7) ? { ...t.ai, dailyCalls: Math.floor(t.ai.dailyCalls / 2) } : filterAi(r); break;
      case 'own': t.accounts[pick(r, FILTER_ACCOUNTS)] = chance(r, 0.5) ? copyItems(t).defaults : filterPolicy(r); break;
      case 'unown': delete t.accounts[pick(r, FILTER_ACCOUNTS)]; break;
      case 'shuffle': p.rules.reverse(); break;
    }
  }
  return t;
}

function filterDoc(items: unknown, rest: Record<string, unknown> = {}): PanelDoc {
  return { v: 1, sections: { ...rest, mailFilter: { minReader: 1, items } } } as unknown as PanelDoc;
}
/** A stored filter this code cannot read, one of two contents. */
const unreadableFilter = (r: Rng): PanelDoc => ({ v: 1, sections: { mailFilter: { minReader: 2, items: { later: chance(r, 0.5) } } } } as unknown as PanelDoc);

async function randomFilterEdit(r: Rng, doc: PanelDoc): Promise<{ edit: SettingsEdit; prior?: SettingsRevision }> {
  const readable = validateDoc(doc).view.mailFilter?.state === 'ready';
  const items = readable ? doc.sections.mailFilter!.items : null;
  const own = Object.keys(items?.accounts ?? {});
  const account = own.length > 0 && chance(r, 0.6) ? pick(r, own) : chance(r, 0.9) ? '*' : pick(r, FILTER_ACCOUNTS);
  const p = items === null ? null : account === '*' ? items.defaults : items.accounts[account] ?? items.defaults;
  switch (pick(r, ['add', 'add', 'add', 'remove', 'remove', 'mode', 'category', 'category', 'ai', 'own', 'defaults', 'global', 'off', 'undo', 'undo', 'undo'] as const)) {
    case 'add': return { edit: { kind: 'mf.rule.add', account, rule: filterRule(r) } };
    case 'remove': {
      const index = Math.floor(r() * Math.max(1, p?.rules.length ?? 0));
      const old = p?.rules[index] ?? filterRule(r);
      return { edit: { kind: 'mf.rule.remove', account, index, digest: await ruleDigest(chance(r, 0.95) ? old : filterRule(r)) } };
    }
    case 'mode': return { edit: { kind: 'mf.mode.set', account, mode: chance(r, 0.6) ? 'allow' : 'block' } };
    case 'category': return { edit: { kind: 'mf.category.set', account, category: pick(r, CATEGORY_IDS), on: chance(r, 0.6) } };
    case 'ai': return { edit: { kind: 'mf.ai.set', account, on: chance(r, 0.6), ...(chance(r, 0.5) ? { dailyCalls: pick(r, [null, 0, 1, 5, 50]) } : {}) } };
    case 'own': return { edit: { kind: 'mf.own', account: pick(r, FILTER_ACCOUNTS) } };
    case 'defaults': return { edit: { kind: 'mf.defaults', account: pick(r, own.length > 0 ? own : FILTER_ACCOUNTS) } };
    case 'global': {
      const e: { model?: AiModel; dailyCalls?: number; threshold?: number } = {};
      if (chance(r, 0.15)) e.model = pick(r, ['clef-flash', 'clef-2'] as const);
      if (chance(r, 0.5)) e.dailyCalls = pick(r, [0, 10, 100, 2_000, 50_000]);
      if (chance(r, 0.5) || Object.keys(e).length === 0) e.threshold = pick(r, [0.2, 0.4, 0.55, 0.8]);
      return { edit: { kind: 'mf.global.set', ...e } };
    }
    case 'off': return { edit: { kind: 'mf.off' } };
    case 'undo': {
      const rev = 1 + Math.floor(r() * 5);
      const sections: Record<string, unknown> = { ...doc.sections };
      const ic = (doc.sections.icloud as { items?: AccountSwitches } | undefined)?.items;
      if (ic !== undefined && chance(r, 0.4)) sections.icloud = { minReader: 1, items: variedSwitches(r, ic) };
      if (chance(r, 0.05)) delete sections.mailFilter;
      else if (chance(r, 0.08)) sections.mailFilter = unreadableFilter(r).sections.mailFilter;
      else sections.mailFilter = { minReader: 1, items: items !== null && chance(r, 0.9) ? variedFilter(r, items) : filterItems(r) };
      return { edit: { kind: 'undo', rev }, prior: { rev: rev - 1, at: 1, doc: canonicalJson({ v: 1, sections }), summary: 's', undoOf: null } };
    }
  }
}

// ---------------------------------------------------------------------------------------------

describe('PROPERTY (F1): a narrow plan never shows the agent mail that was hidden, whatever the account', () => {
  const env = DEPLOYMENTS[0]!.env;
  const cfg = parseConfig(env);

  it(`${FILTER_CASES} seeded random filters and edits`, async () => {
    const r = mulberry32(0xf17e_2026);
    const w: FilterWorld = { pool: messagePool(60), memo: new Map() };
    const ref = await refs();
    const apps = { ms: { ...APP_SEEDS[0]!.app, secretRef: ref.get(`ms ${MS_CLIENT_ID}`)! } };
    const counts = { narrow: 0, widen: 0, refused: 0, narrowHiding: 0, narrowSwitchedOff: 0, narrowUndo: 0, narrowCombined: 0, widenShowing: 0, unreadable: 0 };
    for (let i = 0; i < FILTER_CASES; i++) {
      const rest: Record<string, unknown> = {};
      let switchedOff = false;
      if (chance(r, 0.3)) rest.icloud = { minReader: 1, items: switches(r) };
      if (chance(r, 0.3)) {
        const list = ['a1', 'work'].map((id) => account(r, id, ['ms']));
        switchedOff = list.some((a) => !a.enabled);
        rest.apps = { minReader: 1, items: apps };
        rest.accounts = { minReader: 1, items: list };
      }
      const doc = chance(r, 0.06) ? ({ v: 1, sections: rest } as unknown as PanelDoc)
        : chance(r, 0.04) ? ({ v: 1, sections: { ...rest, ...unreadableFilter(r).sections } } as unknown as PanelDoc) : filterDoc(filterItems(r), rest);
      const state = validateDoc(doc).view.mailFilter?.state;
      expect(state, `case ${i}: a generated filter`).toBe(storedFilter(doc) === null ? undefined : storedFilter(doc)!.includes('"minReader":2') ? 'unreadable' : 'ready');
      if (state === 'unreadable') counts.unreadable++;
      const { edit, prior } = await randomFilterEdit(r, doc);
      const p = await planChange(panelSnapshot(doc, 5), edit, env, cfg, prior);
      if ('refused' in p) { counts.refused++; continue; }
      const why = `case ${i} ${JSON.stringify(edit)}`;
      if (p.direction === 'widen') {
        counts.widen++;
        if (newlyVisible(w, doc, p.next).shown.length > 0) counts.widenShowing++;
        continue;
      }
      counts.narrow++;
      if (judgeFilter(w, doc, p.next, why) > 0) counts.narrowHiding++;
      if (switchedOff) counts.narrowSwitchedOff++;
      if (edit.kind === 'undo') {
        counts.narrowUndo++;
        if (canonicalJson(doc.sections.icloud ?? null) !== canonicalJson(p.next.sections.icloud ?? null)) counts.narrowCombined++;
        judgeNarrower(env, cfg, doc, p.next, why);
      }
    }
    // Not vacuous: each outcome is frequent, mail was hidden before most narrow plans, and most passkey plans really show mail.
    expect(counts.narrow).toBeGreaterThan(FILTER_CASES / 10);
    expect(counts.widen).toBeGreaterThan(FILTER_CASES / 10);
    expect(counts.refused).toBeGreaterThan(FILTER_CASES / 100);
    expect(counts.narrowHiding).toBeGreaterThan(counts.narrow / 2);
    expect(counts.widenShowing).toBeGreaterThan(counts.widen / 6);
    expect(counts.narrowSwitchedOff).toBeGreaterThan(FILTER_CASES / 400);
    expect(counts.narrowUndo).toBeGreaterThan(FILTER_CASES / 200);
    expect(counts.narrowCombined).toBeGreaterThan(0);
    expect(counts.unreadable).toBeGreaterThan(FILTER_CASES / 100);
  }, TIMEOUT_MS);

  it('every single edit of a rich filter, and an undo to every single variation of it', async () => {
    const w: FilterWorld = { pool: messagePool(120), memo: new Map() };
    const block = (seed: number): FilterRule => ({ ...RULE_SEEDS[seed]!, effect: 'block' } as FilterRule);
    const allow = (seed: number): FilterRule => ({ ...RULE_SEEDS[seed]!, effect: 'allow' } as FilterRule);
    const rich: MailFilterItems = {
      defaults: { mode: 'block', rules: [block(0), block(13), block(16)], categories: ['financial', 'security'], ai: true, aiDailyCalls: 5 },
      accounts: {
        icloud: { mode: 'allow', rules: [allow(3), allow(15), block(1)], categories: ['medical'], ai: true },
        a1: { mode: 'allow', rules: [allow(10), allow(13)], categories: [], ai: false },
        work: { mode: 'block', rules: [], categories: ['legal'], ai: false },
      },
      ai: { model: 'clef-flash', dailyCalls: 100, threshold: 0.4 },
    };
    const doc = filterDoc(rich);
    expect(validateDoc(doc).problems).toEqual([]);
    const edits: SettingsEdit[] = [{ kind: 'mf.off' }, { kind: 'mf.own', account: 'a2' }];
    for (const account of ['*', 'icloud', 'a1', 'work']) {
      const p = account === '*' ? rich.defaults : rich.accounts[account]!;
      for (let i = 0; i < RULE_SEEDS.length; i++) edits.push({ kind: 'mf.rule.add', account, rule: block(i) }, { kind: 'mf.rule.add', account, rule: allow(i) });
      for (let i = 0; i < p.rules.length; i++) edits.push({ kind: 'mf.rule.remove', account, index: i, digest: await ruleDigest(p.rules[i]!) });
      for (const mode of ['block', 'allow'] as const) edits.push({ kind: 'mf.mode.set', account, mode });
      for (const category of CATEGORY_IDS) for (const on of [true, false]) edits.push({ kind: 'mf.category.set', account, category, on });
      for (const on of [true, false]) for (const dailyCalls of [undefined, null, 0, 4, 5, 6]) edits.push({ kind: 'mf.ai.set', account, on, ...(dailyCalls !== undefined ? { dailyCalls } : {}) });
      if (account !== '*') edits.push({ kind: 'mf.defaults', account });
    }
    for (const model of ['clef-flash', 'clef-2'] as const) edits.push({ kind: 'mf.global.set', model });
    for (const dailyCalls of [0, 99, 100, 101, 50_000]) edits.push({ kind: 'mf.global.set', dailyCalls });
    for (const threshold of [0.2, 0.35, 0.4, 0.45, 0.8]) edits.push({ kind: 'mf.global.set', threshold });
    const cases: { edit: SettingsEdit; prior?: SettingsRevision }[] = edits.map((edit) => ({ edit }));
    const r = mulberry32(0xf17e_3000);
    for (let i = 0; i < 300; i++) {
      cases.push({ edit: { kind: 'undo', rev: 5 }, prior: { rev: 4, at: 1, doc: canonicalJson(filterDoc(variedFilter(r, rich))), summary: 's', undoOf: null } });
    }
    const seen = { narrow: 0, widen: 0, widenShowing: 0 };
    for (const { edit, prior } of cases) {
      const p = await planChange(panelSnapshot(doc, 5), edit, env, cfg, prior);
      if ('refused' in p) continue;
      seen[p.direction]++;
      const why = `${JSON.stringify(edit)} ${prior?.doc ?? ''}`;
      if (p.direction === 'narrow') expect(judgeFilter(w, doc, p.next, why), why).toBeGreaterThan(0);
      else if (newlyVisible(w, doc, p.next).shown.length > 0) seen.widenShowing++;
    }
    expect(seen.narrow).toBeGreaterThan(80);
    expect(seen.widen).toBeGreaterThan(60);
    expect(seen.widenShowing).toBeGreaterThan(30);
  }, TIMEOUT_MS);
});

// ---------------------------------------------------------------------------------------------

describe('PROPERTY: a narrow plan is never wider on the production effective model', () => {
  it(`${CASES} seeded random documents and edits over ${DEPLOYMENTS.length} deployments`, async () => {
    const r = mulberry32(0x5e771265);
    const bases = DEPLOYMENTS.map((d) => ({ ...d, cfg: parseConfig(d.env) }));
    const counts = { narrow: 0, widen: 0, refused: 0, narrowWithSomethingOff: 0, narrowProvider: 0 };
    for (let i = 0; i < CASES; i++) {
      const d = bases[i % bases.length]!;
      const doc = await randomDoc(r);
      const { edit, prior } = await randomEdit(r, doc);
      const p = await planChange(panelSnapshot(doc, 5), edit, d.env, d.cfg, prior);
      if ('refused' in p) { counts.refused++; continue; }
      if (p.direction === 'widen') { counts.widen++; continue; }
      counts.narrow++;
      const view = panelSnapshot(doc).view;
      if (edit.kind.startsWith('provider.')) counts.narrowProvider++;
      if ((view.accounts ?? []).some((a) => !a.enabled) || view.icloud?.enabled === false) counts.narrowWithSomethingOff++;
      judgeNarrower(d.env, d.cfg, doc, p.next, `case ${i} (${d.name}) ${edit.kind}`);
      expect(p.secretPuts).toEqual([]);
    }
    // Not vacuous: each outcome occurs often, and the latent model (something switched off) is exercised.
    expect(counts.narrow).toBeGreaterThan(CASES / 20);
    expect(counts.widen).toBeGreaterThan(CASES / 20);
    expect(counts.refused).toBeGreaterThan(CASES / 50);
    expect(counts.narrowWithSomethingOff).toBeGreaterThan(CASES / 200);
    expect(counts.narrowProvider).toBeGreaterThan(CASES / 200);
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

  it('S5a: every single edit of a rich providers section, next to sign-in accounts, in both directions', async () => {
    const ref = await refs();
    const apps = { ms: { ...APP_SEEDS[0]!.app, secretRef: ref.get(`ms ${MS_CLIENT_ID}`)! } };
    const signIn: PanelAccount = { id: 'a1', label: 'L', app: 'ms', enabled: true, ops: { read: true, write: true, send: true }, readOnly: false, draftOnly: false };
    const withRef = async (id: string, d: Omit<ProviderAccountDef, 'passwordRef'>): Promise<ProviderAccountDef> =>
      ({ ...d, passwordRef: await accountPasswordRefOf(providerOwner(id, d)) });
    const box = await withRef('box', { ...PROVIDER_SEEDS.box!, outboundAllowlist: ['boss@corp.example'], dailyCaps: { send: 5 } });
    const accounts: Record<string, ProviderAccountDef> = {
      box, a1: await withRef('a1', PROVIDER_SEEDS.a1!), apple: await withRef('apple', PROVIDER_SEEDS.apple!),
      shut: await withRef('shut', { ...box, enabled: false, readOnly: true, draftOnly: true, user: 'shut', address: 'shut@example.org' }),
    };
    const rich = { v: 1, sections: {
      apps: { minReader: 1, items: apps }, accounts: { minReader: 1, items: [signIn] },
      providers: { minReader: 1, items: { accounts, icloudPassword: null } },
    } } as unknown as PanelDoc;
    // `a1` belongs to the sign-in account, so the provider account of that id is left out.
    expect(validateDoc(rich).view.providers!.accounts.map((a) => a.id)).toEqual(['apple', 'box', 'shut']);
    const edits: SettingsEdit[] = [
      { kind: 'account.remove', id: 'a1' }, { kind: 'account.update', id: 'a1', patch: { enabled: false } },
      { kind: 'icloud.password', password: FAKE_PASSWORD }, { kind: 'provider.remove', id: 'a1' },
    ];
    for (const id of ['box', 'shut', 'apple']) {
      const patches: Record<string, unknown>[] = [{ label: 'Renamed' }, { outboundAllowlist: undefined }, { dailyCaps: undefined }];
      for (const v of [true, false]) {
        patches.push({ enabled: v }, { readOnly: v }, { draftOnly: v }, { ops: { mail: { read: v, write: true, send: true } } },
          { ops: { mail: { read: true, write: v, send: false } } }, { ops: { mail: { read: true, write: false, send: v } } }, { ops: { calendar: { read: true, write: v } } });
      }
      for (const l of [[], ['boss@corp.example'], ['boss@corp.example', 'team@corp.example']]) patches.push({ outboundAllowlist: l });
      for (const c of [{}, { send: 4 }, { send: 6 }, { send: 5, drafts: 1 }]) patches.push({ dailyCaps: c });
      for (const c of [[], ['k1.L2NhbC9hLw'], ['k1.L2NhbC9hLw', 'k1.L2NhbC9iLw']]) patches.push({ shared: c });
      for (const patch of patches) edits.push({ kind: 'provider.update', id, patch } as SettingsEdit);
      edits.push({ kind: 'provider.remove', id });
      const { passwordRef: _p, ...account } = accounts[id]!;
      edits.push({ kind: 'provider.put', id, create: false, account: { ...account, tag: 'work' } });
      edits.push({ kind: 'provider.put', id, create: false, account: { ...account, aliases: ['alias@example.org'] } });
      edits.push({ kind: 'provider.put', id, create: false, account: { ...account, mail: { ...account.mail!, serverSavesSent: true } } });
      edits.push({ kind: 'provider.put', id, create: false, account: { ...account, mail: { ...account.mail!, folders: { sent: 'Sent Items' } } } });
    }
    const seen = { narrow: 0, widen: 0 };
    for (const d of DEPLOYMENTS) {
      const base = parseConfig(d.env);
      for (const edit of edits) {
        const p = await planChange(panelSnapshot(rich, 5), edit, d.env, base);
        if ('refused' in p) continue;
        seen[p.direction]++;
        const why = `${d.name} ${JSON.stringify(edit)}`;
        // Removing the sign-in account wakes the provider account that waits for its id.
        if (edit.kind === 'account.remove') expect(p.direction, why).toBe('widen');
        if (p.direction === 'narrow') judgeNarrower(d.env, base, rich, p.next, why);
        // And back: the undo is judged by the same rule.
        const back = await planChange(panelSnapshot(p.next, 6), { kind: 'undo', rev: 6 }, d.env, base, { rev: 5, at: 1, doc: canonicalJson(rich), summary: 's', undoOf: null });
        if (!('refused' in back) && back.direction === 'narrow') judgeNarrower(d.env, base, p.next, rich, `${why} (undone)`);
      }
    }
    expect(seen.narrow).toBeGreaterThan(60);
    expect(seen.widen).toBeGreaterThan(60);
  }, TIMEOUT_MS);
});

describe('PROPERTY (S3): a narrow tools plan never lets the model read or do more, listed through the production handler', () => {
  afterEach(() => resetSeam());

  it(`${TOOLS_CASES} seeded random tools documents and edits, judged on every deployment, the latent one and the unhidden projection`, async () => {
    const r = mulberry32(0x7001_5e73);
    const envs = judgeEnvs();
    const counts = { narrow: 0, widen: 0, refused: 0, narrowHidden: 0, narrowDropped: 0, narrowCombined: 0, refusedProtoName: 0, unreadable: 0 };
    for (let i = 0; i < TOOLS_CASES; i++) {
      const d = DEPLOYMENTS[i % DEPLOYMENTS.length]!;
      const cfg = parseConfig(d.env);
      // S3 fix pass: documents also hold entries this code drops on read (randomToolsItems extras), sometimes an
      // unreadable tools section with minReader 1, and sometimes the iCloud switches (an S2 section) next to the tools.
      const doc = chance(r, 0.15) ? ({ v: 1, sections: {} } as PanelDoc)
        : chance(r, 0.05) ? toolsOnly({ builtin: { mail_send: { description: 'x'.repeat(1_501) } }, presets: {} })
          : toolsOnly(randomToolsItems(r, true));
      if (chance(r, 0.35)) (doc.sections as Record<string, unknown>).icloud = { minReader: 1, items: switches(r) };
      if (validateDoc(doc).view.tools?.failClosed === true) counts.unreadable++;
      const { edit, prior } = await randomToolsEdit(r, doc, true);
      const p = await planChange(panelSnapshot(doc, 5), edit, d.env, cfg, prior);
      const named = (edit as { name?: unknown }).name;
      if ('refused' in p) { counts.refused++; if (named === 'constructor') counts.refusedProtoName++; continue; }
      expect(named === 'constructor' && edit.kind !== 'preset.remove', `case ${i}: a constructor name was planned`).toBe(false);
      if (p.direction === 'widen') { counts.widen++; continue; }
      counts.narrow++;
      if (Object.values(toolsItemsOf(doc).builtin).some((o) => o.hidden === true)) counts.narrowHidden++;
      const dc = droppedTools(validateDoc(doc));
      const dn = droppedTools(validateDoc(p.next));
      if (dc.presets.length + dc.builtins.length + dn.presets.length + dn.builtins.length > 0) counts.narrowDropped++;
      const why = `case ${i} ${JSON.stringify(edit)}`;
      if (edit.kind === 'undo' && canonicalJson(doc.sections.icloud ?? null) !== canonicalJson(p.next.sections.icloud ?? null)) {
        counts.narrowCombined++;
        judgeNarrower(d.env, cfg, doc, p.next, why);
      }
      for (const j of envs) await judgeTools(j, doc, p.next, why);
    }
    expect(counts.narrow).toBeGreaterThan(TOOLS_CASES / 10);
    expect(counts.widen).toBeGreaterThan(TOOLS_CASES / 10);
    expect(counts.refused).toBeGreaterThan(TOOLS_CASES / 50);
    expect(counts.narrowHidden).toBeGreaterThan(TOOLS_CASES / 100);
    // S3 fix pass: not vacuous for what the reviewer found missing.
    expect(counts.narrowDropped).toBeGreaterThan(TOOLS_CASES / 200);
    expect(counts.narrowCombined).toBeGreaterThan(TOOLS_CASES / 400);
    expect(counts.refusedProtoName).toBeGreaterThan(TOOLS_CASES / 400);
    expect(counts.unreadable).toBeGreaterThan(TOOLS_CASES / 100);
  }, TIMEOUT_MS);

  it('every single-field tools edit of a rich document, in both directions', async () => {
    const preset = (s: string, description: string = PRESET_DESC_POOL[0]): Record<string, unknown> =>
      ({ ...PRESET_SEEDS.find((x) => x.name === s)!.def, description });
    const rich = toolsOnly({
      builtin: {
        mail_search: { name: 'renamed_alpha' },
        mail_get: { description: DESC_POOL[0] },
        mail_send: { name: 'renamed_beta', description: DESC_POOL[1], hidden: true },
        calendar_list_events: { hidden: true },
        accounts_list: { name: 'renamed_gamma' },
        contacts_get: { formerNames: ['former_one'] },
      },
      presets: { send_to_accountant: preset('send_to_accountant'), search_icloud: preset('search_icloud'), search_nobody: preset('search_nobody') },
    });
    expect(validateDoc(rich).problems).toEqual([]);
    const edits: SettingsEdit[] = [];
    for (const base of ['mail_search', 'mail_get', 'mail_send', 'calendar_list_events', 'accounts_list', 'mail_draft', 'contacts_get', 'account_info']) {
      for (const name of [null, 'renamed_delta', base, 'renamed_alpha', 'former_one']) edits.push({ kind: 'tool.set', base, name } as SettingsEdit);
      for (const description of [null, DESC_POOL[0], DESC_POOL[1]]) edits.push({ kind: 'tool.set', base, description } as SettingsEdit);
      for (const hidden of [true, false]) edits.push({ kind: 'tool.set', base, hidden } as SettingsEdit);
    }
    for (const n of ['send_to_accountant', 'search_icloud', 'search_nobody']) {
      edits.push({ kind: 'preset.remove', name: n });
      edits.push({ kind: 'preset.put', name: n, previous: n, preset: preset(n, PRESET_DESC_POOL[1]) } as SettingsEdit);
      edits.push({ kind: 'preset.put', name: `${n}_x`, previous: n, preset: preset(n) } as SettingsEdit);
      edits.push({ kind: 'preset.put', name: n, previous: n, preset: { ...preset(n), blocked: [...(preset(n).blocked as string[]), 'tags'].sort() } } as SettingsEdit);
    }
    edits.push({ kind: 'preset.put', name: 'send_to_accountant', previous: 'send_to_accountant', preset: { ...preset('send_to_accountant'), fixed: {} } } as SettingsEdit);
    for (const s of PRESET_SEEDS) edits.push({ kind: 'preset.put', name: `${s.name}_new`, preset: preset(s.name) } as SettingsEdit);
    edits.push({ kind: 'undo', rev: 5 });

    const envs = judgeEnvs();
    const seen = { narrow: 0, widen: 0 };
    const priors: (SettingsRevision | undefined)[] = [undefined];
    for (const d of DEPLOYMENTS) {
      const base = parseConfig(d.env);
      for (const edit of edits) {
        const prior = edit.kind === 'undo' ? { rev: 4, at: 1, doc: canonicalJson(toolsOnly({ builtin: {}, presets: {} })), summary: 's', undoOf: null } : priors[0];
        const p = await planChange(panelSnapshot(rich, 5), edit, d.env, base, prior);
        if ('refused' in p) continue;
        seen[p.direction]++;
        if (p.direction === 'narrow') for (const j of envs) await judgeTools(j, rich, p.next, `${d.name} ${JSON.stringify(edit)}`);
      }
    }
    expect(seen.narrow).toBeGreaterThan(20);
    expect(seen.widen).toBeGreaterThan(60);
  }, TIMEOUT_MS);

  it('S3 fix pass: every single-field tools edit, and undos, of a rich document holding dropped entries, next to the iCloud switches', async () => {
    const preset = (s: string, description: string = PRESET_DESC_POOL[0]): Record<string, unknown> =>
      ({ ...PRESET_SEEDS.find((x) => x.name === s)!.def, description });
    const gone = (to: string): Record<string, unknown> => ({ base: 'gone_tool', description: PRESET_DESC_POOL[0], fixed: { to: [to] }, blocked: [] });
    const icloud = { enabled: true, ops: { read: true, write: true, send: true }, readOnly: false, draftOnly: false };
    const toolsItems = {
      builtin: {
        mail_search: { name: 'renamed_alpha' },
        mail_send: { name: 'renamed_beta', description: REFUSED_DESC_POOL[0], hidden: true },   // text dropped on read
        contacts_delete: { description: REFUSED_DESC_POOL[1] },                                  // text dropped on read
        calendar_list_events: { hidden: true },
      },
      presets: { send_to_accountant: preset('send_to_accountant'), gone_one: gone('a@example.com'),
        ...JSON.parse(`{"constructor":${canonicalJson(preset('search_icloud'))}}`) as Record<string, unknown> },
    };
    const rich: PanelDoc = { v: 1, sections: { icloud: { minReader: 1, items: icloud }, tools: { minReader: 1, items: toolsItems } } } as unknown as PanelDoc;
    // Entry drops (screen, prototype names) come first, then the presets that no longer fit.
    expect(droppedTools(validateDoc(rich))).toEqual({ presets: ['constructor', 'gone_one'], builtins: ['mail_send', 'contacts_delete'] });
    const edits: SettingsEdit[] = [];
    for (const base of ['mail_search', 'mail_send', 'contacts_delete', 'calendar_list_events', 'mail_get']) {
      for (const name of [null, 'renamed_delta', 'renamed_beta', 'constructor', 'gone_one']) edits.push({ kind: 'tool.set', base, name } as SettingsEdit);
      for (const description of [null, DESC_POOL[0]]) edits.push({ kind: 'tool.set', base, description } as SettingsEdit);
      for (const hidden of [true, false]) edits.push({ kind: 'tool.set', base, hidden } as SettingsEdit);
    }
    for (const n of ['send_to_accountant', 'gone_one', 'constructor', 'nope_one']) edits.push({ kind: 'preset.remove', name: n });
    for (const n of ['gone_one', 'renamed_beta', 'constructor', 'fresh_one']) edits.push({ kind: 'preset.put', name: n, preset: preset('search_icloud') } as SettingsEdit);
    // Undos (the previous revision), each a variation of the stored document.
    const vary = (f: (t: typeof toolsItems & Record<string, unknown>, ic: Record<string, unknown>) => void): PanelDoc => {
      const t = JSON.parse(JSON.stringify(toolsItems)) as typeof toolsItems & Record<string, unknown>;
      const ic = JSON.parse(JSON.stringify(icloud)) as Record<string, unknown>;
      f(t, ic);
      return { v: 1, sections: { icloud: { minReader: 1, items: ic }, tools: { minReader: 1, items: t } } } as unknown as PanelDoc;
    };
    const priors: PanelDoc[] = [
      vary((t) => { delete (t.presets as Record<string, unknown>).gone_one; }),                                       // a dropped preset removed: narrow
      vary((t) => { (t.presets as Record<string, unknown>).gone_one = gone('b@example.com'); }),                       // its content swapped: widen
      vary((t) => { (t.builtin as Record<string, unknown>).mail_get = { hidden: true }; }),                            // hidden, drops kept: narrow
      vary((t, ic) => { (t.builtin as Record<string, unknown>).mail_get = { hidden: true }; (ic.ops as Record<string, boolean>).send = false; }),   // with an S2 change
      vary((t, ic) => { (t.builtin as Record<string, Record<string, unknown>>).contacts_delete!.description = REFUSED_DESC_POOL[0]; ic.readOnly = true; }),
      vary((t) => { (t.builtin as Record<string, Record<string, unknown>>).mail_send!.description = 'x'.repeat(1_501); }),   // unreadable: widen
      vary((t, ic) => { ic.enabled = false; }),                                                                       // S2 only: narrow
    ];
    const envs = judgeEnvs();
    const seen = { narrow: 0, widen: 0, refused: 0 };
    for (const d of DEPLOYMENTS) {
      const base = parseConfig(d.env);
      const cases: { edit: SettingsEdit; prior?: SettingsRevision }[] = [
        ...edits.map((edit) => ({ edit })),
        ...priors.map((p) => ({ edit: { kind: 'undo', rev: 5 } as SettingsEdit, prior: { rev: 4, at: 1, doc: canonicalJson(p), summary: 's', undoOf: null } })),
      ];
      for (const { edit, prior } of cases) {
        const p = await planChange(panelSnapshot(rich, 5), edit, d.env, base, prior);
        if ('refused' in p) { seen.refused++; continue; }
        seen[p.direction]++;
        const why = `${d.name} ${JSON.stringify(edit)} ${prior?.doc.slice(0, 80) ?? ''}`;
        if (p.direction === 'narrow') {
          judgeNarrower(d.env, base, rich, p.next, why);
          for (const j of envs) await judgeTools(j, rich, p.next, why);
        }
      }
    }
    expect(seen.narrow).toBeGreaterThan(20);
    expect(seen.widen).toBeGreaterThan(20);
    expect(seen.refused).toBeGreaterThan(20);
  }, TIMEOUT_MS);
});
