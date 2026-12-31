// Planning provider-account edits (Run 2, S5a; src/settings/provider-plan.ts and planChange): provider.put, provider.update,
// provider.remove, icloud.password; the password (when it is needed, that it is in no summary, path or document); ids and
// mailboxes that are taken; the refusal without LINKED_TOKEN_KEY; and the PASSKEY RULE (providersNarrower inside
// classifyChange), an account that wakes included. The apply path (sealing) is at the end.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../src/auth/stepup', () => ({ verifyStepUp: vi.fn(async () => true) }));

import { verifyStepUp, type StepUpProof } from '../../../src/auth/stepup';
import type { OwnerSession } from '../../../src/auth/session';
import { parseConfig, type Config } from '../../../src/core/config';
import type { Env } from '../../../src/core/env';
import { ICLOUD_PANEL_LOGIN, ICLOUD_SERVERS } from '../../../src/core/provider-endpoints';
import { accountLogin, accountPasswordRefOf } from '../../../src/core/secrets';
import type { SettingsRevision } from '../../../src/core/state';
import { canonicalJson, type PanelDoc, type SettingsProblem } from '../../../src/settings/doc';
import { classifyChange, planChange, type PlannedChange, type SettingsEdit } from '../../../src/settings/plan';
import { MAX_PROVIDER_ACCOUNTS, providerOwner, type ProviderAccountDef } from '../../../src/settings/provider-doc';
import { flattenProviderItems, providersNarrower, type ProviderEdit } from '../../../src/settings/provider-plan';
import { applyChange, forgetUnusedSecrets, loadSettings, resetSettingsCache, unusedSecretNames } from '../../../src/settings/store';
import { validateDoc } from '../../../src/settings/validate';
import { createTestDeps, testEnv, type TestDeps } from '../../fakes/test-deps';
import { MS_CLIENT_ID, panelAccount, panelApps, panelDoc, panelSnapshot, STRONG_KEY } from '../config/helpers';
import { stateNamespace } from '../gateway/oauth/helpers';

const ENV: Env = testEnv({ LINKED_TOKEN_KEY: STRONG_KEY, OUTBOUND_ALLOWLIST: undefined });
const CFG: Config = parseConfig(ENV);
/** Obviously no real password; it is planted to be looked for. */
const PASSWORD = 'fake PLANT password 88';
const CAL = 'k1.L2NhbC9hLw';

type Draft = Omit<ProviderAccountDef, 'passwordRef'>;
function draft(over: Partial<Draft> = {}): Draft {
  return {
    label: 'Box', kind: 'standard', tag: 'personal', address: 'me@example.org', aliases: [], user: 'me@example.org', smtpUser: null,
    enabled: true, readOnly: false, draftOnly: false,
    mail: { imapHost: 'imap.example.org', smtpHost: 'smtp.example.org', smtpPort: 465, ops: { read: true, write: true, send: true }, folders: {}, serverSavesSent: false },
    calendar: { root: 'https://dav.example.net/', hosts: [], ops: { read: true, write: true }, shared: [CAL] },
    contacts: null, ...over,
  };
}
const other = (over: Partial<Draft> = {}): Draft => draft({ label: 'Other', user: 'other', address: 'other@example.com', ...over });
const apple = (over: Partial<Draft> = {}): Draft => draft({ kind: 'icloud', user: 'second@icloud.com', address: 'second@icloud.com', ...over });
async function stored(id: string, d: Draft = draft()): Promise<ProviderAccountDef> {
  return { ...d, passwordRef: await accountPasswordRefOf(providerOwner(id, d)) };
}
function pdoc(accounts: Record<string, unknown>, icloudPassword: { ref: string } | null = null, rest: Record<string, unknown> = {}): PanelDoc {
  return { v: 1, sections: { ...rest, providers: { minReader: 1, items: { accounts, icloudPassword } } } } as unknown as PanelDoc;
}
const ICLOUD_REF = (): Promise<string> => accountPasswordRefOf(ICLOUD_PANEL_LOGIN);

async function plan(doc: PanelDoc | null, edit: SettingsEdit, prior?: SettingsRevision, env: Env = ENV) {
  return planChange(panelSnapshot(doc, 5), edit, env, env === ENV ? CFG : parseConfig(env), prior);
}
async function ok(doc: PanelDoc | null, edit: SettingsEdit, prior?: SettingsRevision): Promise<PlannedChange> {
  const r = await plan(doc, edit, prior);
  if ('refused' in r) throw new Error(`refused: ${JSON.stringify(r.refused)}`);
  return r;
}
async function refused(doc: PanelDoc | null, edit: unknown, env: Env = ENV): Promise<readonly SettingsProblem[]> {
  const r = await plan(doc, edit as SettingsEdit, undefined, env);
  if (!('refused' in r)) throw new Error(`planned: ${r.summary}`);
  return r.refused;
}
const itemsOf = (p: PlannedChange) => (p.next.sections.providers as { items: { accounts: Record<string, ProviderAccountDef>; icloudPassword: unknown } } | undefined)?.items;
const put = (id: string, account: Draft, o: { create?: boolean; password?: string } = {}): ProviderEdit =>
  ({ kind: 'provider.put', id, create: o.create ?? true, account, ...(o.password !== undefined ? { password: o.password } : {}) });
const update = (patch: Record<string, unknown>, id = 'box'): ProviderEdit => ({ kind: 'provider.update', id, patch } as ProviderEdit);
const undoTo = (doc: PanelDoc): { edit: SettingsEdit; prior: SettingsRevision } =>
  ({ edit: { kind: 'undo', rev: 5 }, prior: { rev: 4, at: 1, doc: canonicalJson(doc), summary: 's', undoOf: null } });

describe('provider.put', () => {
  it('creates an account: passkey, one password put under its reference; no password in the document, summary or paths', async () => {
    const p = await ok(null, put('box', draft(), { password: PASSWORD }));
    expect(p.direction).toBe('widen');
    expect(p.summary).toBe('Add account Box (box) at another provider: mail, calendar');
    const def = await stored('box');
    expect(itemsOf(p)).toEqual({ accounts: { box: def }, icloudPassword: null });
    expect(p.secretPuts).toEqual([{ name: def.passwordRef, plain: PASSWORD }]);
    expect(p.changedPaths).toContain('providers/accounts/box/password');
    expect(p.changedPaths).toContain('providers/accounts/box/mail/imapHost');
    expect(p.changedPaths.every((x) => x.startsWith('providers/'))).toBe(true);
    expect(JSON.stringify([p.next, p.summary, p.changedPaths, p.hash])).not.toContain(PASSWORD);
  });

  it('writes what it stores in one form: addresses, a repeated user name, the root\'s own host, Apple\'s servers', async () => {
    const p = await ok(null, put('box', draft({
      address: 'Me@Example.org', aliases: ['Alias@Example.org', 'alias@example.org', 'me@example.org'], smtpUser: 'me@example.org', outboundAllowlist: ['Friend@Example.org'],
      calendar: { ...draft().calendar!, hosts: ['dav.example.net', 'p1.example.net', 'p1.example.net'] },
    }), { password: PASSWORD }));
    expect(itemsOf(p)!.accounts.box).toMatchObject({ address: 'me@example.org', aliases: ['alias@example.org'], smtpUser: null, outboundAllowlist: ['friend@example.org'],
      calendar: { hosts: ['p1.example.net'] } });
    const a = itemsOf(await ok(null, put('apple', apple(), { password: PASSWORD })))!.accounts.apple!;
    expect(a.mail).toMatchObject(ICLOUD_SERVERS.mail);
    expect(a.calendar).toMatchObject({ root: ICLOUD_SERVERS.calendar.root, hosts: [] });
  });

  it('a new account needs a password, and so does every change of a server, port or user name; nothing else does', async () => {
    expect(await refused(null, put('box', draft()))).toEqual([{ code: 'provider_password_required', section: 'providers', account: 'box' }]);
    const doc = pdoc({ box: await stored('box') });
    const moved: Partial<Draft>[] = [
      { user: 'me' }, { smtpUser: 'sender' }, { mail: { ...draft().mail!, imapHost: 'imap2.example.org' } }, { mail: { ...draft().mail!, smtpHost: 'smtp2.example.org' } },
      { mail: { ...draft().mail!, smtpPort: 587 } }, { calendar: { ...draft().calendar!, root: 'https://dav.example.net/other/' } },
      { calendar: { ...draft().calendar!, hosts: ['p1.example.net'] } }, { calendar: null }, { contacts: { root: 'https://dav.example.net/', hosts: [], ops: { read: true, write: false }, book: null } },
    ];
    for (const m of moved) {
      expect(await refused(doc, put('box', draft(m), { create: false })), JSON.stringify(m)).toEqual([{ code: 'provider_password_required', section: 'providers', account: 'box' }]);
      const p = await ok(doc, put('box', draft(m), { create: false, password: PASSWORD }));
      expect(p.direction).toBe('widen');
      expect(p.secretPuts[0]!.name).not.toBe((await stored('box')).passwordRef);
      expect(itemsOf(p)!.accounts.box!.passwordRef).toBe(p.secretPuts[0]!.name);
    }
    for (const m of [{ label: 'New name' }, { tag: 'work' }, { address: 'new@example.org' }, { aliases: ['alias@example.org'] }] as Partial<Draft>[]) {
      expect((await ok(doc, put('box', draft(m), { create: false }))).secretPuts, JSON.stringify(m)).toEqual([]);
    }
  });

  it('a new password for the same servers is stored under the same name, always with the passkey, though the document stays the same', async () => {
    const doc = pdoc({ box: await stored('box') });
    const p = await ok(doc, put('box', draft(), { create: false, password: PASSWORD }));
    expect(canonicalJson(p.next)).toBe(canonicalJson(doc));
    expect([p.direction, p.changedPaths, p.summary]).toEqual(['widen', ['providers/accounts/box/password'], 'Change account Box (box): new password']);
    expect(p.hash).not.toBe((await ok(doc, put('box', draft(), { create: false, password: `${PASSWORD}x` }))).hash);
  });

  it('a password outside 4 to 256 plain characters is refused, without its value', async () => {
    for (const bad of ['abc', ' abcd', 'abcd ', 'ab\ncd', 'ab\u0000cd', 'x'.repeat(257), '', 5]) {
      expect(await refused(null, { ...put('box', draft()), password: bad }), JSON.stringify(bad)).toEqual([{ code: 'provider_password_invalid', section: 'providers', account: 'box' }]);
    }
  });

  it('a reference is never taken over from the edit', async () => {
    expect(await refused(null, put('box', { ...draft(), passwordRef: 'acct:other:0123456789ab' } as Draft, { password: PASSWORD })))
      .toEqual([{ code: 'provider_invalid', section: 'providers', account: 'box', field: '', reason: 'shape' }]);
  });

  it('ids: the grammar, never icloud, never one another account has, and create means new', async () => {
    for (const id of ['icloud', 'Box', 'x', 5]) {
      expect(await refused(null, { ...put('box', draft(), { password: PASSWORD }), id }), String(id)).toEqual([{ code: 'provider_invalid', section: 'providers', field: 'id', reason: 'id_invalid' }]);
    }
    const taken = [{ code: 'provider_duplicate', section: 'providers', account: 'box', field: 'id', reason: 'id_taken' }];
    expect(await refused(pdoc({ box: await stored('box') }), put('box', other(), { password: PASSWORD }))).toEqual(taken);
    // A stored sign-in account has the id, one that was dropped for its missing app included.
    for (const app of ['ms', 'gone']) {
      expect(await refused(panelDoc({ apps: await panelApps(), accounts: [panelAccount('box', app)] }), put('box', draft(), { password: PASSWORD }))).toEqual(taken);
    }
    expect(await refused(pdoc({}), put('box', draft(), { create: false }))).toEqual([{ code: 'provider_unknown', section: 'providers', account: 'box' }]);
  });

  it('a sign-in account may not take a provider account\'s id either, a dropped one\'s included', async () => {
    const add: SettingsEdit = { kind: 'account.add', account: panelAccount('box', 'ms') };
    const apps = await panelApps();
    for (const accounts of [{ box: await stored('box') }, { box: { broken: true } }]) {
      expect(await refused(pdoc(accounts, null, { apps: { minReader: 1, items: apps } }), add)).toEqual([{ code: 'account_duplicate', account: 'box' }]);
    }
    const unreadable = { v: 1, sections: { apps: { minReader: 1, items: apps }, providers: { minReader: 2, items: { later: 1 } } } } as unknown as PanelDoc;
    expect(await refused(unreadable, add)).toEqual([{ code: 'settings_section_unreadable', section: 'providers' }]);
  });

  it('one mailbox is one account: another stored account, and the deployment\'s own iCloud account', async () => {
    const doc = pdoc({ box: await stored('box') });
    const same = (field: string, reason: string) => [{ code: 'provider_duplicate', section: 'providers', account: 'two', field, reason }];
    expect(await refused(doc, put('two', draft({ user: 'ME@example.org', calendar: null }), { password: PASSWORD }))).toEqual(same('user', 'same_mailbox'));
    expect(await refused(doc, put('two', draft({ mail: null }), { password: PASSWORD }))).toEqual(same('user', 'same_mailbox'));
    expect((await ok(doc, put('two', other(), { password: PASSWORD }))).direction).toBe('widen');
    // MAIL_ADDRESS of the test deployment, in another spelling of the same Apple mailbox.
    const own = CFG.mail!.address.replace(/@.*$/, '');
    for (const user of [CFG.mail!.address, own, `${own}@me.com`]) {
      expect(await refused(doc, put('two', apple({ user }), { password: PASSWORD })), user).toEqual(same('user', 'own_icloud'));
    }
    expect((await ok(doc, put('two', apple(), { password: PASSWORD }))).summary).toBe('Add account Box (two) at iCloud: mail, calendar');
  });

  it('one account\'s address is what another signs in with: refused, whichever of the two is stored first', async () => {
    const short = draft({ user: 'alice', address: 'alice@example.org', calendar: null });
    const full = draft({ user: 'alice@example.org', address: 'al@example.org', calendar: null });
    for (const [first, second] of [[short, full], [full, short]] as const) {
      expect(await refused(pdoc({ box: await stored('box', first) }), put('two', second, { password: PASSWORD })))
        .toEqual([{ code: 'provider_duplicate', section: 'providers', account: 'two', field: 'user', reason: 'same_mailbox' }]);
    }
  });

  it('a bad account names its field; the gateway\'s own host name is refused', async () => {
    expect(await refused(null, put('box', draft({ mail: { ...draft().mail!, imapHost: '10.0.0.1' } }), { password: PASSWORD })))
      .toEqual([{ code: 'provider_invalid', section: 'providers', account: 'box', field: 'mail/imapHost', reason: 'host_invalid' }]);
    expect(await refused(null, put('box', draft({ mail: { ...draft().mail!, smtpHost: CFG.hostname } }), { password: PASSWORD })))
      .toEqual([{ code: 'provider_invalid', section: 'providers', account: 'box', field: 'mail/smtpHost', reason: 'host_forbidden' }]);
    expect(await refused(null, { ...put('box', draft()), extra: 1 })).toEqual([{ code: 'edit_invalid' }]);
  });

  it('at most 16 accounts; a dropped one counts and can be replaced or removed', async () => {
    const accounts: Record<string, unknown> = { bad: { broken: true } };
    for (let i = 1; i < MAX_PROVIDER_ACCOUNTS; i++) accounts[`acc${i}`] = await stored(`acc${i}`, draft({ user: `u${i}`, address: `u${i}@example.org` }));
    const doc = pdoc(accounts);
    expect(await refused(doc, put('more', other(), { password: PASSWORD }))).toEqual([{ code: 'too_many', section: 'providers' }]);
    expect((await ok(doc, put('bad', other(), { create: false, password: PASSWORD }))).direction).toBe('widen');
    expect((await ok(doc, { kind: 'provider.remove', id: 'bad' })).direction).toBe('narrow');
  });
});

describe('provider.update', () => {
  it('changes names, switches, lists and limits; words for the log, paths per member', async () => {
    const doc = pdoc({ box: await stored('box') });
    const p = await ok(doc, update({ ops: { mail: { read: true, write: true, send: false } }, dailyCaps: { send: 3 }, label: 'Renamed' }));
    expect(p.direction).toBe('narrow');
    expect(p.summary).toBe('Change account Renamed (box): daily limits, name, what Claude may do');
    expect(p.changedPaths).toEqual(['providers/accounts/box/dailyCaps/send', 'providers/accounts/box/label', 'providers/accounts/box/mail/ops/send']);
    expect(itemsOf(p)!.accounts.box!.passwordRef).toBe((await stored('box')).passwordRef);
  });

  it('nothing else: no server, user or address; no ability of a service the account has not', async () => {
    const doc = pdoc({ box: await stored('box') });
    for (const patch of [{ user: 'x' }, { address: 'x@example.org' }, { mail: null }, { passwordRef: 'x' }, { tag: 'work' }]) {
      expect(await refused(doc, update(patch)), JSON.stringify(patch)).toEqual([{ code: 'provider_invalid', section: 'providers', account: 'box', field: '', reason: 'shape' }]);
    }
    for (const ops of [{ contacts: { read: true, write: false } }, { nope: {} }, 5]) {
      expect(await refused(doc, update({ ops })), JSON.stringify(ops)).toEqual([{ code: 'provider_invalid', section: 'providers', account: 'box', field: 'ops', reason: 'shape' }]);
    }
    expect(await refused(doc, update({ ops: { calendar: { read: true, write: true, send: true } } }))).toMatchObject([{ field: 'calendar/ops', reason: 'shape' }]);
    expect(await refused(doc, update({ shared: ['x'] }))).toMatchObject([{ field: 'calendar/shared', reason: 'shape' }]);
    expect(await refused(doc, update({ label: 'Box' }))).toEqual([{ code: 'settings_no_change' }]);
  });

  it('an unknown or dropped account is refused, and a dropped one is kept word for word by other edits', async () => {
    const bad = { broken: ['as', 'it', 'is'] };
    const doc = pdoc({ box: await stored('box'), bad });
    for (const id of ['bad', 'none']) expect(await refused(doc, update({ enabled: false }, id))).toEqual([{ code: 'provider_unknown', section: 'providers', account: id }]);
    const p = await ok(doc, update({ enabled: false }));
    expect(p.direction).toBe('narrow');
    expect(itemsOf(p)!.accounts.bad).toEqual(bad);
  });
});

describe('icloud.password', () => {
  it('sets the reference and one password put; taking it back removes the section; both need the passkey', async () => {
    const ref = await ICLOUD_REF();
    expect(ref).toMatch(/^acct:icloud:[0-9a-f]{12}$/);
    const p = await ok(null, { kind: 'icloud.password', password: 'fake-fake-fake-fake' });
    expect(itemsOf(p)).toEqual({ accounts: {}, icloudPassword: { ref } });
    expect([p.direction, p.secretPuts, p.changedPaths.includes('providers/icloudPassword/password')]).toEqual(['widen', [{ name: ref, plain: 'fake-fake-fake-fake' }], true]);
    const back = await ok(p.next, { kind: 'icloud.password', password: null });
    expect([back.direction, back.next.sections.providers, back.secretPuts]).toEqual(['widen', undefined, []]);
    expect(await refused(null, { kind: 'icloud.password', password: null })).toEqual([{ code: 'settings_no_change' }]);
    expect(await refused(null, { kind: 'icloud.password', password: 'abc' })).toEqual([{ code: 'provider_password_invalid', section: 'providers', account: 'icloud' }]);
    // It leaves the accounts alone, and they leave it alone.
    const both = pdoc({ box: await stored('box') }, { ref });
    expect(itemsOf(await ok(both, { kind: 'icloud.password', password: null }))!.accounts).toHaveProperty('box');
    expect(itemsOf(await ok(both, { kind: 'provider.remove', id: 'box' }))).toEqual({ accounts: {}, icloudPassword: { ref } });
  });
});

describe('without a usable LINKED_TOKEN_KEY nothing that holds a secret is planned', () => {
  it.each([undefined, 'weak'])('LINKED_TOKEN_KEY %s: a plain refusal for all four kinds of secret; other edits still work', async (key) => {
    const env = testEnv({ LINKED_TOKEN_KEY: key, OUTBOUND_ALLOWLIST: undefined });
    const web = { name: 'my_tool', description: 'A tool.', enabled: true, effect: 'read', method: 'GET', host: 'api.example.com', path: '/', query: [], headers: [], body: null, args: [],
      auth: { kind: 'bearer' }, dailyLimit: null, perMinute: 10, maxChars: 20_000 };
    for (const edit of [
      put('box', draft(), { password: PASSWORD }), { kind: 'icloud.password', password: PASSWORD }, { kind: 'web.put', id: 'w_abcdefghi1', create: true, tool: web, key: 'fake-web-key-1' },
      { kind: 'app.put', id: 'ms', app: { provider: 'microsoft', label: 'M', clientId: MS_CLIENT_ID, authority: 'common' }, secret: 'fake-client-secret' },
    ]) expect(await refused(null, edit, env), (edit as { kind: string }).kind).toEqual([{ code: 'sealing_key_missing' }]);
    const doc = pdoc({ box: await stored('box') });
    expect(await plan(doc, update({ enabled: false }), undefined, env)).toMatchObject({ direction: 'narrow' });
  });
});

describe('the passkey rule', () => {
  const cls = (a: PanelDoc, b: PanelDoc): 'narrow' | 'widen' => classifyChange(ENV, CFG, validateDoc(a), validateDoc(b));

  it('narrow: off, read-only, draft-only, an ability off, shorter lists, lower or first limits, a new name, removal', async () => {
    const doc = pdoc({ box: await stored('box', draft({ outboundAllowlist: ['a@example.org', 'b@example.org'], dailyCaps: { send: 5 } })) });
    for (const patch of [{ enabled: false }, { readOnly: true }, { draftOnly: true }, { ops: { mail: { read: true, write: false, send: false } } }, { ops: { calendar: { read: false, write: false } } },
      { shared: [] }, { outboundAllowlist: ['a@example.org'] }, { outboundAllowlist: [] }, { dailyCaps: { send: 4 } }, { dailyCaps: { send: 5, drafts: 9 } }, { label: 'Renamed' }]) {
      expect((await ok(doc, update(patch))).direction, JSON.stringify(patch)).toBe('narrow');
    }
    expect((await ok(doc, { kind: 'provider.remove', id: 'box' })).direction).toBe('narrow');
    // A first own list only restricts further.
    expect((await ok(pdoc({ box: await stored('box') }), update({ outboundAllowlist: ['a@example.org'] }))).direction).toBe('narrow');
  });

  it('widen: the opposite of each, a switched-off account included', async () => {
    const shut = draft({ enabled: false, readOnly: true, draftOnly: true, outboundAllowlist: ['a@example.org'], dailyCaps: { send: 5 },
      mail: { ...draft().mail!, ops: { read: false, write: false, send: false } }, calendar: { ...draft().calendar!, ops: { read: true, write: false } } });
    const doc = pdoc({ box: await stored('box', shut) });
    for (const patch of [{ enabled: true }, { readOnly: false }, { draftOnly: false }, { ops: { mail: { read: true, write: false, send: false } } }, { ops: { calendar: { read: true, write: true } } },
      { shared: [CAL, 'k1.L2NhbC9iLw'] }, { outboundAllowlist: ['a@example.org', 'b@example.org'] }, { outboundAllowlist: undefined }, { dailyCaps: { send: 6 } }, { dailyCaps: undefined },
      { enabled: false, readOnly: false }]) {
      expect((await ok(doc, update(patch))).direction, JSON.stringify(patch)).toBe('widen');
    }
    for (const m of [{ tag: 'work' }, { address: 'new@example.org' }, { aliases: ['alias@example.org'] }, { mail: { ...shut.mail!, folders: { sent: 'Sent Items' } } }, { mail: { ...shut.mail!, serverSavesSent: true } }]) {
      expect((await ok(doc, put('box', { ...shut, ...m } as Draft, { create: false }))).direction, JSON.stringify(m)).toBe('widen');
    }
  });

  it('undo: of an addition narrow, of a removal, a switch-off or a rename-with-widening widen', async () => {
    const doc = pdoc({ box: await stored('box') });
    const without = { v: 1, sections: {} } as PanelDoc;
    const u1 = undoTo(without);
    expect((await ok(doc, u1.edit, u1.prior)).direction).toBe('narrow');
    const u2 = undoTo(doc);
    expect((await ok(without, u2.edit, u2.prior)).direction).toBe('widen');
    expect((await ok(pdoc({ box: await stored('box', draft({ enabled: false })) }), u2.edit, u2.prior)).direction).toBe('widen');
    expect((await ok(pdoc({ box: await stored('box', draft({ label: 'Renamed' })) }), u2.edit, u2.prior)).direction).toBe('narrow');
    // Back to another server (whose sealed password may still exist): the passkey again.
    expect((await ok(pdoc({ box: await stored('box', draft({ user: 'moved' })) }), u2.edit, u2.prior)).direction).toBe('widen');
  });

  it('a freed id: removing the sign-in account wakes the provider account that waits for it, so it needs the passkey', async () => {
    const apps = await panelApps();
    const waiting = pdoc({ box: await stored('box') }, null, { apps: { minReader: 1, items: apps }, accounts: { minReader: 1, items: [panelAccount('box', 'ms')] } });
    expect(validateDoc(waiting).view.providers!.accounts).toEqual([]);
    expect((await ok(waiting, { kind: 'account.remove', id: 'box' })).direction).toBe('widen');
    const off = pdoc({ box: await stored('box', draft({ enabled: false })) }, null, { apps: { minReader: 1, items: apps }, accounts: { minReader: 1, items: [panelAccount('box', 'ms')] } });
    expect((await ok(off, { kind: 'account.remove', id: 'box' })).direction).toBe('widen');
    expect((await ok(waiting, { kind: 'provider.remove', id: 'box' })).direction).toBe('narrow');
  });

  it('removing one of two accounts at one mailbox wakes the other: the passkey', async () => {
    const doc = pdoc({ box: await stored('box'), twin: await stored('twin', draft({ calendar: null })) });
    expect(validateDoc(doc).view.providers!.accounts).toEqual([]);
    expect((await ok(doc, { kind: 'provider.remove', id: 'twin' })).direction).toBe('widen');
  });

  it('content this code cannot read may not change without the passkey', async () => {
    const future = (n: number): PanelDoc => ({ v: 1, sections: { providers: { minReader: 2, items: { n } } } } as unknown as PanelDoc);
    expect(cls(future(1), future(2))).toBe('widen');
    expect(cls(future(1), pdoc({}))).toBe('widen');
    expect(cls(pdoc({ box: await stored('box') }), future(1))).toBe('widen');
    expect(cls(pdoc({ bad: { a: 1 } }), pdoc({ bad: { a: 2 } }))).toBe('widen');
    expect(cls(pdoc({ bad: { a: 1 }, box: await stored('box') }), pdoc({ bad: { a: 1 } }))).toBe('narrow');
    expect(providersNarrower({ doc: null, view: { providers: null } }, validateDoc(pdoc({})))).toBe(false);
    const ref = await ICLOUD_REF();
    expect(cls(pdoc({}, { ref }), pdoc({}, null))).toBe('widen');
    expect(cls(pdoc({}, null), pdoc({}, { ref }))).toBe('widen');
  });

  it('no edit overwrites an unreadable section; an edit of another section keeps it verbatim', async () => {
    const doc = { v: 1, sections: { providers: { minReader: 2, items: { future: true } } } } as unknown as PanelDoc;
    for (const e of [put('box', draft(), { password: PASSWORD }), update({ enabled: false }), { kind: 'provider.remove', id: 'box' }, { kind: 'icloud.password', password: null }]) {
      expect(await refused(doc, e)).toEqual([{ code: 'settings_section_unreadable', section: 'providers' }]);
    }
    const p = await ok(doc, { kind: 'policy.set', patch: { dailyCaps: { send: 1 } } });
    expect(p.next.sections.providers).toEqual({ minReader: 2, items: { future: true } });
  });
});

describe('flattenProviderItems', () => {
  it('one path per member, a service and its abilities one level deeper; null for anything outside the grammar', async () => {
    const m = flattenProviderItems({ accounts: { box: await stored('box', draft({ dailyCaps: { send: 1 } })) }, icloudPassword: null })!;
    expect(m.get('providers/icloudPassword')).toBe('null');
    expect(m.get('providers/accounts/box/mail/ops/send')).toBe('true');
    expect(m.get('providers/accounts/box/calendar/shared')).toBe(`["${CAL}"]`);
    expect(m.get('providers/accounts/box/contacts')).toBe('null');
    expect(m.get('providers/accounts/box/dailyCaps/send')).toBe('1');
    for (const items of [null, { accounts: {} }, { accounts: { 'a/b': {} }, icloudPassword: null }, { accounts: { box: { 'x/y': 1 } }, icloudPassword: null },
      { accounts: { box: { mail: { 'x/y': 1 } } }, icloudPassword: null }, { accounts: { box: 5 }, icloudPassword: null }]) {
      expect(flattenProviderItems(items), JSON.stringify(items)).toBeNull();
    }
  });
});

describe('applying: the password is sealed under its reference and never stored in the document', () => {
  const SESSION: OwnerSession = { csrf: 'c', tokenHash: 'h'.repeat(64), expiresAt: 0, actionKey: 'k' };
  const PROOF = { challenge: 'x', assertion: {}, ipKey: 'ip' } as unknown as StepUpProof;
  let clock = 1_000_000;
  const deps = (): TestDeps => createTestDeps({ env: { LINKED_TOKEN_KEY: STRONG_KEY, OUTBOUND_ALLOWLIST: undefined }, now: () => ++clock });
  /** The environment whose Durable Object is the test's fake state, so a stored password can be opened. */
  const envOf = (t: TestDeps): Env => ({ ...t.deps.env, STATE: stateNamespace(t.state) });
  async function planned(t: TestDeps, edit: SettingsEdit): Promise<PlannedChange> {
    const p = await planChange(await loadSettings(t.deps, 'cid'), edit, t.deps.env, t.deps.cfg);
    if ('refused' in p) throw new Error(`refused ${JSON.stringify(p.refused)}`);
    return p;
  }
  beforeEach(() => { resetSettingsCache(); vi.mocked(verifyStepUp).mockResolvedValue(true); });
  afterEach(() => vi.restoreAllMocks());

  it('needs the passkey, seals the password for exactly this account and its servers; the log has paths and no value', async () => {
    const t = deps();
    const p = await planned(t, put('box', draft(), { password: PASSWORD }));
    expect(await applyChange(t.deps, p, null, SESSION)).toEqual({ refused: 'stepup_required' });
    expect(await t.state.secretList()).toEqual([]);
    expect(await applyChange(t.deps, p, PROOF, SESSION)).toEqual({ rev: 1 });
    const ref = (await stored('box')).passwordRef;
    expect((await t.state.secretList()).map((s) => s.name)).toEqual([ref]);
    const head = await loadSettings(t.deps, 'cid');
    expect(head.view.providers!.accounts[0]!.passwordRef).toBe(ref);
    expect(JSON.stringify([head.doc, t.records(), (await t.state.secretGet(ref))!.sealed])).not.toContain(PASSWORD);
    expect((await accountLogin(envOf(t), providerOwner('box', head.view.providers!.accounts[0]!)))!.password).toBe(PASSWORD);
    // The same servers under another account id, or another user name: nothing opens.
    expect(await accountLogin(envOf(t), providerOwner('two', draft()))).toBeNull();
    expect(await accountLogin(envOf(t), providerOwner('box', draft({ user: 'x' })))).toBeNull();
  });

  it('a replaced password under a lost compare-and-set is stored, and the conflict says so', async () => {
    const t = deps();
    await applyChange(t.deps, await planned(t, put('box', draft(), { password: PASSWORD })), PROOF, SESSION);
    const p = await planned(t, put('box', draft({ label: 'New' }), { create: false, password: `${PASSWORD} 2` }));
    t.state.failNext('settingsApply');
    expect(await applyChange(t.deps, p, PROOF, SESSION)).toEqual({ conflict: 1, secretWritten: true });
    expect((await accountLogin(envOf(t), providerOwner('box', draft())))!.password).toBe(`${PASSWORD} 2`);
  });

  it('a removed account\'s password, and iCloud\'s after take-back, are unused; one a stored account names is not', async () => {
    const t = deps();
    await applyChange(t.deps, await planned(t, put('box', draft(), { password: PASSWORD })), PROOF, SESSION);
    await applyChange(t.deps, await planned(t, { kind: 'icloud.password', password: 'fake-fake-fake-fake' }), PROOF, SESSION);
    const ref = (await stored('box')).passwordRef;
    expect((await accountLogin(envOf(t), ICLOUD_PANEL_LOGIN))!.password).toBe('fake-fake-fake-fake');
    const list = await t.state.secretList();
    expect(unusedSecretNames(list, (await loadSettings(t.deps, 'cid')).doc)).toEqual([]);
    expect(unusedSecretNames(list, pdoc({ box: { ...(await stored('box')), kind: 'later' } }, { ref: await ICLOUD_REF() }))).toEqual([]);
    expect(unusedSecretNames(list, { v: 1, sections: { providers: { minReader: 2, items: {} } } } as unknown as PanelDoc)).toEqual([]);
    expect(await applyChange(t.deps, await planned(t, { kind: 'provider.remove', id: 'box' }), null, SESSION)).toEqual({ rev: 3 });
    expect(unusedSecretNames(list, (await loadSettings(t.deps, 'cid')).doc)).toEqual([ref]);
    expect(await forgetUnusedSecrets(t.deps)).toEqual({ deleted: 1 });
    await applyChange(t.deps, await planned(t, { kind: 'icloud.password', password: null }), PROOF, SESSION);
    expect(await forgetUnusedSecrets(t.deps)).toEqual({ deleted: 1 });
    expect(await t.state.secretList()).toEqual([]);
  });
});
