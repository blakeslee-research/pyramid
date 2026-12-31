// Planning a change of the `basics` section (Run 2, S5b; src/settings/basics-plan.ts and planChange): the six edits, what they
// refuse, the same-mailbox rule against stored Apple accounts in both directions (R13), the change paths, and the PASSKEY RULE:
// the table of the design, an undo, the switch order false < absent < true, and a property over random pairs of sections and
// config files. The change log line's limit (R15) is at the end.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../src/auth/stepup', () => ({ verifyStepUp: vi.fn(async () => true) }));

import type { StepUpProof } from '../../../src/auth/stepup';
import type { OwnerSession } from '../../../src/auth/session';
import { applyBasics, fileBasicsOf, parseConfig, type Config } from '../../../src/core/config';
import type { Env } from '../../../src/core/env';
import { accountPasswordRefOf } from '../../../src/core/secrets';
import type { SettingsRevision } from '../../../src/core/state';
import { BASICS_SWITCHES, FAIL_CLOSED_BASICS, type BasicsIdentity, type BasicsItems, type BasicsSwitch } from '../../../src/settings/basics-doc';
import { basicsNarrower, flattenBasicsItems } from '../../../src/settings/basics-plan';
import { canonicalJson, type PanelDoc, type SettingsProblem } from '../../../src/settings/doc';
import { changedPathsOf, classifyChange, flattenDoc, planChange, type PlannedChange, type SettingsEdit } from '../../../src/settings/plan';
import { providerOwner, type ProviderAccountDef } from '../../../src/settings/provider-doc';
import { applyChange, loadSettings, resetSettingsCache } from '../../../src/settings/store';
import { validateDoc } from '../../../src/settings/validate';
import { createTestDeps, testEnv } from '../../fakes/test-deps';
import { mulberry32, panelDoc, panelSnapshot, STRONG_KEY } from '../config/helpers';

/** The file: owner@icloud.com, calendars as owner@example.com, every switch on. */
const ENV: Env = testEnv({ LINKED_TOKEN_KEY: STRONG_KEY, OUTBOUND_ALLOWLIST: undefined });
const CFG: Config = parseConfig(ENV);

function items(over: Partial<BasicsItems> = {}): BasicsItems {
  return { icloud: null, folders: null, connections: null, timeZone: null, switches: {}, ...over };
}
const identity = (over: Partial<BasicsIdentity> = {}): BasicsIdentity =>
  ({ address: 'new@icloud.com', mailUser: null, calendarUser: null, aliases: [], ...over });
const bdoc = (over: Partial<BasicsItems> | null, rest: Record<string, unknown> = {}): PanelDoc =>
  ({ v: 1, sections: { ...rest, ...(over === null ? {} : { basics: { minReader: 1, items: items(over) } }) } }) as unknown as PanelDoc;
const UNREADABLE = { basics: { minReader: 2, items: { later: true } } };

/** A `providers` section with one further Apple Account. */
async function apple(user: string): Promise<Record<string, unknown>> {
  const def: Omit<ProviderAccountDef, 'passwordRef'> = {
    label: 'Second', kind: 'icloud', tag: 'personal', address: user, aliases: [], user, smtpUser: null, enabled: true, readOnly: false, draftOnly: false,
    mail: null, calendar: null,
    contacts: { root: 'https://contacts.icloud.com/', hosts: [], ops: { read: true, write: false }, book: null },
  };
  const passwordRef = await accountPasswordRefOf(providerOwner('second', def));
  return { providers: { minReader: 1, items: { accounts: { second: { ...def, passwordRef } }, icloudPassword: null } } };
}

async function plan(doc: PanelDoc | null, edit: SettingsEdit, prior?: SettingsRevision, cfg: Config = CFG, env: Env = ENV) {
  return planChange(panelSnapshot(doc, 5), edit, env, cfg, prior);
}
async function ok(doc: PanelDoc | null, edit: SettingsEdit, prior?: SettingsRevision): Promise<PlannedChange> {
  const r = await plan(doc, edit, prior);
  if ('refused' in r) throw new Error(`refused: ${JSON.stringify(r.refused)}`);
  return r;
}
async function refused(doc: PanelDoc | null, edit: unknown, env: Env = ENV): Promise<readonly SettingsProblem[]> {
  const r = await plan(doc, edit as SettingsEdit, undefined, parseConfig(env), env);
  if (!('refused' in r)) throw new Error(`planned: ${r.summary}`);
  return r.refused;
}
const stored = (p: PlannedChange): BasicsItems | undefined => p.next.sections.basics?.items;
const undoTo = (doc: PanelDoc): { edit: SettingsEdit; prior: SettingsRevision } =>
  ({ edit: { kind: 'undo', rev: 5 }, prior: { rev: 4, at: 1, doc: canonicalJson(doc), summary: 's', undoOf: null } });
const sw = (name: BasicsSwitch, on: boolean | null): SettingsEdit => ({ kind: 'basics.switch', name, on });

describe('the edits', () => {
  it('basics.icloud: normalized; a name equal to the address is null; the address is no further address', async () => {
    const p = await ok(null, { kind: 'basics.icloud', identity: { address: 'New@iCloud.com', mailUser: 'new@icloud.com', calendarUser: 'ID@Example.org',
      aliases: ['A@example.org', 'a@example.org', 'new@icloud.com'] } });
    expect(stored(p)?.icloud).toEqual({ address: 'new@icloud.com', mailUser: null, calendarUser: 'id@example.org', aliases: ['a@example.org'] });
    expect(p.changedPaths).toEqual(['basics/icloud/address', 'basics/icloud/aliases', 'basics/icloud/calendarUser', 'basics/icloud/mailUser', 'basics/minReader']);
    expect(p.summary).not.toMatch(/@/);
  });

  it('each member back to the file; the section goes when nothing is left', async () => {
    const doc = bdoc({ connections: 3, folders: { sent: 'Gesendet' } });
    const p = await ok(doc, { kind: 'basics.connections', connections: null });
    expect(stored(p)).toEqual(items({ folders: { sent: 'Gesendet' } }));
    const q = await ok(bdoc({ folders: {} }), { kind: 'basics.folders', folders: null });
    expect(Object.hasOwn(q.next.sections, 'basics')).toBe(false);
    expect(q.changedPaths).toEqual(['basics/folders', 'basics/minReader']);
  });

  it('empty folders are not the file\'s folders', async () => {
    const p = await ok(null, { kind: 'basics.folders', folders: {} });
    expect(stored(p)).toEqual(items({ folders: {} }));
    expect(p.changedPaths).toEqual(['basics/folders', 'basics/minReader']);
  });

  it('basics.timeZone and basics.switch, in words the owner reads', async () => {
    expect((await ok(null, { kind: 'basics.timeZone', timeZone: ' Europe/Berlin ' })).summary).toBe('Time zone set to Europe/Berlin');
    const p = await ok(null, sw('mail.send', false));
    expect(p.summary).toBe('For every account: send mail switched off');
    expect(p.changedPaths).toEqual(['basics/minReader', 'basics/switches/mail.send']);
    expect(stored(await ok(bdoc({ switches: { 'mail.send': false, 'mail.read': false } }), sw('mail.send', null)))?.switches).toEqual({ 'mail.read': false });
  });

  it('refusals name the field and a reason, never a value', async () => {
    const f = (field: string, reason: string): SettingsProblem[] => [{ code: 'basics_invalid', section: 'basics', field, reason }];
    expect(await refused(null, { kind: 'basics.icloud', identity: identity({ address: 'nope PLANT' }) })).toEqual(f('address', 'address_invalid'));
    expect(await refused(null, { kind: 'basics.icloud', identity: identity({ calendarUser: 'me' }) })).toEqual(f('calendarUser', 'user_invalid'));
    expect(await refused(null, { kind: 'basics.icloud', identity: 'x' })).toEqual(f('icloud', 'shape'));
    expect(await refused(null, { kind: 'basics.folders', folders: { spam: 'x' } })).toEqual(f('folders', 'shape'));
    expect(await refused(null, { kind: 'basics.connections', connections: 4 })).toEqual(f('connections', 'out_of_range'));
    expect(await refused(null, { kind: 'basics.timeZone', timeZone: 'Mars/Olympus' })).toEqual(f('timeZone', 'zone_unknown'));
    expect(await refused(null, { kind: 'basics.switch', name: 'mail.all', on: false })).toEqual(f('switches', 'shape'));
    expect(await refused(null, { kind: 'basics.switch', name: 'mail.read', on: 'no' })).toEqual(f('switches/mail.read', 'shape'));
    for (const odd of [{ kind: 'basics.other' }, { kind: 'basics.copy', more: 1 }, { kind: 'basics.connections' }, { kind: 'basics.timeZone', timeZone: 'UTC', x: 1 }]) {
      expect(await refused(null, odd), JSON.stringify(odd)).toEqual([{ code: 'edit_invalid' }]);
    }
    expect((await refused(bdoc({ connections: 2 }), { kind: 'basics.connections', connections: 2 }))[0]?.code).toBe('settings_no_change');
  });

  it('an unreadable section is never overwritten, and other edits keep it word for word', async () => {
    const doc = { v: 1, sections: { ...UNREADABLE } } as unknown as PanelDoc;
    for (const e of [sw('mail.send', false), { kind: 'basics.timeZone', timeZone: 'UTC' }, { kind: 'basics.copy' }]) {
      expect(await refused(doc, e)).toEqual([{ code: 'settings_section_unreadable', section: 'basics' }]);
    }
    const p = await ok(doc, { kind: 'icloud.set', switches: { enabled: false, ops: { read: true, write: true, send: true }, readOnly: false, draftOnly: false } });
    expect(p.next.sections.basics).toEqual(UNREADABLE.basics);
    expect(p.direction).toBe('narrow');
  });

  it('a stored time zone this runtime does not know does not block an edit of another member', async () => {
    const p = await ok(bdoc({ timeZone: 'Mars/Olympus' }), sw('mail.send', false));
    expect(stored(p)?.timeZone).toBe('Mars/Olympus');
    expect(stored(await ok(bdoc({ timeZone: 'Mars/Olympus', connections: 1 }), { kind: 'basics.timeZone', timeZone: null }))?.timeZone).toBeNull();
  });
});

describe('basics.copy', () => {
  const env = testEnv({ LINKED_TOKEN_KEY: STRONG_KEY, IMAP_USERNAME: 'owner', OWNER_TIMEZONE: 'Europe/Berlin', IMAP_MAX_CONNECTIONS: '3',
    MAILBOX_OVERRIDES: '{"sent":"Gesendet"}', CAP_MAIL_SEND: 'false', CAP_CONTACTS_WRITE: undefined });
  const base = parseConfig(env);
  const copy = async (doc: PanelDoc | null) => planChange(panelSnapshot(doc, 5), { kind: 'basics.copy' }, env, base);

  it('writes what the file says, and nothing changes for Claude', async () => {
    const p = await copy(null);
    if ('refused' in p) throw new Error(JSON.stringify(p.refused));
    expect(stored(p)).toEqual({
      icloud: { address: 'owner@icloud.com', mailUser: 'owner', calendarUser: 'owner@example.com', aliases: [] },
      folders: { sent: 'Gesendet' }, connections: 3, timeZone: 'Europe/Berlin',
      switches: { 'mail.read': true, 'mail.write': true, 'mail.send': false, 'calendar.read': true, 'calendar.write': true, 'contacts.read': true, 'contacts.write': false },
    });
    expect(p.direction).toBe('widen');
    const after = applyBasics(base, validateDoc(p.next).view.basics);
    for (const k of ['mail', 'dav', 'flags', 'effective', 'timeZone', 'mailboxOverrides', 'imapMaxConnections', 'problems'] as const) {
      expect(after[k], k).toEqual(base[k]);
    }
    expect([...after.selfAddresses].sort()).toEqual([...base.selfAddresses].sort());
  });

  it('keeps what the panel holds, asks for the passkey even when it only narrows, and says when there is nothing to copy', async () => {
    const own = bdoc({ timeZone: 'UTC', switches: { 'mail.read': false } });
    const p = await copy(own);
    if ('refused' in p) throw new Error(JSON.stringify(p.refused));
    expect(stored(p)).toMatchObject({ timeZone: 'UTC', connections: 3, switches: { 'mail.read': false, 'mail.write': true } });
    const { 'mail.send': _send, ...rest } = stored(p)!.switches;
    const q = await copy({ v: 1, sections: { basics: { minReader: 1, items: { ...stored(p)!, switches: rest } } } } as unknown as PanelDoc);
    if ('refused' in q) throw new Error(JSON.stringify(q.refused));
    expect(q.changedPaths).toEqual(['basics/switches/mail.send']);
    expect(q.direction).toBe('widen');
    expect(await copy(p.next)).toEqual({ refused: [{ code: 'basics_invalid', section: 'basics', field: '', reason: 'nothing_to_copy' }] });
  });

  it('leaves the identity out when the file has none', async () => {
    const bare = testEnv({ MAIL_ADDRESS: undefined });
    const p = await planChange(panelSnapshot(null), { kind: 'basics.copy' }, bare, parseConfig(bare));
    if ('refused' in p) throw new Error(JSON.stringify(p.refused));
    expect(fileBasicsOf(parseConfig(bare)).icloud).toBeNull();
    expect(stored(p)?.icloud).toBeNull();
  });
});

describe('one mailbox is one account (R13)', () => {
  it('an identity a stored Apple account signs in with is refused, in any spelling of it', async () => {
    const doc = bdoc(null, await apple('second@icloud.com'));
    const why = (field: string): SettingsProblem[] => [{ code: 'basics_invalid', section: 'basics', field, reason: 'same_mailbox' }];
    expect(await refused(doc, { kind: 'basics.icloud', identity: identity({ address: 'second@me.com' }) })).toEqual(why('address'));
    expect(await refused(doc, { kind: 'basics.icloud', identity: identity({ mailUser: 'Second' }) })).toEqual(why('mailUser'));
    expect(await refused(doc, { kind: 'basics.icloud', identity: identity({ calendarUser: 'second@mac.com' }) })).toEqual(why('calendarUser'));
    // A further address signs in nowhere.
    await ok(doc, { kind: 'basics.icloud', identity: identity({ aliases: ['second@icloud.com'] }) });
  });

  it('going back to the file\'s identity is judged against it, and a new Apple account against the identity in use', async () => {
    const own = bdoc({ icloud: identity() });
    const { providers } = await apple('owner@icloud.com');
    const account = (providers as { items: { accounts: Record<string, ProviderAccountDef> } }).items.accounts.second!;
    const { passwordRef: _ref, ...draft } = account;
    const put = (d: typeof draft): SettingsEdit => ({ kind: 'provider.put', id: 'second', create: true, account: d, password: 'fake password 1' });
    expect((await refused(own, put({ ...draft, user: 'new@me.com', address: 'new@me.com' })))[0]).toMatchObject({ code: 'provider_duplicate', reason: 'own_icloud' });
    // The file's own address is free while the panel names another ...
    const p = await ok(own, put(draft));
    // ... and then the panel's identity cannot simply go away.
    expect(await refused(p.next, { kind: 'basics.icloud', identity: null })).toEqual([{ code: 'basics_invalid', section: 'basics', field: 'address', reason: 'same_mailbox' }]);
  });

  it('what cannot be compared is refused: unreadable accounts, or an unreadable identity', async () => {
    const bad = bdoc(null, { providers: { minReader: 2, items: {} } });
    expect(await refused(bad, { kind: 'basics.icloud', identity: identity() })).toEqual([{ code: 'settings_section_unreadable', section: 'providers' }]);
    const { providers } = await apple('second@icloud.com');
    const { passwordRef: _ref, ...draft } = (providers as { items: { accounts: Record<string, ProviderAccountDef> } }).items.accounts.second!;
    expect(await refused({ v: 1, sections: { ...UNREADABLE } } as unknown as PanelDoc,
      { kind: 'provider.put', id: 'second', create: true, account: draft, password: 'fake password 1' })).toEqual([{ code: 'settings_section_unreadable', section: 'basics' }]);
  });
});

describe('the passkey rule', () => {
  it('the table of the design', async () => {
    const full = bdoc({ icloud: identity({ aliases: ['a@example.org'] }), folders: { sent: 'Sent' }, connections: 1, timeZone: 'UTC',
      switches: { 'mail.read': false, 'mail.write': true } });
    const rows: readonly (readonly [string, PanelDoc | null, SettingsEdit, 'narrow' | 'widen'])[] = [
      ['first identity', null, { kind: 'basics.icloud', identity: identity() }, 'widen'],
      ['address', full, { kind: 'basics.icloud', identity: identity({ address: 'z@icloud.com', aliases: ['a@example.org'] }) }, 'widen'],
      ['mail name', full, { kind: 'basics.icloud', identity: identity({ mailUser: 'zz', aliases: ['a@example.org'] }) }, 'widen'],
      ['a further address less', full, { kind: 'basics.icloud', identity: identity() }, 'widen'],
      ['the file\'s identity', full, { kind: 'basics.icloud', identity: null }, 'widen'],
      ['folders', full, { kind: 'basics.folders', folders: { sent: 'Other' } }, 'widen'],
      ['the file\'s folders', full, { kind: 'basics.folders', folders: null }, 'widen'],
      ['connections', full, { kind: 'basics.connections', connections: 2 }, 'widen'],
      ['the file\'s connections', full, { kind: 'basics.connections', connections: null }, 'widen'],
      ['zone', full, { kind: 'basics.timeZone', timeZone: 'Europe/Berlin' }, 'narrow'],
      ['first zone', null, { kind: 'basics.timeZone', timeZone: 'Europe/Berlin' }, 'narrow'],
      ['the file\'s zone', full, { kind: 'basics.timeZone', timeZone: null }, 'narrow'],
      ['off, from the file\'s value', null, sw('mail.send', false), 'narrow'],
      ['off, from on', full, sw('mail.write', false), 'narrow'],
      ['on, from off', full, sw('mail.read', true), 'widen'],
      ['the file\'s value, from off', full, sw('mail.read', null), 'widen'],
      ['on, from the file\'s value (which is on)', full, sw('mail.send', true), 'widen'],
      ['the file\'s value, from on', full, sw('mail.write', null), 'narrow'],
      ['copy', null, { kind: 'basics.copy' }, 'widen'],
    ];
    for (const [name, doc, edit, direction] of rows) expect((await ok(doc, edit)).direction, name).toBe(direction);
  });

  it('a switch on needs the passkey even where the config file holds it off', async () => {
    const env = testEnv({ LINKED_TOKEN_KEY: STRONG_KEY, CAP_MAIL_SEND: 'false' });
    const p = await planChange(panelSnapshot(bdoc({ switches: { 'mail.send': false } })), sw('mail.send', true), env, parseConfig(env));
    expect('refused' in p ? p : p.direction).toBe('widen');
    if (!('refused' in p)) expect(applyBasics(parseConfig(env), validateDoc(p.next).view.basics).flags['mail.send']).toBe(false);
  });

  it('an undo is judged the same way', async () => {
    const off = undoTo(bdoc(null));
    expect((await ok(bdoc({ switches: { 'mail.send': false } }), off.edit, off.prior)).direction).toBe('widen');
    expect((await ok(bdoc({ timeZone: 'UTC' }), off.edit, off.prior)).direction).toBe('narrow');
    const on = undoTo(bdoc({ switches: { 'mail.send': false } }));
    expect((await ok(bdoc(null), on.edit, on.prior)).direction).toBe('narrow');
    const lost = undoTo({ v: 1, sections: { ...UNREADABLE } } as unknown as PanelDoc);
    expect((await ok(bdoc({ timeZone: 'UTC' }), lost.edit, lost.prior)).direction).toBe('widen');
  });

  it('what lies behind a switched-off switch is still judged', async () => {
    const caps = (send: number) => ({ policy: { minReader: 1, items: { outboundAllowlist: [], dailyCaps: { send }, writableSharedCalendars: [] } } });
    for (const basics of [{ basics: { minReader: 1, items: items({ switches: { ...FAIL_CLOSED_BASICS.switches } }) } }, UNREADABLE]) {
      const cur = { v: 1, sections: { ...basics, ...caps(1) } } as unknown as PanelDoc;
      expect((await ok(cur, { kind: 'policy.set', patch: { dailyCaps: { send: 9 } } })).direction).toBe('widen');
      expect((await ok(cur, { kind: 'policy.set', patch: { dailyCaps: { send: 0 } } })).direction).toBe('narrow');
    }
  });

  it('PROPERTY: a narrow change never turns a switch on, or moves iCloud, whatever the config file says', () => {
    const rng = mulberry32(20261231);
    const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rng() * xs.length)]!;
    const random = (): BasicsItems | null => (rng() < 0.15 ? null : items({
      icloud: rng() < 0.7 ? null : identity({ address: pick(['a@icloud.com', 'b@icloud.com']) }),
      folders: pick([null, null, {}, { sent: 'S' }]), connections: pick([null, null, 1, 3] as const), timeZone: pick([null, 'UTC', 'Europe/Berlin']),
      switches: Object.fromEntries(BASICS_SWITCHES.flatMap((s) => pick<[string, boolean][]>([[], [], [[s, false]], [[s, true]]]))),
    }));
    let narrow = 0;
    let widen = 0;
    for (let i = 0; i < 3_000; i++) {
      const a = random();
      // Most pairs differ in few members, so that both answers occur.
      const b: BasicsItems | null = a === null || rng() < 0.2 ? random()
        : { ...a, ...(rng() < 0.4 ? { timeZone: pick([null, 'UTC']) } : {}), switches: { ...a.switches, [pick(BASICS_SWITCHES)]: rng() < 0.3 } };
      const cur = validateDoc(bdoc(a));
      const next = validateDoc(bdoc(b));
      const isNarrow = basicsNarrower(cur, next);
      if (i % 20 === 0) expect(classifyChange(ENV, CFG, cur, next), canonicalJson({ a, b })).toBe(isNarrow ? 'narrow' : 'widen');
      if (!isNarrow) { widen++; continue; }
      narrow++;
      const vars = Object.fromEntries(['CAP_MAIL_READ', 'CAP_MAIL_WRITE', 'CAP_MAIL_SEND', 'CAP_CALENDAR_READ', 'CAP_CALENDAR_WRITE', 'CAP_CONTACTS_READ',
        'CAP_CONTACTS_WRITE'].map((v) => [v, pick(['true', 'false', undefined, 'yes'])]));
      const base = parseConfig(testEnv({ LINKED_TOKEN_KEY: STRONG_KEY, ...(vars as unknown as Partial<Env>) }));
      const x = applyBasics(base, cur.view.basics);
      const y = applyBasics(base, next.view.basics);
      for (const s of BASICS_SWITCHES) expect(!y.effective[s] || x.effective[s], `${s} ${canonicalJson({ a, b })}`).toBe(true);
      expect([y.mail, y.dav, y.mailboxOverrides, y.imapMaxConnections]).toEqual([x.mail, x.dav, x.mailboxOverrides, x.imapMaxConnections]);
    }
    expect(narrow).toBeGreaterThan(100);
    expect(widen).toBeGreaterThan(100);
  });
});

describe('the change paths', () => {
  it('say what is set, one path per member; different items never look the same', () => {
    const all = [items(), items({ folders: {} }), items({ folders: { sent: 'a' } }), items({ connections: 1 }), items({ timeZone: 'UTC' }),
      items({ switches: { 'mail.read': true } }), items({ switches: { 'mail.read': false } }), items({ icloud: identity() })];
    const flat = all.map((i) => flattenBasicsItems(i)!);
    expect(flat[0]?.size).toBe(0);
    for (let i = 0; i < flat.length; i++) for (let j = 0; j < flat.length; j++) expect(changedPathsOf(flat[i]!, flat[j]!).length === 0).toBe(i === j);
  });

  it('items that cannot be read are one opaque path, so no unchecked key becomes a path', () => {
    expect(flattenBasicsItems({ 'odd key': 1 })).toBeNull();
    const d = { v: 1, sections: { basics: { minReader: 1, items: { 'odd key': 1 } } } } as unknown as PanelDoc;
    expect([...flattenDoc(d).keys()]).toEqual(['basics/minReader', 'basics/items']);
  });
});

describe('the change log line (R15)', () => {
  beforeEach(() => { resetSettingsCache(); });
  afterEach(() => { resetSettingsCache(); });

  it('holds the number of changed paths and at most 50 of them, never a value', async () => {
    const session: OwnerSession = { csrf: 'c', tokenHash: 'h'.repeat(64), expiresAt: 0, actionKey: 'k' };
    const proof = { challenge: 'x', assertion: {}, ipKey: 'ip' } as unknown as StepUpProof;
    const t = createTestDeps({ env: { LINKED_TOKEN_KEY: STRONG_KEY, OUTBOUND_ALLOWLIST: undefined } });
    const accounts = Object.fromEntries(Array.from({ length: 30 }, (_, n) => [`acct${n}`, { mode: 'block', rules: [], categories: [], ai: false }]));
    const big = panelDoc({ extra: { mailFilter: { minReader: 1, items: { defaults: { mode: 'block', rules: [], categories: [], ai: false }, accounts,
      ai: { model: 'clef-flash', dailyCalls: 10, threshold: 0.4 } } } } });
    const head = await t.state.settingsApply(0, canonicalJson(big), 'seed', null);
    expect(head.ok).toBe(true);
    const spy = vi.spyOn(t.deps.log, 'info');
    const p = await planChange(await loadSettings(t.deps, 'cid'), { kind: 'mf.off' }, t.deps.env, t.deps.cfg);
    if ('refused' in p) throw new Error(JSON.stringify(p.refused));
    expect(p.changedPaths.length).toBeGreaterThan(50);
    expect(await applyChange(t.deps, p, proof, session)).toEqual({ rev: 2 });
    const line = spy.mock.calls.find((c) => c[0] === 'owner_settings')?.[1];
    expect(line).toMatchObject({ rev: 2, count: p.changedPaths.length });
    expect(line?.paths).toEqual(p.changedPaths.slice(0, 50));
  });
});
