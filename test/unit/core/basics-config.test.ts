// The panel's basic settings in the Config (Run 2, S5b; src/core/config.ts applyBasics, fileBasicsOf, icloudUserOf). The one idea of
// the step is held here: a panel value counts EXACTLY as if it stood in the config file (applyBasics equals parseConfig of the
// changed variables, over every field and random config files), and with nothing stored the Config is the very same object.
// Then the switches (R12: a config file's anything-but-true always wins) and the fail-closed section (R14).
import { describe, expect, it } from 'vitest';
import {
  accountConfig, applyBasics, baseConfigOf, FAMILIES, fileBasicsOf, icloudUserOf, parseConfig, withSettings, type Config, type Family,
} from '../../../src/core/config';
import type { Env } from '../../../src/core/env';
import { BASICS_SWITCHES, FAIL_CLOSED_BASICS, type BasicsItems, type BasicsSwitch, type BasicsView } from '../../../src/settings/basics-doc';
import { providerDef } from '../../fakes/fake-providers';
import { testEnv } from '../../fakes/test-deps';
import { mulberry32, panelDoc, panelSnapshot, randomEnvs, standardEnv, STRONG_KEY } from '../config/helpers';

const VAR_OF: Readonly<Record<BasicsSwitch, string>> = {
  'mail.read': 'CAP_MAIL_READ', 'mail.write': 'CAP_MAIL_WRITE', 'mail.send': 'CAP_MAIL_SEND', 'calendar.read': 'CAP_CALENDAR_READ',
  'calendar.write': 'CAP_CALENDAR_WRITE', 'contacts.read': 'CAP_CONTACTS_READ', 'contacts.write': 'CAP_CONTACTS_WRITE',
};

function items(over: Partial<BasicsItems> = {}): BasicsItems {
  return { icloud: null, folders: null, connections: null, timeZone: null, switches: {}, ...over };
}
const sectionOf = (i: BasicsItems): Record<string, unknown> => ({ basics: { minReader: 1, items: i } });
/** The view the product's own validation gives for stored items. */
function viewOf(i: BasicsItems): BasicsView {
  const v = panelSnapshot(panelDoc({ extra: sectionOf(i) })).view.basics;
  if (v === null || v.failClosed) throw new Error('the test stored an unreadable section');
  return v;
}

/** `env` with the panel's values written into the config file's variables, by the rules of the plan. */
function asFile(env: Env, i: BasicsItems): Env {
  const e = { ...(env as unknown as Record<string, unknown>) };
  if (i.icloud !== null) {
    e.MAIL_ADDRESS = i.icloud.address;
    e.IMAP_USERNAME = i.icloud.mailUser ?? undefined;
    e.DAV_USERNAME = i.icloud.calendarUser ?? i.icloud.address;
  }
  if (i.folders !== null) e.MAILBOX_OVERRIDES = JSON.stringify(i.folders);
  if (i.connections !== null) e.IMAP_MAX_CONNECTIONS = String(i.connections);
  if (i.timeZone !== null) e.OWNER_TIMEZONE = i.timeZone;
  for (const s of BASICS_SWITCHES) {
    const v = e[VAR_OF[s]];
    // Present and not `true`: the file wins, whatever the panel holds.
    if (i.switches[s] !== undefined && (v === undefined || v === 'true')) e[VAR_OF[s]] = i.switches[s] ? 'true' : 'false';
  }
  return e as unknown as Env;
}

/** Every member but the two that say where the values come from. */
function values(c: Config): Record<string, unknown> {
  const { icloudIdentity: _i, switchVars: _s, ...rest } = c;
  return { ...rest, selfAddresses: [...c.selfAddresses].sort(), allowlist: [...c.allowlist], calendarWriteShared: [...c.calendarWriteShared] };
}

function randomItems(rng: () => number): BasicsItems {
  const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rng() * xs.length)]!;
  const switches: Partial<Record<BasicsSwitch, boolean>> = {};
  for (const s of BASICS_SWITCHES) { const r = rng(); if (r < 0.3) switches[s] = false; else if (r < 0.6) switches[s] = true; }
  return {
    icloud: rng() < 0.4 ? null : {
      address: pick(['panel@icloud.com', 'panel@me.com', 'me@example.net']), mailUser: pick([null, 'panel', 'login@example.net']),
      calendarUser: pick([null, 'id@example.net', 'panel@icloud.com']), aliases: [],
    },
    folders: pick([null, {}, { sent: 'Gesendet' }, { trash: 'Papierkorb', inbox: 'INBOX' }]),
    connections: pick([null, 1, 2, 3] as const),
    timeZone: pick([null, 'Asia/Tokyo', 'Europe/Berlin']),
    switches,
  };
}

describe('applyBasics equals parseConfig', () => {
  it('over random config files and random panel values, in every member, the order of the problems included', () => {
    const rng = mulberry32(0x5b01);
    for (const env of randomEnvs(400, 0x5b02)) {
      const i = randomItems(rng);
      const got = applyBasics(parseConfig(env), viewOf(i));
      expect(values(got), JSON.stringify(i)).toEqual(values(parseConfig(asFile(env, i))));
    }
  });

  it('each member alone, over a complete file and over an empty one', () => {
    const one: BasicsItems[] = [
      items({ icloud: { address: 'panel@icloud.com', mailUser: 'panel', calendarUser: 'id@example.net', aliases: [] } }),
      items({ icloud: { address: 'panel@example.net', mailUser: null, calendarUser: null, aliases: [] } }),
      items({ folders: {} }), items({ folders: { archive: 'Old' } }), items({ connections: 1 }), items({ timeZone: 'Asia/Tokyo' }),
      ...BASICS_SWITCHES.flatMap((s) => [items({ switches: { [s]: true } }), items({ switches: { [s]: false } })]),
    ];
    const files = [standardEnv({ OWNER_TIMEZONE: 'Mars/Base', MAILBOX_OVERRIDES: 'notjson', IMAP_USERNAME: 'a b' }), standardEnv(),
      standardEnv(Object.fromEntries([...Object.values(VAR_OF), 'MAIL_ADDRESS', 'DAV_USERNAME', 'APPLE_APP_PASSWORD'].map((k) => [k, undefined])))];
    for (const env of files) {
      for (const i of one) expect(values(applyBasics(parseConfig(env), viewOf(i))), JSON.stringify(i)).toEqual(values(parseConfig(asFile(env, i))));
    }
  });

  it('further addresses are own addresses and nothing else', () => {
    const base = parseConfig(standardEnv());
    const plain = applyBasics(base, viewOf(items({ icloud: { address: 'panel@example.net', mailUser: null, calendarUser: null, aliases: [] } })));
    const more = applyBasics(base, viewOf(items({ icloud: { address: 'panel@example.net', mailUser: null, calendarUser: null, aliases: ['alias@example.net'] } })));
    expect([...more.selfAddresses].sort()).toEqual(['alias@example.net', 'panel@example.net']);
    expect(more.mail).toEqual(plain.mail);
    expect([...more.allowlist]).toEqual([...base.allowlist]);
  });
});

describe('nothing stored', () => {
  it('answers the very same object, alone and in withSettings', () => {
    const base = parseConfig(standardEnv());
    expect(applyBasics(base, null)).toBe(base);
    expect(withSettings(base, panelSnapshot(null))).toBe(base);
    expect(base.icloudIdentity).toBeNull();
    expect(icloudUserOf(base)).toBeUndefined();
  });

  it('an overlay without the section has the config file\'s members themselves', () => {
    const base = parseConfig(standardEnv());
    const cfg = withSettings(base, panelSnapshot(panelDoc({ policy: { outboundAllowlist: ['friend@example.org'], dailyCaps: {}, writableSharedCalendars: [] } })));
    expect(cfg).not.toBe(base);
    for (const k of ['mail', 'dav', 'selfAddresses', 'mailboxOverrides', 'timeZone', 'imapMaxConnections', 'switchVars', 'icloudIdentity'] as const) {
      expect(cfg[k], k).toBe(base[k]);
    }
    expect(icloudUserOf(cfg)).toBeUndefined();
  });

  it('is one object per pair, leads back to the deployment Config, and is frozen', () => {
    const base = parseConfig(standardEnv());
    const v = viewOf(items({ connections: 3, folders: { sent: 'Gesendet' } }));
    const c = applyBasics(base, v);
    expect(applyBasics(base, v)).toBe(c);
    expect(baseConfigOf(c)).toBe(base);
    for (const o of [c, c.flags, c.effective, c.mailboxOverrides, c.problems, c.mail]) expect(Object.isFrozen(o)).toBe(true);
    const snap = panelSnapshot(panelDoc({ extra: sectionOf(items({ connections: 3 })) }));
    const over = withSettings(base, snap);
    expect(over.imapMaxConnections).toBe(3);
    expect(withSettings(over, snap)).toBe(over);
    expect(baseConfigOf(over)).toBe(base);
  });

  it('PANEL_SETTINGS=off: the config file\'s values', () => {
    const base = parseConfig(standardEnv());
    const snap = panelSnapshot(panelDoc({ extra: sectionOf(items({ timeZone: 'Asia/Tokyo' })) }));
    expect(withSettings(base, { ...snap, source: 'off' })).toBe(base);
  });
});

describe('the seven switches (R12, R14)', () => {
  const EMPTY_CAPS = Object.fromEntries(Object.values(VAR_OF).map((k) => [k, undefined]));
  it('the file says anything but true: off, whatever the panel says; true: the panel may switch off; absent: the panel decides', () => {
    for (const s of BASICS_SWITCHES) {
      const flag = (file: unknown, panel: boolean | undefined): boolean => {
        const base = parseConfig(testEnv({ ...EMPTY_CAPS, [VAR_OF[s]]: file } as Partial<Env>));
        const c = applyBasics(base, viewOf(items({ connections: 1, switches: panel === undefined ? {} : { [s]: panel } })));
        expect(c.effective[s]).toBe(c.flags[s]);
        return c.flags[s];
      };
      for (const file of ['false', 'TRUE', '', ' true', '1', null]) {
        for (const panel of [true, false, undefined]) expect(flag(file, panel), `${s} ${String(file)} ${String(panel)}`).toBe(false);
      }
      expect([flag('true', true), flag('true', false), flag('true', undefined)], s).toEqual([true, false, true]);
      expect([flag(undefined, true), flag(undefined, false), flag(undefined, undefined)], s).toEqual([true, false, false]);
    }
  });

  it('switchVars says what the file holds', () => {
    const c = parseConfig(testEnv({ CAP_MAIL_READ: 'true', CAP_MAIL_WRITE: 'false', CAP_MAIL_SEND: undefined, CAP_CALENDAR_READ: 'yes' }));
    expect(c.switchVars).toMatchObject({ 'mail.read': 'on', 'mail.write': 'off', 'mail.send': 'absent', 'calendar.read': 'off' });
  });

  it('an unreadable section switches everything off, for every account; the rest is the file\'s', () => {
    const base = parseConfig(testEnv({ LINKED_TOKEN_KEY: STRONG_KEY }));
    const providers = { providers: { minReader: 1, items: { accounts: { fastmail: providerDef() }, icloudPassword: null } } };
    const on = withSettings(base, panelSnapshot(panelDoc({ extra: providers })));
    expect(on.effective['other.mail.read']).toBe(true);
    const snap = panelSnapshot(panelDoc({ extra: { ...providers, basics: { minReader: 2, items: {} } } }));
    expect(snap.view.basics).toEqual(FAIL_CLOSED_BASICS);
    const cfg = withSettings(base, snap);
    for (const f of FAMILIES) expect(cfg.effective[f], f).toBe(false);
    for (const s of BASICS_SWITCHES) expect(cfg.flags[s], s).toBe(false);
    expect(cfg.mail).toEqual(base.mail);
    expect(cfg.timeZone).toBe(base.timeZone);
    expect(cfg.icloudIdentity).toBeNull();
    const scoped = accountConfig(cfg, 'fastmail')!;
    expect(Object.values(scoped.effective).some((x) => x)).toBe(false);
  });

  it('a switch is a ceiling for the accounts at other providers too', () => {
    const base = parseConfig(testEnv({ LINKED_TOKEN_KEY: STRONG_KEY }));
    const extra = { providers: { minReader: 1, items: { accounts: { fastmail: providerDef() }, icloudPassword: null } }, ...sectionOf(items({ switches: { 'mail.send': false } })) };
    const scoped = accountConfig(withSettings(base, panelSnapshot(panelDoc({ extra }))), 'fastmail')!;
    expect(scoped.effective).toMatchObject({ 'mail.read': true, 'mail.write': true, 'mail.send': false });
  });
});

describe('the identity', () => {
  const identity = { address: 'panel@icloud.com', mailUser: 'panel', calendarUser: 'id@example.net', aliases: [] };

  it('travels as icloudIdentity and icloudUserOf, never into a scoped Config', () => {
    const base = parseConfig(testEnv({ LINKED_TOKEN_KEY: STRONG_KEY }));
    const extra = { ...sectionOf(items({ icloud: identity })), providers: { minReader: 1, items: { accounts: { fastmail: providerDef() }, icloudPassword: null } } };
    const cfg = withSettings(base, panelSnapshot(panelDoc({ extra })));
    expect(cfg.icloudIdentity).toEqual({ mailUser: 'panel', calendarUser: 'id@example.net' });
    expect(icloudUserOf(cfg)).toBe('id@example.net');
    const scoped = accountConfig(cfg, 'fastmail')!;
    expect(scoped.icloudIdentity).toBeNull();
    expect(icloudUserOf(scoped)).toBeUndefined();
  });

  it('with the panel\'s password and no Worker secret, a panel identity makes iCloud work', () => {
    const base = parseConfig(testEnv({ LINKED_TOKEN_KEY: STRONG_KEY, APPLE_APP_PASSWORD: undefined, MAIL_ADDRESS: undefined, DAV_USERNAME: undefined }));
    expect(base.problems).toEqual(['mail_address_invalid', 'dav_user_missing', 'password_missing']);
    const extra = { ...sectionOf(items({ icloud: identity })), providers: { minReader: 1, items: { accounts: {}, icloudPassword: { ref: 'acct:icloud:0123456789ab' } } } };
    const cfg = withSettings(base, panelSnapshot(panelDoc({ extra })));
    expect(cfg.problems).toEqual([]);
    for (const s of BASICS_SWITCHES) expect(cfg.effective[s as Family], s).toBe(true);
  });

  it('fileBasicsOf: the file\'s values, whatever the panel holds; a name equal to the address is null; half an identity is none', () => {
    const base = parseConfig(testEnv({ IMAP_USERNAME: 'owner', OWNER_TIMEZONE: 'Europe/Paris', MAILBOX_OVERRIDES: '{"sent":"Sent Items"}', CAP_MAIL_SEND: 'false' }));
    const want = {
      icloud: { address: 'owner@icloud.com', mailUser: 'owner', calendarUser: 'owner@example.com', aliases: [] },
      folders: { sent: 'Sent Items' }, connections: 2, timeZone: 'Europe/Paris',
      switches: { 'mail.read': true, 'mail.write': true, 'mail.send': false, 'calendar.read': true, 'calendar.write': true, 'contacts.read': true, 'contacts.write': true },
    };
    expect(fileBasicsOf(base)).toEqual(want);
    const over = withSettings(base, panelSnapshot(panelDoc({ extra: sectionOf(items({ icloud: identity, timeZone: 'Asia/Tokyo', switches: { 'mail.read': false } })) })));
    expect(fileBasicsOf(over)).toEqual(want);
    expect(fileBasicsOf(parseConfig(testEnv({ DAV_USERNAME: 'owner@icloud.com' }))).icloud).toEqual({ address: 'owner@icloud.com', mailUser: null, calendarUser: null, aliases: [] });
    expect(fileBasicsOf(parseConfig(testEnv({ DAV_USERNAME: undefined }))).icloud).toBeNull();
    expect(fileBasicsOf(parseConfig(testEnv({ MAIL_ADDRESS: 'nope' }))).icloud).toBeNull();
  });
});
