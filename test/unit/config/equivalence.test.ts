// P1 changed nothing the live worker computes (GATEWAY-DESIGN §18, P1): parseConfig returned exactly what the D0 parser (a
// frozen copy, test/fixtures/config-d0.ts) returned, for every environment: same fields, same values, same problem order,
// Sets equal by content.
//
// Run 2, S2 changes parseConfig ON PURPOSE (the panel manages the settings; Google and Microsoft accounts come from stored
// settings, not from deployment variables). The frozen parser is untouched and still the oracle, but the comparison is now
// scoped to the fields and inputs both sides still share, and every intended difference is a NAMED, CLOSED entry:
//
//   linked-removed         `Config.linked` and the M365_*/GMAIL_* variables are gone (the frozen parser still reads them).
//   new-fields             `linkedTokenKeyStrong` (= the frozen `linked.hasKey`), `legacyCeilings` (the optional deployment
//                          ceilings OUTBOUND_ALLOWLIST and CALENDAR_WRITE_SHARED, null when absent) and `panel` (null from
//                          parseConfig) exist only live, as do (S5b) `icloudIdentity` (null from parseConfig) and
//                          `switchVars` (the seven CAP_ variables as on/off/absent). Each is checked against its frozen counterpart.
//   rest-families          the two families 'm365.mail.read' and 'gmail.mail.read' have no deployment switch (the variables
//                          CAP_M365_MAIL_READ and CAP_GMAIL_MAIL_READ are gone): live they are always off here, and withSettings
//                          derives them from the panel's accounts. Compared without them.
//   allowlist-absent       an ABSENT OUTBOUND_ALLOWLIST: the frozen parser allowed the owner's own address, live it is nobody
//                          (the panel's policy section sets the list). Present (even empty or invalid) is compared as before.
//   problems-dropped       the frozen problems of the linked variables (m365_/gmail_ config and client secret, and
//                          linked_token_key_missing, which withSettings now raises for panel accounts) no longer come from parse.
//   panel-settings-problem live-only `panel_settings_invalid`, raised exactly when PANEL_SETTINGS is neither on, off nor empty.
//
// The test fails if any OTHER difference appears: after each entry's own check the two results must be strictly equal, and the
// last test asserts the corpus exercised every entry (so a dead entry is a red test too).
import { describe, expect, it } from 'vitest';
import { CONFIG_VARS, DAILY_CAP_SETTINGS, parseConfig, parsePanelSettings } from '../../../src/core/config';
import type { Env } from '../../../src/core/env';
import { parseConfigD0 } from '../../fixtures/config-d0';
import { TEST_PASSWORD } from '../../fakes/test-deps';
import { GMAIL_VARS, M365_VARS, randomEnvs, shippedEnv, standardEnv, STRONG_KEY } from './helpers';

/** The closed list of intended differences (see the header). */
export const INTENDED_DIFFERENCES = [
  'linked-removed', 'new-fields', 'rest-families', 'allowlist-absent', 'problems-dropped', 'panel-settings-problem',
] as const;
type Intended = (typeof INTENDED_DIFFERENCES)[number];

/** Families with no deployment switch, on only from the panel: the two REST mail ones and (S5a) those of other providers. */
const REST_FAMILIES = ['m365.mail.read', 'gmail.mail.read', 'other.mail.read', 'other.calendar.read', 'other.contacts.read'] as const;
/** The frozen parser's problems that came from the removed variables. */
const D0_ONLY_PROBLEMS: readonly string[] = [
  'm365_config_invalid', 'm365_client_secret_missing', 'gmail_config_invalid', 'gmail_client_secret_missing', 'linked_token_key_missing',
];
const LIVE_ONLY_PROBLEMS: readonly string[] = ['panel_settings_invalid'];
/** The seven families with a CAP_ variable (S5b: Config.switchVars). */
const ICLOUD_SWITCH_FAMILIES = ['mail.read', 'mail.write', 'mail.send', 'calendar.read', 'calendar.write', 'contacts.read', 'contacts.write'] as const;

type Plain = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

const omit = (o: Plain, keys: readonly string[]): Plain => Object.fromEntries(Object.entries(o).filter(([k]) => !keys.includes(k)));

/** Every entry any compared environment has used (the last test asserts it is exactly INTENDED_DIFFERENCES). */
const OBSERVED = new Set<Intended>();

/**
 * Compares the live parser with the frozen one for `env`: applies each intended difference's own check and removes its
 * difference from both sides, and returns what is left (which must be equal) plus the entries that applied.
 */
function compare(env: Env): { live: Plain; d0: Plain; seen: ReadonlySet<Intended> } {
  const liveFull = parseConfig(env) as unknown as Plain;
  const d0Full = parseConfigD0(env) as unknown as Plain;
  const e = env as unknown as Record<string, unknown>;
  const seen = new Set<Intended>();
  let live: Plain = { ...liveFull };
  let d0: Plain = { ...d0Full };

  // linked-removed
  expect(d0Full.linked, 'the frozen parser reads the linked variables').toBeDefined();
  expect('linked' in liveFull, 'live Config has no linked field').toBe(false);
  d0 = omit(d0, ['linked']);
  seen.add('linked-removed');

  // new-fields: each against its frozen counterpart
  expect(liveFull.linkedTokenKeyStrong, 'linkedTokenKeyStrong is the frozen linked.hasKey').toBe(d0Full.linked.hasKey);
  expect(liveFull.panel, 'parseConfig never applies stored settings').toBeNull();
  expect(liveFull.legacyCeilings, 'legacyCeilings is the optional deployment ceilings as the frozen parser parsed them').toStrictEqual({
    outboundAllowlist: typeof e.OUTBOUND_ALLOWLIST === 'string' ? [...d0Full.allowlist] : null,
    writableSharedCalendars: typeof e.CALENDAR_WRITE_SHARED === 'string' ? [...d0Full.calendarWriteShared] : null,
  });
  // S5a: the login of the panel's iCloud password, and the account a scoped Config acts as: neither is set by parsing.
  expect(liveFull.icloudLogin, 'parseConfig never names a panel password').toBeNull();
  expect(liveFull.account, 'parseConfig never scopes to an account').toBeNull();
  // S5b: the panel's iCloud identity is never set by parsing; switchVars is how the file has each of the seven CAP_ variables,
  // and agrees with the frozen flags.
  expect(liveFull.icloudIdentity, 'parseConfig never names a panel identity').toBeNull();
  expect(liveFull.switchVars, 'switchVars is the seven CAP_ variables as the file has them').toStrictEqual(Object.fromEntries(
    ICLOUD_SWITCH_FAMILIES.map((f) => {
      const v = e[`CAP_${f.replace('.', '_').toUpperCase()}`];
      return [f, v === undefined ? 'absent' : v === 'true' ? 'on' : 'off'];
    })));
  for (const f of ICLOUD_SWITCH_FAMILIES) expect(liveFull.switchVars[f] === 'on', f).toBe(d0Full.flags[f]);
  live = omit(live, ['linkedTokenKeyStrong', 'legacyCeilings', 'panel', 'icloudLogin', 'account', 'icloudIdentity', 'switchVars']);
  seen.add('new-fields');

  // rest-families: no deployment switch, never on from parseConfig
  for (const f of REST_FAMILIES) {
    expect(liveFull.flags[f], `live flag ${f}`).toBe(false);
    expect(liveFull.effective[f], `live effective ${f}`).toBe(false);
  }
  for (const k of ['flags', 'effective'] as const) {
    live[k] = omit(liveFull[k], REST_FAMILIES);
    d0[k] = omit(d0Full[k], REST_FAMILIES);
  }
  seen.add('rest-families');

  // allowlist-absent: the owner's own address (a self address) became nobody
  if (typeof e.OUTBOUND_ALLOWLIST !== 'string') {
    expect(liveFull.allowlist.size, 'an absent OUTBOUND_ALLOWLIST is nobody').toBe(0);
    for (const a of d0Full.allowlist as Set<string>) expect(d0Full.selfAddresses.has(a), 'the frozen default was the owner\'s own address').toBe(true);
    expect(d0Full.allowlist.size, 'the frozen default was at most the one address').toBeLessThanOrEqual(1);
    d0.allowlist = new Set();
    seen.add('allowlist-absent');
  }

  // problems-dropped / panel-settings-problem
  const panelInvalid = parsePanelSettings(e.PANEL_SETTINGS).invalid;
  expect(liveFull.problems.includes('panel_settings_invalid'), 'panel_settings_invalid iff PANEL_SETTINGS is neither on, off nor empty').toBe(panelInvalid);
  if (panelInvalid) seen.add('panel-settings-problem');
  live.problems = (liveFull.problems as string[]).filter((p) => !LIVE_ONLY_PROBLEMS.includes(p));
  if ((d0Full.problems as string[]).some((p) => D0_ONLY_PROBLEMS.includes(p))) seen.add('problems-dropped');
  d0.problems = (d0Full.problems as string[]).filter((p) => !D0_ONLY_PROBLEMS.includes(p));
  for (const p of live.problems as string[]) expect(D0_ONLY_PROBLEMS, 'live raises no removed problem from parse').not.toContain(p);

  for (const s of seen) OBSERVED.add(s);
  return { live, d0, seen };
}

function same(env: Env): ReadonlySet<Intended> {
  const { live, d0, seen } = compare(env);
  expect(live).toStrictEqual(d0);
  return seen;
}

const CAPS = ['CAP_MAIL_READ', 'CAP_MAIL_WRITE', 'CAP_MAIL_SEND', 'CAP_CALENDAR_READ', 'CAP_CALENDAR_WRITE', 'CAP_CONTACTS_READ',
  'CAP_CONTACTS_WRITE'] as const;

describe('parseConfig equals the D0 parser over a fixed matrix, apart from the named intended differences', () => {
  it('the shipped wrangler vars (stubbed bindings, with and without the password)', () => {
    same(shippedEnv());
    same(shippedEnv({ APPLE_APP_PASSWORD: undefined }));
  });

  it('the test suite standard vars', () => {
    same(standardEnv());
  });

  it.each(CAPS)('%s on and off', (cap) => {
    for (const v of ['true', 'false', undefined, 'TRUE', '', ' true', 'true ', ' true ', 'True', 'tru', null, 1, true]) {
      same(standardEnv({ [cap]: v }));
      same(shippedEnv({ [cap]: v }));
    }
  });

  it.each([['populated', 'a@example.com, b@example.org'], ['present and empty', ''], ['whitespace', '   '], ['invalid', 'a@example.com,,bad']] as const)(
    'OUTBOUND_ALLOWLIST present (%s) is compared as before: no allowlist-absent entry applies', (_n, v) => {
      expect(same(standardEnv({ OUTBOUND_ALLOWLIST: v })).has('allowlist-absent')).toBe(false);
      expect(same(shippedEnv({ OUTBOUND_ALLOWLIST: v })).has('allowlist-absent')).toBe(false);
    });

  it('OUTBOUND_ALLOWLIST absent (or not a string): the frozen parser allowed the owner, live allows nobody (allowlist-absent)', () => {
    for (const v of [undefined, null, 5, true]) {
      const env = standardEnv({ OUTBOUND_ALLOWLIST: v });
      expect(same(env).has('allowlist-absent')).toBe(true);
      expect(parseConfig(env).allowlist.size).toBe(0);
      expect(parseConfig(env).legacyCeilings.outboundAllowlist).toBeNull();
      expect([...parseConfigD0(env).allowlist]).toEqual([(parseConfigD0(env).mail as { address: string }).address]);
    }
    // No mail identity either: nobody on both sides, and the entry still applies without a visible difference.
    const none = standardEnv({ OUTBOUND_ALLOWLIST: undefined, MAIL_ADDRESS: undefined });
    same(none);
    expect(parseConfig(none).allowlist.size).toBe(0);
    expect(parseConfigD0(none).allowlist.size).toBe(0);
  });

  it('OUTBOUND_ALLOWLIST present becomes a ceiling: legacyCeilings carries the parsed list ([] for empty or invalid), null when absent', () => {
    expect(parseConfig(standardEnv({ OUTBOUND_ALLOWLIST: 'a@example.com, B@Example.org' })).legacyCeilings.outboundAllowlist).toEqual(['a@example.com', 'b@example.org']);
    expect(parseConfig(standardEnv({ OUTBOUND_ALLOWLIST: '' })).legacyCeilings.outboundAllowlist).toEqual([]);
    expect(parseConfig(standardEnv({ OUTBOUND_ALLOWLIST: 'a@example.com,bad' })).legacyCeilings.outboundAllowlist).toEqual([]);
    expect(parseConfig(standardEnv({ OUTBOUND_ALLOWLIST: undefined })).legacyCeilings.outboundAllowlist).toBeNull();
  });

  it('CALENDAR_WRITE_SHARED present (even empty or blank: a ceiling of nobody) is parsed as before and is the ceiling; absent is no ceiling', () => {
    for (const v of ['k1.L2NhbC9hLw', 'k1.L2NhbC9hLw,k1.L2NhbC9iLw', ' k1.AAAA , ', 'k2.icloud.AAAA', '', '   ', undefined]) {
      const env = standardEnv({ CALENDAR_WRITE_SHARED: v });
      same(env);
      expect(parseConfig(env).legacyCeilings.writableSharedCalendars === null, `${JSON.stringify(v)}`).toBe(v === undefined);
    }
  });

  it.each(Object.values(DAILY_CAP_SETTINGS).map((s) => [s.variable, s.max] as const))('%s: absent, empty, valid, max, over, negative, fractional, number', (variable, max) => {
    for (const v of [undefined, '', ' 3 ', String(max), String(max + 1), '-1', '1.5', 7, max + 1, 'x']) same(standardEnv({ [variable]: v }));
  });

  it('PANEL_SETTINGS: on, off, empty and absent raise nothing; anything else raises panel_settings_invalid, live only', () => {
    for (const v of ['on', 'ON', ' on ', 'off', 'OFF ', '', '  ', undefined, null]) {
      const seen = same(standardEnv({ PANEL_SETTINGS: v }));
      expect(seen.has('panel-settings-problem'), `${JSON.stringify(v)}`).toBe(false);
      expect(parseConfig(standardEnv({ PANEL_SETTINGS: v })).problems).not.toContain('panel_settings_invalid');
    }
    for (const v of ['of', 'disabled', '0', 'true', 5, true, {}]) {
      const seen = same(standardEnv({ PANEL_SETTINGS: v }));
      expect(seen.has('panel-settings-problem'), `${JSON.stringify(v)}`).toBe(true);
      expect(parseConfig(standardEnv({ PANEL_SETTINGS: v })).problems).toContain('panel_settings_invalid');
      expect(parseConfigD0(standardEnv({ PANEL_SETTINGS: v })).problems).not.toContain('panel_settings_invalid');
    }
  });

  it('the linked-token key weak, strong and absent: linkedTokenKeyStrong is the frozen hasKey; nothing else about it differs', () => {
    for (const key of [undefined, '', 'weak', STRONG_KEY, 5]) {
      const env = standardEnv({ LINKED_TOKEN_KEY: key });
      same(env);
      expect(parseConfig(env).linkedTokenKeyStrong).toBe(key === STRONG_KEY);
    }
  });
});

describe('the removed Microsoft 365 and Gmail variables are ignored by parseConfig and read only by the frozen parser', () => {
  const secrets = { M365_CLIENT_SECRET: 's1', GMAIL_CLIENT_SECRET: 's2' };
  const former: readonly Record<string, unknown>[] = [
    { ...M365_VARS, ...GMAIL_VARS, ...secrets }, { ...M365_VARS, ...GMAIL_VARS }, { M365_MAIL_ADDRESS: 'me@corp.example', GMAIL_CLIENT_ID: GMAIL_VARS.GMAIL_CLIENT_ID },
    { ...M365_VARS, M365_TENANT_ID: 'common', ...GMAIL_VARS, GMAIL_CLIENT_ID: 'nope', ...secrets }, { CAP_M365_MAIL_READ: 'true', CAP_GMAIL_MAIL_READ: 'true' },
    { CAP_M365_MAIL_READ: 'TRUE', CAP_GMAIL_MAIL_READ: ' true' }, { M365_TENANT_ID: 'consumers' }, { M365_CLIENT_SECRET: 's1' },
  ];

  it('with any of them set, strong, weak or no key: parseConfig is byte-for-byte what it is without them, and the rest equals the frozen result', () => {
    const names = new Set(former.flatMap((o) => Object.keys(o)));
    for (const key of [undefined, 'weak', STRONG_KEY]) {
      const base = standardEnv({ LINKED_TOKEN_KEY: key });
      for (const extra of former) {
        const env = standardEnv({ ...extra, LINKED_TOKEN_KEY: key });
        expect(parseConfig(env), JSON.stringify(Object.keys(extra))).toStrictEqual(parseConfig(base));
        same(env);
      }
    }
    // The ignored names are not variables of the live parser at all.
    for (const n of names) expect(CONFIG_VARS as readonly string[], n).not.toContain(n);
  });

  it('the frozen parser does still read them (so the comparison sees what was removed): the removed problems and families appear only there', () => {
    const env = standardEnv({ ...M365_VARS, ...GMAIL_VARS, LINKED_TOKEN_KEY: undefined });
    const d0 = parseConfigD0(env);
    expect(d0.problems).toEqual(expect.arrayContaining(['m365_client_secret_missing', 'gmail_client_secret_missing', 'linked_token_key_missing']));
    expect(d0.flags['m365.mail.read']).toBe(true);
    const live = parseConfig(env);
    expect(live.problems.filter((p) => D0_ONLY_PROBLEMS.includes(p))).toEqual([]);
    expect(live.flags['m365.mail.read']).toBe(false);
    expect(live.effective['m365.mail.read']).toBe(false);
    const seen = same(env);
    expect(seen.has('problems-dropped')).toBe(true);
  });

  it('M365 tenant spellings change nothing live', () => {
    for (const tenant of ['common', 'organizations', 'consumers', 'COMMON', ' Consumers ', 'corp.example', 'CORP.EXAMPLE', '00000000-0000-0000-0000-000000000000', 'not a tenant', '', undefined]) {
      const env = standardEnv({ ...M365_VARS, M365_TENANT_ID: tenant, M365_CLIENT_SECRET: 's1', LINKED_TOKEN_KEY: STRONG_KEY });
      expect(parseConfig(env)).toStrictEqual(parseConfig(standardEnv({ LINKED_TOKEN_KEY: STRONG_KEY })));
      same(env);
    }
  });
});

describe('hostile and non-string environments', () => {
  it('a hostile environment (the core config tests\' one)', () => {
    const hostile = {
      PUBLIC_HOSTNAME: 'EVIL-HOST', MAIL_ADDRESS: 'mail-secret-value', IMAP_USERNAME: 'imap secret', DAV_USERNAME: 'dav-secret',
      OWNER_TIMEZONE: 'tz-secret/x/y/z', OUTBOUND_ALLOWLIST: 'allow-secret', OAUTH_EXTRA_REDIRECT_URI: 'redirect-secret',
      IP_ALLOWLIST_EXTRA: 'ip-secret', MAILBOX_OVERRIDES: '{"x":"mbox-secret"}', CALENDAR_WRITE_SHARED: 'cal-secret',
      SETUP_TOKEN: 'short-setup-secret', APPLE_APP_PASSWORD: TEST_PASSWORD, RL_MCP: undefined, BRIDGE_DISABLED: 'kill-secret',
      PANEL_SETTINGS: 'panel-secret',
    };
    same(standardEnv(hostile));
    same({ ...hostile } as unknown as Env);
    // No problem or field of the live result carries a planted value.
    expect(JSON.stringify([...Object.entries(parseConfig(standardEnv(hostile)))].map(([k, v]) => [k, v instanceof Set ? [...v] : v]))).not.toContain('panel-secret');
  });

  it('every CONFIG_VARS entry set to a non-string', () => {
    for (const v of [1, true, {}, null]) same(standardEnv(Object.fromEntries(CONFIG_VARS.map((k) => [k, v]))));
  });
});

describe('parseConfig equals the D0 parser over 2,000 seeded random environments, apart from the named intended differences', () => {
  it('holds for every one', () => {
    const envs = randomEnvs(2000);
    let withProblems = 0;
    let withEffective = 0;
    const counts: Record<string, number> = {};
    for (const env of envs) {
      const { live, d0, seen } = compare(env);
      expect(live).toStrictEqual(d0);
      for (const s of seen) counts[s] = (counts[s] ?? 0) + 1;
      const a = parseConfig(env);
      if (a.problems.length > 0) withProblems++;
      if (Object.values(a.effective).some(Boolean)) withEffective++;
    }
    // Not vacuous: the generator reaches broken environments and working ones, and both optional-ceiling cases and the panel problem.
    expect(withProblems).toBeGreaterThan(100);
    expect(withEffective).toBeGreaterThan(100);
    expect(counts['allowlist-absent']).toBeGreaterThan(100);
    expect(counts['panel-settings-problem']).toBeGreaterThan(20);
    expect(counts['linked-removed']).toBe(envs.length);
  });
});

describe('the intended differences are exactly the closed list', () => {
  it('every named entry was exercised above, and no entry outside the list exists', () => {
    expect([...OBSERVED].sort()).toEqual([...INTENDED_DIFFERENCES].sort());
    expect(INTENDED_DIFFERENCES).toHaveLength(6);
  });

  it('an unnamed difference fails the comparison (the test has teeth): a field changed on one side is reported', () => {
    const env = standardEnv();
    const { live, d0 } = compare(env);
    expect(live).toStrictEqual(d0);
    expect(() => expect({ ...live, timeZone: 'Mars/Base' }).toStrictEqual(d0)).toThrow();
    expect(() => expect({ ...live, problems: [...(live.problems as string[]), 'x'] }).toStrictEqual(d0)).toThrow();
    expect(() => expect({ ...live, allowlist: new Set(['x@example.com']) }).toStrictEqual(d0)).toThrow();
    expect(() => expect({ ...live, extra: 1 }).toStrictEqual(d0)).toThrow();
  });
});
