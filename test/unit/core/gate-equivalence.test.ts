// P2 changes nothing the live worker decides (GATEWAY-DESIGN §18, P2). For every environment: the parsed Config, the
// model built from the SHIPPED config literal for that same Config, the policy of each icloud binding, and the gate
// view. Then:
//  - reachability, both ways: a capability family is effective exactly when its flag is on and the binding's policy
//    exists (so no live write can meet policy_unavailable, and no policy exists for a service today's Config lacks);
//  - every gate decision over the policy deep-equals the frozen D1 gate's decision over the Config;
//  - capFor equals today's limit for every quota action; the policy is neither read-only nor draft-only.
import { describe, expect, it } from 'vitest';
import { buildGatewayConfig } from '../../../src/config/load';
import shippedConfig from '../../../src/config/pyramid.config';
import { QUOTA_ACTIONS, QUOTA_LIMIT_FIELDS, type CategoryId } from '../../../src/config/schema';
import { DAILY_CAP_SETTINGS, parseConfig, type Config, type Family } from '../../../src/core/config';
import type { Env } from '../../../src/core/env';
import { decideExistingParticipantsFor, decideNewAttendeesFor, decideRecipientsFor, decideRespondFor, isAllowlistedFor, type GateView } from '../../../src/core/gate';
import { capFor, policyForBinding } from '../../../src/core/policy';
import * as d1 from '../../fixtures/gate-d1';
import { randomEnvs, shippedEnv, standardEnv } from '../config/helpers';

const FAMILIES_OF: Readonly<Record<CategoryId, readonly Family[]>> = {
  mail: ['mail.read', 'mail.write', 'mail.send'], calendar: ['calendar.read', 'calendar.write'], contacts: ['contacts.read', 'contacts.write'],
};
const CATEGORIES: readonly CategoryId[] = ['mail', 'calendar', 'contacts'];

// The hostile strings of test/unit/core/gate.test.ts (never equal to friend@example.org).
const NOT_FRIEND: readonly string[] = [
  '"friend@example.org" <evil@x.com>', 'Friend <friend@example.org>', '<friend@example.org>', 'friend@example.org,evil@x.com',
  'friend@example.org evil@x.com', 'friend@example.org;evil@x.com', '"friend"@example.org', 'friend(x)@example.org',
  '@x.com:friend@example.org', 'friend@example.org.', 'friend@example.org\r\nBcc: evil@x.com', 'friend@exаmple.org',
  'friеnd@example.org', 'friend＠example.org', 'friend@example。org', 'friend@example.org​', 'friend+x@example.org',
  'f.riend@example.org', 'friend%example.org@evil.com', 'evil.com!friend@example.org', 'friend@example.org@evil.com',
  'friend@[127.0.0.1]', 'friend@example.org\u0000', 'mailto:mailto:friend@example.org', 'friKend@example.org',
  'friends: friend@example.org;', 'friend@EXAMPLE.org.evil.com', `friend@example.org${' '.repeat(10)}x`, '',
];

/** Recipient lists for one Config: allowlisted, not allowlisted, self, mixed, empty, duplicates, non-strings, hostile. */
function listsFor(cfg: Config, full: boolean): string[][] {
  const allowed = [...cfg.allowlist].slice(0, 2);
  const self = [...cfg.selfAddresses].slice(0, 2);
  const out: unknown[][] = [
    [], allowed, ['friend@example.org'], ['FRIEND@Example.ORG', ' mailto:friend@example.org '], ['stranger@evil.example'], self,
    [...allowed, 'stranger@evil.example'], [...self, ...allowed], [...allowed, ...allowed, ...self, ...self],
    ['friend@example.org', 'friend@example.org', 'Friend@example.org'], [null, 5, {}, 'friend@example.org'], [undefined],
    ['owner@icloud.com', 'owner@me.com', 'owner@mac.com', 'me@example.com'],
  ];
  if (full) for (const h of NOT_FRIEND) out.push([h], [h, ...allowed]);
  else out.push(NOT_FRIEND.slice(0, 6) as string[]);
  return out as string[][];
}

function check(env: Env, full = false): void {
  const cfg = parseConfig(env);
  const model = buildGatewayConfig(shippedConfig, env, cfg);
  expect(model.mode).toBe('synthesized');
  for (const category of CATEGORIES) {
    const policy = policyForBinding(model, 'icloud', category);
    for (const f of FAMILIES_OF[category]) {
      expect(cfg.effective[f], `${category} ${f}`).toBe(cfg.flags[f] && policy !== null);
    }
    const serviceOk = cfg.hasApplePassword && (category === 'mail' ? cfg.mail !== null : cfg.dav !== null);
    expect(policy !== null, `${category} binding`).toBe(serviceOk);
    if (policy === null) continue;
    expect(policy.readOnly).toBe(false);
    expect(policy.draftOnly).toBe(false);
    for (const a of QUOTA_ACTIONS) expect(capFor(policy, a), a).toBe(cfg.limits[QUOTA_LIMIT_FIELDS[a]]);
    const view: GateView = { policy, selfAddresses: cfg.selfAddresses };
    const lists = listsFor(cfg, full);
    const organizers = lists.slice(0, 7);
    for (const l of lists) {
      expect(decideRecipientsFor(policy, l)).toEqual(d1.decideRecipients(cfg, l));
      expect(decideNewAttendeesFor(view, l)).toEqual(d1.decideNewAttendees(cfg, l));
      expect(decideRespondFor(view, l)).toEqual(d1.decideRespond(cfg, l));
      for (const o of organizers) expect(decideExistingParticipantsFor(view, o, l)).toEqual(d1.decideExistingParticipants(cfg, o, l));
      for (const a of l) if (typeof a === 'string') expect(isAllowlistedFor(policy, a)).toBe(d1.isAllowlisted(cfg, a) && !cfg.problems.includes('allowlist_invalid'));
    }
  }
}

const CAPS = ['CAP_MAIL_READ', 'CAP_MAIL_WRITE', 'CAP_MAIL_SEND', 'CAP_CALENDAR_READ', 'CAP_CALENDAR_WRITE', 'CAP_CONTACTS_READ', 'CAP_CONTACTS_WRITE'] as const;

describe('the policy-based gate equals the D1 gate for the synthesized icloud account', () => {
  it('the shipped vars, with and without the password', () => {
    check(shippedEnv(), true);
    check(shippedEnv({ APPLE_APP_PASSWORD: undefined }), true);
  });

  it('the standard test vars', () => {
    check(standardEnv(), true);
  });

  it.each([['absent', undefined], ['empty', ''], ['populated', 'a@example.com, friend@example.org'], ['invalid', 'a@example.com,,bad'],
    ['null', null], ['number', 5]] as const)('OUTBOUND_ALLOWLIST %s', (_n, v) => {
    check(standardEnv({ OUTBOUND_ALLOWLIST: v }), true);
    check(shippedEnv({ OUTBOUND_ALLOWLIST: v }));
  });

  it.each(Object.values(DAILY_CAP_SETTINGS).map((s) => [s.variable, s.max] as const))('%s: absent, empty, whitespace, 0, max, over, non-numeric, fractional', (variable, max) => {
    for (const v of [undefined, '', '   ', '0', String(max), String(max + 1), 'abc', '1.5']) check(standardEnv({ [variable]: v }));
  });

  it.each(CAPS)('%s true, false and undefined', (cap) => {
    for (const v of ['true', 'false', undefined]) check(standardEnv({ [cap]: v }));
  });

  it('the mail address on each Apple domain and on another domain; the DAV username present and absent', () => {
    for (const address of ['owner@icloud.com', 'owner@me.com', 'owner@mac.com', 'owner@example.com']) {
      check(standardEnv({ MAIL_ADDRESS: address }), true);
      check(standardEnv({ MAIL_ADDRESS: address, DAV_USERNAME: undefined }));
      check(standardEnv({ MAIL_ADDRESS: address, OUTBOUND_ALLOWLIST: undefined }));
    }
    check(standardEnv({ DAV_USERNAME: undefined }));
    check(standardEnv({ MAIL_ADDRESS: undefined }));
  });

  // CPU-bound (~2 s alone); under the full parallel suite it exceeded vitest's 5 s default, so it gets its own budget.
  it('2,000 seeded random environments', () => {
    for (const env of randomEnvs(2000, 0x9a7e_d2d2)) check(env);
  }, 60_000);
});
