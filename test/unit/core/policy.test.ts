// The policy resolver (GATEWAY-DESIGN §8.1-§8.2, decisions 9, 22, 23, 29): the design's worked example, legacy caps in
// the global scope, tag-order independence, sanitizing, and every null case of policyForBinding.
import { describe, expect, it } from 'vitest';
import { buildGatewayConfig } from '../../../src/config/load';
import { QUOTA_ACTIONS, QUOTA_MAX_DAILY, type GatewayConfig, type GatewayPolicy } from '../../../src/config/schema';
import { parseConfig } from '../../../src/core/config';
import type { Env } from '../../../src/core/env';
import {
  capFor, legacyPolicyOf, POLICY_MAX_DAILY, POLICY_QUOTA_ACTIONS, policyForBinding, resolvePolicy, sanitizeLevel, type EffectivePolicy,
} from '../../../src/core/policy';
import { TEST_PASSWORD } from '../../fakes/test-deps';
import { clone, stubBindings, WORKED_EXAMPLE, WORKED_EXAMPLE_SECRETS } from '../config/helpers';

const EMPTY: GatewayPolicy = { readOnly: false, draftOnly: false, outboundAllowlist: null, outboundAllowlistInvalid: false, dailyCaps: {} };
const lvl = (o: Partial<GatewayPolicy> = {}): GatewayPolicy => ({ ...EMPTY, ...o });
const sorted = (p: EffectivePolicy): string[] => [...p.allowlist.set].sort();

function cleanEnv(over: Record<string, unknown> = {}): Env {
  return { ...stubBindings(), PUBLIC_HOSTNAME: 'bridge.test', ...WORKED_EXAMPLE_SECRETS, ...over } as unknown as Env;
}
const build = (literal: unknown, env: Env = cleanEnv()): GatewayConfig => buildGatewayConfig(literal, env, parseConfig(env));

describe('constants', () => {
  it('the resolver\'s action list and maxima equal the config schema\'s', () => {
    expect([...POLICY_QUOTA_ACTIONS]).toEqual([...QUOTA_ACTIONS]);
    expect({ ...POLICY_MAX_DAILY }).toEqual({ ...QUOTA_MAX_DAILY });
  });
});

describe('the worked example (GATEWAY-DESIGN §7.2)', () => {
  const m = build(WORKED_EXAMPLE);

  it('parses in declared mode', () => {
    expect(m.mode).toBe('declared');
  });

  it('m365 mail sends only to boss@ and team@ (global ∩ work), at most 20 direct sends a day', () => {
    const p = policyForBinding(m, 'm365', 'mail')!;
    expect(sorted(p)).toEqual(['boss@corp.example', 'team@corp.example']);
    expect(p.caps).toEqual([{ scope: 'tag:work', action: 'send', limit: 20 }]);
    expect(capFor(p, 'send')).toBe(20);
    expect(capFor(p, 'drafts')).toBeNull();
    expect(p.readOnly).toBe(false);
    expect(p.draftOnly).toBe(false);
  });

  it('school is read-only through its tag', () => {
    expect(policyForBinding(m, 'school', 'mail')!.readOnly).toBe(true);
  });

  it('fastmail carries finance: draft-only, so its effective list is empty', () => {
    const p = policyForBinding(m, 'fastmail', 'mail')!;
    expect(p.draftOnly).toBe(true);
    expect(p.allowlist.set.size).toBe(0);
    expect(p.readOnly).toBe(false);
  });

  it('the iCloud calendar (tags personal, family) gets the global list and no caps', () => {
    const p = policyForBinding(m, 'icloud', 'calendar')!;
    expect(sorted(p)).toEqual(['boss@corp.example', 'me@example.com', 'partner@example.net', 'team@corp.example']);
    expect(p.caps).toEqual([]);
  });

  it('a legacy OUTBOUND_ALLOWLIST still in the environment narrows every binding (§7.6)', () => {
    const env = cleanEnv({ OUTBOUND_ALLOWLIST: 'me@example.com,boss@corp.example' });
    const lm = build(WORKED_EXAMPLE, env);
    expect(sorted(policyForBinding(lm, 'icloud', 'mail')!)).toEqual(['boss@corp.example', 'me@example.com']);
    expect(sorted(policyForBinding(lm, 'm365', 'mail')!)).toEqual(['boss@corp.example']);
  });
});

describe('legacy caps belong to the global scope', () => {
  it('a LIMIT_* variable still present adds a global cap that meets the tag and account caps', () => {
    const lm = build(WORKED_EXAMPLE, cleanEnv({ LIMIT_SEND_PER_DAY: '5', LIMIT_DELETES_PER_DAY: 'x' }));
    const p = policyForBinding(lm, 'm365', 'mail')!;
    expect(p.caps).toEqual([
      { scope: 'global', action: 'send', limit: 5 }, { scope: 'global', action: 'deletes', limit: 0 },
      { scope: 'tag:work', action: 'send', limit: 20 },
    ]);
    expect(capFor(p, 'send')).toBe(5);
    expect(capFor(p, 'deletes')).toBe(0);
  });

  it('legacyPolicyOf keeps only the allowlist and caps; an invalid legacy list is empty and invalid', () => {
    const layer = { outboundAllowlist: { addresses: ['a@example.com'], invalid: false }, dailyCaps: { send: 3 }, opsOff: [{ category: 'mail', op: 'send' }],
      connectorReadOff: [], mailboxOverrides: null, restricting: [], removable: [] } as const;
    expect(legacyPolicyOf(layer)).toEqual({ readOnly: false, draftOnly: false, outboundAllowlist: ['a@example.com'], outboundAllowlistInvalid: false, dailyCaps: { send: 3 } });
    const bad = legacyPolicyOf({ ...layer, outboundAllowlist: { addresses: ['a@example.com'], invalid: true } });
    expect(bad.outboundAllowlist).toEqual([]);
    expect(bad.outboundAllowlistInvalid).toBe(true);
    expect(legacyPolicyOf({ ...layer, outboundAllowlist: null }).outboundAllowlist).toBeNull();
    const p = resolvePolicy(lvl({ outboundAllowlist: ['a@example.com'], dailyCaps: { send: 9 } }), legacyPolicyOf(layer), [], { id: 'icloud', policy: EMPTY });
    expect(p.caps).toEqual([{ scope: 'global', action: 'send', limit: 3 }]);
  });
});

describe('resolvePolicy', () => {
  const G = lvl({ outboundAllowlist: ['a@example.com', 'b@example.com', 'c@example.com'] });

  it('tag order and duplicates do not matter', () => {
    const t1 = { tag: 'work', policy: lvl({ outboundAllowlist: ['a@example.com', 'b@example.com'], dailyCaps: { send: 5 } }) };
    const t2 = { tag: 'alpha', policy: lvl({ outboundAllowlist: ['b@example.com', 'c@example.com'], dailyCaps: { send: 9, drafts: 2 } }) };
    const t3 = { tag: 'zeta', policy: null };
    const a = resolvePolicy(G, null, [t1, t2, t3], { id: 'acct', policy: EMPTY });
    const b = resolvePolicy(G, null, [t3, t2, t1, t2], { id: 'acct', policy: EMPTY });
    expect(b).toEqual(a);
    expect(sorted(a)).toEqual(['b@example.com']);
    expect(a.caps).toEqual([
      { scope: 'tag:alpha', action: 'send', limit: 9 }, { scope: 'tag:alpha', action: 'drafts', limit: 2 },
      { scope: 'tag:work', action: 'send', limit: 5 },
    ]);
  });

  it('a tag listed twice with different levels keeps their meet', () => {
    const p = resolvePolicy(G, null, [{ tag: 'w', policy: lvl({ dailyCaps: { send: 4 } }) }, { tag: 'w', policy: lvl({ dailyCaps: { send: 2 }, draftOnly: true }) }],
      { id: 'acct', policy: EMPTY });
    expect(p.caps).toEqual([{ scope: 'tag:w', action: 'send', limit: 2 }]);
    expect(p.draftOnly).toBe(true);
  });

  it('an undeclared global list means nobody; a level without a list adds no constraint', () => {
    expect(resolvePolicy(EMPTY, null, [{ tag: 't', policy: lvl({ outboundAllowlist: ['a@example.com'] }) }], { id: 'acct', policy: EMPTY }).allowlist.set.size).toBe(0);
    expect(sorted(resolvePolicy(G, null, [{ tag: 't', policy: EMPTY }], { id: 'acct', policy: EMPTY }))).toEqual(['a@example.com', 'b@example.com', 'c@example.com']);
  });

  it('caps sort by scope (global, tags, account) then by action order', () => {
    const p = resolvePolicy(lvl({ outboundAllowlist: [], dailyCaps: { deletes: 1, send: 2 } }), null,
      [{ tag: 'b', policy: lvl({ dailyCaps: { drafts: 3 } }) }, { tag: 'a', policy: lvl({ dailyCaps: { deletes: 4 } }) }],
      { id: 'acct', policy: lvl({ dailyCaps: { 'mail-trash': 5, send: 6 } }) });
    expect(p.caps.map((c) => `${c.scope}/${c.action}`)).toEqual([
      'global/send', 'global/deletes', 'tag:a/deletes', 'tag:b/drafts', 'account:acct/send', 'account:acct/mail-trash',
    ]);
  });

  it('is plain frozen data', () => {
    const p = resolvePolicy(G, null, [], { id: 'acct', policy: lvl({ dailyCaps: { send: 1 } }) });
    expect(Object.isFrozen(p)).toBe(true);
    expect(Object.isFrozen(p.caps)).toBe(true);
    expect(Object.isFrozen(p.caps[0])).toBe(true);
    expect(Object.isFrozen(p.allowlist)).toBe(true);
  });

  it('malformed tags or account ids fail closed (read-only)', () => {
    expect(resolvePolicy(G, null, [{ tag: 'Bad Tag', policy: null }], { id: 'acct', policy: EMPTY }).readOnly).toBe(true);
    expect(resolvePolicy(G, null, 'x' as unknown as [], { id: 'acct', policy: EMPTY }).readOnly).toBe(true);
    expect(resolvePolicy(G, null, [], { id: 'X', policy: EMPTY }).readOnly).toBe(true);
  });
});

describe('sanitizeLevel', () => {
  it('passes a well-formed level through', () => {
    expect(sanitizeLevel(lvl({ outboundAllowlist: ['a@example.com'], dailyCaps: { send: 500 } })))
      .toEqual(lvl({ outboundAllowlist: ['a@example.com'], dailyCaps: { send: 500 } }));
  });

  it('fails closed on every malformed part', () => {
    for (const x of [null, undefined, 1, 'x', [], new Map(), Object.create({ readOnly: false })]) expect(sanitizeLevel(x).readOnly).toBe(true);
    expect(sanitizeLevel({ ...EMPTY, extra: 1 }).readOnly).toBe(true);
    expect(sanitizeLevel({ ...EMPTY, readOnly: 'no' }).readOnly).toBe(true);
    expect(sanitizeLevel({ ...EMPTY, draftOnly: 0 }).readOnly).toBe(true);
    expect(sanitizeLevel({ ...EMPTY, dailyCaps: null }).readOnly).toBe(true);
    const unknownAction = sanitizeLevel({ ...EMPTY, dailyCaps: { teleport: 3, send: 2 } });
    expect(unknownAction.readOnly).toBe(true);
    expect(unknownAction.dailyCaps).toEqual({ send: 2 });
    for (const list of [['Not Normalized@Example.com'], ['bad'], [1], 'a@example.com', {}]) {
      const s = sanitizeLevel({ ...EMPTY, outboundAllowlist: list });
      expect(s.outboundAllowlist).toEqual([]);
      expect(s.outboundAllowlistInvalid).toBe(true);
    }
    expect(sanitizeLevel({ ...EMPTY, outboundAllowlist: ['a@example.com'], outboundAllowlistInvalid: true }).outboundAllowlist).toEqual([]);
    for (const n of [-1, 1.5, 501, Number.NaN, '3', null]) expect(sanitizeLevel({ ...EMPTY, dailyCaps: { send: n } }).dailyCaps).toEqual({ send: 0 });
  });
});

describe('sanitizeLevel: every index of an allowlist is checked ("malformed means invalid")', () => {
  // eslint-disable-next-line no-sparse-arrays
  const sparse = [, 'a@example.com'] as unknown[];
  const cases: [string, unknown][] = [
    ['a sparse array (a hole)', sparse],
    // eslint-disable-next-line no-sparse-arrays
    ['a trailing hole', ['a@example.com', , ] as unknown[]],
    ['an array with undefined', [undefined, 'a@example.com']],
    ['an array with null', ['a@example.com', null]],
    ['an array with a number', ['a@example.com', 1]],
    ['an array with an object', ['a@example.com', { email: 'b@example.com' }]],
  ];

  it.each(cases)('%s → empty list, marked invalid', (_label, list) => {
    const s = sanitizeLevel({ ...EMPTY, outboundAllowlist: list });
    expect(s.outboundAllowlist).toEqual([]);
    expect(s.outboundAllowlistInvalid).toBe(true);
  });

  it('a hole never reaches the effective set', () => {
    const p = resolvePolicy(lvl({ outboundAllowlist: sparse as string[] }), null, [], { id: 'icloud', policy: EMPTY });
    expect(p.allowlist.invalid).toBe(true);
    expect([...p.allowlist.set]).toEqual([]);
  });

  it('a well-formed list of the same shape still passes (duplicates removed)', () => {
    const s = sanitizeLevel({ ...EMPTY, outboundAllowlist: ['a@example.com', 'b@example.com', 'a@example.com'] });
    expect(s.outboundAllowlist).toEqual(['a@example.com', 'b@example.com']);
    expect(s.outboundAllowlistInvalid).toBe(false);
  });
});

describe('policyForBinding', () => {
  const m = build(WORKED_EXAMPLE);

  it('null for an invalid model, a missing account or a missing binding', () => {
    expect(policyForBinding(build({ version: 2 }), 'icloud', 'mail')).toBeNull();
    expect(policyForBinding(m, 'nobody', 'mail')).toBeNull();
    expect(policyForBinding(m, 'school', 'calendar')).toBeNull();
    expect(policyForBinding(m, 'school', 'contacts')).toBeNull();
    expect(policyForBinding(m, 'icloud', 'toString' as 'mail')).toBeNull();
  });

  it('a tag missing from the declared vocabulary forces read-only', () => {
    const forged = clone(m) as unknown as { tags: Record<string, unknown> };
    delete forged.tags.personal;
    expect(policyForBinding(forged as unknown as GatewayConfig, 'icloud', 'mail')!.readOnly).toBe(true);
  });

  it('the synthesized live account: account-scoped caps, the env allowlist, nothing restrictive', () => {
    const env = { ...stubBindings(), PUBLIC_HOSTNAME: 'bridge.test', MAIL_ADDRESS: 'owner@icloud.com', DAV_USERNAME: 'owner@example.com',
      APPLE_APP_PASSWORD: TEST_PASSWORD, OUTBOUND_ALLOWLIST: 'friend@example.org', LIMIT_SEND_PER_DAY: '7' } as unknown as Env;
    const sm = build({ version: 1, tags: { personal: {}, work: {} }, accounts: [] }, env);
    expect(sm.mode).toBe('synthesized');
    const p = policyForBinding(sm, 'icloud', 'mail')!;
    expect(p).toEqual({ readOnly: false, draftOnly: false, allowlist: { set: new Set(['friend@example.org']), invalid: false },
      caps: [{ scope: 'account:icloud', action: 'send', limit: 7 }] });
  });
});
