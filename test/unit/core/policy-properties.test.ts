// SEC-83: the policy meet is monotone (GATEWAY-DESIGN §8.2). Seeded property tests over generated levels (no
// dependencies): the meet is commutative, associative and idempotent on canonical form; adding a tag, an account-level
// item, a cap or a legacy layer never loosens anything; the global list is a ceiling and an undeclared global list
// means nobody; malformed input fails closed; read-only wins at any level; draft-only empties the set.
import { describe, expect, it } from 'vitest';
import type { GatewayPolicy, QuotaAction } from '../../../src/config/schema';
import {
  capFor, meetLevels, POLICY_MAX_DAILY, POLICY_QUOTA_ACTIONS, resolvePolicy, sanitizeLevel, scopeLevel, type CapScope, type EffectivePolicy,
  type ScopedLevel,
} from '../../../src/core/policy';
import { mulberry32 } from '../config/helpers';

const RUNS = 400;
const POOL = ['a@example.com', 'b@example.com', 'c@example.org', 'd@example.net', 'boss@corp.example', 'me@icloud.com'] as const;
const TAGS = ['alpha', 'family', 'finance', 'school', 'work', 'zeta'] as const;
const SCOPES: readonly CapScope[] = ['global', 'tag:alpha', 'tag:work', 'account:icloud', 'account:m365'];

type Rng = () => number;
const pick = <T>(rng: Rng, xs: readonly T[]): T => xs[Math.floor(rng() * xs.length)]!;
const chance = (rng: Rng, p: number): boolean => rng() < p;

function randomList(rng: Rng): string[] {
  return POOL.filter(() => chance(rng, 0.5));
}

function randomLevel(rng: Rng): GatewayPolicy {
  const r = rng();
  const invalid = r < 0.08;
  const caps: Partial<Record<QuotaAction, number>> = {};
  for (const a of POLICY_QUOTA_ACTIONS) if (chance(rng, 0.3)) caps[a] = Math.floor(rng() * (POLICY_MAX_DAILY[a] + 1));
  return {
    readOnly: chance(rng, 0.1), draftOnly: chance(rng, 0.1),
    outboundAllowlist: invalid ? [] : r < 0.5 ? null : randomList(rng),
    outboundAllowlistInvalid: invalid, dailyCaps: caps,
  };
}

interface Input {
  global: GatewayPolicy;
  legacy: GatewayPolicy | null;
  tags: { tag: string; policy: GatewayPolicy | null }[];
  account: { id: string; policy: GatewayPolicy };
}

function randomInput(rng: Rng): Input {
  const tags = TAGS.filter(() => chance(rng, 0.35)).map((tag) => ({ tag, policy: chance(rng, 0.2) ? null : randomLevel(rng) }));
  return {
    global: randomLevel(rng), legacy: chance(rng, 0.3) ? randomLevel(rng) : null, tags,
    account: { id: pick(rng, ['icloud', 'm365', 'fastmail']), policy: randomLevel(rng) },
  };
}

const resolve = (i: Input): EffectivePolicy => resolvePolicy(i.global, i.legacy, i.tags, i.account);

/** `tight` is at least as restrictive as `loose` in every kind. */
function expectNoLooser(tight: EffectivePolicy, loose: EffectivePolicy, why: string): void {
  if (loose.readOnly) expect(tight.readOnly, `${why}: readOnly`).toBe(true);
  if (loose.draftOnly) expect(tight.draftOnly, `${why}: draftOnly`).toBe(true);
  if (loose.allowlist.invalid) expect(tight.allowlist.invalid, `${why}: invalid`).toBe(true);
  for (const a of tight.allowlist.set) expect(loose.allowlist.set.has(a), `${why}: allowlist grew by ${a}`).toBe(true);
  for (const c of loose.caps) {
    const m = tight.caps.find((x) => x.scope === c.scope && x.action === c.action);
    expect(m !== undefined && m.limit <= c.limit, `${why}: cap ${c.scope}/${c.action}`).toBe(true);
  }
  for (const a of POLICY_QUOTA_ACTIONS) {
    const before = capFor(loose, a);
    const after = capFor(tight, a);
    if (before !== null) expect(after !== null && after <= before, `${why}: capFor ${a}`).toBe(true);
  }
}

/** One more restriction on a level: an absent item set, or (when all are set) a stricter cap. */
function addItem(rng: Rng, l: GatewayPolicy, o: { global?: boolean } = {}): GatewayPolicy {
  const options: (() => GatewayPolicy)[] = [];
  if (!l.readOnly) options.push(() => ({ ...l, readOnly: true }));
  if (!l.draftOnly) options.push(() => ({ ...l, draftOnly: true }));
  // The one exception (decision 22): an undeclared GLOBAL list means nobody, and declaring it is what defines the ceiling,
  // so declaring it widens the set from nobody by design; every other level's list only narrows.
  if (l.outboundAllowlist === null && o.global !== true) options.push(() => ({ ...l, outboundAllowlist: randomList(rng) }));
  for (const a of POLICY_QUOTA_ACTIONS) {
    if (l.dailyCaps[a] === undefined) options.push(() => ({ ...l, dailyCaps: { ...l.dailyCaps, [a]: Math.floor(rng() * (POLICY_MAX_DAILY[a] + 1)) } }));
  }
  if (options.length === 0) return { ...l, outboundAllowlistInvalid: true, outboundAllowlist: [] };
  return pick(rng, options)();
}

describe('the meet on canonical form (SEC-83)', () => {
  const rng = mulberry32(0x83_0001);
  const scoped = (): ScopedLevel => scopeLevel(sanitizeLevel(randomLevel(rng)), pick(rng, SCOPES));

  it('is commutative, associative and idempotent', () => {
    for (let i = 0; i < RUNS; i++) {
      const [a, b, c] = [scoped(), scoped(), scoped()];
      expect(meetLevels(a, b)).toEqual(meetLevels(b, a));
      expect(meetLevels(meetLevels(a, b), c)).toEqual(meetLevels(a, meetLevels(b, c)));
      expect(meetLevels(a, a)).toEqual(a);
    }
  });
});

describe('monotonicity: adding never loosens (SEC-83)', () => {
  const rng = mulberry32(0x83_0002);

  it('adding a tag', () => {
    for (let i = 0; i < RUNS; i++) {
      const base = randomInput(rng);
      const unused = TAGS.filter((t) => !base.tags.some((x) => x.tag === t));
      if (unused.length === 0) continue;
      const more = { ...base, tags: [...base.tags, { tag: pick(rng, unused), policy: chance(rng, 0.2) ? null : randomLevel(rng) }] };
      expectNoLooser(resolve(more), resolve(base), `tag #${i}`);
    }
  });

  it('adding an account-level item', () => {
    for (let i = 0; i < RUNS; i++) {
      const base = randomInput(rng);
      const more = { ...base, account: { ...base.account, policy: addItem(rng, base.account.policy) } };
      expectNoLooser(resolve(more), resolve(base), `account item #${i}`);
    }
  });

  it('adding a cap (global, tag or account) or an item at any level', () => {
    for (let i = 0; i < RUNS; i++) {
      const base = randomInput(rng);
      const where = Math.floor(rng() * 3);
      let more: Input;
      if (where === 0) more = { ...base, global: addItem(rng, base.global, { global: true }) };
      else if (where === 1 && base.tags.length > 0) {
        const k = Math.floor(rng() * base.tags.length);
        more = { ...base, tags: base.tags.map((t, j) => (j === k ? { tag: t.tag, policy: addItem(rng, t.policy ?? sanitizeLevel({
          readOnly: false, draftOnly: false, outboundAllowlist: null, outboundAllowlistInvalid: false, dailyCaps: {} })) } : t)) };
      } else more = { ...base, account: { ...base.account, policy: addItem(rng, base.account.policy) } };
      expectNoLooser(resolve(more), resolve(base), `item #${i}`);
    }
  });

  it('adding a legacy layer', () => {
    for (let i = 0; i < RUNS; i++) {
      const base = { ...randomInput(rng), legacy: null };
      expectNoLooser(resolve({ ...base, legacy: randomLevel(rng) }), resolve(base), `legacy #${i}`);
    }
  });
});

describe('ceilings and fail-closed kinds (SEC-83)', () => {
  const rng = mulberry32(0x83_0003);

  it('the global list is a ceiling; an undeclared global list means nobody', () => {
    for (let i = 0; i < RUNS; i++) {
      const input = randomInput(rng);
      const p = resolve(input);
      const g = input.global.outboundAllowlist;
      if (g === null || input.global.outboundAllowlistInvalid) expect(p.allowlist.set.size).toBe(0);
      else for (const a of p.allowlist.set) expect(g).toContain(a);
      expect(resolve({ ...input, global: { ...input.global, outboundAllowlist: null, outboundAllowlistInvalid: false } }).allowlist.set.size).toBe(0);
    }
  });

  it('read-only at any level wins; draft-only at any level empties the set', () => {
    for (let i = 0; i < RUNS; i++) {
      const input = randomInput(rng);
      const level = Math.floor(rng() * 4);
      const flag = chance(rng, 0.5) ? 'readOnly' : 'draftOnly';
      const set = (l: GatewayPolicy): GatewayPolicy => ({ ...l, [flag]: true });
      const changed: Input = level === 0 ? { ...input, global: set(input.global) }
        : level === 1 ? { ...input, legacy: set(input.legacy ?? randomLevel(rng)) }
          : level === 2 ? { ...input, tags: [...input.tags.filter((t) => t.tag !== 'zeta'), { tag: 'zeta', policy: set(randomLevel(rng)) }] }
            : { ...input, account: { ...input.account, policy: set(input.account.policy) } };
      const p = resolve(changed);
      expect(p[flag]).toBe(true);
      if (flag === 'draftOnly') expect(p.allowlist.set.size).toBe(0);
    }
  });

  it('a malformed or unknown kind anywhere fails closed', () => {
    const junk: readonly unknown[] = [null, undefined, 'x', 7, -1, 1.5, [], {}, ['a@example.com'], new Map(), true];
    for (let i = 0; i < RUNS; i++) {
      const input = randomInput(rng);
      const key = pick(rng, ['readOnly', 'draftOnly', 'outboundAllowlist', 'outboundAllowlistInvalid', 'dailyCaps', 'mystery', 'whole', 'action'] as const);
      const v = pick(rng, junk);
      let bad: unknown;
      if (key === 'whole') bad = v;
      else if (key === 'action') bad = { ...input.account.policy, dailyCaps: { ...input.account.policy.dailyCaps, teleport: 1 } };
      else bad = { ...input.account.policy, [key]: v };
      const p = resolvePolicy(input.global, input.legacy, input.tags, { id: input.account.id, policy: bad as GatewayPolicy });
      const why = `junk ${key}=${String(v)} #${i}`;
      // Values that are in fact well-formed for that key are not junk.
      if (key === 'outboundAllowlist' && (v === null || (Array.isArray(v) && v.every((x) => typeof x === 'string' && (POOL as readonly string[]).includes(x))))) continue;
      if (key === 'dailyCaps' && v !== null && typeof v === 'object' && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype) continue;
      if ((key === 'readOnly' || key === 'draftOnly' || key === 'outboundAllowlistInvalid') && typeof v === 'boolean') continue;
      // A bad list makes the list invalid (nobody); anything else malformed forces read-only.
      if (key === 'outboundAllowlist') {
        expect(p.allowlist.invalid, why).toBe(true);
        expect(p.allowlist.set.size, why).toBe(0);
      } else {
        expect(p.readOnly, why).toBe(true);
      }
    }
  });

  it('a cap out of range becomes 0, never "no cap"', () => {
    for (const a of POLICY_QUOTA_ACTIONS) {
      for (const n of [-1, POLICY_MAX_DAILY[a] + 1, 0.5, Number.NaN, Number.POSITIVE_INFINITY, '5']) {
        const p = resolvePolicy({ readOnly: false, draftOnly: false, outboundAllowlist: [], outboundAllowlistInvalid: false, dailyCaps: {} }, null, [],
          { id: 'icloud', policy: { readOnly: false, draftOnly: false, outboundAllowlist: null, outboundAllowlistInvalid: false,
            dailyCaps: { [a]: n } as Partial<Record<QuotaAction, number>> } });
        expect(capFor(p, a)).toBe(0);
      }
    }
  });
});
