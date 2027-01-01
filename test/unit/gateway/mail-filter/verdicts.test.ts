// src/gateway/mail-filter/verdicts.ts: what scores mean, the content-addressed score cache, the daily budget, the withheld counter,
// the test box's call and the panel's figures. Everything that fails is `undecided`.
import { beforeEach, describe, expect, it } from 'vitest';
import type { BridgeStateApi } from '../../../../src/core/state';
import { __closeCircuitForTest, createClassifier, noteResult } from '../../../../src/gateway/mail-filter/classifier';
import type { ClassifyInput, ClassifyResult, FilterPolicy, ModelJudge, ModelJudgeOptions, Verdict } from '../../../../src/gateway/mail-filter/types';
import {
  budgetCost, countWithheld, createModelJudge, decodeVerdicts, encodeVerdicts, JUDGE_MAX_CALLS, modelVerdict, readFilterUsage, TEST_CALLS_PER_DAY, testVerdict, VERDICT_CACHE_MAX,
  verdictKey, type VerdictRow,
} from '../../../../src/gateway/mail-filter/verdicts';
import { mailFilterViewOf, newMailFilterItems } from '../../../../src/settings/mail-filter-doc';
import { FakeAi } from '../../../fakes/fake-ai';
import { FakeClock, FakeState } from '../../../fakes/fake-state';

const DAY = 86_400_000;
const CACHE_ROW = 'c:work:mail-filter:verdicts';
const input = (subject: string, o: Partial<ClassifyInput> = {}): ClassifyInput => ({ from: 'a@b.example', subject, preview: '', categories: ['financial', 'medical'], ...o });
const scores = (financial: number, medical: number, instructionLike = 0): ClassifyResult => ({ kind: 'scores', scores: { financial, medical }, instructionLike });

interface World { state: FakeState; clock: FakeClock; ai: FakeAi }
const world = (o: { ai?: FakeAi } = {}): World => {
  const clock = new FakeClock();
  // By default a subject that says "money" is financial, everything else is nothing.
  return { clock, state: new FakeState({ now: clock.now }), ai: o.ai ?? new FakeAi({ score: (id, s) => (id === 'financial' && s.subject.includes('money') ? 0.9 : 0.05) }) };
};
const options = (w: World, o: { account?: string; policy?: Partial<FilterPolicy>; dailyCalls?: number; threshold?: number; ai?: 'none'; leftMs?: number; state?: BridgeStateApi } = {}): ModelJudgeOptions => ({
  account: o.account ?? 'work',
  policy: { mode: 'block', rules: [], categories: ['financial', 'medical'], ai: true, ...o.policy },
  ai: { model: 'clef-flash', dailyCalls: o.dailyCalls ?? 2_000, threshold: o.threshold ?? 0.4 },
  runtime: { view: mailFilterViewOf(newMailFilterItems()), classifier: o.ai === 'none' ? null : createClassifier(w.ai, 'clef-flash'), state: o.state ?? w.state, now: w.clock.now },
  deadlineAt: Date.now() + (o.leftMs ?? 60_000),
});
const judgeOf = (w: World, o: Parameters<typeof options>[1] = {}): ModelJudge => createModelJudge(options(w, o));
const kinds = (v: readonly Verdict[]): string[] => v.map((x) => (x.kind === 'undecided' ? `undecided:${x.reason}` : x.kind));
const used = (w: World, key: 'mf-classify@g' | 'mf-test@g' | `mf-classify@m:${string}` | `mf-withheld@m:${string}`): number => w.state.quotaUsed(key, 'utc-day');

beforeEach(() => { __closeCircuitForTest(); });

describe('modelVerdict', () => {
  it('hides at the threshold, naming the highest category', () => {
    expect(modelVerdict(scores(0.4, 0.1), ['financial', 'medical'], 0.4)).toEqual({ kind: 'hidden', by: 'ai', category: 'financial', score: 0.4 });
    expect(modelVerdict(scores(0.5, 0.7), ['financial', 'medical'], 0.4)).toEqual({ kind: 'hidden', by: 'ai', category: 'medical', score: 0.7 });
    expect(modelVerdict(scores(0.39, 0.1), ['financial', 'medical'], 0.4)).toEqual({ kind: 'visible' });
  });

  it('hides text that speaks to a classifier at 0.5, whatever the threshold', () => {
    expect(modelVerdict(scores(0, 0, 0.5), ['financial', 'medical'], 0.8)).toEqual({ kind: 'hidden', by: 'ai', category: 'instruction_like', score: 0.5 });
    expect(modelVerdict(scores(0, 0, 0.49), ['financial', 'medical'], 0.2)).toEqual({ kind: 'visible' });
    expect(modelVerdict(scores(0.9, 0, 0.99), ['financial', 'medical'], 0.4)).toMatchObject({ category: 'financial' });
  });

  it('is undecided for a failure, and for a result that does not answer every ticked category', () => {
    for (const reason of ['timeout', 'busy', 'quota', 'model', 'malformed', 'binding_missing'] as const) expect(modelVerdict({ kind: 'failed', reason }, ['financial'], 0.4)).toEqual({ kind: 'undecided', reason });
    const malformed = { kind: 'undecided', reason: 'malformed' };
    expect(modelVerdict({ kind: 'scores', scores: { financial: 0 }, instructionLike: 0 }, ['financial', 'medical'], 0.4)).toEqual(malformed);
    expect(modelVerdict(scores(NaN, 0), ['financial', 'medical'], 0.4)).toEqual(malformed);
    expect(modelVerdict(scores(0, 0, NaN), ['financial', 'medical'], 0.4)).toEqual(malformed);
    expect(modelVerdict(scores(0, 0), [], 0.4)).toEqual(malformed);
  });
});

describe('the cache key', () => {
  it('changes with the account, the model, the prompt version and the text, and with nothing else', async () => {
    const key = await verdictKey('work', 'clef-flash@v1', 0.4, input('x'));
    expect(key).toMatch(/^[0-9a-f]{24}$/);
    // The threshold and the ticked categories are applied when the scores are read.
    expect(await verdictKey('work', 'clef-flash@v1', 0.45, input('x'))).toBe(key);
    expect(await verdictKey('work', 'clef-flash@v1', 0.4, input('x', { categories: ['legal'] }))).toBe(key);
    const others = await Promise.all([
      verdictKey('home', 'clef-flash@v1', 0.4, input('x')), verdictKey('work', 'clef-2@v1', 0.4, input('x')), verdictKey('work', 'clef-flash@v2', 0.4, input('x')),
      verdictKey('work', 'clef-flash@v1', 0.4, input('y')), verdictKey('work', 'clef-flash@v1', 0.4, input('x', { preview: 'p' })),
      verdictKey('work', 'clef-flash@v1', 0.4, input('x', { from: 'c@b.example' })), verdictKey('work', 'clef-flash@v1', 0.4, input('', { preview: 'x' })),
    ]);
    expect(new Set([key, ...others]).size).toBe(others.length + 1);
  });
});

describe('the cache row', () => {
  const k = (n: number): string => n.toString(16).padStart(24, '0');
  // Six categories and instruction_like, in thousandths.
  const s = [900, 0, 0, 0, 0, 0, 5];

  it('round-trips, oldest first, and keeps the newest 4,000 within the cache\'s value size', () => {
    const largest = Array.from({ length: 7 }, () => 1_000);
    const row: VerdictRow = new Map(Array.from({ length: VERDICT_CACHE_MAX + 5 }, (_, i): [string, readonly [number, readonly number[]]] => [k(i), [20_000, largest]]));
    const raw = encodeVerdicts(row);
    expect(raw.length).toBeLessThan(524_288);   // MAX_CACHE_VALUE of the Durable Object
    const back = decodeVerdicts(raw, 20_000);
    expect(back.size).toBe(VERDICT_CACHE_MAX);
    expect([...back.keys()][0]).toBe(k(5));
    expect([...back.entries()].at(-1)).toEqual([k(VERDICT_CACHE_MAX + 4), [20_000, largest]]);
    expect(encodeVerdicts(new Map([[k(1), [7, s]]]))).toBe(`{"v":1,"e":[["${k(1)}",7,[900,0,0,0,0,0,5]]]}`);
  });

  it('drops entries of 30 days ago and older, and impossible future ones', () => {
    const row: VerdictRow = new Map([[k(1), [70, s]], [k(2), [71, s]], [k(3), [100, s]], [k(4), [102, s]]]);
    expect([...decodeVerdicts(encodeVerdicts(row), 100).keys()]).toEqual([k(2), k(3)]);
  });

  it('reads any other form as an empty row, never as a verdict', () => {
    const e = (x: unknown): string => JSON.stringify({ v: 1, e: [[k(1), 100, s], x] });
    expect(decodeVerdicts(e([k(2), 100, s]), 100).size).toBe(2);
    const short = s.slice(1);
    for (const raw of [
      null, '', 'x', 'null', '[]', '{}', '{"v":2,"e":[]}', '{"v":1}', '{"v":1,"e":{}}', e(null), e([k(2), 100]), e([k(2), 100, null]), e([k(2), 100, short]),
      e([k(2), 100, [...s, 0]]), e([k(2), 100, [1_001, ...short]]), e([k(2), 100, [-1, ...short]]), e([k(2), 100, [0.5, ...short]]), e([k(2), 100, ['1', ...short]]),
      e([k(2), 1.5, s]), e([k(2), '100', s]), e(['short', 100, s]), e([k(2), 100, s, 1]), e([k(2), 0, 100]),
    ]) {
      expect(decodeVerdicts(raw, 100).size, String(raw)).toBe(0);
    }
  });
});

describe('one tool call\'s judge', () => {
  it('asks the model, remembers the verdict, and does not ask again for the same text', async () => {
    const w = world();
    const first = judgeOf(w);
    expect(await first.judge([input('money'), input('lunch')])).toEqual([{ kind: 'hidden', by: 'ai', category: 'financial', score: 0.9 }, { kind: 'visible' }]);
    await first.finish(1);
    expect(first.stats).toEqual({ asked: 2, cached: 0, failed: 0, reason: null });
    expect(w.ai.calls).toHaveLength(2);
    expect([used(w, 'mf-classify@m:work'), used(w, 'mf-classify@g'), used(w, 'mf-withheld@m:work')]).toEqual([2, 2, 1]);
    const second = judgeOf(w);
    // A cached verdict has no category or score.
    expect(await second.judge([input('lunch'), input('money'), input('lunch')])).toEqual([{ kind: 'visible' }, { kind: 'hidden', by: 'ai' }, { kind: 'visible' }]);
    await second.finish(0);
    expect(second.stats).toEqual({ asked: 0, cached: 3, failed: 0, reason: null });
    expect(w.ai.calls).toHaveLength(2);
    expect(used(w, 'mf-classify@g')).toBe(2);
  });

  it('reads the row at most once and writes it at most once, and only when something was added', async () => {
    const w = world();
    const j = judgeOf(w);
    await j.judge([input('a')]);
    await j.judge([input('b'), input('a')]);
    await j.finish(0);
    await j.finish(0);
    expect([w.state.callCount('cacheGet'), w.state.callCount('cachePut')]).toEqual([1, 1]);
    expect(w.state.calls.find((c) => c.method === 'cachePut')!.args.filter((_, i) => i !== 1)).toEqual([CACHE_ROW, 30 * 86_400]);
    const again = judgeOf(w);
    await again.judge([input('a')]);
    await again.finish(0);
    expect(w.state.callCount('cachePut')).toBe(1);
  });

  it('makes no state call for no messages', async () => {
    const w = world({ ai: FakeAi.forbidden() });
    const j = judgeOf(w);
    expect(await j.judge([])).toEqual([]);
    await j.finish(0);
    expect(w.state.calls).toEqual([]);
  });

  it('stores no text: the row holds digests, a day and scores', async () => {
    const w = world();
    const j = judgeOf(w);
    await j.judge([input('money-SECRET', { from: 'SECRET@b.example', preview: 'SECRET' })]);
    await j.finish(0);
    const { value } = w.state.cache.get(CACHE_ROW)!;
    expect(value).toMatch(/^\{"v":1,"e":\[\["[0-9a-f]{24}",\d{5},\[900,50,50,50,50,50,50\]\]\]\}$/);
    expect(JSON.stringify(w.state.calls)).not.toContain('SECRET');
  });

  it('uses the scoped row of icloud as well, and keeps accounts apart', async () => {
    const w = world();
    const j = judgeOf(w, { account: 'icloud' });
    await j.judge([input('a')]);
    await j.finish(2);
    expect([...w.state.cache.keys()]).toEqual(['c:icloud:mail-filter:verdicts']);
    expect([used(w, 'mf-classify@m:icloud'), used(w, 'mf-withheld@m:icloud')]).toEqual([1, 2]);
    await judgeOf(w).judge([input('a')]);
    expect(w.ai.calls).toHaveLength(2);
  });

  it('asks about the same text once, at most four at a time', async () => {
    const w = world({ ai: new FakeAi({ delayMs: 2, score: () => 0 }) });
    const j = judgeOf(w);
    const out = await j.judge([...Array.from({ length: 12 }, (_, i) => input(`m${i}`)), input('m0'), input('m0')]);
    expect(kinds(out)).toEqual(Array.from({ length: 14 }, () => 'visible'));
    expect(w.ai.calls).toHaveLength(12);
    expect(w.ai.peak).toBe(4);
    expect(used(w, 'mf-classify@g')).toBe(12);
  });

  it('asks at most 100 times in one tool call, over all its pages', async () => {
    const w = world({ ai: new FakeAi({ score: () => 0 }) });
    const j = judgeOf(w);
    const page = (p: number): ClassifyInput[] => Array.from({ length: 60 }, (_, i) => input(`p${p}-${i}`));
    expect(kinds(await j.judge(page(0))).filter((x) => x === 'visible')).toHaveLength(60);
    const second = kinds(await j.judge(page(1)));
    expect([second.filter((x) => x === 'visible').length, second.filter((x) => x === 'undecided:budget').length]).toEqual([JUDGE_MAX_CALLS - 60, 20]);
    expect(w.ai.calls).toHaveLength(JUDGE_MAX_CALLS);
    expect(j.stats.reason).toBe('budget');
  });
});

describe('the budget', () => {
  const five = (): ClassifyInput[] => ['a', 'b', 'c', 'd', 'e'].map((s) => input(s));

  it('asks about what fits and leaves the rest undecided; the next day has room again', async () => {
    const w = world();
    const j = judgeOf(w, { dailyCalls: 3 });
    expect(kinds(await j.judge(five()))).toEqual(['visible', 'visible', 'visible', 'undecided:budget', 'undecided:budget']);
    await j.finish(2);
    expect([used(w, 'mf-classify@g'), used(w, 'mf-classify@m:work')]).toEqual([3, 3]);
    expect(kinds(await judgeOf(w, { dailyCalls: 3 }).judge(five()))).toEqual(['visible', 'visible', 'visible', 'undecided:budget', 'undecided:budget']);
    w.clock.advance(DAY);
    expect(kinds(await judgeOf(w, { dailyCalls: 3 }).judge(five()))).toEqual(['visible', 'visible', 'visible', 'visible', 'visible']);
  });

  it('the account\'s own cap counts only its own calls; the global cap counts everybody\'s', async () => {
    const w = world();
    await judgeOf(w, { account: 'home' }).judge([input('h1'), input('h2')]);
    expect(kinds(await judgeOf(w, { policy: { aiDailyCalls: 2 } }).judge(five())).filter((x) => x === 'visible')).toHaveLength(2);
    expect(kinds(await judgeOf(w, { account: 'third', dailyCalls: 5 }).judge(five())).filter((x) => x === 'visible')).toHaveLength(1);
    expect(kinds(await judgeOf(w, { account: 'fourth', policy: { aiDailyCalls: 0 } }).judge([input('z')]))).toEqual(['undecided:budget']);
    // A cap lowered below what was used leaves no room, not a negative one.
    expect(kinds(await judgeOf(w, { account: 'third', dailyCalls: 1 }).judge([input('y')]))).toEqual(['undecided:budget']);
  });

  it('charges before it asks, so a failed call is paid for', async () => {
    const w = world({ ai: new FakeAi().failNext('unknown') });
    expect(kinds(await judgeOf(w).judge([input('a')]))).toEqual(['undecided:model']);
    expect(used(w, 'mf-classify@g')).toBe(1);
  });

  it('fails closed when the store refuses, fails, or does not know the keys', async () => {
    const broken = world({ ai: FakeAi.forbidden() });
    broken.state.failNext('consumeQuotas', 10);
    const j = judgeOf(broken);
    expect(kinds(await j.judge([input('a')]))).toEqual(['undecided:budget']);
    expect(await j.unavailable()).toBe('budget');
    await j.finish(1);
    // Room was seen, and another call took it before the charge.
    const raced = world({ ai: FakeAi.forbidden() });
    let reads = 0;
    const state = new Proxy(raced.state, {
      get: (t, p) => (p === 'consumeQuotas'
        ? async () => (++reads === 1 ? { allowed: true, used: [0, 0] } : { allowed: false, index: 1, used: 2_000, limit: 2_000 })
        : (Reflect.get(t, p, t) as unknown)),
    }) as unknown as BridgeStateApi;
    expect(kinds(await judgeOf(raced, { state }).judge([input('a')]))).toEqual(['undecided:budget']);
  });
});

describe('when the model cannot be asked', () => {
  it('no binding: everything is undecided, and nothing is read or charged', async () => {
    const w = world({ ai: FakeAi.forbidden() });
    const j = judgeOf(w, { ai: 'none' });
    expect(kinds(await j.judge([input('a'), input('b')]))).toEqual(['undecided:binding_missing', 'undecided:binding_missing']);
    expect(await j.unavailable()).toBe('binding_missing');
    await j.finish(0);
    expect(w.state.calls).toEqual([]);
    expect(j.stats.reason).toBe('binding_missing');
  });

  it('an outage opens the circuit: the calls after it are skipped, cached verdicts still answer, and it closes by itself', async () => {
    const w = world({ ai: new FakeAi({ score: () => 0 }) });
    const warm = judgeOf(w);
    await warm.judge([input('known')]);
    await warm.finish(0);
    w.ai.failNext('busy', 4);
    const j = judgeOf(w);
    const out = kinds(await j.judge(Array.from({ length: 10 }, (_, i) => input(`n${i}`))));
    expect(out.filter((x) => x === 'undecided:busy')).toHaveLength(4);
    expect(out.filter((x) => x === 'undecided:circuit')).toHaveLength(6);
    expect(j.stats).toMatchObject({ asked: 4, failed: 4, reason: 'busy' });
    expect(w.ai.calls).toHaveLength(5);
    const next = judgeOf(w);
    expect(await next.unavailable()).toBe('circuit');
    expect(kinds(await next.judge([input('known'), input('new')]))).toEqual(['visible', 'undecided:circuit']);
    expect(w.ai.calls).toHaveLength(5);
    w.clock.advance(30_000);
    expect(await judgeOf(w).unavailable()).toBe(null);
    expect(kinds(await judgeOf(w).judge([input('new')]))).toEqual(['visible']);
  });

  it('a malformed answer is undecided and is not remembered', async () => {
    const w = world({ ai: new FakeAi({ score: () => 0 }).answerNext('extra_answer') });
    const j = judgeOf(w);
    expect(kinds(await j.judge([input('a')]))).toEqual(['undecided:malformed']);
    await j.finish(1);
    expect(w.state.callCount('cachePut')).toBe(0);
    expect(kinds(await judgeOf(w).judge([input('a')]))).toEqual(['visible']);
  });

  it('starts no call with less than ten seconds left', async () => {
    const w = world({ ai: FakeAi.forbidden() });
    expect(kinds(await judgeOf(w, { leftMs: 9_000 }).judge([input('a')]))).toEqual(['undecided:timeout']);
    expect(used(w, 'mf-classify@g')).toBe(0);
  });

  it('unavailable: null with room, budget without, one read either way, which the judge then uses', async () => {
    const w = world();
    const j = judgeOf(w);
    expect(await j.unavailable()).toBe(null);
    expect(await j.unavailable()).toBe(null);
    expect(w.state.callCount('consumeQuotas')).toBe(1);
    await j.judge([input('a')]);
    expect(w.state.callCount('consumeQuotas')).toBe(2);
    expect(await judgeOf(w, { dailyCalls: 0 }).unavailable()).toBe('budget');
  });

  it('a cache that cannot be read costs budget only; one that cannot be written is noted', async () => {
    const w = world();
    w.state.failNext('cacheGet');
    const j = judgeOf(w);
    expect(kinds(await j.judge([input('lunch')]))).toEqual(['visible']);
    expect(j.stats.reason).toBe('cache_read_failed');
    await j.finish(0);
    w.state.failNext('cachePut');
    const k = judgeOf(w);
    await k.judge([input('other')]);
    await k.finish(1);
    expect(k.stats.reason).toBe('cache_write_failed');
    expect(used(w, 'mf-withheld@m:work')).toBe(1);
  });
});

describe('countWithheld', () => {
  it('adds to the account\'s counter, ignores nothing-to-add, and never throws', async () => {
    const w = world();
    await countWithheld(w.state, 'work', 3);
    await countWithheld(w.state, 'work', 4);
    for (const n of [0, -1, 1.5, NaN]) await countWithheld(w.state, 'work', n);
    expect(used(w, 'mf-withheld@m:work')).toBe(7);
    expect(w.state.callCount('consumeQuotas')).toBe(2);
    w.state.failNext('consumeQuotas');
    await countWithheld(w.state, 'work', 1);
    await countWithheld(w.state, 'NOT AN ID', 1);
    expect(used(w, 'mf-withheld@m:work')).toBe(7);
  });
});

describe('the test box', () => {
  // The panel gives a deadline on the runtime's clock.
  const box = (w: World, o: Parameters<typeof options>[1] = {}): ModelJudgeOptions => ({ ...options(w, o), deadlineAt: w.clock.now() + 60_000 });

  it('charges the account, the global budget and its own cap, and touches no cache', async () => {
    const w = world();
    expect(await testVerdict(box(w), input('money'))).toEqual({ kind: 'hidden', by: 'ai', category: 'financial', score: 0.9 });
    expect([used(w, 'mf-classify@m:work'), used(w, 'mf-classify@g'), used(w, 'mf-test@g')]).toEqual([1, 1, 1]);
    expect([w.state.callCount('cacheGet'), w.state.callCount('cachePut')]).toEqual([0, 0]);
    expect(await testVerdict(box(w, { account: '*' }), input('lunch'))).toEqual({ kind: 'visible' });
    expect([used(w, 'mf-classify@m:work'), used(w, 'mf-classify@g'), used(w, 'mf-test@g')]).toEqual([1, 2, 2]);
  });

  it('is undecided when a budget is used up, the store or the model fails, the circuit is open or there is no binding', async () => {
    const w = world();
    await w.state.consumeQuotas([{ key: 'mf-test@g', amount: TEST_CALLS_PER_DAY, limit: null }]);
    expect(kinds([await testVerdict(box(w), input('a'))])).toEqual(['undecided:budget']);
    const v = world();
    expect(kinds([await testVerdict(box(v, { dailyCalls: 0 }), input('a')), await testVerdict(box(v, { policy: { aiDailyCalls: 0 } }), input('a')), await testVerdict(box(v, { ai: 'none' }), input('a'))]))
      .toEqual(['undecided:budget', 'undecided:budget', 'undecided:binding_missing']);
    v.state.failNext('consumeQuotas');
    expect(kinds([await testVerdict(box(v), input('a'))])).toEqual(['undecided:budget']);
    expect(v.ai.calls).toEqual([]);
    for (let i = 0; i < 3; i++) noteResult({ kind: 'failed', reason: 'busy' }, v.clock.now());
    expect(kinds([await testVerdict(box(v), input('a'))])).toEqual(['undecided:circuit']);
    v.clock.advance(30_000);
    v.ai.failNext('unknown');
    expect(kinds([await testVerdict(box(v), input('a')), await testVerdict(box(v), input('a'))])).toEqual(['undecided:model', 'undecided:circuit']);
  });
});

describe('the panel\'s figures', () => {
  it('readFilterUsage reads every counter in batches of 32 and changes none', async () => {
    const w = world();
    const accounts = ['icloud', ...Array.from({ length: 32 }, (_, i) => `acct-${i}`)];
    await w.state.consumeQuotas([{ key: 'mf-classify@g', amount: 9, limit: null }, { key: 'mf-test@g', amount: 2, limit: null }, { key: 'mf-classify@m:acct-31', amount: 4, limit: null }, { key: 'mf-withheld@m:icloud', amount: 6, limit: null }, { key: 'mf-unchecked@m:icloud', amount: 1, limit: null }]);
    const u = (await readFilterUsage(w.state, [...accounts, 'icloud', '*']))!;
    expect([u.classifiedGlobal, u.tests, Object.keys(u.accounts).length]).toEqual([9, 2, 33]);
    expect([u.accounts.icloud, u.accounts['acct-31'], u.accounts['acct-0']]).toEqual([{ classified: 0, withheld: 6, unchecked: 1 }, { classified: 4, withheld: 0, unchecked: 0 }, { classified: 0, withheld: 0, unchecked: 0 }]);
    expect(w.state.callCount('consumeQuotas')).toBe(1 + 3 + 2);   // 68 keys, then 33
    expect(used(w, 'mf-classify@g')).toBe(9);
    w.state.failNext('consumeQuotas');
    expect(await readFilterUsage(w.state, accounts)).toBe(null);
  });

  it('a store that does not know the unchecked key yet still counts and shows the rest', async () => {
    const w = world();
    const real = w.state.consumeQuotas.bind(w.state);
    w.state.consumeQuotas = ((items: Parameters<typeof real>[0]) => {
      if (items.some((x) => x.key.startsWith('mf-unchecked'))) throw new Error('invalid key');
      return real(items);
    }) as typeof w.state.consumeQuotas;
    await countWithheld(w.state, 'work', 3, 2);
    expect((await readFilterUsage(w.state, ['work']))!.accounts.work).toEqual({ classified: 0, withheld: 3, unchecked: null });
  });


  it('budgetCost: the default budget fits in the free allowance on Clef-flash and not on Clef 2', () => {
    const flash = budgetCost('clef-flash', 2_000);
    expect(flash.freeCalls).toBe(2_894);
    expect(flash.freeShare).toBeCloseTo(0.691, 4);
    expect(flash.paidUsdPerDay).toBe(0);
    const clef2 = budgetCost('clef-2', 2_000);
    expect(clef2.freeCalls).toBe(458);
    expect(clef2.freeShare).toBeCloseTo(4.3636, 4);
    expect(clef2.paidUsdPerDay).toBeCloseTo(0.37, 3);
    expect(budgetCost('clef-flash', 0)).toMatchObject({ freeShare: 0, paidUsdPerDay: 0 });
    // The published example at 300 tokens a call: 50,000 calls a day cost about $0.46 and $3.49.
    expect(budgetCost('clef-flash', 50_000, 300).paidUsdPerDay).toBeCloseTo(0.46, 2);
    expect(budgetCost('clef-2', 50_000, 300).paidUsdPerDay).toBeCloseTo(3.49, 2);
  });
});
