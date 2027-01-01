// The review's findings on the model side, each with the test that holds its fix: charging in slices, limits per request, a
// circuit for answers that changed shape, error codes read only where they are codes, the pinned questions, and scores that
// outlive a change of the categories or the threshold.
import { beforeEach, describe, expect, it } from 'vitest';
import { sha256Hex } from '../../../../src/core/crypto';
import {
  __closeCircuitForTest, CIRCUIT_OPEN_MS, circuitReason, clefRequest, createClassifier, FAILURES_IN_A_ROW, noteResult, PROMPT_VERSION,
} from '../../../../src/gateway/mail-filter/classifier';
import type {
  CategoryId, ClassifyFailure, ClassifyInput, ClassifyResult, FilterPolicy, MailFilterRuntime, ModelJudge, Verdict,
} from '../../../../src/gateway/mail-filter/types';
import { createModelJudge, JUDGE_CONCURRENCY, JUDGE_MAX_CALLS, judgeCallsLeft, testVerdict } from '../../../../src/gateway/mail-filter/verdicts';
import { mailFilterViewOf, newMailFilterItems } from '../../../../src/settings/mail-filter-doc';
import { FakeAi } from '../../../fakes/fake-ai';
import { FakeClock, FakeState } from '../../../fakes/fake-state';

interface World { state: FakeState; clock: FakeClock; ai: FakeAi }
const world = (ai: FakeAi = new FakeAi({ score: () => 0 })): World => {
  const clock = new FakeClock();
  return { clock, ai, state: new FakeState({ now: clock.now }) };
};
/** One request's runtime, as src/mcp/handler.ts builds it: every account of the request is given this object. */
const request = (w: World, model: 'clef-flash' | 'clef-2' = 'clef-flash'): MailFilterRuntime =>
  ({ view: mailFilterViewOf(newMailFilterItems()), classifier: createClassifier(w.ai, model), state: w.state, now: w.clock.now });
const policy = (categories: CategoryId[]): FilterPolicy => ({ mode: 'block', rules: [], categories, ai: true });
const judge = (runtime: MailFilterRuntime, o: { account?: string; categories?: CategoryId[]; threshold?: number } = {}): ModelJudge => createModelJudge({
  account: o.account ?? 'work', policy: policy(o.categories ?? ['financial']), ai: { model: 'clef-flash', dailyCalls: 2_000, threshold: o.threshold ?? 0.4 },
  runtime, deadlineAt: Date.now() + 60_000,
});
const inputs = (prefix: string, n: number, categories: CategoryId[] = ['financial']): ClassifyInput[] =>
  Array.from({ length: n }, (_, i) => ({ from: 'a@b.example', subject: `${prefix}${i}`, preview: '', categories }));
const kinds = (v: readonly Verdict[]): string[] => v.map((x) => (x.kind === 'undecided' ? `undecided:${x.reason}` : x.kind));
const count = (list: readonly string[], kind: string): number => list.filter((x) => x === kind).length;
const failed = (reason: ClassifyFailure): ClassifyResult => ({ kind: 'failed', reason });
const good: ClassifyResult = { kind: 'scores', scores: { financial: 0 }, instructionLike: 0 };

beforeEach(() => { __closeCircuitForTest(); });

describe('A1: an outage does not drain the day\'s budget', () => {
  // Guards verdicts.ts ask(): `pay` runs inside each slice, after `blocked()`. Charging every message up front would count 40.
  it('charges the slice that met the outage and nothing after it', async () => {
    const w = world(new FakeAi().failAlways('busy'));
    const j = judge(request(w));
    const out = kinds(await j.judge(inputs('m', 40)));
    expect([count(out, 'undecided:busy'), count(out, 'undecided:circuit')]).toEqual([JUDGE_CONCURRENCY, 40 - JUDGE_CONCURRENCY]);
    expect(w.ai.calls).toHaveLength(JUDGE_CONCURRENCY);
    expect(w.state.quotaUsed('mf-classify@g', 'utc-day')).toBe(JUDGE_CONCURRENCY);
    expect(w.state.quotaUsed('mf-classify@m:work', 'utc-day')).toBe(JUDGE_CONCURRENCY);
    expect(j.stats).toMatchObject({ asked: JUDGE_CONCURRENCY, failed: JUDGE_CONCURRENCY, reason: 'busy' });
  });
});

describe('A2: the limits are per request, not per account', () => {
  // Guards verdicts.ts SHARES and inTurn(): without them two judges run 8 calls at once.
  it('two accounts of one request keep 4 calls in flight between them, and take turns', async () => {
    const w = world(new FakeAi({ delayMs: 3, score: () => 0 }));
    const runtime = request(w);
    const out = await Promise.all(['work', 'home'].map((account) => judge(runtime, { account }).judge(inputs(`${account}-`, 12))));
    expect(out.map((v) => count(kinds(v), 'visible'))).toEqual([12, 12]);
    expect(w.ai.peak).toBe(JUDGE_CONCURRENCY);
    // Neither account waits for the whole of the other.
    expect(w.ai.calls.slice(0, 8).some((c) => c.input.state.subject.startsWith('home-'))).toBe(true);
  });

  // Guards verdicts.ts `JUDGE_MAX_CALLS - share.asked`: a counter per judge would send 140.
  it('two accounts of one request send 100 calls between them and are charged for no more', async () => {
    const w = world();
    const runtime = request(w);
    const out = await Promise.all(['work', 'home'].map((account) => judge(runtime, { account }).judge(inputs(`${account}-`, 70))));
    const all = kinds(out.flat());
    expect([count(all, 'visible'), count(all, 'undecided:budget')]).toEqual([JUDGE_MAX_CALLS, 40]);
    expect(w.ai.calls).toHaveLength(JUDGE_MAX_CALLS);
    expect(w.state.quotaUsed('mf-classify@g', 'utc-day')).toBe(JUDGE_MAX_CALLS);
    expect(judgeCallsLeft(runtime)).toBe(0);
    // The next request starts from nothing.
    const next = request(w);
    expect(judgeCallsLeft(next)).toBe(JUDGE_MAX_CALLS);
    expect(kinds(await judge(next).judge(inputs('next-', 5)))).toEqual(Array.from({ length: 5 }, () => 'visible'));
    expect(judgeCallsLeft(next)).toBe(JUDGE_MAX_CALLS - 5);
  });
});

describe('A3: answers that changed shape open the circuit', () => {
  const T = Date.UTC(2026, 10, 11, 12, 0, 0);

  // Guards classifier.ts noteResult(): `failedRun >= failureLimit`.
  it('opens at the third malformed answer in a row, and at once on the next one after it has closed', () => {
    expect(FAILURES_IN_A_ROW).toBe(3);
    noteResult(failed('malformed'), T);
    noteResult(failed('malformed'), T);
    expect(circuitReason(T)).toBe(null);
    noteResult(failed('malformed'), T);
    expect([circuitReason(T), circuitReason(T + CIRCUIT_OPEN_MS - 1), circuitReason(T + CIRCUIT_OPEN_MS)]).toEqual(['circuit', 'circuit', null]);
    noteResult(failed('malformed'), T + CIRCUIT_OPEN_MS);
    expect(circuitReason(T + CIRCUIT_OPEN_MS)).toBe('circuit');
  });

  // Guards classifier.ts noteResult(): `failedRun = 0` on scores.
  it('a well-formed answer starts the count again', () => {
    for (let i = 0; i < 4; i++) {
      noteResult(failed('malformed'), T);
      noteResult(failed('malformed'), T);
      noteResult(good, T);
    }
    expect(circuitReason(T)).toBe(null);
  });

  it('a changed answer format makes the outage known: later messages are not sent or charged', async () => {
    const w = world(new FakeAi({ score: () => 0 }).answerNext('extra_answer', 99));
    const j = judge(request(w));
    const out = kinds(await j.judge(inputs('m', 20)));
    expect([count(out, 'undecided:malformed'), count(out, 'undecided:circuit')]).toEqual([JUDGE_CONCURRENCY, 20 - JUDGE_CONCURRENCY]);
    expect(w.state.quotaUsed('mf-classify@g', 'utc-day')).toBe(JUDGE_CONCURRENCY);
    expect(await judge(request(w)).unavailable()).toBe('circuit');
  });
});

describe('one slow check is not an outage', () => {
  // Guards classifier.ts noteResult(): a circuit that opened on the first failure withheld every other unchecked message for 30 s.
  it('one timed-out, busy or failed call leaves its own message undecided and the rest are judged', async () => {
    for (const reason of ['timeout', 'busy', 'model'] as const) {
      __closeCircuitForTest();
      const w = world();
      const inner = createClassifier(w.ai, 'clef-flash')!;
      let first = true;
      const classifier = {
        id: inner.id,
        classify: async (...a: Parameters<typeof inner.classify>): Promise<ClassifyResult> => {
          if (!first) return inner.classify(...a);
          first = false;
          return failed(reason);
        },
      };
      const runtime = { ...request(w), classifier };
      const out = kinds(await judge(runtime).judge(inputs('m', 20)));
      expect([count(out, `undecided:${reason}`), count(out, 'visible')], reason).toEqual([1, 19]);
      // The next request asks about that message again, and about no other.
      const again = judge({ ...request(w), classifier });
      expect(await again.unavailable(), reason).toBe(null);
    }
  });

  it('failures that are not in a row never open the circuit', () => {
    const T = Date.UTC(2026, 10, 11, 12, 0, 0);
    for (let i = 0; i < 5; i++) for (const r of [failed('timeout'), failed('busy'), good]) noteResult(r, T);
    expect(circuitReason(T)).toBe(null);
  });
});

describe('A4: a code is a code only where a code is written', () => {
  const reasonOf = async (make: () => unknown): Promise<ClassifyResult> =>
    createClassifier(new FakeAi().failNext(make), 'clef-flash')!.classify(inputs('m', 1)[0]!, { deadlineAt: Date.now() + 60_000 });

  // Guards classifier.ts failureOf(): LEADING_CODE_RE is anchored at the start of the message.
  it('a message that merely contains 3036 or 3040 is neither a quota failure nor busy', async () => {
    for (const message of [
      'upstream error, request 3036 failed', 'InferenceUpstreamError: trace id 3036: lost', '3006: Request is too large (3036 tokens over)',
      'something went wrong (3040)', 'took 3040 ms', 'see error 429 in the manual',
    ]) expect(await reasonOf(() => new Error(message)), message).toEqual(failed('model'));
    expect(await reasonOf(() => Object.assign(new Error('about 3036'), { code: 'E_3036' }))).toEqual(failed('model'));
  });

  it('reads the code at the start of the message, after a class name, or in a numeric code member', async () => {
    const cases: readonly (readonly [() => unknown, ClassifyFailure])[] = [
      [() => new Error('3036: daily limit'), 'quota'], [() => new Error('AiError: 3036: daily limit'), 'quota'], [() => '  3036: daily limit', 'quota'],
      [() => Object.assign(new Error('x'), { code: 3036 }), 'quota'], [() => new Error('AiGatewayError: 3040: no room'), 'busy'],
      [() => Object.assign(new Error('x'), { code: '3040' }), 'busy'], [() => new Error('InferenceUpstreamError: AiError: 3040: no room'), 'busy'],
    ];
    for (const [n, [make, reason]] of cases.entries()) expect(await reasonOf(make), String(n)).toEqual(failed(reason));
  });
});

describe('A5: the questions belong to PROMPT_VERSION', () => {
  // Guards classifier.ts categoryQuestion(), instructionQuestion(), categories.ts `question` and PROMPT_VERSION: cached scores
  // answer for the questions they were given to.
  it('pins the exact question texts and criteria together with the version', async () => {
    const { questions } = clefRequest({ from: '', subject: '', preview: '', categories: [] }, 'clef-flash');
    expect(
      [PROMPT_VERSION, await sha256Hex(JSON.stringify([PROMPT_VERSION, questions]))],
      'changing a question requires a new PROMPT_VERSION (then pin the new pair here)',
    ).toEqual(['v1', 'd2ba34e2926b922d46dbd3bd3c120231e95b29797cc841b978beddc02e82eb98']);
  });
});

describe('A7: cached scores answer for any categories and threshold', () => {
  const scored = (): FakeAi => new FakeAi({ score: (id) => (id === 'medical' ? 0.6 : id === 'financial' ? 0.3 : 0.01) });

  // Guards verdicts.ts verdictKey() (no categories, no threshold) and scoredVerdict() at read time.
  it('a change of the ticked categories or the threshold calls the model not once, and gives what the new settings imply', async () => {
    const w = world(scored());
    const first = judge(request(w), { categories: ['financial'] });
    expect(kinds(await first.judge(inputs('m', 3, ['financial'])))).toEqual(['visible', 'visible', 'visible']);
    await first.finish(0);
    expect(w.ai.calls).toHaveLength(3);
    // Every question was asked, so the categories ticked later have their scores already.
    expect(Object.keys(w.ai.calls[0]!.input.questions)).toHaveLength(7);

    const settings: readonly (readonly [CategoryId[], number, string])[] = [
      [['financial', 'medical'], 0.4, 'hidden'], [['medical'], 0.6, 'hidden'], [['medical'], 0.65, 'visible'], [['financial'], 0.3, 'hidden'],
      [['financial'], 0.35, 'visible'], [['legal'], 0.2, 'visible'],
    ];
    for (const [categories, threshold, kind] of settings) {
      const again = judge(request(w), { categories, threshold });
      expect(kinds(await again.judge(inputs('m', 3, categories))), `${categories.join()} at ${threshold}`).toEqual([kind, kind, kind]);
      await again.finish(0);
      expect(again.stats).toEqual({ asked: 0, cached: 3, failed: 0, reason: null });
    }
    expect(w.ai.calls).toHaveLength(3);
    expect(w.state.quotaUsed('mf-classify@g', 'utc-day')).toBe(3);
  });

  // Guards verdicts.ts verdictKey(): classifier.id (model and PROMPT_VERSION) is in the key.
  it('a change of the model asks again', async () => {
    const w = world(scored());
    const first = judge(request(w));
    await first.judge(inputs('m', 2));
    await first.finish(0);
    const other = judge(request(w, 'clef-2'));
    await other.judge(inputs('m', 2));
    expect(w.ai.calls.map((c) => c.input.model)).toEqual(['clef-flash', 'clef-flash', 'clef-2', 'clef-2']);
    expect(other.stats).toMatchObject({ asked: 2, cached: 0 });
  });

  it('a fresh answer and the cached one agree at the threshold, and the test box agrees with both', async () => {
    const w = world(new FakeAi({ score: (id) => (id === 'financial' ? 0.39996 : 0) }));
    const runtime = request(w);
    const first = judge(runtime);
    expect(kinds(await first.judge(inputs('m', 1)))).toEqual(['hidden']);
    await first.finish(0);
    expect(kinds(await judge(request(w)).judge(inputs('m', 1)))).toEqual(['hidden']);
    const box = await testVerdict({
      account: 'work', policy: policy(['financial']), ai: { model: 'clef-flash', dailyCalls: 2_000, threshold: 0.4 }, runtime, deadlineAt: w.clock.now() + 60_000,
    }, inputs('m', 1)[0]!);
    expect(box).toEqual({ kind: 'hidden', by: 'ai', category: 'financial', score: 0.4 });
  });
});
