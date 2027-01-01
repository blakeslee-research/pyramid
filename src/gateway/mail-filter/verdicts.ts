// What the model's scores mean, and what stands between a message and a model call: the score cache, the daily budget, the
// limits of one request and the isolate's circuit. Everything here fails closed: whatever cannot be answered is `undecided`,
// and an undecided message is withheld.
//
// THE CACHE holds the MODEL's scores only (rules and categories are judged again on every access): the score of every
// category and of the instruction question. A key is a digest of the account, the model and prompt version and the exact
// text the model read, which is the message's identity here. So the same text is asked about once: the ticked categories and
// the threshold are applied when a score is read, and a change of them, or of a rule, sends nothing again. A change of the
// model or of PROMPT_VERSION does. The row holds no text. One row per account, in the scoped cache (deleted with the
// account's other cache rows); read at most once and written at most once per tool call. An entry lasts VERDICT_TTL_DAYS
// days from when it was judged, or until VERDICT_CACHE_MAX newer ones push it out. Two calls at the same moment can lose each
// other's new entries, which costs a later call to the model and nothing else.
//
// THE BUDGET is counted in the Durable Object, per account and for all accounts, in UTC days. Calls are charged before they
// are made, a few at a time, so that what is never sent is never paid for. A store that fails, or refuses a key, reads as a
// spent budget.
//
// THE LIMITS (calls in flight, calls in all) are per request: every account's judge of one request shares them.
import { sha256Hex } from '../../core/crypto';
import { stateCall, type BridgeStateApi, type QuotaItem, type ScopedCacheKey } from '../../core/state';
import { canonicalJson } from '../../settings/canonical';
import { CATEGORY_IDS } from '../../settings/mail-filter-doc';
import { isAccountId, MAX_QUOTA_ITEMS, MF_CLASSIFY, MF_TEST, MF_UNCHECKED, MF_WITHHELD, storageKeyFor } from '../../state/state-keys';
import { circuitReason, INSTRUCTION_LIKE, noteResult } from './classifier';
import type {
  AiModel, CategoryId, ClassifyInput, ClassifyResult, FailReason, FilterLogReason, FilterUsage, MailFilterRuntime, ModelJudge, ModelJudgeOptions,
  Verdict,
} from './types';

const DAY_MS = 86_400_000;

// ---------------------------------------------------------------------------------------------
// Scores to a verdict

/** `instruction_like` at or above this hides the message, whatever the owner's threshold is. */
export const INSTRUCTION_THRESHOLD = 0.5;

const undecided = (reason: FailReason): Verdict => ({ kind: 'undecided', reason });
const isScore = (v: unknown): v is number => typeof v === 'number' && v >= 0 && v <= 1;

/** Hidden when a ticked category scores at least `threshold` (the highest one is named), or when the text gives an AI system
 *  or a filter orders. A failure, or a result that misses a ticked category, is undecided. */
export function modelVerdict(result: ClassifyResult, categories: readonly CategoryId[], threshold: number): Verdict {
  if (result.kind === 'failed') return undecided(result.reason);
  let top: { category: CategoryId; score: number } | null = null;
  for (const category of categories) {
    const score = Object.hasOwn(result.scores, category) ? result.scores[category] : undefined;
    if (!isScore(score)) return undecided('malformed');
    if (top === null || score > top.score) top = { category, score };
  }
  if (top === null || !isScore(result.instructionLike)) return undecided('malformed');
  if (top.score >= threshold) return { kind: 'hidden', by: 'ai', category: top.category, score: top.score };
  if (result.instructionLike >= INSTRUCTION_THRESHOLD) return { kind: 'hidden', by: 'ai', category: INSTRUCTION_LIKE, score: result.instructionLike };
  return { kind: 'visible' };
}

// ---------------------------------------------------------------------------------------------
// Scores as they are kept

/** One answer's scores in thousandths: the categories in CATEGORY_IDS order, then instruction_like. A fresh answer is judged
 *  from this form too, so it and the cached one always give the same verdict. */
export type Scores = readonly number[];
const SCORE_STEPS = 1_000;
const SCORE_SLOTS = CATEGORY_IDS.length + 1;

/** An answer's scores, or why there are none. */
function keptScores(result: ClassifyResult): Scores | FailReason {
  if (result.kind === 'failed') return result.reason;
  const all = [...CATEGORY_IDS.map((id) => (Object.hasOwn(result.scores, id) ? result.scores[id] : undefined)), result.instructionLike];
  return all.every(isScore) ? all.map((v) => Math.round(v * SCORE_STEPS)) : 'malformed';
}

/** The verdict of kept scores under the ticked categories and the threshold of now. */
function scoredVerdict(kept: Scores, categories: readonly CategoryId[], threshold: number): Verdict {
  // A slot that is missing would be no score, so the verdict fails closed.
  const at = (i: number): number => (kept[i] ?? Number.NaN) / SCORE_STEPS;
  const scores = Object.fromEntries(CATEGORY_IDS.map((id, i) => [id, at(i)])) as Record<CategoryId, number>;
  return modelVerdict({ kind: 'scores', scores, instructionLike: at(CATEGORY_IDS.length) }, categories, threshold);
}

// ---------------------------------------------------------------------------------------------
// The cache row

export const VERDICT_CACHE_KEY = 'mail-filter:verdicts';
export const VERDICT_CACHE_MAX = 4_000;
export const VERDICT_TTL_DAYS = 30;

/** Each key's value: the UTC day it was judged and the scores, oldest first. */
export type VerdictRow = Map<string, readonly [number, Scores]>;

/** The key of one message's scores: 24 hex of a sha256 over everything they depend on. The threshold and the ticked
 *  categories (`_threshold`, `input.categories`) are no part of it: they are applied when the scores are read. */
export async function verdictKey(account: string, classifierId: string, _threshold: number, input: ClassifyInput): Promise<string> {
  const { from, subject, preview } = input;
  return (await sha256Hex(canonicalJson(['mf-scores-v1', account, classifierId, { from, subject, preview }]))).slice(0, 24);
}

const KEY_RE = /^[0-9a-f]{24}$/;
const isScores = (v: unknown): v is Scores => Array.isArray(v) && v.length === SCORE_SLOTS
  && v.every((n) => typeof n === 'number' && Number.isInteger(n) && n >= 0 && n <= SCORE_STEPS);

/** A stored row, without the entries older than 30 days on `today` (a UTC day number); a row in any other form is empty. */
export function decodeVerdicts(raw: string | null, today: number): VerdictRow {
  const row: VerdictRow = new Map();
  if (raw === null) return row;
  let v: unknown;
  try {
    v = JSON.parse(raw);
  } catch {
    return row;
  }
  if (typeof v !== 'object' || v === null || (v as { v?: unknown }).v !== 1) return row;
  const list = (v as { e?: unknown }).e;
  if (!Array.isArray(list) || list.length > VERDICT_CACHE_MAX) return row;
  for (const x of list as unknown[]) {
    if (!Array.isArray(x) || x.length !== 3) return new Map();
    const [key, day, scores] = x as [unknown, unknown, unknown];
    if (typeof key !== 'string' || !KEY_RE.test(key) || typeof day !== 'number' || !Number.isInteger(day) || !isScores(scores)) return new Map();
    if (day > today - VERDICT_TTL_DAYS && day <= today + 1) row.set(key, [day, scores]);
  }
  return row;
}

/** The row's stored form: the newest VERDICT_CACHE_MAX entries, oldest first. */
export function encodeVerdicts(row: VerdictRow): string {
  return JSON.stringify({ v: 1, e: [...row].slice(-VERDICT_CACHE_MAX).map(([key, [day, scores]]) => [key, day, scores]) });
}

// ---------------------------------------------------------------------------------------------
// The budget

/** Test-box calls per UTC day. */
export const TEST_CALLS_PER_DAY = 100;

const accountCalls = (account: string): QuotaItem['key'] => `${MF_CLASSIFY}@m:${account}`;
const GLOBAL_CALLS: QuotaItem['key'] = `${MF_CLASSIFY}@g`;
const TEST_CALLS: QuotaItem['key'] = `${MF_TEST}@g`;
const withheldKey = (account: string): QuotaItem['key'] => `${MF_WITHHELD}@m:${account}`;
const uncheckedKey = (account: string): QuotaItem['key'] => `${MF_UNCHECKED}@m:${account}`;

/** What today's budgets leave for this account; 0 when the store does not answer. Reads only. */
async function roomLeft(o: ModelJudgeOptions): Promise<number> {
  try {
    const r = await stateCall(o.runtime.state, 'consumeQuotas', [
      { key: accountCalls(o.account), amount: 0, limit: null }, { key: GLOBAL_CALLS, amount: 0, limit: null },
    ]);
    if (!r.allowed) return 0;
    const [account, overall] = r.used as [number, number];
    const room = Math.min(o.ai.dailyCalls - overall, (o.policy.aiDailyCalls ?? Infinity) - account);
    return room > 0 ? room : 0;
  } catch {
    return 0;
  }
}

/** Charges the calls to be made; false when the store refused or failed (nothing is then asked). */
async function charge(state: BridgeStateApi, items: readonly QuotaItem[]): Promise<boolean> {
  try {
    return (await stateCall(state, 'consumeQuotas', items)).allowed;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------------------------
// What the judges of one request share

/** Model calls in flight at once, and at most in one request. */
export const JUDGE_CONCURRENCY = 4;
export const JUDGE_MAX_CALLS = 100;
/** No model call starts with less than this left before the tool call's deadline. */
export const JUDGE_RESERVE_MS = 10_000;

/**
 * A search over several accounts makes one judge for each, and all of them are given the same MailFilterRuntime, which
 * src/mcp/handler.ts builds once for each request. So what the limits count hangs on that object.
 */
interface RequestShare {
  /** Model calls this request has sent. */
  asked: number;
  /** Settles when the last slice queued so far has ended. */
  last: Promise<unknown>;
}
const SHARES = new WeakMap<MailFilterRuntime, RequestShare>();

function shareOf(runtime: MailFilterRuntime): RequestShare {
  let share = SHARES.get(runtime);
  if (share === undefined) {
    share = { asked: 0, last: Promise.resolve() };
    SHARES.set(runtime, share);
  }
  return share;
}

/** Runs `slice` after every slice queued before it. One slice of at most JUDGE_CONCURRENCY calls at a time keeps a request's
 *  calls in flight within that number, and lets its accounts take turns. */
function inTurn<T>(share: RequestShare, slice: () => Promise<T>): Promise<T> {
  const run = share.last.then(slice);
  share.last = run.catch(() => undefined);
  return run;
}

/** How many more model calls this request may send. */
export function judgeCallsLeft(runtime: MailFilterRuntime): number {
  return Math.max(0, JUDGE_MAX_CALLS - (SHARES.get(runtime)?.asked ?? 0));
}

// ---------------------------------------------------------------------------------------------
// One tool call's judge for one account

export function createModelJudge(o: ModelJudgeOptions): ModelJudge {
  const { runtime, account } = o;
  const { classifier } = runtime;
  const share = shareOf(runtime);
  const stats: { asked: number; cached: number; failed: number; reason: FilterLogReason | null } = { asked: 0, cached: 0, failed: 0, reason: null };
  const today = (): number => Math.floor(runtime.now() / DAY_MS);
  // The deadline is wall-clock time (makeServiceContext); the budget's day, the cache and the circuit use the runtime's clock.
  const late = (): boolean => o.deadlineAt - Date.now() < JUDGE_RESERVE_MS;
  const because = (reason: FailReason): FailReason => {
    stats.reason ??= reason;
    return reason;
  };

  let cache: Promise<VerdictRow> | null = null;
  const loadCache = (): Promise<VerdictRow> => (cache ??= (async (): Promise<VerdictRow> => {
    try {
      return decodeVerdicts(await stateCall(runtime.state, 'cacheGet', storageKeyFor(account, { cache: VERDICT_CACHE_KEY }) as ScopedCacheKey), today());
    } catch {
      stats.reason ??= 'cache_read_failed';
      return new Map();
    }
  })());
  let added = false;
  let finished = false;

  /** The room known in this call: read once, then lowered by what the call charges. */
  let room: Promise<number> | null = null;
  const roomNow = (): Promise<number> => (room ??= roomLeft(o));

  /** Why no call can start now, whatever the message; null when one can. */
  const blocked = (): FailReason | null => (classifier === null ? 'binding_missing' : circuitReason(runtime.now()) ?? (late() ? 'timeout' : null));

  /** Charges up to `want` calls and returns how many were charged: 0 when the budget is spent or the store does not answer. */
  const pay = async (want: number): Promise<number> => {
    // A second try reads the room again: another account, or another request, may have taken some since it was read.
    for (let tries = 0; tries < 2 && want > 0; tries++) {
      const n = Math.min(want, await roomNow());
      if (n <= 0) return 0;
      const paid = await charge(runtime.state, [
        { key: accountCalls(account), amount: n, limit: o.policy.aiDailyCalls ?? null }, { key: GLOBAL_CALLS, amount: n, limit: o.ai.dailyCalls },
      ]);
      if (paid) {
        room = Promise.resolve((await roomNow()) - n);
        return n;
      }
      room = null;
    }
    return 0;
  };

  /** Asks the model about one message: its scores, or why there are none. */
  const one = async (input: ClassifyInput): Promise<Scores | FailReason> => {
    stats.asked += 1;
    const result = await classifier!.classify(input, { deadlineAt: o.deadlineAt });
    noteResult(result, runtime.now());
    const scores = keptScores(result);
    if (typeof scores === 'string') {
      stats.failed += 1;
      because(scores);
    }
    return scores;
  };

  /** Asks about each input (distinct ones), in slices of JUDGE_CONCURRENCY. A slice is charged when its turn comes, just
   *  before it is sent: a message never sent (an outage, no time, no budget) is never charged. */
  const ask = async (inputs: readonly ClassifyInput[]): Promise<(Scores | FailReason)[]> => {
    const out = inputs.map((): Scores | FailReason => 'budget');
    let at = 0;
    /** Sends one slice from `at`; why nothing more can be sent, or null. */
    const slice = async (): Promise<FailReason | null> => {
      const why = blocked();
      if (why !== null) return why;
      const n = await pay(Math.min(JUDGE_CONCURRENCY, inputs.length - at, JUDGE_MAX_CALLS - share.asked));
      if (n === 0) return 'budget';
      share.asked += n;
      out.splice(at, n, ...await Promise.all(inputs.slice(at, at + n).map(one)));
      at += n;
      return null;
    };
    while (at < inputs.length) {
      const why = await inTurn(share, slice);
      if (why !== null) {
        out.fill(because(why), at);
        break;
      }
    }
    return out;
  };

  const judge = async (inputs: readonly ClassifyInput[]): Promise<readonly Verdict[]> => {
    if (inputs.length === 0) return [];
    if (classifier === null) return inputs.map(() => undecided(because('binding_missing')));
    const row = await loadCache();
    const keys = await Promise.all(inputs.map((x) => verdictKey(account, classifier.id, o.ai.threshold, x)));
    // Each distinct text is asked about once.
    const open = new Map<string, ClassifyInput>();
    for (const [i, key] of keys.entries()) {
      if (row.has(key)) stats.cached += 1;
      else if (!open.has(key)) open.set(key, inputs[i]!);
    }
    const failed = new Map<string, FailReason>();
    const fresh = new Set<string>();
    if (open.size > 0) {
      const answers = await ask([...open.values()]);
      for (const [i, key] of [...open.keys()].entries()) {
        const scores = answers[i] ?? 'model';
        if (typeof scores === 'string') {
          failed.set(key, scores);
          continue;
        }
        row.set(key, [today(), scores]);
        fresh.add(key);
        added = true;
      }
    }
    return keys.map((key, i): Verdict => {
      const why = failed.get(key);
      if (why !== undefined) return undecided(why);
      const verdict = scoredVerdict(row.get(key)![1], inputs[i]!.categories, o.ai.threshold);
      // A cached answer names no category and no score (types.ts Verdict).
      return verdict.kind === 'hidden' && !fresh.has(key) ? { kind: 'hidden', by: 'ai' } : verdict;
    });
  };

  return {
    judge: async (inputs) => {
      try {
        return await judge(inputs);
      } catch {
        return inputs.map(() => undecided(because('model')));
      }
    },
    unavailable: async () => {
      const why = classifier === null ? 'binding_missing' : circuitReason(runtime.now()) ?? (await roomNow() > 0 ? null : 'budget');
      return why === null ? null : because(why);
    },
    finish: async (withheld, unchecked = 0) => {
      if (finished) return;
      finished = true;
      if (added && cache !== null) {
        try {
          await stateCall(runtime.state, 'cachePut', storageKeyFor(account, { cache: VERDICT_CACHE_KEY }) as ScopedCacheKey, encodeVerdicts(await cache), VERDICT_TTL_DAYS * 86_400);
        } catch {
          stats.reason ??= 'cache_write_failed';
        }
      }
      await countWithheld(runtime.state, account, withheld, unchecked);
    },
    stats,
  };
}

/** Adds to the account's counts of withheld messages and of those among them that could not be checked (shown to the owner, never
 *  enforced). Two calls, so that a store that does not know the second key yet still counts the first. Never throws. */
export async function countWithheld(state: BridgeStateApi, account: string, withheld: number, unchecked = 0): Promise<void> {
  if (!Number.isSafeInteger(withheld) || withheld <= 0) return;
  try {
    await stateCall(state, 'consumeQuotas', [{ key: withheldKey(account), amount: withheld, limit: null }]);
  } catch {
    // A count only: the message is withheld whether or not it is counted.
  }
  if (!Number.isSafeInteger(unchecked) || unchecked <= 0) return;
  try {
    await stateCall(state, 'consumeQuotas', [{ key: uncheckedKey(account), amount: unchecked, limit: null }]);
  } catch {
    // As above.
  }
}

// ---------------------------------------------------------------------------------------------
// The panel

/**
 * The test box's one call, asked and judged as a tool call's is. It is charged to the account (none for `*`, the defaults of
 * every account), to the global budget and to the test box's own daily cap, reads and writes no cache, and never throws.
 * `deadlineAt` is on the runtime's clock.
 */
export async function testVerdict(o: ModelJudgeOptions, input: ClassifyInput): Promise<Verdict> {
  const { runtime } = o;
  try {
    if (runtime.classifier === null) return undecided('binding_missing');
    const now = runtime.now();
    if (circuitReason(now) !== null) return undecided('circuit');
    const items: QuotaItem[] = [{ key: GLOBAL_CALLS, amount: 1, limit: o.ai.dailyCalls }, { key: TEST_CALLS, amount: 1, limit: TEST_CALLS_PER_DAY }];
    if (isAccountId(o.account)) items.unshift({ key: accountCalls(o.account), amount: 1, limit: o.policy.aiDailyCalls ?? null });
    if (!await charge(runtime.state, items)) return undecided('budget');
    const result = await runtime.classifier.classify(input, { deadlineAt: Date.now() + (o.deadlineAt - now) });
    noteResult(result, runtime.now());
    const scores = keptScores(result);
    return typeof scores === 'string' ? undecided(scores) : scoredVerdict(scores, input.categories, o.ai.threshold);
  } catch {
    return undecided('model');
  }
}

/** Today's counters, read without changing them; null when the store does not answer. */
export async function readFilterUsage(state: BridgeStateApi, accounts: readonly string[]): Promise<FilterUsage | null> {
  const ids = [...new Set(accounts)].filter(isAccountId);
  const keys: QuotaItem['key'][] = [GLOBAL_CALLS, TEST_CALLS, ...ids.flatMap((id) => [accountCalls(id), withheldKey(id)])];
  const used: number[] = [];
  try {
    for (let at = 0; at < keys.length; at += MAX_QUOTA_ITEMS) {
      const r = await stateCall(state, 'consumeQuotas', keys.slice(at, at + MAX_QUOTA_ITEMS).map((key) => ({ key, amount: 0, limit: null })));
      if (!r.allowed) return null;
      used.push(...r.used);
    }
  } catch {
    return null;
  }
  // Read apart: a store that does not know this key yet refuses it, and the other counts still stand.
  const unchecked: number[] | null = await (async () => {
    const out: number[] = [];
    try {
      for (let at = 0; at < ids.length; at += MAX_QUOTA_ITEMS) {
        const r = await stateCall(state, 'consumeQuotas', ids.slice(at, at + MAX_QUOTA_ITEMS).map((id) => ({ key: uncheckedKey(id), amount: 0, limit: null })));
        if (!r.allowed) return null;
        out.push(...r.used);
      }
      return out;
    } catch {
      return null;
    }
  })();
  const byAccount = Object.create(null) as Record<string, { classified: number; withheld: number; unchecked: number | null }>;
  for (const [i, id] of ids.entries()) {
    byAccount[id] = { classified: used[2 + 2 * i] ?? 0, withheld: used[3 + 2 * i] ?? 0, unchecked: unchecked === null ? null : unchecked[i] ?? 0 };
  }
  return { classifiedGlobal: used[0] ?? 0, tests: used[1] ?? 0, accounts: byAccount };
}

/** Workers AI's published prices (developers.cloudflare.com/workers-ai/platform/pricing/, read 2026-12-29). */
export const FREE_NEURONS_PER_DAY = 10_000;
export const USD_PER_1000_NEURONS = 0.011;
const NEURONS_PER_M_TOKENS: Readonly<Record<AiModel, number>> = Object.freeze({ 'clef-flash': 3_455, 'clef-2': 21_818 });
/** An estimate of one call's input: every request asks all seven questions (about 3,600 characters) about one short mail
 *  (a few hundred characters, at most about 1,000), at four to five characters a token. The ticked categories do not change
 *  it. The true number is not measured yet (test/tools/clef-check.mjs reports it). */
export const TOKENS_PER_CALL = 1_000;

export interface BudgetCost {
  /** Calls a day the free allowance covers. */
  readonly freeCalls: number;
  /** The share of the free allowance the budget would use if it were spent: 1 is all of it, above 1 is more than it. */
  readonly freeShare: number;
  /** What the part above the free allowance costs a day on the Workers Paid plan, in US dollars (on the Free plan the calls
   *  fail instead, and the mail is hidden as "could not be checked"). */
  readonly paidUsdPerDay: number;
}
/** What a daily budget of model calls costs if it is all used (pure; an estimate). */
export function budgetCost(model: AiModel, dailyCalls: number, tokensPerCall: number = TOKENS_PER_CALL): BudgetCost {
  const perCall = (NEURONS_PER_M_TOKENS[model] * tokensPerCall) / 1_000_000;
  const neurons = perCall * dailyCalls;
  return {
    freeCalls: Math.floor(FREE_NEURONS_PER_DAY / perCall),
    freeShare: neurons / FREE_NEURONS_PER_DAY,
    paidUsdPerDay: (Math.max(0, neurons - FREE_NEURONS_PER_DAY) / 1_000) * USD_PER_1000_NEURONS,
  };
}
