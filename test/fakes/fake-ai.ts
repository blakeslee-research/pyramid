// A fake Workers AI binding (`env.AI`) for the mail filter's tests. No test calls the real model.
//
//   const ai = new FakeAi({ seed: 7 });                              // scores are a seeded function of the text
//   const ai = new FakeAi({ score: (id, s) => /bank/i.test(s.subject) && id === 'financial' ? 0.9 : 0.02 });
//   ai.failNext('busy');                                             // the next call throws "3040: Capacity temporarily ..."
//   ai.answerNext('extra_answer');                                   // the next call returns a malformed answer
//   const ai = FakeAi.forbidden();                                   // any call throws and is counted: the filter must be off
//
// ANSWERS have the published shape of the Clef models (developers.cloudflare.com/workers-ai/models/clef-flash/
// schema-output.json, read 2026-12-30): {model, answers: {<id>: {type:'noul', noul}}, usage: {input_tokens, output_tokens}}.
// REQUESTS are checked against the published input schema: a request the real service would refuse throws here too.
// Every request is copied when it is made, so the log is what was sent.
import type { AiBinding } from '../../src/gateway/mail-filter/types';

export interface FakeAiState { readonly from: string; readonly subject: string; readonly preview: string }
export interface FakeAiCall {
  readonly model: string;
  readonly input: { readonly model: string; readonly state: FakeAiState; readonly questions: Readonly<Record<string, { readonly type: string; readonly instructions: string; readonly criteria?: unknown }>> };
  readonly options: unknown;
}

/** What a call can throw: the documented codes and messages (platform/errors/), the undocumented rate-limit text, and errors
 *  that carry their code in other ways, because the binding's own error format is not documented. */
export const AI_FAILURES = {
  no_such_model: () => new Error('5007: No such model @cf/cloudflare/clef-flash or task'),
  invalid_model: () => new Error('3042: The model name is invalid'),
  deprecated: () => new Error('5028: @cf/cloudflare/clef-flash was deprecated on 2027-01-01.'),
  too_large: () => new Error('3006: Request is too large'),
  incomplete: () => new Error('3003: Request is missing headers or body: questions'),
  upstream_timeout: () => new Error('3007: Request timeout'),
  aborted: () => new Error('3008: Request was aborted'),
  paid_plan: () => new Error('5035: This model requires a Workers Paid plan.'),
  quota: () => new Error("3036: You have used up your daily free allocation of 10,000 neurons. Please upgrade to Cloudflare's Workers Paid plan if you would like to continue usage."),
  quota_text_only: () => new Error('You have used up your daily free allocation of 10,000 neurons.'),
  quota_code_member: () => Object.assign(new Error('Too many requests'), { code: 3036 }),
  busy: () => new Error('3040: Capacity temporarily exceeded, please try again.'),
  busy_text_only: () => new Error('Capacity temporarily exceeded, please try again.'),
  busy_code_member: () => Object.assign(new Error('InferenceUpstreamError'), { code: '3040' }),
  rate_limit: () => new Error('429: rate limited, 500 requests per minute'),
  unknown: () => new Error('InferenceUpstreamError: something went wrong'),
  not_an_error: () => 'thrown text',
  nothing: () => undefined,
  hostile_error: () => Object.defineProperty({}, 'message', { get() { throw new Error('getter'); } }),
} as const satisfies Record<string, () => unknown>;
export type AiFailure = keyof typeof AI_FAILURES;

type Answers = Record<string, unknown>;
interface Answer { model: string; answers: Answers; usage: { input_tokens: number; output_tokens: number } }
const first = (a: Answer): string => Object.keys(a.answers)[0]!;
const withFirst = (a: Answer, v: unknown): unknown => ({ ...a, answers: { ...a.answers, [first(a)]: v } });

/** Every way an answer can be wrong, made from a right one. */
export const MALFORMED_ANSWERS = {
  undefined: () => undefined,
  null: () => null,
  text: () => 'I think this email is harmless.',
  json_text: (a: Answer) => JSON.stringify(a),
  array: (a: Answer) => [a],
  empty_object: () => ({}),
  no_answers: (a: Answer) => ({ model: a.model, usage: a.usage }),
  answers_null: (a: Answer) => ({ ...a, answers: null }),
  answers_array: (a: Answer) => ({ ...a, answers: Object.values(a.answers) }),
  no_model: (a: Answer) => ({ answers: a.answers, usage: a.usage }),
  wrong_model: (a: Answer) => ({ ...a, model: 'clef' }),
  other_model: (a: Answer) => ({ ...a, model: a.model === 'clef-2' ? 'clef-flash' : 'clef-2' }),
  missing_answer: (a: Answer) => ({ ...a, answers: Object.fromEntries(Object.entries(a.answers).slice(1)) }),
  missing_instruction_like: (a: Answer) => ({ ...a, answers: Object.fromEntries(Object.entries(a.answers).filter(([k]) => k !== 'instruction_like')) }),
  extra_answer: (a: Answer) => ({ ...a, answers: { ...a.answers, harmless: { type: 'noul', noul: 1 } } }),
  extra_member: (a: Answer) => withFirst(a, { type: 'noul', noul: 0.1, confidence: 0.9 }),
  no_type: (a: Answer) => withFirst(a, { noul: 0.1 }),
  wrong_type: (a: Answer) => withFirst(a, { type: 'score', noul: 0.1 }),
  choice_answer: (a: Answer) => withFirst(a, { type: 'choice', choice: 'no', probabilities: { yes: 0.1, no: 0.9 }, confidence: 0.9 }),
  bare_number: (a: Answer) => withFirst(a, 0.1),
  answer_null: (a: Answer) => withFirst(a, null),
  nan: (a: Answer) => withFirst(a, { type: 'noul', noul: NaN }),
  infinity: (a: Answer) => withFirst(a, { type: 'noul', noul: Infinity }),
  negative: (a: Answer) => withFirst(a, { type: 'noul', noul: -0.01 }),
  above_one: (a: Answer) => withFirst(a, { type: 'noul', noul: 1.01 }),
  number_as_text: (a: Answer) => withFirst(a, { type: 'noul', noul: '0.1' }),
  boolean: (a: Answer) => withFirst(a, { type: 'noul', noul: false }),
} as const satisfies Record<string, (a: Answer) => unknown>;
export type MalformedAnswer = keyof typeof MALFORMED_ANSWERS;

/** FNV-1a: a small stable hash, so a seeded score is a fixed function of (seed, question, text). */
function hash(s: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 0x01000193) >>> 0;
  return h;
}
/** The seeded score of one question about one text: 0 to 1, in hundredths. */
export function seededScore(seed: number, id: string, state: FakeAiState): number {
  return (hash(JSON.stringify([seed, id, state.from, state.subject, state.preview])) % 101) / 100;
}

export interface FakeAiOptions {
  /** Scores from seededScore with this seed (default 1), unless `score` is given. */
  seed?: number;
  /** The score of one question about one text. */
  score?: (id: string, state: FakeAiState) => number;
  /** Waits this long (real or fake timers) before it answers. */
  delayMs?: number;
}

type Step = { readonly kind: 'fail'; readonly make: () => unknown } | { readonly kind: 'answer'; readonly make: (a: Answer) => unknown } | { readonly kind: 'hang' };

export class FakeAi implements AiBinding {
  /** Every call, in order (refused and failing ones included). */
  readonly calls: FakeAiCall[] = [];
  /** Most calls in flight at once. */
  peak = 0;
  #inFlight = 0;
  #steps: Step[] = [];
  #always: Step | null = null;
  #forbidden = false;

  constructor(private readonly o: FakeAiOptions = {}) {}

  /** A binding that must never be used: any call throws (and is counted in `calls`). */
  static forbidden(): FakeAi {
    const ai = new FakeAi();
    ai.#forbidden = true;
    return ai;
  }

  /** The next `times` calls throw this. */
  failNext(failure: AiFailure | (() => unknown), times = 1): this {
    const make = typeof failure === 'function' ? failure : AI_FAILURES[failure];
    for (let i = 0; i < times; i++) this.#steps.push({ kind: 'fail', make });
    return this;
  }
  /** The next `times` calls return this malformed answer. */
  answerNext(answer: MalformedAnswer | ((a: Answer) => unknown), times = 1): this {
    const make = typeof answer === 'function' ? answer : MALFORMED_ANSWERS[answer];
    for (let i = 0; i < times; i++) this.#steps.push({ kind: 'answer', make });
    return this;
  }
  /** The next `times` calls never answer (the classifier's own timer ends them). */
  hangNext(times = 1): this {
    for (let i = 0; i < times; i++) this.#steps.push({ kind: 'hang' });
    return this;
  }
  /** Every call from now on throws this; null: answers again. */
  failAlways(failure: AiFailure | (() => unknown) | null): this {
    this.#always = failure === null ? null : { kind: 'fail', make: typeof failure === 'function' ? failure : AI_FAILURES[failure] };
    return this;
  }

  async run(model: string, input: unknown, options?: unknown): Promise<unknown> {
    const call = structuredClone({ model, input, options }) as FakeAiCall;
    this.calls.push(call);
    if (this.#forbidden) throw new Error('fake-ai: the model must not be called here');
    this.#inFlight += 1;
    this.peak = Math.max(this.peak, this.#inFlight);
    try {
      const refused = requestProblem(call);
      if (refused !== null) throw new Error(`3003: fake-ai refused the request: ${refused}`);
      const delay = this.o.delayMs;
      if (delay !== undefined) await new Promise<void>((resolve) => { setTimeout(resolve, delay); });
      else await Promise.resolve();
      const step = this.#steps.shift() ?? this.#always;
      if (step?.kind === 'hang') return await new Promise<never>(() => {});
      if (step?.kind === 'fail') throw step.make();
      const answer = this.#answer(call);
      return step?.kind === 'answer' ? step.make(answer) : answer;
    } finally {
      this.#inFlight -= 1;
    }
  }

  #answer(call: FakeAiCall): Answer {
    const { state, questions } = call.input;
    const score = this.o.score ?? ((id: string, s: FakeAiState): number => seededScore(this.o.seed ?? 1, id, s));
    const answers = Object.fromEntries(Object.keys(questions).map((id) => [id, { type: 'noul', noul: score(id, state) }]));
    return { model: call.input.model, answers, usage: { input_tokens: Math.ceil(JSON.stringify(call.input).length / 4), output_tokens: 1 } };
  }
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** What the published input schema refuses in a request, else null. */
function requestProblem(call: FakeAiCall): string | null {
  const input: unknown = call.input;
  if (!isRecord(input)) return 'the input is not an object';
  if (input.model !== 'clef-flash' && input.model !== 'clef-2') return 'model';
  if (call.model !== `@cf/cloudflare/${input.model}`) return 'the model id and the body name different models';
  if (input.state === undefined) return 'state';
  if (!isRecord(input.questions)) return 'questions';
  const ids = Object.keys(input.questions);
  if (ids.length < 1 || ids.length > 64) return 'number of questions';
  for (const id of ids) {
    const q = input.questions[id];
    if (!/^[A-Za-z0-9_.-]{1,100}$/.test(id) || !isRecord(q)) return 'question id';
    if (q.type !== 'noul' || typeof q.instructions !== 'string' || q.instructions === '') return `question ${id}`;
    if (q.criteria !== undefined && (!isRecord(q.criteria) || Object.keys(q.criteria).some((k) => k !== 'true' && k !== 'false'))) return `criteria of ${id}`;
  }
  return null;
}
