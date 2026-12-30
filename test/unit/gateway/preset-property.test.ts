// The preset property test (deploy S3, plan proof item 3). Seeded random presets over all 18 category tools, random model
// arguments and a few deployments, through the real library, buildServer and the tool layer over the fake entries. The
// PRODUCTION code is the judge: the base's own zod schema (toolInputSchema), the base called directly, the bindings.
//  (a) if a preset call reaches an entry, the base's schema accepts the merged input;
//  (b) a model value for a fixed or removed key never reaches an entry (the answer is fixed_by_preset);
//  (c) otherwise, the preset call and a direct call of the base with the merged input `{...args, ...fixed}` (in a fresh
//      world) have IDENTICAL recorded effects: entry calls and their arguments, every storage call (quota, idempotency keys
//      and fingerprints, cursors) and audit rows equal apart from the `/<called>` suffix of the tool column, and the same
//      result or error (a preset_value_invalid answer matches the base's invalid_input on the same field);
//  (d) a preset is listed exactly when its base is available (family and a binding with the op, the base's hidden flag
//      ignored), every account it fixes is still visible (B-2; the pool has mixed lists, one visible and one gone) and its
//      fixed selectors leave a target (an independent statement of the rule).
//
// INTEGRATOR: CASES is the local budget; the plan's full budget is 5,000 (I2), with the machine to itself. Above about
// 4,000 cases one file makes more than 10,000 tool calls, and each leaves the uncancellable AbortSignal.timeout timer of
// makeServiceContext active for the whole tool budget; the Workers test runtime allows 10,000 active timers per file
// (see test/fakes/test-deps.ts), so a full-budget run must give AbortSignal.timeout a timer-less stand-in (no case waits
// for the budget) and pass --testTimeout. Integrated S3: 5,000 cases passed that way in about 15 s.
import { createMcpHandler } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import { CALENDAR_TOOLS } from '../../../src/categories/calendar/tools';
import { CONTACTS_TOOLS } from '../../../src/categories/contacts/tools';
import { MAIL_TOOLS } from '../../../src/categories/mail/tools';
import type { Env } from '../../../src/core/env';
import { visibleBindings } from '../../../src/gateway/accounts';
import { toolSurface } from '../../../src/gateway/surface';
import { baseListingJson, blockableKeys, catalogTool, fixableKeys, presetProblem } from '../../../src/gateway/tool-catalog';
import { toolInputSchema, type AnyToolSpec } from '../../../src/gateway/tools';
import { buildServer, type ToolDeps } from '../../../src/mcp/server';
import {
  CATEGORY_TOOL_NAMES, parseToolsItems, toolsViewOf, type BuiltinOverride, type CategoryToolName, type JsonValue, type PresetDef, type ToolsView,
} from '../../../src/settings/tools-doc';
import { FAKE_IDS } from '../../fakes/fake-entries';
import { mulberry32 } from '../config/helpers';
import { harness, readRpc, resetSeam, v2Of, type Harness, type ToolResult } from '../mcp/helpers';

afterEach(() => resetSeam());

const CASES = 400;
const SEED = 0x5e7_9a3c;
const PRESET = 'p_case';

const SPECS: readonly AnyToolSpec[] = [...MAIL_TOOLS, ...CALENDAR_TOOLS, ...CONTACTS_TOOLS];
const specOf = (n: string): AnyToolSpec => SPECS.find((s) => s.name === n)!;

const ME = 'friend@example.org';
const STRANGER = 'stranger@example.net';
const MSG = v2Of(FAKE_IDS.message);
const CAL = v2Of(FAKE_IDS.calendar);
const EVENT = v2Of(FAKE_IDS.event);
const CONTACT = v2Of(FAKE_IDS.contact);

/** Candidate values per argument key: mostly valid, some not (the judge compares errors too). */
const POOL: Readonly<Record<string, readonly unknown[]>> = {
  // B-2: mixed lists (one visible account, one gone) in both orders.
  account: ['icloud', 'icloud', 'nowhere'], accounts: [['icloud'], ['nowhere'], [], ['icloud', 'nowhere'], ['nowhere', 'icloud']],
  tags: [['personal'], ['work'], ['personal', 'work']],
  to: [[ME], [STRANGER], [ME, STRANGER], 'bad'], cc: [[ME], [STRANGER]], bcc: [[STRANGER]], subject: ['Hi', 7], body: ['Hello', ''],
  text: ['invoice'], from: ['a@example.org'], query: ['Ann', ''], id: [MSG, CONTACT, 'm1.legacy'], ids: [[MSG], []], replyToId: [MSG],
  forwardId: [MSG], eventId: [EVENT], calendarId: [CAL, 'nope'], calendarIds: [[CAL]], maxChars: [2000, 50], index: [0, 3], limit: [5, 0],
  folder: ['inbox', 'Archive', 'sent'], moveTo: ['archive', 'drafts'], markRead: [true, false], flagged: [true], trash: [true], remove: [true],
  quoteOriginal: [false], includeSnippets: [false], unreadOnly: [true], flaggedOnly: [true], since: ['2026-01-01', 'yesterday'],
  before: ['2026-12-01'], start: ['2026-11-20T12:00:00Z', '2026-11-20'], end: ['2026-11-20T13:00:00Z'], summary: ['Lunch'], location: ['Cafe'],
  description: ['Notes'], etag: ['"e1"'], recurrenceId: ['2026-11-20T12:00:00Z'], scope: ['this', 'all'], response: ['accepted', 'maybe'],
  changes: [{ summary: 'New' }, {}], fields: [{ fn: 'Ann Example' }, {}], attendees: [[ME], [{ email: ME }]], alarmsMinutesBefore: [[10]],
  transparency: ['opaque'], rrule: ['FREQ=DAILY;COUNT=2'], idempotencyKey: ['k-0001-property', 'k-0002-property'],
};

const pick = <T>(r: () => number, xs: readonly T[]): T => xs[Math.floor(r() * xs.length)]!;
const valueFor = (r: () => number, k: string): unknown => pick(r, POOL[k] ?? ['x', 1, true]);

/** The deployments a case runs in. */
const ENVS: readonly Partial<Env>[] = [{}, {}, { CAP_MAIL_SEND: 'false' }, { CAP_CONTACTS_WRITE: 'false', CAP_CALENDAR_READ: 'false' }];

interface Case { readonly env: Partial<Env>; readonly base: CategoryToolName; readonly preset: PresetDef; readonly hideBase: boolean; readonly args: Record<string, unknown> }

/**
 * A random fitting preset (presetProblem is the judge of fitting) and random model arguments; null when none fits. The base
 * goes round the 18 category tools by attempt (so every base is drawn whatever the pools are; S3 verifier: a random pick
 * over 400 cases missed one base once B-2 changed the account pool).
 */
function makeCase(r: () => number, attempt: number): Case | null {
  const base = CATEGORY_TOOL_NAMES[attempt % CATEGORY_TOOL_NAMES.length]!;
  const blockable = blockableKeys(base);
  const fixed: Record<string, JsonValue> = {};
  const blocked: string[] = [];
  for (const k of fixableKeys(base)) {
    const x = r();
    if (x < 0.3) {
      const v = valueFor(r, k);
      if (presetProblem(base, { [k]: v }, []) === null) fixed[k] = v as JsonValue;
    } else if (x < 0.45 && blockable.includes(k)) {
      blocked.push(k);
    }
  }
  if (Object.keys(fixed).length + blocked.length === 0 || presetProblem(base, fixed, blocked) !== null) return null;
  const json = baseListingJson(catalogTool(base)!) as { properties?: Record<string, unknown> };
  const args: Record<string, unknown> = {};
  for (const k of Object.keys(json.properties ?? {})) {
    if (k === 'cursor') continue;
    const taken = Object.hasOwn(fixed, k) || blocked.includes(k);
    if (r() < (taken ? 0.12 : 0.6)) args[k] = valueFor(r, k);
  }
  return { env: pick(r, ENVS), base, preset: { base, description: 'A preset for the property test.', fixed, blocked }, hideBase: r() < 0.3, args };
}

function viewOf(c: Case): ToolsView {
  const builtin: Partial<Record<CategoryToolName, BuiltinOverride>> = c.hideBase ? { [c.base]: { hidden: true } } : {};
  const parsed = parseToolsItems({ builtin, presets: { [PRESET]: c.preset } });
  if (parsed === null) throw new Error('fixture: the tools items do not parse');
  return toolsViewOf(parsed);
}

async function rpc(td: ToolDeps, method: string, params: Record<string, unknown>): Promise<Record<string, unknown>> {
  const handler = createMcpHandler(() => buildServer(td), { legacy: 'stateless', responseMode: 'auto' });
  const res = await handler.fetch(new Request('https://bridge.test/mcp', {
    method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  }));
  return readRpc(null, res);
}

const tdOf = (h: Harness, view: ToolsView | null, calledName?: string): ToolDeps => ({
  deps: h.deps, scope: h.scope, nonce: 'abcdEFGH', surface: toolSurface(view), ...(calledName !== undefined ? { calledName } : {}),
});

/**
 * (d)'s independent statement: the base's family and a binding with its op; every fixed account (the fixed `account`, each
 * of the fixed `accounts`) is one the grant sees in some category (B-2: else every call fails as a whole); the fixed
 * selectors leave a target.
 */
function expectListed(h: Harness, c: Case): boolean {
  const spec = specOf(c.base);
  if (!spec.legacyFamilies.some((f) => h.deps.cfg.effective[f] === true)) return false;
  const fx = c.preset.fixed as Record<string, unknown>;
  const seen = new Set(visibleBindings(h.deps, { tags: '*' }).map((b) => b.account));
  if (Object.hasOwn(fx, 'account') && !seen.has(fx.account as string)) return false;
  if (Object.hasOwn(fx, 'accounts') && !(fx.accounts as string[]).every((a) => seen.has(a))) return false;
  return visibleBindings(h.deps, { tags: '*' }, spec.category).some((b) => b.ops[spec.op] === true
    && (!Object.hasOwn(fx, 'account') || b.account === fx.account)
    && (!Object.hasOwn(fx, 'accounts') || (fx.accounts as string[]).includes(b.account))
    && (!Object.hasOwn(fx, 'tags') || b.tags.some((t) => (fx.tags as string[]).includes(t))));
}

/** Every storage call, as comparable JSON; the audit row's tool column without the called suffix and its time dropped. */
function storage(h: Harness, from: number): string[] {
  return h.state.calls.slice(from).map((c) => {
    if (c.method !== 'recordAudit') return JSON.stringify([c.method, c.args]);
    const row = { ...(c.args[0] as Record<string, unknown>) };
    if (typeof row.tool === 'string') row.tool = row.tool.split('/')[0];
    return JSON.stringify([c.method, [row]]);
  });
}

function errorOf(m: Record<string, unknown>): Record<string, unknown> | null {
  const r = m.result as ToolResult | undefined;
  if (r?.isError !== true) return null;
  try {
    return (JSON.parse(r.content[0]!.text) as { error: Record<string, unknown> }).error;
  } catch {
    return { text: r.content[0]!.text };
  }
}

describe('preset property test (seeded; the production code is the judge)', () => {
  it(`${CASES} random presets over the 18 category tools: (a) (b) (c) (d)`, async () => {
    const r = mulberry32(SEED);
    const counts = { cases: 0, listed: 0, unlisted: 0, refusedFixed: 0, reached: 0, compared: 0, presetValueInvalid: 0 };
    const bases = new Set<string>();
    for (let i = 0; counts.cases < CASES && i < CASES * 20; i++) {
      const c = makeCase(r, i);
      if (c === null) continue;
      counts.cases++;
      bases.add(c.base);
      const at = `case ${counts.cases}: ${JSON.stringify(c)}`;
      const view = viewOf(c);

      // ----- (d) the listing -----
      const a = harness({ env: c.env });
      const listed = ((await rpc(tdOf(a, view), 'tools/list', {})).result as { tools: { name: string }[] }).tools.map((t) => t.name);
      const want = expectListed(a, c);
      expect(listed.includes(PRESET), `(d) ${at}`).toBe(want);
      if (c.hideBase) expect(listed, `(hidden base) ${at}`).not.toContain(c.base);
      if (!want) {
        counts.unlisted++;
        resetSeam();
        continue;
      }
      counts.listed++;

      // ----- the preset call (storage calls counted from here: the listing above is not part of the call) -----
      const s0 = a.state.calls.length;
      const e0 = a.fake.calls.length;
      const got = await rpc(tdOf(a, view, PRESET), 'tools/call', { name: PRESET, arguments: c.args });
      expect(got.error, at).toBeUndefined();
      const supplied = [...Object.keys(c.preset.fixed), ...c.preset.blocked].filter((k) => Object.hasOwn(c.args, k));
      const merged = { ...c.args, ...c.preset.fixed };

      // (a) reaching an entry means the base's own schema accepts the merged input.
      if (a.fake.calls.length > e0) {
        counts.reached++;
        expect(toolInputSchema(specOf(c.base)).safeParse(merged).success, `(a) ${at}`).toBe(true);
      }
      // (b) a supplied fixed or removed key never reaches an entry.
      if (supplied.length > 0) {
        counts.refusedFixed++;
        expect(a.fake.calls.length, `(b) ${at}`).toBe(e0);
        expect(errorOf(got), `(b) ${at}`).toMatchObject({ code: 'invalid_input', reason: 'fixed_by_preset' });
        expect(supplied, `(b) ${at}`).toContain(errorOf(got)!.field);
        resetSeam();
        continue;
      }

      // ----- (c) the base called directly with the merged input, in a fresh world -----
      const presetCalls = JSON.stringify(a.fake.calls.slice(e0));
      const presetStorage = storage(a, s0);
      const presetError = errorOf(got);
      const presetResult = JSON.stringify(got.result);
      resetSeam();
      const b = harness({ env: c.env });
      const direct = await rpc(tdOf(b, null, c.base), 'tools/call', { name: c.base, arguments: merged });
      counts.compared++;
      expect(JSON.stringify(b.fake.calls), `(c) entry calls ${at}`).toBe(presetCalls);
      expect(storage(b, 0), `(c) storage ${at}`).toEqual(presetStorage);
      const directError = errorOf(direct);
      if (presetError !== null && presetError.reason === 'preset_value_invalid') {
        counts.presetValueInvalid++;
        expect(directError, `(c) ${at}`).toMatchObject({ code: 'invalid_input' });
        expect(String(directError!.field ?? '').split('.')[0], `(c) ${at}`).toBe(presetError.field);
      } else {
        expect(JSON.stringify(direct.result), `(c) result ${at}`).toBe(presetResult);
      }
      resetSeam();
    }
    expect(counts.cases).toBe(CASES);
    expect(bases.size).toBe(18);
    expect(counts.listed).toBeGreaterThan(CASES / 4);
    expect(counts.unlisted).toBeGreaterThan(0);
    expect(counts.refusedFixed).toBeGreaterThan(CASES / 20);
    expect(counts.compared).toBeGreaterThan(CASES / 5);
    expect(counts.reached).toBeGreaterThan(CASES / 20);
  });
});
