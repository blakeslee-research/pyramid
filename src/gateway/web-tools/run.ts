// One call of a web tool (S4), from the raw arguments to the result, for Claude (register.ts) and for the owner's test button
// (src/auth/web-tools-test.ts). The order is the point of this module:
//   1. validate the arguments (webInputSchema) and build the request (buildWebRequest); nothing is counted for a bad call;
//   2. a tool that needs a key and has none, or a missing web egress, is refused; nothing is counted;
//   3. idempotency (a `change` tool called with a key): a known key answers from the record and sends nothing;
//   4. charge: the tool's minute counter, then its day and the day of all web tools together in one transaction. Charged
//      before sending and never given back; a counter that cannot be written refuses the call (R10);
//   5. send, once (createWebEgress: every security rule about the request and the key is enforced there);
//   6. shape the answer: a 4xx or 5xx is a result; the text is untrusted, already safe text from the egress, cut to `maxChars`;
//   7. one audit row, whatever happened (R11), and one `web_tool` log line. Neither carries a value, the key or the answer.
//
// The only module that names the web quota keys and that uses AppDeps.webEgress.
import { untrusted, type UntrustedText } from '../../core/content';
import type { WebHttpResponse } from '../../core/egress';
import { BridgeError, toToolError } from '../../core/errors';
import { withIdempotency } from '../../core/idempotency';
import { stateCall, type BridgeStateApi, type QuotaItem } from '../../core/state';
import { webAuditRecord } from '../../mcp/audit';
import { parseToolInput } from '../../mcp/schemas';
import type { WebTool } from '../../settings/web-doc';
import { isWebToolId, MAX_QUOTA_ITEMS } from '../../state/state-keys';
import { buildWebRequest, WEB_CALL_TIMEOUT_MS, WEB_READ_MAX_BYTES, webInputSchema } from './request';
import type { BuiltWebRequest, WebRunContext, WebToolResult, WebUsage } from './types';

export { buildWebRequest, webInputSchema } from './request';

/** Characters kept of an answer that is not 2xx. */
export const WEB_ERROR_BODY_CHARS = 2_000;

export const WEB_KEY_REFUSED_NOTE = 'The service refused the access. The owner should check this web tool\'s key on the owner page.';
export const WEB_NOT_TEXT_NOTE = 'The service answered with something that is not text, so its content was not read.';
export const WEB_BODY_LOST_NOTE = 'The service answered with this status, but the rest of its answer could not be read. Do not send the request again only for that.';
export const WEB_REPLAY_NOTE = 'This idempotencyKey was used before: the request was not sent again. This is the status of the first call; its answer is not kept. '
  + 'To send the request anew, use another idempotencyKey.';

const DAY_ALL: QuotaItem['key'] = 'web-calls@g';
const dayOf = (id: string): QuotaItem['key'] => `web-calls@w:${id}`;

function errName(e: unknown): string {
  return e instanceof Error ? e.constructor.name : typeof e;
}

/** R10: the minute, then the two days; resolves when the call may be sent. */
async function charge(tool: WebTool, ctx: WebRunContext): Promise<void> {
  const { state, log, now } = ctx.deps;
  const unavailable = (e: unknown): BridgeError => {
    log.error('quota', { cid: ctx.cid, reason: dayOf(tool.id), errName: errName(e) });
    return new BridgeError('internal', { reason: 'state_unavailable' });
  };
  let minute: { allowed: boolean };
  try {
    minute = await stateCall(state, 'consumeQuota', `web-minute@w:${tool.id}`, 1, tool.perMinute, 'minute');
  } catch (e) {
    throw unavailable(e);
  }
  if (minute?.allowed !== true) {
    throw new BridgeError('rate_limited', { reason: 'web_tool_minute', limit: tool.perMinute, retryAfterSec: 60 - (Math.floor(now() / 1000) % 60) });
  }
  let day: Awaited<ReturnType<BridgeStateApi['consumeQuotas']>>;
  try {
    day = await stateCall(state, 'consumeQuotas', [
      { key: dayOf(tool.id), amount: 1, limit: tool.dailyLimit },
      { key: DAY_ALL, amount: 1, limit: ctx.dailyCalls },
    ]);
  } catch (e) {
    throw unavailable(e);
  }
  if (day?.allowed === true) return;
  if (day?.allowed !== false) throw unavailable(day);
  throw new BridgeError('daily_cap_reached', { reason: day.index === 0 ? 'web_tool_day' : 'web_all_day', limit: day.limit });
}

/** The untrusted text of an answer. The egress has converted and scrubbed it (R8): nothing here may transform it, only cut. */
function bodyOf(res: WebHttpResponse, maxChars: number): UntrustedText {
  const body = untrusted(res.text, maxChars);
  return res.cut ? { ...body, truncated: true } : body;
}

function resultOf(tool: WebTool, res: WebHttpResponse): WebToolResult {
  const ok = res.status >= 200 && res.status <= 299;
  const refused = (res.status === 401 || res.status === 403) && tool.auth.kind !== 'none';
  const notes = [
    ...(refused ? [WEB_KEY_REFUSED_NOTE] : []),
    ...(res.bodyProblem === 'type' ? [WEB_NOT_TEXT_NOTE] : res.bodyProblem !== null ? [WEB_BODY_LOST_NOTE] : []),
  ];
  return {
    service: tool.host, status: res.status, ok, contentType: res.contentType,
    body: bodyOf(res, ok ? tool.maxChars : Math.min(tool.maxChars, WEB_ERROR_BODY_CHARS)),
    ...(notes.length > 0 ? { note: notes.join(' ') } : {}),
  };
}

/** Steps 4 to 6. */
async function chargeAndSend(tool: WebTool, built: BuiltWebRequest, ctx: WebRunContext): Promise<WebToolResult> {
  const egress = ctx.deps.webEgress;
  if (egress === undefined) throw new BridgeError('disabled', { reason: 'web_egress_missing' });
  await charge(tool, ctx);
  // From here the request may leave, and with it a change may happen.
  try {
    const res = await egress.send({
      tool: { id: tool.id, host: tool.host, auth: tool.auth }, method: tool.method,
      path: built.path, headers: built.headers, body: built.body,
      timeoutMs: WEB_CALL_TIMEOUT_MS, maxResponseBytes: WEB_READ_MAX_BYTES,
    });
    // The status arrived but the answer did not. A reading call has nothing to show; for a change the status is the outcome.
    if (tool.effect === 'read' && (res.bodyProblem === 'timeout' || res.bodyProblem === 'network')) {
      throw new BridgeError('upstream_unavailable', { reason: res.bodyProblem });
    }
    return resultOf(tool, res);
  } catch (e) {
    // For a change only a BridgeError other than upstream_unavailable says what happened (the egress throws those before it
    // sends). Anything else, an unexpected throw included, may follow a sent request: unknown, so it is never sent again.
    if (tool.effect === 'change' && !(e instanceof BridgeError && e.code !== 'upstream_unavailable')) {
      const reason = e instanceof BridgeError ? e.detail.reason : undefined;
      throw new BridgeError('outcome_unknown', reason === undefined ? {} : { reason });
    }
    throw e;
  }
}

/** Step 3: what an idempotency record keeps of a call: never the service's answer. */
interface KeptOutcome { status: number; ok: boolean }

/** The record is bound to the exact request (not the arguments), so a key used again after the owner changed the tool is refused, never replayed. */
async function sendOnce(tool: WebTool, input: Record<string, unknown>, built: BuiltWebRequest, ctx: WebRunContext): Promise<WebToolResult> {
  const given = tool.effect === 'change' ? input.idempotencyKey : undefined;
  const key = typeof given === 'string' ? `web/${tool.id}:${given}` : undefined;
  const fresh: { result?: WebToolResult } = {};
  const kept = await withIdempotency<KeptOutcome>(ctx.deps.state, key, `web/${tool.id}`, { host: tool.host, method: tool.method, ...built }, async () => {
    const result = await chargeAndSend(tool, built, ctx);
    fresh.result = result;
    return { status: result.status, ok: result.ok };
  });
  return fresh.result ?? {
    service: tool.host, status: kept.status, ok: kept.ok, contentType: null, body: untrusted('', 0), note: WEB_REPLAY_NOTE,
  };
}

/**
 * Runs `tool` with raw arguments (see the header). Throws BridgeError: invalid_input{field, reason}; disabled{web_tool_off |
 * web_egress_missing | web_key_missing | web_host_refused}; rate_limited; daily_cap_reached{web_tool_day | web_all_day};
 * upstream_unavailable{timeout | network | redirect_rejected}, which for a `change` tool is outcome_unknown with the same
 * reason; in_progress and outcome_unknown from an idempotency record; internal.
 */
export async function runWebTool(tool: WebTool, args: unknown, ctx: WebRunContext): Promise<WebToolResult> {
  const { deps, cid } = ctx;
  const startedAt = Date.now();
  let input: Record<string, unknown> | undefined;
  let outcome: { result?: WebToolResult; error?: unknown };
  try {
    if (!tool.enabled && ctx.source !== 'panel') throw new BridgeError('disabled', { reason: 'web_tool_off' });
    const parsed = parseToolInput(webInputSchema(tool), args);
    input = parsed;
    const built = buildWebRequest(tool, parsed);
    if (deps.webEgress === undefined) throw new BridgeError('disabled', { reason: 'web_egress_missing' });
    if (tool.auth.kind !== 'none' && tool.keyRef === null) throw new BridgeError('disabled', { reason: 'web_key_missing' });
    outcome = { result: await sendOnce(tool, parsed, built, ctx) };
  } catch (error) {
    outcome = { error };
  }
  const name = { tool: 'web', called: tool.name };
  try {
    await deps.state.recordAudit(webAuditRecord(tool, input, outcome, cid, ctx.source));
  } catch (e) {
    // As for every tool: a row that cannot be written never changes the answer of a call that already happened.
    deps.log.warn('audit', { cid, ...name, errName: errName(e) });
  }
  const line = { cid, ...name, decision: ctx.source, durMs: Date.now() - startedAt };
  if (outcome.result !== undefined) {
    deps.log.info('web_tool', { ...line, status: outcome.result.status, code: 'ok' });
    return outcome.result;
  }
  const { error } = toToolError(outcome.error, cid);
  deps.log.warn('web_tool', { ...line, code: error.code, ...(error.reason !== undefined ? { reason: error.reason } : {}) });
  throw outcome.error;
}

/** Today's counters of `tools` (ids) and of all web tools together, read without changing them; null when the store does not answer. */
export async function readWebUsage(state: BridgeStateApi, tools: readonly { readonly id: string }[]): Promise<WebUsage | null> {
  const ids = [...new Set(tools.map((t) => t.id))].filter(isWebToolId);
  const keys = [DAY_ALL, ...ids.map(dayOf)];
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
  return { global: used[0] ?? 0, tools: new Map(ids.map((id, i) => [id, used[i + 1] ?? 0])) };
}
