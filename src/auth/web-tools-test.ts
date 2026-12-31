// The test button of a web tool (S4): runs the SAVED definition, also while it is switched off, with the values the owner
// typed. It is the very run Claude's calls take (src/gateway/web-tools/run.ts): the same validation, the same limits and the
// same audit row, and the answer is rendered exactly as Claude would get it. A tool that changes things runs only with the
// "really run it" box ticked. Nothing is stored here and nothing typed or answered is logged.
import type { AppDeps } from '../core/context';
import { randomToken } from '../core/crypto';
import { toToolError } from '../core/errors';
import { runWebTool } from '../gateway/web-tools/run';
import { renderWebSuccess } from '../mcp/render';
import type { WebTool } from '../settings/web-doc';
import type { WebTestResultView, WebTestView } from './pages/types';

export const REALLY_REASON = 'This tool can change things at the service. Tick “Really run it” and run it again. Nothing was sent.';

/** The values the test form posted, by argument (fields `test.<argument>`; CRLF read as LF). */
export function testValues(tool: Pick<WebTool, 'args'>, params: URLSearchParams): Record<string, string> {
  const out: Record<string, string> = {};
  for (const a of tool.args) out[a.key] = (params.get(`test.${a.key}`) ?? '').replace(/\r\n/g, '\n');
  return out;
}

const NUMBER_RE = /^-?(?:0|[1-9][0-9]{0,14})(?:\.[0-9]{1,10})?$/;

/** The typed strings as the arguments Claude would pass. An empty field is left out; what does not fit its type stays a
 *  string, which the run's own validation then refuses. */
export function testArguments(tool: Pick<WebTool, 'args'>, values: Readonly<Record<string, string>>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const a of tool.args) {
    const v = values[a.key] ?? '';
    if (v === '') continue;
    if ((a.type === 'integer' || a.type === 'number') && NUMBER_RE.test(v.trim())) out[a.key] = Number(v.trim());
    else if (a.type === 'boolean' && (v === 'true' || v === 'false')) out[a.key] = v === 'true';
    else out[a.key] = v;
  }
  return out;
}

/** The test box of a saved tool as the editor shows it. */
export function testBoxView(tool: WebTool, values: Readonly<Record<string, string>> = {},
  result: WebTestResultView | null = null, reasons: readonly string[] = []): WebTestView {
  return {
    id: tool.id, name: tool.name, host: tool.host, enabled: tool.enabled, effect: tool.effect,
    args: tool.args.map((a) => ({
      key: a.key, type: a.type, required: a.required, description: a.description, choices: a.type === 'choice' ? a.choices : [],
      value: values[a.key] ?? '',
    })),
    result, reasons,
  };
}

/** Why a call was refused or got no answer, in the owner's words. */
export function testFailure(code: string, reason: string | undefined, field: string | undefined, message: string): string {
  if (code === 'invalid_input') return field === undefined ? 'A value is not accepted. Nothing was sent.' : `The value for ${field} is not accepted. Nothing was sent.`;
  if (code === 'disabled' && reason === 'web_key_missing') return 'No key is stored for this tool, so nothing was sent. Type the key in the form below and save it.';
  if (code === 'disabled' && reason === 'web_host_refused') return 'Pyramid does not allow this host, so nothing was sent. Change the address.';
  if (code === 'rate_limited') return 'This tool has had too many calls in this minute. Nothing was sent. Wait a moment and try again.';
  if (code === 'daily_cap_reached') {
    return reason === 'web_all_day' ? 'All web tools together have reached their limit of calls for today (UTC). Nothing was sent.'
      : 'This tool has reached its limit of calls for today (UTC). Nothing was sent.';
  }
  const timedOut = reason === 'timeout' ? 'The service did not answer in time.'
    : reason === 'redirect_rejected' ? 'The service answered with a redirect, which is never followed. Check the address.'
      : 'The service could not be reached.';
  if (code === 'upstream_unavailable') return timedOut;
  if (code === 'outcome_unknown') return `${timedOut} The request may have been sent, so it may or may not have taken effect. Check at the service before running it again.`;
  return message;
}

export interface WebTestContext {
  deps: AppDeps;
  cid: string;
  /** The daily limit of all web tools together (WebView.dailyCalls). */
  dailyCalls: number | null;
}

/** One press of the test button: the box to show afterwards. */
export async function runWebTest(tool: WebTool, params: URLSearchParams, ctx: WebTestContext): Promise<WebTestView> {
  const values = testValues(tool, params);
  if (tool.effect === 'change' && params.get('really') !== '1') return testBoxView(tool, values, null, [REALLY_REASON]);
  const started = ctx.deps.now();
  const took = (): number => Math.max(0, ctx.deps.now() - started);
  try {
    const result = await runWebTool(tool, testArguments(tool, values), { deps: ctx.deps, cid: ctx.cid, dailyCalls: ctx.dailyCalls, source: 'panel' });
    const ms = took();
    const rendered = renderWebSuccess(result, randomToken(6));
    const first = rendered.content[0];
    return testBoxView(tool, values, {
      outcome: 'answer', status: result.status, ms,
      headline: result.ok ? `The service answered with status ${result.status}.`
        : `The service answered with status ${result.status}, so the call did not succeed.`,
      answer: first !== undefined && first.type === 'text' ? indented(first.text) : '',
    });
  } catch (e) {
    const { error } = toToolError(e, ctx.cid);
    const field = 'field' in error && typeof error.field === 'string' ? error.field : undefined;
    return testBoxView(tool, values, {
      outcome: 'refused', status: null, ms: took(), headline: testFailure(error.code, error.reason, field, error.message), answer: '',
    });
  }
}

/** The result's JSON text with line breaks, for reading; anything else as it is. */
function indented(text: string): string {
  try {
    return JSON.stringify(JSON.parse(text), null, 2);
  } catch {
    return text;
  }
}
