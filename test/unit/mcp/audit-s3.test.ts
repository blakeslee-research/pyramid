// The audit row's tool column with renamed tools and presets (deploy S3, src/mcp/audit.ts auditRecord(…, called)):
//  - called omitted, or equal to the base's default name: the row is S2's, byte for byte;
//  - otherwise the column is `<base>/<called>`; the decision is the base's (decisionOf keys on the base);
//  - through the tool layer: a preset's write, a preset's refusal before resolution (fixed_by_preset), a renamed tool's
//    write, and the base called directly (S2's row).
import { afterEach, describe, expect, it } from 'vitest';
import { createMcpHandler } from '@modelcontextprotocol/server';
import { BridgeError } from '../../../src/core/errors';
import { toolSurface } from '../../../src/gateway/surface';
import { auditRecord, auditToolColumn } from '../../../src/mcp/audit';
import { buildServer, type ToolDeps } from '../../../src/mcp/server';
import {
  BUILTIN_TOOL_NAMES, parseToolsItems, TOOL_NAME_RE, toolsViewOf, type BuiltinOverride, type BuiltinToolName, type PresetDef, type ToolsView,
} from '../../../src/settings/tools-doc';
import { FAKE_IDS } from '../../fakes/fake-entries';
import { harness, ICLOUD, readRpc, resetSeam, type Harness, type ToolResult } from './helpers';

afterEach(() => resetSeam());

function viewOf(items: { builtin?: Partial<Record<BuiltinToolName, BuiltinOverride>>; presets?: Record<string, PresetDef> }): ToolsView {
  const parsed = parseToolsItems({ builtin: items.builtin ?? {}, presets: items.presets ?? {} });
  if (parsed === null) throw new Error('fixture: the tools items do not parse');
  return toolsViewOf(parsed);
}

async function call(h: Harness, view: ToolsView | null, name: string, args: unknown): Promise<ToolResult> {
  const td: ToolDeps = { deps: h.deps, scope: h.scope, nonce: 'abcdEFGH', surface: toolSurface(view), calledName: name };
  const handler = createMcpHandler(() => buildServer(td), { legacy: 'stateless', responseMode: 'auto' });
  const res = await handler.fetch(new Request('https://bridge.test/mcp', {
    method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
  }));
  return (await readRpc(null, res)).result as ToolResult;
}

const SENT = { gate: { decision: 'send', recipients: ['friend@example.org'] }, disposition: 'sent', messageIdHeader: '<a@b.example>', draftId: null };

describe('auditRecord: the tool column', () => {
  it('called omitted or equal to the base: exactly the S2 row', () => {
    const s2 = auditRecord('mail_send', { to: ['x@example.org'] }, { result: SENT }, 'cid-1', null);
    expect(auditRecord('mail_send', { to: ['x@example.org'] }, { result: SENT }, 'cid-1', null, undefined)).toEqual(s2);
    expect(auditRecord('mail_send', { to: ['x@example.org'] }, { result: SENT }, 'cid-1', null, 'mail_send')).toEqual(s2);
    expect(JSON.stringify(auditRecord('mail_send', { to: ['x@example.org'] }, { result: SENT }, 'cid-1', null, 'mail_send'))).toBe(JSON.stringify(s2));
    expect(s2.tool).toBe('mail_send');
    expect(s2.decision).toBe('send');
  });

  it('another called name: `<base>/<called>`, the decision still the base\'s', () => {
    const r = auditRecord('mail_send', {}, { result: { ...SENT, gate: { decision: 'draft', reason: 'not_allowlisted' } } }, 'cid-2', 'work', 'send_to_accountant');
    expect(r).toMatchObject({ tool: 'mail_send/send_to_accountant', decision: 'draft:not_allowlisted', outcome: 'ok', account: 'work' });
    const refused = auditRecord('calendar_create_event', undefined, { error: new BridgeError('gate_refused', { reason: 'shared_calendar' }) }, 'cid-3', null, 'add_event');
    expect(refused).toMatchObject({ tool: 'calendar_create_event/add_event', decision: 'refused:shared_calendar', outcome: 'gate_refused', targets: [] });
    const removed = auditRecord('mail_update', { ids: [] }, { result: { removeTo: 'archive', results: [] } }, 'cid-4', null, 'tidy');
    expect(removed).toMatchObject({ tool: 'mail_update/tidy', decision: 'remove:archive' });
  });

  it('auditToolColumn: base, base/called; the longest column fits the storage bound', () => {
    expect(auditToolColumn('mail_send')).toBe('mail_send');
    expect(auditToolColumn('mail_send', 'mail_send')).toBe('mail_send');
    expect(auditToolColumn('mail_send', 'x_y')).toBe('mail_send/x_y');
    expect(auditToolColumn('calendar_list_calendars', `a${'b'.repeat(40)}`).length).toBeLessThanOrEqual(512);
    // The documented bound (src/mcp/audit.ts): the longest built-in name (23) + '/' + the longest owner name (41) = 65.
    expect(Math.max(...BUILTIN_TOOL_NAMES.map((n) => n.length))).toBe(23);
    expect('a'.repeat(41)).toMatch(TOOL_NAME_RE);
    expect('a'.repeat(42)).not.toMatch(TOOL_NAME_RE);
    expect(auditToolColumn('calendar_list_calendars', 'a'.repeat(41)).length).toBe(65);
  });
});

describe('through the tool layer', () => {
  const ACCOUNTANT_PRESET: PresetDef = { base: 'mail_send', description: 'Send to the accountant.', fixed: { to: ['friend@example.org'] }, blocked: ['cc', 'bcc'] };

  it('the base called by its default name writes S2\'s row; the same send through a preset differs only by the column suffix', async () => {
    const h = harness();
    const view = viewOf({ presets: { send_to_accountant: ACCOUNTANT_PRESET } });
    await call(h, view, 'mail_send', { ...ICLOUD, to: ['friend@example.org'], subject: 'Hi', body: 'Hello' });
    await call(h, view, 'send_to_accountant', { ...ICLOUD, subject: 'Hi', body: 'Hello' });
    const [direct, preset] = h.state.audit;
    expect(direct!.tool).toBe('mail_send');
    expect(preset!.tool).toBe('mail_send/send_to_accountant');
    const strip = (r: typeof direct): unknown => ({ ...r, at: 0, cid: '', tool: '' });
    expect(strip(preset)).toEqual(strip(direct));
  });

  it('a preset refused before resolution (a fixed key supplied) leaves the fixed small row, with the column suffix', async () => {
    const h = harness();
    const view = viewOf({ presets: { send_to_accountant: ACCOUNTANT_PRESET } });
    const r = await call(h, view, 'send_to_accountant', { ...ICLOUD, to: ['other@example.org'], subject: 'Hi', body: 'Hello' });
    expect(r.isError).toBe(true);
    expect(h.state.audit.map((x) => [x.tool, x.outcome, x.targets, x.decision])).toEqual([['mail_send/send_to_accountant', 'invalid_input', [], null]]);
    expect(h.fake.callsTo('mail', 'send')).toHaveLength(0);
  });

  it('a renamed write tool: `<base>/<new name>`, with the base\'s targets', async () => {
    const h = harness();
    const view = viewOf({ builtin: { mail_draft: { name: 'save_draft' } } });
    const r = await call(h, view, 'save_draft', { ...ICLOUD, to: ['friend@example.org'], subject: 'Hi', body: 'Hello' });
    expect(r.isError).not.toBe(true);
    expect(h.state.audit.map((x) => x.tool)).toEqual(['mail_draft/save_draft']);
    expect(h.state.audit[0]!.targets).toContain(FAKE_IDS.draft);
  });
});
