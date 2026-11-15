// The published tool list is pinned byte for byte (D4c-mail plan §2.5 "Proof", 2). Clients cache `tools/list`, so a
// published input schema, description, title or annotation must not change by accident. The mail tools VALIDATE with
// schemas that also accept v2 ids (src/mcp/schemas.ts) but PUBLISH their v1-only listing twins
// (BridgeToolSpec.listing), so the answer below is exactly the answer of the code before the v2 decoder existed.
//
// WHAT IS PINNED. The complete `tools/list` result (every tool's name, title, description, input schema and annotations,
// in order) as JSON.stringify of the parsed result, for three requests: (A) a 2026-07-28 request with every iCloud family
// on (the unit-test configuration), (B) the same with both linked work accounts enabled (their account list changes two
// mail descriptions), (C) a 2025-06-18 request (the legacy codec's `{tools}` result). Each answer has a SHA-256 checksum;
// answer A also has a readable digest per tool (title, hints R/D/I/O, input property names, 16 hex of the tool's JSON).
// The pins were computed once from the code at HEAD 20dd784 (before the decoder), with this file's own requests.
//
// UPDATING IT DELIBERATELY. A change to a published schema or text is a client-visible change: make it on purpose, say
// so in the commit, then run this file, copy the `now` checksum and the per-tool digest the failure prints, and replace
// the pins below in the same commit. Never update a pin to make an unexplained difference go away.
import { McpServer } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import { z } from 'zod';
import { sha256Hex } from '../../../src/core/crypto';
import { ID_PATTERNS } from '../../../src/core/ids';
import { registerBridgeTool, type ToolDeps } from '../../../src/mcp/server';
import { LINKED_ENV } from '../../fakes/fake-linked';
import { ALL_TOOLS, harness, LEGACY, listTools, post, readRpc, resetSeam } from './helpers';

afterEach(() => resetSeam());

// 2026-11-15, deliberate change (deploy step "unsubscribe and message bodies"): the mail_get DESCRIPTION was rewritten
// to say what mail_get now returns (the unsubscribe field, the omitted-link marker, the start and end of a long body
// joined by the middle marker, bodySource choosing the HTML version) and that the server never opens or acts on the
// unsubscribe addresses. Only A, B, C and the mail_get digest moved (6298e19fd0da2cff → 86602747e624b4b6); every
// other tool's digest and every input schema (mail_get's included) are unchanged.
// 2026-11-15, second deliberate change, same step: the mail_get description now (1) lists the six notes the server
// writes into a body as the only ones, and says that everything else in a body and every other text of the email,
// unsubscribe included, comes from the email; (2) says an omitted address does not come back with a larger maxChars;
// (3) says an https unsubscribe address is shown to the owner and never requested by the client, whatever oneClick says;
// (4) says an unsubscribe by mail uses only a mailto entry of unsubscribe, never a link from the body, and only
// mail_draft, never mail_send, with the address, subject and body told to the owner, who sends the draft. Why: a sender
// can name an address on the owner's allowlist as its unsubscribe address, and mail_send would then send the sender's
// subject and body from the owner's address with no draft. Only A, B, C and the mail_get digest moved
// (86602747e624b4b6 → 4ecd897174fca83c); every other tool's digest and every input schema are unchanged.
// 2026-11-15, third deliberate change, same step: one sentence of the mail_get description made exact. Some long link
// addresses are now shown (one the email's plain part writes out; one of the last unsubscribe links), so "A long address
// is left out ... does not bring it back." became "Most long addresses are left out ... does not bring them back." (the
// note texts unchanged). Only A, B, C and the mail_get digest moved (4ecd897174fca83c → 7d432908269080e0); every other
// tool's digest and every input schema are unchanged.
const PINNED = {
  A: 'a7da1945787fc2c421ee0f5658b68b78ffa29927d27d06b59394f310576b2819',
  B: 'c436877e09f938faca6239c0593f21bede2e44a7913a65f294ecdbe6d7125afd',
  C: '4fc1036b046a38bda6f8e6beb6015c8d73e94f119447d8805740b43038c9713f',
} as const;

/** Answer A, per tool: name, title, hints (R readOnly, D destructive, I idempotent, O openWorld), input properties, digest. */
const DIGEST_A: readonly (readonly [string, string, string, string, string])[] = [
  ['account_info', 'Account and bridge status', 'R-I-', '', '53e7a5260a994f21'],
  ['mail_list_folders', 'List mail folders', 'R-I-', 'account', 'a9d71a6915473b5e'],
  ['mail_search', 'Search mail', 'R-I-', 'account,folder,from,to,subject,text,since,before,unreadOnly,flaggedOnly,limit,cursor,includeSnippets', '2f8e0ed38cbd4365'],
  ['mail_get', 'Read an email', 'R-I-', 'id,maxChars', '7d432908269080e0'],
  ['mail_get_attachment', 'Read an email attachment', 'R-I-', 'id,index,maxChars', '4c3709c33057a99a'],
  ['mail_update', 'Flag, move or remove emails', '--I-', 'ids,markRead,flagged,trash,remove,moveTo,idempotencyKey', '7b003236062525ff'],
  ['mail_draft', 'Save an email draft', '----', 'to,cc,bcc,subject,body,replyToId,forwardId,quoteOriginal,idempotencyKey', '01f3ce5f59a745b7'],
  ['mail_send', 'Send an email (or draft if not allowlisted)', '-D-O', 'to,cc,bcc,subject,body,replyToId,forwardId,quoteOriginal,idempotencyKey', '436cf5bbc0eed779'],
  ['calendar_list_calendars', 'List calendars', 'R-I-', '', '25797fb82e6036d8'],
  ['calendar_list_events', 'List calendar events', 'R-I-', 'start,end,calendarIds,text,limit,cursor', '69797c70e0119997'],
  ['calendar_get_event', 'Get a calendar event', 'R-I-', 'eventId,recurrenceId', '7ed3addebd7a4a52'],
  ['calendar_create_event', 'Create a calendar event', '---O', 'calendarId,summary,start,end,location,description,rrule,attendees,alarmsMinutesBefore,transparency,idempotencyKey', '78f2849f2f5f518f'],
  ['calendar_update_event', 'Update a calendar event', '-D-O', 'eventId,etag,recurrenceId,scope,changes,idempotencyKey', 'f9d9e4e26e2b98b4'],
  ['calendar_delete_event', 'Delete a calendar event', '-D-O', 'eventId,etag,recurrenceId,scope,idempotencyKey', 'f9e573b37f273d87'],
  ['calendar_respond', 'Respond to an invitation', '---O', 'eventId,etag,recurrenceId,response,idempotencyKey', '026647d062568b49'],
  ['contacts_search', 'Search contacts', 'R-I-', 'query,limit,cursor', 'bd5cc7664ff492fe'],
  ['contacts_get', 'Get a contact', 'R-I-', 'id', 'ffd3614fc5b3a58a'],
  ['contacts_upsert', 'Create or update a contact', '-D--', 'id,etag,fields,idempotencyKey', 'b5e3cadf594ed484'],
  ['contacts_delete', 'Delete a contact', '-D--', 'id,etag,idempotencyKey', '21d3924b5c7f0b07'],
];
/** Answer B differs from A only in the two mail descriptions that list the accounts. */
const DIGEST_B_CHANGED: Readonly<Record<string, string>> = { mail_list_folders: 'fd31455e7d00e24d', mail_search: '8f849b6c786c0d30' };

interface Tool { name: string; title?: string; description?: string; annotations?: Record<string, boolean>; inputSchema: any }

const sha16 = async (v: unknown): Promise<string> => (await sha256Hex(JSON.stringify(v))).slice(0, 16);

async function digestOf(tools: readonly Tool[]): Promise<(readonly [string, string, string, string, string])[]> {
  const out: (readonly [string, string, string, string, string])[] = [];
  for (const t of tools) {
    const a = t.annotations ?? {};
    const hints = `${a.readOnlyHint ? 'R' : '-'}${a.destructiveHint ? 'D' : '-'}${a.idempotentHint ? 'I' : '-'}${a.openWorldHint ? 'O' : '-'}`;
    out.push([t.name, t.title ?? '', hints, Object.keys(t.inputSchema.properties ?? {}).join(','), await sha16(t)]);
  }
  return out;
}

async function answerA(): Promise<Tool[]> {
  const tools = await listTools(harness());
  resetSeam();
  return tools;
}

describe('tools/list is byte-identical to the answer before the v2 id decoder', () => {
  it('(A) every iCloud family on: checksum and per-tool digest', async () => {
    const tools = await answerA();
    expect(tools.map((t) => t.name)).toEqual([...ALL_TOOLS]);
    expect(await digestOf(tools)).toEqual(DIGEST_A);
    expect(await sha256Hex(JSON.stringify(tools)), 'see "UPDATING IT DELIBERATELY" at the top of this file').toBe(PINNED.A);
  });

  it('(B) with both linked work accounts enabled', async () => {
    const tools = await listTools(harness({ env: { ...LINKED_ENV } }));
    const want = DIGEST_A.map((d) => (DIGEST_B_CHANGED[d[0]] === undefined ? d : [d[0], d[1], d[2], d[3], DIGEST_B_CHANGED[d[0]]!] as const));
    expect(await digestOf(tools)).toEqual(want);
    expect(await sha256Hex(JSON.stringify(tools))).toBe(PINNED.B);
  });

  it('(C) a 2025-06-18 request', async () => {
    const h = harness();
    const res = await post(h, { jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }, { headers: { 'MCP-Protocol-Version': LEGACY } });
    expect(res.status).toBe(200);
    const result = (await readRpc(h, res)).result as { tools: Tool[] };
    expect(result.tools).toHaveLength(19);
    expect(await sha256Hex(JSON.stringify(result))).toBe(PINNED.C);
  });

  it('the mail id and folder fields publish exactly today\'s v1 patterns; no published text mentions a v2 form', async () => {
    const tools = await answerA();
    const schema = (n: string): any => tools.find((t) => t.name === n)!.inputSchema;
    expect(schema('mail_get').properties.id.pattern).toBe(ID_PATTERNS.anyMessage.source);
    expect(schema('mail_get_attachment').properties.id.pattern).toBe(ID_PATTERNS.anyMessage.source);
    expect(schema('mail_update').properties.ids.items.pattern).toBe(ID_PATTERNS.message.source);
    for (const n of ['mail_draft', 'mail_send']) {
      expect(schema(n).properties.replyToId.pattern).toBe(ID_PATTERNS.message.source);
      expect(schema(n).properties.forwardId.pattern).toBe(ID_PATTERNS.message.source);
    }
    expect(schema('mail_search').properties.cursor.pattern).toBe(ID_PATTERNS.cursor.source);
    for (const [n, f] of [['mail_search', 'folder'], ['mail_update', 'moveTo']] as const) {
      expect(schema(n).properties[f]).toMatchObject({ type: 'string', minLength: 1, maxLength: 200 });
    }
    expect(JSON.stringify(tools)).not.toMatch(/[mfp]2\./);
  });

  it('the pin has teeth: one changed byte in any tool changes the checksum and that tool\'s digest', async () => {
    const tools = await answerA();
    const changed = JSON.parse(JSON.stringify(tools)) as Tool[];
    changed[5]!.inputSchema.properties.moveTo.maxLength = 201;
    expect(await sha256Hex(JSON.stringify(changed))).not.toBe(PINNED.A);
    expect((await digestOf(changed))[5]![4]).not.toBe(DIGEST_A[5]![4]);
  });
});

describe('registerBridgeTool publishes the listing schema and validates with the input schema', () => {
  it('a spec with a listing publishes the listing; without one it publishes the input', () => {
    const h = harness();
    const t: ToolDeps = { deps: h.deps, scope: h.scope, services: () => { throw new Error('unused'); }, nonce: 'n0nce123' };
    const server = new McpServer({ name: 'pin', version: '0' }, { capabilities: { tools: { listChanged: false } } });
    const base = { title: 'T', description: 'A test tool, not registered anywhere else.', family: 'always' as const, annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }, write: false, run: async (i: unknown) => i };
    registerBridgeTool(server, t, { ...base, name: 'with_listing', input: z.object({ validated: z.string() }).strict(), listing: z.object({ published: z.string() }).strict() });
    registerBridgeTool(server, t, { ...base, name: 'without_listing', input: z.object({ validated: z.string() }).strict() });
    // toolInputSchemaJson is the SDK's conversion of the registered input schema, the same one tools/list publishes.
    const json = (n: string): Record<string, unknown> => (server as unknown as { toolInputSchemaJson(n: string): { properties: Record<string, unknown> } }).toolInputSchemaJson(n)!.properties;
    expect(Object.keys(json('with_listing'))).toEqual(['published']);
    expect(Object.keys(json('without_listing'))).toEqual(['validated']);
  });
});
