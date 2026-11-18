// The published tool list is pinned byte for byte. Clients cache `tools/list`, so a published input schema, description,
// title or annotation must not change by accident.
//
// WHAT IS PINNED (D6b, the tool surface: 20 tools). The complete `tools/list` result (every tool's name, title,
// description, input schema and annotations, in order) as JSON.stringify of the parsed result, for: (A) a 2026-07-28
// request with every iCloud family on (the unit-test configuration); (B) the same with both linked work accounts enabled,
// which must now be IDENTICAL to A (SEC-82: the surface no longer depends on the configuration); (C) a 2025-06-18 request
// (the legacy codec's `{tools}` result). Answer A also has a readable digest per tool (title, hints R/D/I/O, input
// property names in order) and a 16-hex checksum per tool.
//
// UPDATING IT DELIBERATELY. A change to a published schema or text is a client-visible change: make it on purpose, say
// so in the commit, then run this file, copy the `now` checksum and the per-tool checksums the failure prints, and
// replace the pins below in the same commit. Never update a pin to make an unexplained difference go away.
//
// 2026-11-17, deliberate change (deploy step D6b "tool surface"): every description rewritten (no account, label or tag;
// "call accounts_list"; etag hints on update, delete and respond); accounts_list added second; read tools lose `account`
// and fan-out tools gain `accounts`/`tags` (validated strings, never enums); write tools gain a required `account`; ids
// are the second format (`<m|f|k|e|c>2.<account>.<payload>`) and paging cursors `p2.` handles; etags up to 512. The
// structure below (names, titles, hints, property names) was written from the plan; the checksums were filled in by the
// integrator from this file's first run (the code was written without running tests), after checking the printed
// tools/list by eye against plan §2.
import { afterEach, describe, expect, it } from 'vitest';
import { sha256Hex } from '../../../src/core/crypto';
import { harness, LEGACY, linkedHarness, listTools, post, readRpc, resetSeam } from './helpers';

afterEach(() => resetSeam());

// Filled in 2026-11-17 by the stage-2 integrator from the first run, after checking the printed tools/list against plan §2.
const PINNED = {
  A: '264d4d4030664aee5127eff34a637b1cabca347cb18b340031e8ef02619cce23',
  C: 'b49b21fb22e8e22c8c84520f448842b89faf5918299392e7135cd9af4c088698',
} as const;

/** Answer A, per tool: name, title, hints (R readOnly, D destructive, I idempotent, O openWorld), input properties. */
const DIGEST_A: readonly (readonly [string, string, string, string])[] = [
  ['account_info', 'Account and bridge status', 'R-I-', ''],
  ['accounts_list', 'List accounts', 'R-I-', 'category'],
  ['mail_list_folders', 'List mail folders', 'R-I-', 'accounts,tags'],
  ['mail_search', 'Search mail', 'R-I-', 'folder,from,to,subject,text,since,before,unreadOnly,flaggedOnly,limit,cursor,includeSnippets,accounts,tags'],
  ['mail_get', 'Read an email', 'R-I-', 'id,maxChars'],
  ['mail_get_attachment', 'Read an email attachment', 'R-I-', 'id,index,maxChars'],
  ['mail_update', 'Flag, move or remove emails', '--I-', 'ids,markRead,flagged,trash,remove,moveTo,idempotencyKey,account'],
  ['mail_draft', 'Save an email draft', '----', 'to,cc,bcc,subject,body,replyToId,forwardId,quoteOriginal,idempotencyKey,account'],
  ['mail_send', 'Send an email (or draft if not allowlisted)', '-D-O', 'to,cc,bcc,subject,body,replyToId,forwardId,quoteOriginal,idempotencyKey,account'],
  ['calendar_list_calendars', 'List calendars', 'R-I-', 'accounts,tags'],
  ['calendar_list_events', 'List calendar events', 'R-I-', 'start,end,calendarIds,text,limit,cursor,accounts,tags'],
  ['calendar_get_event', 'Get a calendar event', 'R-I-', 'eventId,recurrenceId'],
  ['calendar_create_event', 'Create a calendar event', '---O', 'calendarId,summary,start,end,location,description,rrule,attendees,alarmsMinutesBefore,transparency,idempotencyKey,account'],
  ['calendar_update_event', 'Update a calendar event', '-D-O', 'eventId,etag,recurrenceId,scope,changes,idempotencyKey,account'],
  ['calendar_delete_event', 'Delete a calendar event', '-D-O', 'eventId,etag,recurrenceId,scope,idempotencyKey,account'],
  ['calendar_respond', 'Respond to an invitation', '---O', 'eventId,etag,recurrenceId,response,idempotencyKey,account'],
  ['contacts_search', 'Search contacts', 'R-I-', 'query,limit,cursor,accounts,tags'],
  ['contacts_get', 'Get a contact', 'R-I-', 'id'],
  ['contacts_upsert', 'Create or update a contact', '-D--', 'id,etag,fields,idempotencyKey,account'],
  ['contacts_delete', 'Delete a contact', '-D--', 'id,etag,idempotencyKey,account'],
];

/** Answer A, per tool: the first 16 hex of the SHA-256 of the tool's JSON. */
const SHA16_A: Readonly<Record<string, string>> = {
  account_info: '8acc4cea6c6dbc4b', accounts_list: 'eb09680afbe4f0ff', mail_list_folders: '85c288f8f64eb045', mail_search: '89d8e913ce912099',
  mail_get: '2ede5c9a8a83c312', mail_get_attachment: '39b5e235614edd8b', mail_update: '3350c1ebe7575abf', mail_draft: 'd5bfe76e2ac98351',
  mail_send: '688fd833ca1fcad4', calendar_list_calendars: 'aacd4f347fde80a6', calendar_list_events: '8fe7145d6824ed63',
  calendar_get_event: '49a922a6c064de48', calendar_create_event: '1733323f6ba975e4', calendar_update_event: '9dc7101f741820dd',
  calendar_delete_event: '2b83e2443ff59282', calendar_respond: '19902e172f246056', contacts_search: 'f9726f7918c0891d',
  contacts_get: '7af55ed5619c13d5', contacts_upsert: '34dce55990023df2', contacts_delete: 'd569d03e9b10add3',
};

interface Tool { name: string; title?: string; description?: string; annotations?: Record<string, boolean>; inputSchema: any }

const sha16 = async (v: unknown): Promise<string> => (await sha256Hex(JSON.stringify(v))).slice(0, 16);

function digestOf(tools: readonly Tool[]): (readonly [string, string, string, string])[] {
  return tools.map((t) => {
    const a = t.annotations ?? {};
    const hints = `${a.readOnlyHint ? 'R' : '-'}${a.destructiveHint ? 'D' : '-'}${a.idempotentHint ? 'I' : '-'}${a.openWorldHint ? 'O' : '-'}`;
    return [t.name, t.title ?? '', hints, Object.keys(t.inputSchema.properties ?? {}).join(',')] as const;
  });
}

async function answerA(): Promise<Tool[]> {
  const tools = await listTools(harness());
  resetSeam();
  return tools;
}

describe('tools/list is pinned (D6b: 20 tools)', () => {
  it('(A) every iCloud family on: names, titles, hints and properties; checksum and per-tool checksums', async () => {
    const tools = await answerA();
    expect(digestOf(tools)).toEqual(DIGEST_A);
    const now: Record<string, string> = {};
    for (const t of tools) now[t.name] = await sha16(t);
    expect(now, 'per-tool checksums: see "UPDATING IT DELIBERATELY"').toEqual(SHA16_A);
    expect(await sha256Hex(JSON.stringify(tools)), 'see "UPDATING IT DELIBERATELY" at the top of this file').toBe(PINNED.A);
  });

  it('(B) with both linked work accounts enabled: identical to A, byte for byte (SEC-82)', async () => {
    const a = await answerA();
    // S2: the work accounts are declared through stored settings (the M365_*/GMAIL_* variables configure nothing).
    const hb = await linkedHarness();
    // Not vacuous: both work families are effective in this configuration.
    expect([hb.deps.cfg.effective['m365.mail.read'], hb.deps.cfg.effective['gmail.mail.read']]).toEqual([true, true]);
    const b = await listTools(hb);
    expect(JSON.stringify(b)).toBe(JSON.stringify(a));
  });

  it('(C) a 2025-06-18 request', async () => {
    const h = harness();
    const res = await post(h, { jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }, { headers: { 'MCP-Protocol-Version': LEGACY } });
    expect(res.status).toBe(200);
    const result = (await readRpc(h, res)).result as { tools: Tool[] };
    expect(result.tools).toHaveLength(20);
    expect(await sha256Hex(JSON.stringify(result))).toBe(PINNED.C);
  });

  it('ids are published as the second format, cursors as p2 handles, selectors as validated strings; no first-format form', async () => {
    const tools = await answerA();
    const schema = (n: string): any => tools.find((t) => t.name === n)!.inputSchema;
    const v2 = (l: string): string => `^${l}2\\.[a-z][a-z0-9-]{1,30}\\.[A-Za-z0-9_-]{2,1400}$`;
    expect(schema('mail_get').properties.id.pattern).toBe(v2('m'));
    expect(schema('mail_get_attachment').properties.id.pattern).toBe(v2('m'));
    expect(schema('mail_update').properties.ids.items.pattern).toBe(v2('m'));
    for (const n of ['mail_draft', 'mail_send']) {
      expect(schema(n).properties.replyToId.pattern).toBe(v2('m'));
      expect(schema(n).properties.forwardId.pattern).toBe(v2('m'));
    }
    expect(schema('calendar_get_event').properties.eventId.pattern).toBe(v2('e'));
    expect(schema('calendar_list_events').properties.calendarIds.items.pattern).toBe(v2('k'));
    expect(schema('calendar_create_event').properties.calendarId.pattern).toBe(v2('k'));
    expect(schema('contacts_get').properties.id.pattern).toBe(v2('c'));
    for (const n of ['mail_search', 'calendar_list_events', 'contacts_search']) expect(schema(n).properties.cursor.pattern).toBe('^p2\\.[A-Za-z0-9_-]{22}$');
    for (const n of ['calendar_update_event', 'calendar_delete_event', 'calendar_respond', 'contacts_delete']) expect(schema(n).properties.etag.maxLength).toBe(512);
    for (const n of ['mail_list_folders', 'mail_search', 'calendar_list_calendars', 'calendar_list_events', 'contacts_search']) {
      expect(schema(n).properties.accounts).toMatchObject({ type: 'array', minItems: 1, maxItems: 12, items: { type: 'string', pattern: '^[a-z][a-z0-9-]{1,30}$' } });
      expect(schema(n).properties.tags).toMatchObject({ type: 'array', minItems: 1, maxItems: 8, items: { type: 'string', pattern: '^[a-z][a-z0-9-]{0,23}$' } });
      expect(schema(n).required ?? []).not.toContain('accounts');
    }
    for (const [n] of DIGEST_A.filter((d) => d[3].endsWith(',account'))) {
      expect(schema(n).properties.account).toMatchObject({ type: 'string', pattern: '^[a-z][a-z0-9-]{1,30}$' });
      expect(schema(n).required).toContain('account');
    }
    const text = JSON.stringify(tools);
    expect(text).not.toMatch(/\^(m|mo|mg|k|e|c|p)1\\\\\./);
    expect(text).not.toContain('"enum":["icloud"');
  });

  it('the pin has teeth: one changed byte in any tool changes the checksum and that tool\'s checksum', async () => {
    const tools = await answerA();
    const changed = JSON.parse(JSON.stringify(tools)) as Tool[];
    changed[6]!.inputSchema.properties.moveTo.maxLength = 1501;
    expect(await sha256Hex(JSON.stringify(changed))).not.toBe(await sha256Hex(JSON.stringify(tools)));
    expect(await sha16(changed[6])).not.toBe(await sha16(tools[6]));
  });
});
