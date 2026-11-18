// v2 replay, retargeted at D6b stage 2 (the visible tool surface).
//
// BEFORE stage 2 this file replayed the golden's mail scenarios with second-format INPUTS and required first-format
// OUTPUTS. Since stage 2, test/unit/gateway/equivalence.test.ts replays EVERY recorded scenario (all 35, the 22 mail ones
// included) with its inputs lifted to the second format and its results projected back, against the golden, case for
// case; that half is therefore not repeated here. The v1-versus-v2 replays beyond the golden are gone too: a first-format
// input no longer reaches anything to compare (it is refused, below).
//
// What stays here:
//  1. Δ1 (plan section 2): for every declared id field of every tool, and for the `p1.` cursor of each paging tool, a
//     FIRST-format input answers stale_id{field, reason:'legacy_format', hint} naming the field (an array element by its
//     index), before the schema, resolution, idempotency, quota, lease or network: nothing is sent upstream and nothing is
//     stored. A write tool's refusal is audited as every refused write is (§6.13): exactly one audit row of outcome
//     stale_id with no targets, and no other Durable Object call; a read tool makes no Durable Object call at all.
//  2. An idempotency row stored BEFORE stage 2 (the golden's own rows: first-format ids, the outcome sentence without the
//     account label) replayed through the new tool path: the stored result comes back as stored, its ids in the second
//     format, its sentence unchanged, with no session opened.
// Run 2 S2: each recording's one settings read per call (D-S2-SETTINGS) is checked and removed by the harness
// (equivalence-harness.ts), so `events` below are exactly what they were; Recording.settingsReads holds it.
import { describe, expect, it } from 'vitest';
import { CALENDAR_TOOLS } from '../../../src/categories/calendar/tools';
import { CONTACTS_TOOLS } from '../../../src/categories/contacts/tools';
import { MAIL_TOOLS } from '../../../src/categories/mail/tools';
import { encodeGmailMessageId, encodeM365MessageId, encodeMessageId, encodePathId } from '../../../src/core/ids';
import { toolInputSchema, type AnyToolSpec } from '../../../src/gateway/tools';
import { TEST_VARS } from '../../fakes/test-deps';
import { LINK_KEY } from './oauth/helpers';
import { UV } from '../mail/helpers';
import { EQ_CID, record, type Recording, type Scenario, type ToolOutcome } from './equivalence-harness';
import { b64url, CursorStore, liftArgs, liftId } from './projection-sides';

/** The stale_id message (src/core/errors.ts), the same for every stale_id. */
const STALE_MESSAGE = 'The mailbox changed since this id was issued; search again for fresh ids.';

const GOLDEN_RAW = Object.values(import.meta.glob('/test/fixtures/equivalence/d3-golden.json', { query: '?raw', import: 'default', eager: true }))[0];
interface GoldenScenario { covers: string; events: string[]; results: Recording['results'] }
const golden = JSON.parse(GOLDEN_RAW as string) as { scenarios: Record<string, GoldenScenario> };

// ---------------------------------------------------------------------------------------------------------------------
// First-format inputs

const M1 = encodeMessageId('INBOX', UV, 5);
const MO1 = encodeM365MessageId('AAMkAGI2THVSAAA=');
const MG1 = encodeGmailMessageId('18c2f0a1b2c3d4e5');
const K1 = encodePathId('k1', '/123/calendars/home/');
const E1 = encodePathId('e1', '/123/calendars/home/PLAIN-2.ics');
const C1 = encodePathId('c1', '/123/carddavhome/card/apple.vcf');
/** A `p1.` cursor (today's full pattern). */
const P1 = `p1.${b64url(JSON.stringify({ v: 1, k: 'mail', q: 'x', pos: '7' }))}`;
/** A second-format id of the same kind, to show an array names the first-format element by its index. */
const v2 = (v1: string): string => liftArgs('mail_get', { id: v1 }, 'icloud', new CursorStore()).id as string;

interface StaleCase { tool: string; field: string; args: Record<string, unknown>; write: boolean }

/** Every declared id field of every tool (src/categories/<c>/tools.ts idFields), with each first form, and each `p1.` cursor. */
const STALE_CASES: readonly StaleCase[] = [
  { tool: 'mail_search', field: 'cursor', args: { folder: 'inbox', cursor: P1 }, write: false },
  ...[M1, MO1, MG1].flatMap((id) => [
    { tool: 'mail_get', field: 'id', args: { id }, write: false },
    { tool: 'mail_get_attachment', field: 'id', args: { id, index: 1 }, write: false },
    { tool: 'mail_draft', field: 'replyToId', args: { to: [], body: 'x', replyToId: id, account: 'icloud' }, write: true },
    { tool: 'mail_draft', field: 'forwardId', args: { to: ['a@example.org'], body: 'x', forwardId: id, account: 'icloud' }, write: true },
    { tool: 'mail_send', field: 'replyToId', args: { to: [], body: 'x', replyToId: id, account: 'icloud' }, write: true },
    { tool: 'mail_send', field: 'forwardId', args: { to: ['a@example.org'], body: 'x', forwardId: id, account: 'icloud' }, write: true },
  ]),
  { tool: 'mail_update', field: 'ids.0', args: { ids: [M1], markRead: true, account: 'icloud' }, write: true },
  { tool: 'mail_update', field: 'ids.1', args: { ids: [v2(M1), M1], markRead: true, account: 'icloud' }, write: true },
  { tool: 'calendar_list_events', field: 'calendarIds.0', args: { start: { date: '2026-11-01' }, end: { date: '2026-12-01' }, calendarIds: [K1] }, write: false },
  { tool: 'calendar_list_events', field: 'cursor', args: { start: { date: '2026-11-01' }, end: { date: '2026-12-01' }, cursor: P1 }, write: false },
  { tool: 'calendar_get_event', field: 'eventId', args: { eventId: E1 }, write: false },
  { tool: 'calendar_create_event', field: 'calendarId', args: {
    calendarId: K1, summary: 'x', start: { dateTime: '2026-11-20T10:00:00Z' }, end: { dateTime: '2026-11-20T11:00:00Z' }, account: 'icloud',
  }, write: true },
  { tool: 'calendar_update_event', field: 'eventId', args: { eventId: E1, etag: '"e3"', scope: 'all', changes: { summary: 'x' }, account: 'icloud' }, write: true },
  { tool: 'calendar_delete_event', field: 'eventId', args: { eventId: E1, etag: '"e3"', scope: 'all', account: 'icloud' }, write: true },
  { tool: 'calendar_respond', field: 'eventId', args: { eventId: E1, etag: '"e3"', response: 'accepted', account: 'icloud' }, write: true },
  { tool: 'contacts_search', field: 'cursor', args: { cursor: P1 }, write: false },
  { tool: 'contacts_get', field: 'id', args: { id: C1 }, write: false },
  { tool: 'contacts_upsert', field: 'id', args: { id: C1, etag: '"e1"', fields: { fullName: 'x' }, account: 'icloud' }, write: true },
  { tool: 'contacts_delete', field: 'id', args: { id: C1, etag: '"e1"', account: 'icloud' }, write: true },
];

const staleWorld = (c: StaleCase): Scenario => ({
  name: `stale.${c.tool}.${c.field}`, covers: 'a first-format input',
  // iCloud on (a first-format id of any kind is refused before any account is resolved), a strong LINKED_TOKEN_KEY, an empty
  // stored settings document, no server scripted: a connection or a request would fail the run.
  world: () => ({ env: { LINKED_TOKEN_KEY: LINK_KEY } }),
  run: async (w) => { await w.call(c.tool, c.args); },
});

/** The paging tools (a `cursor` in the tool's input schema) and the (tool, top-level field) pairs of every first-format id field. */
function declaredFields(): { cursors: string[]; ids: string[] } {
  const cursors: string[] = [];
  const ids: string[] = [];
  for (const spec of [...MAIL_TOOLS, ...CALENDAR_TOOLS, ...CONTACTS_TOOLS] as readonly AnyToolSpec[]) {
    const shape = (toolInputSchema(spec) as unknown as { shape?: Record<string, unknown> }).shape ?? {};
    if (Object.prototype.hasOwnProperty.call(shape, 'cursor')) cursors.push(spec.name);
    // A folder has no first format (folders were named, not id'd, before stage 2).
    for (const f of spec.idFields) if (f.kind !== 'folder') ids.push(`${spec.name} ${f.path.replace('[]', '')}`);
  }
  return { cursors: cursors.sort(), ids: ids.sort() };
}

describe('Δ1: a first-format id or a p1. cursor answers stale_id, with nothing sent upstream and nothing stored', () => {
  it('the cases cover every declared id field (each message field with m1., mo1. and mg1.) and every paging tool\'s cursor', () => {
    const d = declaredFields();
    expect([...new Set(STALE_CASES.filter((c) => c.field === 'cursor').map((c) => c.tool))].sort()).toEqual(d.cursors);
    expect([...new Set(STALE_CASES.filter((c) => c.field !== 'cursor').map((c) => `${c.tool} ${c.field.replace(/\.\d+$/, '')}`))].sort()).toEqual(d.ids);
    for (const t of ['mail_get', 'mail_get_attachment']) {
      expect(STALE_CASES.filter((c) => c.tool === t).map((c) => String(c.args.id).split('.')[0]).sort(), t).toEqual(['m1', 'mg1', 'mo1']);
    }
    for (const [t, f] of [['mail_draft', 'replyToId'], ['mail_draft', 'forwardId'], ['mail_send', 'replyToId'], ['mail_send', 'forwardId']] as const) {
      expect(STALE_CASES.filter((c) => c.tool === t && c.field === f).map((c) => String(c.args[f]).split('.')[0]).sort(), `${t} ${f}`).toEqual(['m1', 'mg1', 'mo1']);
    }
  });

  for (const c of STALE_CASES) {
    const form = c.field === 'cursor' ? 'p1' : String(c.field.includes('.') ? (c.args[c.field.split('.')[0]!] as string[])[Number(c.field.split('.')[1])] : c.args[c.field]).split('.')[0];
    it(`${c.tool} ${c.field} (${form}.)`, async () => {
      const r = await record(staleWorld(c), TEST_VARS);
      expect(r.results).toHaveLength(1);
      expect(r.settingsReads).toEqual(['do settingsGet [-1]']);
      const out = r.results[0]!;
      expect(out.isError).toBe(true);
      expect(out.result).toEqual({ error: {
        field: c.field, reason: 'legacy_format', hint: 'Search again for current ids.',
        code: 'stale_id', message: STALE_MESSAGE, retryable: false, correlationId: EQ_CID,
      } });
      // Nothing upstream: no egress, no socket, no HTTP request.
      expect(r.events.filter((e) => !e.startsWith('do '))).toEqual([]);
      // Nothing stored: a read makes no Durable Object call; a write leaves only its refusal's audit row (no targets).
      expect(r.events).toEqual(c.write
        ? [`do recordAudit ${JSON.stringify([{ cid: EQ_CID, tool: c.tool, outcome: 'stale_id', targets: [], decision: null }])}`]
        : []);
    });
  }
});

// ---------------------------------------------------------------------------------------------------------------------
// An idempotency row stored before stage 2, replayed through the new tool path

/** The golden scenario's stored row: its idemBegin arguments, its idemFinish result JSON, and its audit line. */
function storedRow(scenario: string): { begin: [string, string, string]; json: string; beginLine: string; auditLine: string } {
  const ev = golden.scenarios[scenario]!.events;
  const beginLine = ev.find((e) => e.startsWith('do idemBegin '))!;
  const finish = JSON.parse(ev.find((e) => e.startsWith('do idemFinish '))!.slice('do idemFinish '.length)) as [string, string, string];
  expect(finish[1]).toBe('done');
  return {
    begin: JSON.parse(beginLine.slice('do idemBegin '.length)) as [string, string, string],
    json: finish[2], beginLine, auditLine: ev.find((e) => e.startsWith('do recordAudit '))!,
  };
}

const FRIEND = 'friend@example.org';
/** The golden's two keyed writes, with today's arguments (the projection lifts them as the equivalence replay does). */
const KEYED: readonly { scenario: string; tool: string; args: Record<string, unknown> }[] = [
  { scenario: 'mail.draft', tool: 'mail_draft', args: { to: [FRIEND], subject: 'Plan', body: 'Draft body', idempotencyKey: 'eq-draft-0001' } },
  { scenario: 'mail.send', tool: 'mail_send', args: { to: [FRIEND], subject: 'Status', body: 'All good.', idempotencyKey: 'eq-send-0001' } },
];

describe('an idempotency row stored before stage 2 replays as stored (ids in the second format, the sentence unchanged)', () => {
  for (const k of KEYED) {
    it(`${k.scenario}: the golden's own row`, async () => {
      const row = storedRow(k.scenario);
      const r = await record({
        name: `${k.scenario}.stored`, covers: 'a pre-stage-2 idempotency row replayed',
        world: () => ({}), // no server scripted: replaying must not open a session
        setup: async (w) => {
          expect((await w.fake.idemBegin(...row.begin)).state).toBe('new');
          await w.fake.idemFinish(row.begin[0], 'done', row.json);
        },
        run: async (w) => { await w.call(k.tool, liftArgs(k.tool, k.args, 'icloud', new CursorStore())); },
      }, TEST_VARS);
      // The same key and fingerprint as recorded (so the row is found), then the write's audit row as recorded; nothing else.
      expect(r.events).toEqual([row.beginLine, row.auditLine]);
      const stored = JSON.parse(row.json) as Record<string, unknown>;
      expect(r.results).toHaveLength(1);
      const out: ToolOutcome = r.results[0]!;
      expect(out.isError).toBe(false);
      const want: Record<string, unknown> = { account: 'icloud', ...stored, draftId: stored.draftId === null ? null : liftId(stored.draftId) };
      expect(out.result).toEqual({ ...(golden.scenarios[k.scenario]!.results[0]!.result as Record<string, unknown>), result: want });
      expect(Object.keys((out.result as { result: Record<string, unknown> }).result)).toEqual(Object.keys(want));
      if (k.tool === 'mail_draft') expect(want.draftId).toMatch(/^m2\.icloud\./);
      if (k.tool === 'mail_send') expect(want.outcome).toBe('Sent.');
    });
  }
});
