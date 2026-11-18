// src/categories/mail/ops/update.ts: mail_update without `remove`, over a fake checked connector and a fake call
// context (./write-fakes.ts). Each case pins the exact sequence of connector and context calls with their arguments,
// the result, and every refusal at the same point relative to those calls as the old service's runUpdate
// (src/mail/service.ts at commit 20dd784, before it became a facade; `service` in the code is its frozen copy, the test
// oracle test/oracle/mail-service-head.ts). The end-to-end proof (storage calls, wire commands, rendered results) is
// the unchanged service tests and the equivalence golden, run through the facade, which calls this operation. Test
// inputs with characters outside printable ASCII are built from numeric code points.
import { describe, expect, it } from 'vitest';
import { MAIL_ERROR_CODES } from '../../../../src/categories/mail/dto';
import {
  MOVE_CAPABILITY, PROTECTED_FOLDER_HINT, TRASH_CAP_HINT, TRASH_CAP_REASON, chargeUpdateQuotas, countTrashLandings, errorFromDto,
  mapUpdateResults, movesOut, refuseProtectedDestination, requireMoveCapability, REST_SOURCE, runMailUpdate, throwIfNothingSucceeded, updateTargets,
  type CheckedMailConnector, type MailUpdateArgs,
} from '../../../../src/categories/mail/ops/update';
import { BridgeError, type ErrorCode } from '../../../../src/core/errors';
import { encodeGmailMessageId, encodeM365MessageId } from '../../../../src/core/ids';
import { LINKED_HINTS } from '../../../../src/gateway/kit';
import * as service from '../../../oracle/mail-service-head';
import { sameFolder } from '../../../../src/protocols/imap/folders';
import { mailboxLocalOfMessage, packMailboxLocal } from '../../../../src/protocols/imap/local-id';
import {
  CallRecorder, ICLOUD_ENTRIES, allOk, bareContainer, boxLocal, failed, fakeConnector, fakeContext, folder, localOf, movedLocal,
  msgId, ok, restContainer, updateArgs, viewOf, type FakeConnectorOptions, type FakeContextOptions, type FakeOutcome,
} from './write-fakes';

const cp = (...points: number[]): string => String.fromCodePoint(...points);
const UV = 100;
const TRASH_UV = 200;
const ARCHIVE_UV = 300;
const I5 = msgId('INBOX', UV, 5);
const I7 = msgId('INBOX', UV, 7);
const GATE = ['ctx.log', 'gate', { reason: 'protected_folder' }];

function setup(c: FakeConnectorOptions = {}, x: FakeContextOptions = {}) {
  const rec = new CallRecorder();
  const conn = fakeConnector(rec, c);
  const ctx = fakeContext(rec, x);
  const run = (args: MailUpdateArgs) => runMailUpdate(ctx, conn as CheckedMailConnector, args);
  return { rec, conn, ctx, run };
}

async function caught(p: Promise<unknown>): Promise<BridgeError> {
  try {
    await p;
  } catch (e) {
    if (e instanceof BridgeError) return e;
    throw e;
  }
  throw new Error('expected a rejection');
}

function errOf(e: BridgeError): { code: ErrorCode; detail: object } {
  return { code: e.code, detail: { ...e.detail } };
}

describe('the old service\'s texts', () => {
  it('the hint, reason and trash hint are the old service\'s strings exactly', () => {
    expect(PROTECTED_FOLDER_HINT).toBe(service.PROTECTED_FOLDER_HINT);
    expect(TRASH_CAP_REASON).toBe(service.TRASH_CAP_REASON);
    expect(TRASH_CAP_HINT).toBe(service.TRASH_CAP_HINT);
    expect(MOVE_CAPABILITY).toBe('mail.update.move');
  });
});

describe('the call sequence', () => {
  it('flags only: the mail-updates quota, then one update with the flags; no resolution, no capability, no trash quota', async () => {
    const { rec, ctx, run } = setup();
    const r = await run(updateArgs([I5, I7], { markRead: true, flagged: true }));
    expect(rec.calls()).toEqual([
      ['ctx.quota', 'mail-updates', 2],
      ['conn.update', [localOf(I5), localOf(I7)], { markRead: true, flagged: true }],
    ]);
    expect(r).toEqual({ results: [{ id: I5, ok: true, newId: null, error: null }, { id: I7, ok: true, newId: null, error: null }] });
    expect(Object.keys(r.results[0]!)).toEqual(['id', 'ok', 'newId', 'error']);
    expect(ctx.used.get('mail-updates')).toBe(2);
    expect(ctx.used.has('mail-trash')).toBe(false);
  });

  it('flags only: markRead false alone sends only that key', async () => {
    const { rec, run } = setup();
    await run(updateArgs([I5], { markRead: false }));
    expect(rec.calls()[1]).toEqual(['conn.update', [localOf(I5)], { markRead: false }]);
  });

  it('a move by role keyword: resolve by reference (field moveTo), capability, quota, one update to the container; new ids in INPUT order', async () => {
    const update = (): FakeOutcome => ({
      results: [ok(localOf(I5), movedLocal('Archive', ARCHIVE_UV, 21)), ok(localOf(I7), movedLocal('Archive', ARCHIVE_UV, 22))],
      firstFatal: null,
    });
    const { rec, ctx, run } = setup({ update });
    const r = await run(updateArgs([I7, I5], { moveTo: 'archive' }));
    expect(rec.calls()).toEqual([
      ['conn.resolveContainer', { ref: 'archive', field: 'moveTo' }],
      ['ctx.liveCapabilities'],
      ['ctx.quota', 'mail-updates', 2],
      ['conn.update', [localOf(I7), localOf(I5)], { moveTo: { local: boxLocal('Archive') } }],
    ]);
    expect(r.results).toEqual([
      { id: I7, ok: true, newId: msgId('Archive', ARCHIVE_UV, 22), error: null },
      { id: I5, ok: true, newId: msgId('Archive', ARCHIVE_UV, 21), error: null },
    ]);
    expect(ctx.used.has('mail-trash')).toBe(false);
  });

  it('a move by exact name, with flags: the change carries both', async () => {
    const { rec, run } = setup();
    await run(updateArgs([I5], { moveTo: 'Receipts', flagged: false }));
    expect(rec.calls()).toEqual([
      ['conn.resolveContainer', { ref: 'Receipts', field: 'moveTo' }],
      ['ctx.liveCapabilities'],
      ['ctx.quota', 'mail-updates', 1],
      ['conn.update', [localOf(I5)], { flagged: false, moveTo: { local: boxLocal('Receipts') } }],
    ]);
  });

  it('trash: the Trash role container, then the mail-updates quota BEFORE the mail-trash quota with the cap\'s reason and hint', async () => {
    const update = (): FakeOutcome => ({
      results: [ok(localOf(I5), movedLocal('Deleted Messages', TRASH_UV, 41)), ok(localOf(I7), movedLocal('Deleted Messages', TRASH_UV, 42))],
      firstFatal: null,
    });
    const { rec, ctx, run } = setup({ update });
    const r = await run(updateArgs([I5, I7], { trash: true }));
    expect(rec.calls()).toEqual([
      ['conn.resolveContainer', { role: 'trash' }],
      ['ctx.liveCapabilities'],
      ['ctx.quota', 'mail-updates', 2],
      ['ctx.quota', 'mail-trash', 2, { reason: TRASH_CAP_REASON, hint: TRASH_CAP_HINT }],
      ['conn.update', [localOf(I5), localOf(I7)], { moveTo: { local: boxLocal('Deleted Messages') } }],
    ]);
    expect(r.results.map((x) => x.newId)).toEqual([msgId('Deleted Messages', TRASH_UV, 41), msgId('Deleted Messages', TRASH_UV, 42)]);
    expect(ctx.used.get('mail-trash')).toBe(2);
  });

  it.each([
    ['the exact Trash role name', 'Deleted Messages', ICLOUD_ENTRIES, {}],
    ['the role keyword in another case', 'TRASH', ICLOUD_ENTRIES, {}],
    ['a \\Trash folder that is not the role folder (a flag hint)', 'Papierkorb', [...ICLOUD_ENTRIES, folder('Papierkorb', ['\\Trash'])], {}],
    ['a folder named Deleted Messages while an override points the role elsewhere (a name hint)', 'Deleted Messages',
      [...ICLOUD_ENTRIES, folder('Bin')], { trash: 'Bin' }],
    ['an override trash folder', 'Bin', [...ICLOUD_ENTRIES, folder('Bin')], { trash: 'Bin' }],
  ] as const)('a moveTo naming Trash counts against the trash cap: %s', async (_l, moveTo, entries, overrides) => {
    const { rec, run } = setup({ view: viewOf(entries, overrides) });
    await run(updateArgs([I5], { moveTo }));
    expect(rec.calls().filter((c) => c[0] === 'ctx.quota')).toEqual([
      ['ctx.quota', 'mail-updates', 1], ['ctx.quota', 'mail-trash', 1, { reason: TRASH_CAP_REASON, hint: TRASH_CAP_HINT }],
    ]);
  });

  it('a move to another folder never touches the trash cap, even at a trash cap of 0', async () => {
    const { rec, run } = setup({}, { caps: { 'mail-trash': 0 } });
    await run(updateArgs([I5], { moveTo: 'Junk' }));
    expect(rec.calls().filter((c) => c[0] === 'ctx.quota')).toEqual([['ctx.quota', 'mail-updates', 1]]);
  });

  it('a destination equal to the source (any INBOX spelling): no capability needed or asked, nothing counted as moved', async () => {
    const ids = [msgId('inbox', UV, 5), msgId('Inbox', UV, 7), msgId(`${cp(0x131)}nbox`, UV, 9)];
    for (const moveTo of ['inbox', 'INBOX', 'iNbOx']) {
      const { rec, run } = setup({}, { capabilities: [] });
      const r = await run(updateArgs(ids, { moveTo, markRead: true }));
      expect(rec.calls()).toEqual([
        ['conn.resolveContainer', { ref: moveTo, field: 'moveTo' }],
        ['ctx.quota', 'mail-updates', 3],
        ['conn.update', ids.map(localOf), { markRead: true, moveTo: { local: boxLocal('INBOX') } }],
      ]);
      expect(r.results.every((x) => x.ok)).toBe(true);
    }
  });

  it('trashing messages already in Trash: no capability, no mail-trash charge', async () => {
    const ids = [msgId('Deleted Messages', TRASH_UV, 4), msgId('Deleted Messages', TRASH_UV, 6)];
    const { rec, run } = setup({}, { capabilities: [], caps: { 'mail-trash': 0 } });
    await run(updateArgs(ids, { trash: true }));
    expect(rec.calls()).toEqual([
      ['conn.resolveContainer', { role: 'trash' }],
      ['ctx.quota', 'mail-updates', 2],
      ['conn.update', ids.map(localOf), { moveTo: { local: boxLocal('Deleted Messages') } }],
    ]);
  });

  it('mixed source folders: one update for all ids in input order; only the ids not already in Trash are charged', async () => {
    const ids = [I5, msgId('Deleted Messages', TRASH_UV, 4), msgId('inbox', UV, 7), msgId('Archive', ARCHIVE_UV, 9)];
    const { rec, run } = setup();
    await run(updateArgs(ids, { trash: true }));
    expect(rec.calls()).toEqual([
      ['conn.resolveContainer', { role: 'trash' }],
      ['ctx.liveCapabilities'],
      ['ctx.quota', 'mail-updates', 4],
      ['ctx.quota', 'mail-trash', 3, { reason: TRASH_CAP_REASON, hint: TRASH_CAP_HINT }],
      ['conn.update', ids.map(localOf), { moveTo: { local: boxLocal('Deleted Messages') } }],
    ]);
  });
});

describe('refusals before any quota or write', () => {
  it.each([
    ['Drafts by the role keyword', 'drafts', ICLOUD_ENTRIES, {}, 'drafts', []],
    ['Drafts by a keyword case variant', 'DRAFTS', ICLOUD_ENTRIES, {}, 'drafts', []],
    ['Sent by the role keyword', 'Sent', ICLOUD_ENTRIES, {}, 'sent', []],
    ['Sent by its exact name', 'Sent Messages', ICLOUD_ENTRIES, {}, 'sent', []],
    ['an override Drafts folder', 'Mine', [...ICLOUD_ENTRIES, folder('Mine')], { drafts: 'Mine' }, 'drafts', []],
    ['a \\Drafts folder that is not the role folder (flag-implied hint)', 'Brouillons', [...ICLOUD_ENTRIES, folder('Brouillons', ['\\Drafts'])], {}, null, ['drafts']],
    ['a \\SENT folder that is not the role folder (flag-implied hint)', 'Gesendet', [...ICLOUD_ENTRIES, folder('Gesendet', ['\\SENT'])], {}, null, ['sent']],
    ['a folder named "sent messages" while Sent Messages holds the role (name-implied hint)', 'sent messages',
      [...ICLOUD_ENTRIES, folder('sent messages')], {}, null, ['sent']],
    ['the Sent Messages folder that an override displaces (flag and name hints)', 'Sent Messages', [...ICLOUD_ENTRIES, folder('Mine')], { sent: 'Mine' }, null, ['sent']],
    ['the drafts keyword with an override Drafts folder', 'Drafts', [...ICLOUD_ENTRIES, folder('Mine')], { drafts: 'Mine' }, 'drafts', []],
  ] as const)('moveTo into a protected folder: %s', async (_l, moveTo, entries, overrides, role, hints) => {
    const { rec, conn, ctx, run } = setup({ view: viewOf(entries, overrides) });
    const dest = await conn.resolveContainer({ ref: moveTo, field: 'moveTo' });
    expect([dest.role, dest.roleHints]).toEqual([role, hints]);
    rec.events.length = 0;
    const e = await caught(run(updateArgs([I5], { moveTo, markRead: true })));
    expect(errOf(e)).toEqual({ code: 'gate_refused', detail: { reason: 'protected_folder', field: 'moveTo', hint: PROTECTED_FOLDER_HINT } });
    expect(rec.calls()).toEqual([['conn.resolveContainer', { ref: moveTo, field: 'moveTo' }], GATE]);
    expect(ctx.used.size).toBe(0);
  });

  it('a Trash role that resolves to Drafts (a misconfigured override) is refused with field trash', async () => {
    const { rec, run } = setup({ view: viewOf(ICLOUD_ENTRIES, { trash: 'Drafts' }) });
    const e = await caught(run(updateArgs([I5], { trash: true })));
    expect(errOf(e)).toEqual({ code: 'gate_refused', detail: { reason: 'protected_folder', field: 'trash', hint: PROTECTED_FOLDER_HINT } });
    expect(rec.calls()).toEqual([['conn.resolveContainer', { role: 'trash' }], GATE]);
  });

  it('the protection reads the role hints, not only the role (a container whose only protected fact is a hint)', async () => {
    for (const hints of [['drafts'], ['sent'], ['junk', 'sent'], ['outbox'], ['system']] as const) {
      const dest = bareContainer('Elsewhere', null, hints);
      const { rec, ctx, run } = setup({ resolve: () => dest });
      const e = await caught(run(updateArgs([I5], { moveTo: 'Elsewhere' })));
      expect(e.code).toBe('gate_refused');
      expect(rec.names()).toEqual(['conn.resolveContainer', 'ctx.log']);
      expect(ctx.used.size).toBe(0);
    }
  });

  it('refuseProtectedDestination: role or hint drafts/sent/outbox/system refused with the field given; anything else passes', () => {
    const rec = new CallRecorder();
    const ctx = fakeContext(rec);
    for (const [role, hints] of [['drafts', []], ['sent', []], ['outbox', []], ['system', []], [null, ['drafts']], ['inbox', ['sent']], ['trash', ['drafts']]] as const) {
      for (const field of ['moveTo', 'trash', 'remove'] as const) {
        let thrown: unknown = null;
        try { refuseProtectedDestination(ctx, bareContainer('X', role, hints), field); } catch (e) { thrown = e; }
        expect(errOf(thrown as BridgeError)).toEqual({ code: 'gate_refused', detail: { reason: 'protected_folder', field, hint: PROTECTED_FOLDER_HINT } });
      }
    }
    expect(ctx.logs.length).toBe(21);
    expect(ctx.logs.every((l) => l.code === 'gate' && l.fields.reason === 'protected_folder')).toBe(true);
    for (const [role, hints] of [[null, []], ['inbox', []], ['trash', ['junk', 'archive']], ['archive', []], [null, ['trash']]] as const) {
      expect(() => refuseProtectedDestination(ctx, bareContainer('X', role, hints), 'moveTo')).not.toThrow();
    }
    expect(ctx.logs.length).toBe(21);
  });

  it('no move capability: unsupported{move_unavailable} after the capability check, before any quota', async () => {
    const { rec, ctx, run } = setup({}, { capabilities: ['mail.containers.folders'] });
    const e = await caught(run(updateArgs([I5], { moveTo: 'Archive', markRead: true })));
    expect(errOf(e)).toEqual({ code: 'unsupported', detail: { reason: 'move_unavailable' } });
    expect(rec.calls()).toEqual([['conn.resolveContainer', { ref: 'Archive', field: 'moveTo' }], ['ctx.liveCapabilities']]);
    expect(ctx.used.size).toBe(0);
  });

  it('no move capability: a flag change still works and never asks for capabilities', async () => {
    const { rec, run } = setup({}, { capabilities: [] });
    await run(updateArgs([I5], { flagged: true }));
    expect(rec.names()).toEqual(['ctx.quota', 'conn.update']);
  });

  it('resolution errors pass through unchanged, before anything else', async () => {
    const a = setup();
    expect(errOf(await caught(a.run(updateArgs([I5], { moveTo: 'Nowhere' }))))).toEqual({ code: 'not_found', detail: { field: 'moveTo' } });
    expect(a.rec.names()).toEqual(['conn.resolveContainer']);
    const b = setup({ view: viewOf(ICLOUD_ENTRIES.filter((f) => f.name !== 'Deleted Messages')) });
    expect(errOf(await caught(b.run(updateArgs([I5], { trash: true }))))).toEqual({ code: 'unsupported', detail: { reason: 'folder_role_missing' } });
    expect(b.rec.names()).toEqual(['conn.resolveContainer']);
  });

  it('a request with remove, a connector without update, or a malformed id: refused before any call', async () => {
    const a = setup();
    expect(errOf(await caught(a.run({ ...updateArgs([I5], { markRead: true }), remove: true })))).toEqual({ code: 'internal', detail: {} });
    expect(a.rec.events).toEqual([]);
    const b = setup({ withoutUpdate: true });
    expect(errOf(await caught(b.run(updateArgs([I5], { trash: true }))))).toEqual({ code: 'unsupported', detail: { reason: 'capability_missing' } });
    expect(b.rec.events).toEqual([]);
    const c = setup();
    const bad = { id: 'mo1.abc', mailbox: 'INBOX', uidValidity: 1, uid: 1 };
    expect(errOf(await caught(c.run({ refs: [bad], markRead: true, trash: false, remove: false })))).toEqual({ code: 'internal', detail: {} });
    expect(c.rec.events).toEqual([]);
  });
});

describe('quotas at the boundary', () => {
  it('mail-updates: exactly at the cap passes; one past it is refused with the limit and nothing else happens', async () => {
    const a = setup({}, { caps: { 'mail-updates': 5 }, used: { 'mail-updates': 3 } });
    await a.run(updateArgs([I5, I7], { markRead: true }));
    expect(a.ctx.used.get('mail-updates')).toBe(5);
    const b = setup({}, { caps: { 'mail-updates': 5 }, used: { 'mail-updates': 3 } });
    const e = await caught(b.run(updateArgs([I5, I7, msgId('INBOX', UV, 9)], { trash: true })));
    expect(errOf(e)).toEqual({ code: 'daily_cap_reached', detail: { limit: 5 } });
    expect(b.rec.names()).toEqual(['conn.resolveContainer', 'ctx.liveCapabilities', 'ctx.quota']);
    expect(b.ctx.used.get('mail-updates')).toBe(3);
  });

  it('mail-trash: exactly at the cap passes', async () => {
    const { ctx, run } = setup({}, { caps: { 'mail-trash': 2 } });
    await run(updateArgs([I5, I7], { trash: true }));
    expect(ctx.used.get('mail-trash')).toBe(2);
  });

  it('mail-trash one past the cap: refused with the reason, hint and limit; the update charge stays consumed; nothing sent', async () => {
    const { rec, ctx, run } = setup({}, { caps: { 'mail-trash': 2, 'mail-updates': 100 }, used: { 'mail-trash': 1, 'mail-updates': 10 } });
    const e = await caught(run(updateArgs([I5, I7], { trash: true })));
    expect(errOf(e)).toEqual({ code: 'daily_cap_reached', detail: { reason: TRASH_CAP_REASON, hint: TRASH_CAP_HINT, limit: 2 } });
    expect(rec.calls()).toEqual([
      ['conn.resolveContainer', { role: 'trash' }],
      ['ctx.liveCapabilities'],
      ['ctx.quota', 'mail-updates', 2],
      ['ctx.quota', 'mail-trash', 2, { reason: TRASH_CAP_REASON, hint: TRASH_CAP_HINT }],
    ]);
    expect(ctx.used.get('mail-updates')).toBe(12);
    expect(ctx.used.get('mail-trash')).toBe(1);
  });

  it('a state failure on a capped quota: internal{state_unavailable}, nothing sent', async () => {
    const { rec, run } = setup({}, { caps: { 'mail-updates': 50 }, failing: ['mail-updates'] });
    expect(errOf(await caught(run(updateArgs([I5], { markRead: true }))))).toEqual({ code: 'internal', detail: { reason: 'state_unavailable' } });
    expect(rec.names()).toEqual(['ctx.quota']);
  });

  it('chargeUpdateQuotas: no trash charge for zero, the update charge first otherwise', async () => {
    const rec = new CallRecorder();
    const ctx = fakeContext(rec);
    await chargeUpdateQuotas(ctx, 3, 0);
    await chargeUpdateQuotas(ctx, 4, 2);
    expect(rec.calls()).toEqual([
      ['ctx.quota', 'mail-updates', 3], ['ctx.quota', 'mail-updates', 4],
      ['ctx.quota', 'mail-trash', 2, { reason: TRASH_CAP_REASON, hint: TRASH_CAP_HINT }],
    ]);
  });
});

describe('results and aggregation', () => {
  const A = msgId('INBOX', UV, 1);
  const B = msgId('Receipts', 9, 2);
  const C = msgId('INBOX', UV, 3);
  const D = msgId('Receipts', 9, 4);
  const E = msgId('INBOX', UV, 5);
  const F = msgId('INBOX', UV, 6);

  it('per-item outcomes come back in INPUT order whatever the connector\'s order; a missing result is internal; extras are ignored', async () => {
    const update = (): FakeOutcome => ({
      results: [
        ok(localOf(D), movedLocal('Archive', ARCHIVE_UV, 44)), failed(localOf(A), 'stale_id'), ok(localOf(msgId('INBOX', UV, 99))),
        failed(localOf(C), 'not_found'), ok(localOf(B), movedLocal('Archive', ARCHIVE_UV, 42)), ok(localOf(F), 'not-a-message-local'),
      ],
      firstFatal: null,
    });
    const { run } = setup({ update });
    const r = await run(updateArgs([A, B, C, D, E, F], { moveTo: 'Archive' }));
    expect(r.results).toEqual([
      { id: A, ok: false, newId: null, error: 'stale_id' },
      { id: B, ok: true, newId: msgId('Archive', ARCHIVE_UV, 42), error: null },
      { id: C, ok: false, newId: null, error: 'not_found' },
      { id: D, ok: true, newId: msgId('Archive', ARCHIVE_UV, 44), error: null },
      { id: E, ok: false, newId: null, error: 'internal' },
      { id: F, ok: true, newId: null, error: null },
    ]);
  });

  it('every failure code a connector may report maps through unchanged', () => {
    const targets = updateTargets([A].map((id) => ({ id, mailbox: 'INBOX', uidValidity: UV, uid: 1 })));
    for (const code of MAIL_ERROR_CODES) {
      expect(mapUpdateResults(targets, { results: [failed(localOf(A), code)] as never })).toEqual([{ id: A, ok: false, newId: null, error: code }]);
    }
  });

  it('nothing succeeded, every id not_found or stale_id and no fatal error: the items are returned', async () => {
    const update = (): FakeOutcome => ({ results: [failed(localOf(A), 'not_found'), failed(localOf(B), 'stale_id')], firstFatal: null });
    const { run } = setup({ update });
    expect((await run(updateArgs([A, B], { markRead: true }))).results.map((x) => x.error)).toEqual(['not_found', 'stale_id']);
  });

  it.each([
    ['upstream_unavailable', { reason: 'copy_rejected' }],
    ['upstream_unavailable', { reason: 'bye' }],
    ['unsupported', { reason: 'move_unavailable' }],
    ['too_large', { limit: 4_194_304 }],
    ['upstream_auth_failed', {}],
    ['upstream_auth_failed', { reason: 'linked_auth', hint: LINKED_HINTS[0] }],
    ['internal', {}],
    ['rate_limited', { retryAfterSec: 3600, reason: 'm365_throttled' }],
  ] as const)('nothing succeeded: the connector\'s first fatal error is rethrown exactly (%s %j)', async (code, detail) => {
    const update = (): FakeOutcome => ({
      results: [failed(localOf(A), code), failed(localOf(B), 'not_found')], firstFatal: { code, detail: { ...detail } },
    });
    const { run } = setup({ update });
    const e = await caught(run(updateArgs([A, B], { moveTo: 'Archive' })));
    expect(errOf(e)).toEqual({ code, detail });
  });

  it('nothing succeeded: a first fatal error outside the connector vocabulary (a reserved busy) is connector_output_invalid, never rethrown as given', async () => {
    const update = (): FakeOutcome => ({
      results: [failed(localOf(A), 'busy'), failed(localOf(B), 'not_found')], firstFatal: { code: 'busy', detail: { retryAfterSec: 5 } },
    });
    const { run } = setup({ update });
    const e = await caught(run(updateArgs([A, B], { moveTo: 'Archive' })));
    expect(errOf(e)).toEqual({ code: 'upstream_unavailable', detail: { reason: 'connector_output_invalid' } });
  });

  it('something succeeded: a fatal error is not thrown, the items stand', async () => {
    const update = (): FakeOutcome => ({
      results: [ok(localOf(A)), failed(localOf(B), 'upstream_unavailable')], firstFatal: { code: 'upstream_unavailable', detail: {} },
    });
    const { run } = setup({ update });
    expect((await run(updateArgs([A, B], { markRead: true }))).results.map((x) => x.ok)).toEqual([true, false]);
  });

  it('nothing succeeded and some outcomes unknown: outcome_unknown with exactly those ids in INPUT order, before any fatal error', async () => {
    const update = (): FakeOutcome => ({
      results: [failed(localOf(C), 'outcome_unknown'), failed(localOf(B), 'not_found'), failed(localOf(A), 'outcome_unknown'), failed(localOf(D), 'upstream_unavailable')],
      firstFatal: { code: 'upstream_unavailable', detail: { reason: 'io_error' } },
    });
    const { run } = setup({ update });
    const e = await caught(run(updateArgs([A, B, C, D], { moveTo: 'Archive' })));
    expect(errOf(e)).toEqual({ code: 'outcome_unknown', detail: { ids: [A, C] } });
  });

  it('something succeeded beside an unknown outcome: the items stand', async () => {
    const update = (): FakeOutcome => ({ results: [ok(localOf(A)), failed(localOf(B), 'outcome_unknown')], firstFatal: null });
    const { run } = setup({ update });
    expect((await run(updateArgs([A, B], { markRead: true }))).results.map((x) => x.error)).toEqual([null, 'outcome_unknown']);
  });

  it('throwIfNothingSucceeded and errorFromDto directly', () => {
    expect(() => throwIfNothingSucceeded([{ id: A, ok: false, error: 'not_found' }], null)).not.toThrow();
    let thrown: unknown;
    try {
      throwIfNothingSucceeded([{ id: A, ok: false, error: 'busy' }], { code: 'busy', detail: { retryAfterSec: 7 } });
    } catch (e) { thrown = e; }
    expect(thrown).toBeInstanceOf(BridgeError);
    expect(errOf(thrown as BridgeError)).toEqual({ code: 'busy', detail: { retryAfterSec: 7 } });
    expect(Object.keys(errorFromDto({ code: 'gate_refused', detail: { hint: LINKED_HINTS[1], field: 'trash', limit: 1, reason: 'r', retryAfterSec: 2 } }).detail))
      .toEqual(['field', 'reason', 'limit', 'retryAfterSec', 'hint']);
  });

  it('an update that throws: rethrown as is (the connector\'s own errors are not the old service\'s per-group outcomes)', async () => {
    const { run } = setup({ update: () => { throw new BridgeError('upstream_unavailable', { reason: 'connection_lost' }); } });
    expect(errOf(await caught(run(updateArgs([A], { markRead: true }))))).toEqual({ code: 'upstream_unavailable', detail: { reason: 'connection_lost' } });
  });

  it('allOk is the default outcome', async () => {
    const { run } = setup();
    expect((await run(updateArgs([A, B], { flagged: true }))).results.every((x) => x.ok)).toBe(true);
    expect(allOk(['x']).results).toEqual([{ local: 'x', ok: true, newLocal: null, error: null }]);
  });
});

describe('source and destination compared by container local id = the old service\'s sameFolder', () => {
  const NAMES = [
    'INBOX', 'inbox', 'Inbox', 'iNbOx', `${cp(0x131)}nbox`, `${cp(0x130)}NBOX`, 'INBOX/Sub', 'inbox/Sub', 'INBOX ', 'Archive', 'archive',
    `Stra${cp(0xdf)}e`, 'STRASSE', `Entw${cp(0xfc)}rfe`, `Entwu${cp(0x308)}rfe`, cp(0x9001, 0x4fe1, 0x6e08, 0x307f), 'Deleted Messages',
    'deleted messages', `${cp(0x212a)}eep`, 'Keep', `${cp(0x1f4e5)} In`,
  ];

  it('for every pair of names: equal locals exactly when sameFolder, and movesOut exactly when not', () => {
    for (const a of NAMES) {
      for (const b of NAMES) {
        expect(packMailboxLocal(a) === packMailboxLocal(b)).toBe(sameFolder(a, b));
        const source = mailboxLocalOfMessage(localOf(msgId(a, 1, 1)));
        expect(source).not.toBeNull();
        expect(movesOut({ source: source!, dest: bareContainer(b, null) })).toBe(!sameFolder(a, b));
      }
    }
  });

  it('requireMoveCapability asks only when something moves; countTrashLandings counts only movers', async () => {
    const rec = new CallRecorder();
    const ctx = fakeContext(rec, { capabilities: [] });
    const inbox = bareContainer('INBOX', 'inbox');
    const trash = bareContainer('Deleted Messages', 'trash');
    await requireMoveCapability(ctx, [{ source: boxLocal('inbox'), dest: inbox }, { source: boxLocal('X'), dest: null }]);
    expect(rec.events).toEqual([]);
    expect(errOf(await caught(requireMoveCapability(ctx, [{ source: boxLocal('X'), dest: inbox }])))).toEqual({ code: 'unsupported', detail: { reason: 'move_unavailable' } });
    const moves = [
      { source: boxLocal('INBOX'), dest: trash }, { source: boxLocal('Deleted Messages'), dest: trash },
      { source: boxLocal('A'), dest: null }, { source: boxLocal('Inbox'), dest: trash }, { source: boxLocal('B'), dest: inbox },
    ];
    expect(countTrashLandings(moves, (d) => d.role === 'trash')).toBe(2);
    expect(countTrashLandings(moves, () => true)).toBe(3);
  });
});

// =====================================================================================================================
// S2: REST bindings (the trailing MailRestBinding; absent above: iCloud, unchanged)

describe('REST bindings: legacy REST ids, moveTo, newLocal', () => {
  const GRAPH = { upstream: 'graph', sentCopy: 'server' } as const;
  const GMAIL = { upstream: 'gmail', sentCopy: 'server' } as const;
  const G1 = 'AAMkAGI2THVSAAA';
  const G2 = 'AAMkAGI2THVSBBB';
  const MOVED = 'AAMkMOVEDCCC';
  const H1 = '18c2f0a1b2c3d4e5';
  const ARCHIVE = restContainer('wk:archive', 'Archive', 'archive');
  const TRASH = restContainer('TRASH', 'Trash', 'trash');
  const DRAFTS = restContainer('wk:drafts', 'Drafts', 'drafts');
  const restArgs = (ids: readonly string[], a: { markRead?: boolean; flagged?: boolean; moveTo?: string; trash?: boolean } = {}): MailUpdateArgs => ({
    refs: ids.map((id) => ({ id })), trash: a.trash === true, remove: false,
    ...(a.markRead !== undefined ? { markRead: a.markRead } : {}), ...(a.flagged !== undefined ? { flagged: a.flagged } : {}),
    ...(a.moveTo !== undefined ? { moveTo: a.moveTo } : {}),
  });
  function restSetup(rest: typeof GRAPH | typeof GMAIL, c: FakeConnectorOptions = {}, x: FakeContextOptions = {}) {
    const s = setup(c, x);
    return { ...s, run: (args: MailUpdateArgs) => runMailUpdate(s.ctx, s.conn as CheckedMailConnector, args, rest) };
  }

  it('Graph flags only: the ids decoded from mo1., one update with the flags; no new ids (Graph moves nothing)', async () => {
    const { rec, run } = restSetup(GRAPH);
    const r = await run(restArgs([encodeM365MessageId(G1), encodeM365MessageId(G2)], { markRead: true }));
    expect(rec.calls()).toEqual([
      ['ctx.quota', 'mail-updates', 2],
      ['conn.update', [G1, G2], { markRead: true }],
    ]);
    expect(r.results).toEqual([
      { id: encodeM365MessageId(G1), ok: true, newId: null, error: null },
      { id: encodeM365MessageId(G2), ok: true, newId: null, error: null },
    ]);
  });

  it('Graph move: the destination as moveTo (never per-source destinations); the new id from the move\'s answer, in the mo1. form', async () => {
    const update = (): FakeOutcome => ({ results: [ok(G1, MOVED)], firstFatal: null });
    const { rec, run } = restSetup(GRAPH, { update, resolve: () => ARCHIVE });
    const r = await run(restArgs([encodeM365MessageId(G1)], { moveTo: 'archive', flagged: false }));
    expect(rec.calls()).toEqual([
      ['conn.resolveContainer', { ref: 'archive', field: 'moveTo' }],
      ['ctx.liveCapabilities'],
      ['ctx.quota', 'mail-updates', 1],
      ['conn.update', [G1], { flagged: false, moveTo: { local: 'wk:archive' } }],
    ]);
    expect(r.results).toEqual([{ id: encodeM365MessageId(G1), ok: true, newId: encodeM365MessageId(MOVED), error: null }]);
  });

  it('S2 C-4: a REST update records its targets (the decoded ids and the destination\'s local) right before the connector\'s update', async () => {
    const update = (): FakeOutcome => ({ results: [ok(G1, MOVED)], firstFatal: null });
    const { rec, run, ctx } = restSetup(GRAPH, { update, resolve: () => ARCHIVE });
    const recorded: unknown[] = [];
    Object.assign(ctx, { recordWriteTargets: (t: unknown) => { recorded.push(t); rec.record('ctx', 'recordWriteTargets', [t]); } });
    await run(restArgs([encodeM365MessageId(G1)], { moveTo: 'archive' }));
    expect(rec.calls().map((c) => c[0]).slice(-2)).toEqual(['ctx.recordWriteTargets', 'conn.update']);
    expect(recorded).toEqual([{ messages: [G1], destination: 'wk:archive' }]);
    // A flag change records the messages and no destination.
    const flags = restSetup(GRAPH);
    const got: unknown[] = [];
    Object.assign(flags.ctx, { recordWriteTargets: (t: unknown) => { got.push(t); } });
    await flags.run(restArgs([encodeM365MessageId(G1), encodeM365MessageId(G2)], { markRead: true }));
    expect(got).toEqual([{ messages: [G1, G2], destination: null }]);
  });

  it('S2 C-4: the iCloud path never records targets, even when the context offers it', async () => {
    const { ctx, run } = setup();
    const got: unknown[] = [];
    Object.assign(ctx, { recordWriteTargets: (t: unknown) => { got.push(t); } });
    await run(updateArgs([I5], { markRead: true }));
    expect(got).toEqual([]);
  });

  it('Gmail trash: every id counts against the trash cap (a REST id cannot tell it is already in Trash); the id itself comes back', async () => {
    const update = (ids: readonly string[]): FakeOutcome => ({ results: ids.map((l) => ok(l, l)), firstFatal: null });
    const { rec, ctx, run } = restSetup(GMAIL, { update, resolve: () => TRASH });
    const r = await run(restArgs([encodeGmailMessageId(H1)], { trash: true }));
    expect(rec.calls()).toEqual([
      ['conn.resolveContainer', { role: 'trash' }],
      ['ctx.liveCapabilities'],
      ['ctx.quota', 'mail-updates', 1],
      ['ctx.quota', 'mail-trash', 1, { reason: TRASH_CAP_REASON, hint: TRASH_CAP_HINT }],
      ['conn.update', [H1], { moveTo: { local: 'TRASH' } }],
    ]);
    expect(r.results).toEqual([{ id: encodeGmailMessageId(H1), ok: true, newId: encodeGmailMessageId(H1), error: null }]);
    expect(ctx.used.get('mail-trash')).toBe(1);
  });

  it('a move into Drafts is refused before any quota (the protection is the same for REST)', async () => {
    const { rec, run } = restSetup(GRAPH, { resolve: () => DRAFTS });
    const e = await caught(run(restArgs([encodeM365MessageId(G1)], { moveTo: 'Drafts' })));
    expect(errOf(e)).toEqual({ code: 'gate_refused', detail: { reason: 'protected_folder', field: 'moveTo', hint: PROTECTED_FOLDER_HINT } });
    expect(rec.calls()).toEqual([['conn.resolveContainer', { ref: 'Drafts', field: 'moveTo' }], GATE]);
  });

  it('an id that is not the provider\'s legacy form is internal before any call (the entry validated it)', async () => {
    for (const [rest, id] of [[GRAPH, encodeGmailMessageId(H1)], [GMAIL, encodeM365MessageId(G1)], [GMAIL, I5]] as const) {
      const { rec, run } = restSetup(rest);
      expect((await caught(run(restArgs([id], { markRead: true })))).code).toBe('internal');
      expect(rec.calls()).toEqual([]);
    }
    expect(updateTargets([{ id: encodeM365MessageId(G1) }], GRAPH)).toEqual([{ ref: { id: encodeM365MessageId(G1) }, local: G1, source: REST_SOURCE }]);
  });

  it('nothing succeeded: an unknown outcome is outcome_unknown{ids} with the legacy ids; a fatal error is rethrown', async () => {
    const unknown = (): FakeOutcome => ({ results: [failed(G1, 'outcome_unknown')], firstFatal: null });
    const a = restSetup(GRAPH, { update: unknown });
    expect(errOf(await caught(a.run(restArgs([encodeM365MessageId(G1)], { markRead: true }))))).toEqual({ code: 'outcome_unknown', detail: { ids: [encodeM365MessageId(G1)] } });
    const fatal = (): FakeOutcome => ({ results: [failed(G1, 'rate_limited')], firstFatal: { code: 'rate_limited', detail: { reason: 'm365_throttled' } } });
    const b = restSetup(GRAPH, { update: fatal });
    expect(errOf(await caught(b.run(restArgs([encodeM365MessageId(G1)], { markRead: true }))))).toEqual({ code: 'rate_limited', detail: { reason: 'm365_throttled' } });
  });
});
