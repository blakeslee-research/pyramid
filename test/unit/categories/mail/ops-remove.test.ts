// src/categories/mail/ops/remove.ts: mail_update with `remove` (owner decisions 43-46), over a fake checked connector and a
// fake call context (./write-fakes.ts). Each case pins the exact sequence of connector and context calls with their
// arguments, the destination table passed to the ONE connector update, the result with its removal labels, and every
// refusal at the same point relative to those calls as the old service's runRemove. "The old service" (`service` and
// `today` in the code) is src/mail/service.ts as it was at commit 20dd784, before it became a facade, imported from its
// frozen copy, the test oracle test/oracle/mail-service-head.ts.
//
// Two oracles are the old service's code itself:
//  - the batches that cross several folders (the mixed batch, a session that breaks mid-batch, a batch that starts with
//    drafts) run the old service's real MailService over the scripted iCloud IMAP transcript (test/unit/mail/helpers.ts, the same
//    harness as the service tests) and the operation over the per-id outcomes an IMAP connector reports for that same
//    wire; both results must be equal;
//  - the routing decisions (destination per source folder, labels, the trash count, and which refusal) over generated
//    folder sets are compared with a VERBATIM copy of the decision part of the old service's runRemove.
// Test inputs with characters outside printable ASCII are built from numeric code points.
import { describe, expect, it } from 'vitest';
import { MAIL_ARCHIVE_MISSING_HINT, type MailContainerDto, type MailContainerRef, type MailUpdateOptions } from '../../../../src/categories/mail/dto';
import {
  REMOVE_ARCHIVE_MISSING_HINT, REMOVE_TRASH_MISSING_HINT, REMOVE_TRASH_MISSING_REST_HINT, runMailRemove, type MailRemovePreference,
} from '../../../../src/categories/mail/ops/remove';
import { encodeGmailMessageId, encodeM365MessageId } from '../../../../src/core/ids';
import {
  PROTECTED_FOLDER_HINT, TRASH_CAP_HINT, TRASH_CAP_REASON, type CheckedMailConnector, type MailUpdateArgs,
} from '../../../../src/categories/mail/ops/update';
import type { MailboxRole } from '../../../../src/core/config';
import { BridgeError, type ErrorCode } from '../../../../src/core/errors';
import type { MailUpdateResult } from '../../../../src/core/services';
import type { LocalId } from '../../../../src/gateway/contract';
import * as service from '../../../oracle/mail-service-head';
import { MAILBOX_ROLES, resolveRoles, sameFolder, type FolderEntry, type FolderRoles } from '../../../../src/protocols/imap/folders';
import { mailboxLocalOfMessage, packMailboxLocal, unpackMailboxLocal } from '../../../../src/protocols/imap/local-id';
import { prng } from '../../../fixtures/mail/imap/search';
import { smallMessage } from '../../../fixtures/mail/service/originals';
import {
  copyMove, fetchSummaries, harness, ICLOUD_FOLDERS, imapCommands, imapLogin, logout, open, Tags, TRASH_UV as SVC_TRASH_UV, UV as SVC_UV,
  type Harness,
} from '../../mail/helpers';
import {
  CallRecorder, ICLOUD_ENTRIES, boxLocal, failed, fakeConnector, fakeContext, folder, localOf, movedLocal, msgId, ok, restContainer, updateArgs, viewOf,
  type FakeConnectorOptions, type FakeContextOptions, type FakeOutcome, type FakeView,
} from './write-fakes';

const cp = (...points: number[]): string => String.fromCodePoint(...points);
const UV = 100;
const TRASH_UV = 200;
const ARCHIVE_UV = 300;
const DRAFTS_UV = 400;

// =====================================================================================================================
// Helpers

function removeArgs(ids: readonly string[], a: { markRead?: boolean; flagged?: boolean } = {}): MailUpdateArgs {
  return { ...updateArgs(ids, a), remove: true };
}

function setup(c: FakeConnectorOptions = {}, x: FakeContextOptions = {}) {
  const rec = new CallRecorder();
  const conn = fakeConnector(rec, c);
  const ctx = fakeContext(rec, x);
  const run = (args: MailUpdateArgs, to: MailRemovePreference) => runMailRemove(ctx, conn as CheckedMailConnector, args, to);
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

/** Every update moves each group to its destination; a moved message gets a new local in the destination (UID 50+). */
function movingUpdate(uv = 9): FakeConnectorOptions['update'] {
  return (ids, _change, o) => {
    let uid = 50;
    const results = ids.map((l) => {
      const d = destinationOf(o, mailboxLocalOfMessage(l)!);
      return ok(l, d === null ? null : movedLocal(unpackMailboxLocal(d)!, uv, uid++));
    });
    return { results, firstFatal: null };
  };
}

/** The destination the operation passed for a source container (own properties only, as a connector reads it). */
function destinationOf(o: MailUpdateOptions | undefined, source: string): string | null {
  const table = o?.destinations;
  if (table === undefined) throw new Error('no destination table');
  const hit = Object.entries(table).find(([k]) => k === source);
  if (hit === undefined) throw new Error(`no destination for ${source}`);
  return hit[1] === null ? null : hit[1].local;
}

const LIST = ['conn.listContainers', { counts: false }];
const RA = ['conn.resolveContainer', { role: 'archive' }];
const RT = ['conn.resolveContainer', { role: 'trash' }];
const RL = (name: string): unknown[] => ['conn.resolveContainer', { local: boxLocal(name) }];
const CAPS = ['ctx.liveCapabilities'];
const QU = (n: number): unknown[] => ['ctx.quota', 'mail-updates', n];
const QT = (n: number): unknown[] => ['ctx.quota', 'mail-trash', n, { reason: TRASH_CAP_REASON, hint: TRASH_CAP_HINT }];
const GATE = ['ctx.log', 'gate', { reason: 'protected_folder' }];
/** The update call: ids in input order, the flag change, and the destination table (source name → destination name|null). */
function UPD(ids: readonly string[], change: object, table: Readonly<Record<string, string | null>>): unknown[] {
  const destinations: Record<string, { local: LocalId } | null> = {};
  for (const [src, dest] of Object.entries(table)) destinations[boxLocal(src)] = dest === null ? null : { local: boxLocal(dest) };
  return ['conn.update', ids.map(localOf), change, { destinations }];
}
const MISSING_ARCHIVE = { code: 'unsupported', detail: { reason: 'folder_role_missing', field: 'remove', hint: REMOVE_ARCHIVE_MISSING_HINT } };
const MISSING_TRASH = { code: 'unsupported', detail: { reason: 'folder_role_missing', field: 'remove', hint: REMOVE_TRASH_MISSING_HINT } };
const PROTECTED = { code: 'gate_refused', detail: { reason: 'protected_folder', field: 'remove', hint: PROTECTED_FOLDER_HINT } };

const without = (entries: readonly FolderEntry[], ...names: string[]): FolderEntry[] => entries.filter((e) => !names.includes(e.name));
/** iCloud's standard folders plus a folder named "Trash" (a Trash folder by name only: not the role) and one flagged
 *  \Drafts that is not the Drafts role folder. */
const HINTED = viewOf([...ICLOUD_ENTRIES, folder('Trash'), folder('Brouillons', ['\\Drafts'])]);

// =====================================================================================================================

describe('the old service\'s texts', () => {
  it('the two refusal hints are the old service\'s strings exactly', () => {
    expect(REMOVE_ARCHIVE_MISSING_HINT).toBe(service.REMOVE_ARCHIVE_MISSING_HINT);
    expect(REMOVE_TRASH_MISSING_HINT).toBe(service.REMOVE_TRASH_MISSING_HINT);
  });
});

describe('the routing table, under each choice (one id per case: the whole call sequence)', () => {
  // [source folder, choice, where it goes, label]
  const ROWS: readonly [string, MailRemovePreference, 'archive' | 'trash' | null, string][] = [
    ['Deleted Messages', 'archive', null, 'already_in_trash'],
    ['Trash', 'archive', null, 'already_in_trash'],
    ['Drafts', 'archive', 'trash', 'draft_trashed'],
    ['Brouillons', 'archive', 'trash', 'draft_trashed'],
    ['Archive', 'archive', null, 'already_archived'],
    ['INBOX', 'archive', 'archive', 'archived'],
    ['Receipts', 'archive', 'archive', 'archived'],
    ['Junk', 'archive', 'archive', 'archived'],
    ['Deleted Messages', 'trash', null, 'already_in_trash'],
    ['Trash', 'trash', null, 'already_in_trash'],
    ['Drafts', 'trash', 'trash', 'trashed'],
    ['Brouillons', 'trash', 'trash', 'trashed'],
    ['Archive', 'trash', 'trash', 'trashed'],
    ['INBOX', 'trash', 'trash', 'trashed'],
    ['Receipts', 'trash', 'trash', 'trashed'],
  ];
  it.each(ROWS)('%s with %s chosen → %s (%s)', async (source, pref, to, removal) => {
    const { rec, ctx, run } = setup({ view: HINTED, update: movingUpdate() }, { caps: { 'mail-trash': 0 } });
    const id = msgId(source, UV, 5);
    const needsTrash = pref === 'trash' || to === 'trash';
    const destName = to === 'archive' ? 'Archive' : to === 'trash' ? 'Deleted Messages' : null;
    // An already-there message at a trash cap of 0 still works (it never counts); one going to Trash is refused.
    if (to === 'trash') {
      expect(errOf(await caught(run(removeArgs([id]), pref)))).toEqual({ code: 'daily_cap_reached', detail: { reason: TRASH_CAP_REASON, hint: TRASH_CAP_HINT, limit: 0 } });
      expect(rec.names()).not.toContain('conn.update');
      return;
    }
    const r = await run(removeArgs([id]), pref);
    expect(rec.calls()).toEqual([
      LIST, ...(pref === 'archive' ? [RA] : []), RL(source),
      ...(needsTrash ? [RT, ...(pref === 'archive' ? [RA] : []), RL(source)] : []),
      ...(to !== null ? [CAPS] : []), QU(1),
      UPD([id], {}, { [source]: destName }),
    ]);
    expect(r).toEqual({
      results: [{ id, ok: true, newId: destName === null ? null : `m1.${movedLocal(destName, 9, 50)}`, error: null, removal }],
      removeTo: pref,
    });
    expect(Object.keys(r)).toEqual(['results', 'removeTo']);
    expect(Object.keys(r.results[0]!)).toEqual(['id', 'ok', 'newId', 'error', 'removal']);
    expect(ctx.used.get('mail-trash') ?? 0).toBe(0);
  });

  it.each(ROWS.filter((row) => row[2] === 'trash'))('%s with %s chosen → Trash: the whole call sequence, one message counted against the trash cap', async (source, pref, _to, removal) => {
    const { rec, ctx, run } = setup({ view: HINTED, update: movingUpdate() }, { caps: { 'mail-trash': 1 } });
    const id = msgId(source, UV, 5);
    const r = await run(removeArgs([id]), pref);
    expect(rec.calls()).toEqual([
      LIST, ...(pref === 'archive' ? [RA] : []), RL(source),
      RT, ...(pref === 'archive' ? [RA] : []), RL(source),
      CAPS, QU(1), QT(1),
      UPD([id], {}, { [source]: 'Deleted Messages' }),
    ]);
    expect(r.results).toEqual([{ id, ok: true, newId: `m1.${movedLocal('Deleted Messages', 9, 50)}`, error: null, removal }]);
    expect(ctx.used.get('mail-trash')).toBe(1);
  });

  it('a draft with Archive chosen never goes to Archive, and resolving Archive still happens first (decision 45)', async () => {
    const { rec, run } = setup({ update: movingUpdate() });
    const d = msgId('Drafts', DRAFTS_UV, 4);
    await run(removeArgs([d]), 'archive');
    expect(rec.calls().slice(0, 2)).toEqual([LIST, RA]);
    expect(rec.calls().at(-1)).toEqual(UPD([d], {}, { Drafts: 'Deleted Messages' }));
  });

  it('the destination table has a null prototype, one entry per source container (every INBOX spelling shares one), frozen', async () => {
    let seen: MailUpdateOptions | undefined;
    const { run } = setup({ update: (ids, _c, o) => { seen = o; return { results: ids.map((l) => ok(l)), firstFatal: null }; } });
    const ids = [msgId('INBOX', UV, 1), msgId('inbox', UV, 2), msgId(`${cp(0x49)}nBoX`, UV, 3), msgId('Archive', ARCHIVE_UV, 4)];
    const r = await run(removeArgs(ids), 'archive');
    const table = seen!.destinations!;
    expect(Object.getPrototypeOf(table)).toBeNull();
    expect(Object.isFrozen(table)).toBe(true);
    expect(Object.keys(table)).toEqual([boxLocal('INBOX'), boxLocal('Archive')]);
    expect(table[boxLocal('INBOX')]).toEqual({ local: boxLocal('Archive') });
    expect(table[boxLocal('Archive')]).toBeNull();
    expect(r.results.map((x) => x.removal)).toEqual(['archived', 'archived', 'archived', 'already_archived']);
  });
});

describe('a mixed batch, against the old service', () => {
  const SVC_ARCHIVE_UV = 7_000;
  const SVC_DRAFTS_UV = 33;
  const svcId = (uid: number, mailbox = 'INBOX', uv = SVC_UV): string => msgId(mailbox, uv, uid);
  /** The service tests' folder set (iCloud, no SPECIAL-USE flags), as the operation's connector sees it. */
  const SVC_VIEW: FakeView = viewOf(ICLOUD_FOLDERS);

  async function todays(scripts: Parameters<typeof harness>[0], ids: readonly string[], to: MailRemovePreference,
    env: Record<string, string> = {}): Promise<{ h: Harness; result: MailUpdateResult | BridgeError }> {
    const h = await harness(scripts, { env });
    h.state.mailRemoveTo = to;
    let result: MailUpdateResult | BridgeError;
    try {
      result = await service.createMailService(h.deps, h.sctx).update({ ids: [...ids], remove: true });
    } catch (e) {
      if (!(e instanceof BridgeError)) throw e;
      result = e;
    }
    return { h, result };
  }
  const svcQuotas = (h: Harness): unknown[] => h.state.calls
    .filter((c) => (c.method === 'countQuota' || c.method === 'consumeQuota') && c.args[0] !== 'imap-logins').map((c) => [c.args[0], c.args[1]]);
  const opQuotas = (rec: CallRecorder): unknown[] => rec.calls().filter((c) => c[0] === 'ctx.quota').map((c) => [c[1], c[2]]);

  it('Archive, INBOX, Trash and Drafts sources in one call: per source folder, results in input order, only the draft counts against the trash cap', async () => {
    const t = new Tags();
    const ids = [svcId(3, 'Archive', SVC_ARCHIVE_UV), svcId(5), svcId(4, 'Deleted Messages', SVC_TRASH_UV), svcId(6, 'Drafts', SVC_DRAFTS_UV), svcId(7)];
    const { h, result } = await todays([[
      ...imapLogin(),
      ...open(t.next(), 'SELECT', 'Archive', SVC_ARCHIVE_UV), ...fetchSummaries(t.next(), [{ uid: 3, raw: smallMessage(3) }]),
      ...open(t.next(), 'SELECT', 'INBOX'), ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }, { uid: 7, raw: smallMessage(7) }]),
      ...copyMove(t, [5, 7], 'Archive', { uv: 300, dest: [21, 22] }),
      ...open(t.next(), 'SELECT', 'Deleted Messages', SVC_TRASH_UV), ...fetchSummaries(t.next(), [{ uid: 4, raw: smallMessage(4) }]),
      ...open(t.next(), 'SELECT', 'Drafts', SVC_DRAFTS_UV), ...fetchSummaries(t.next(), [{ uid: 6, raw: smallMessage(6) }]),
      ...copyMove(t, [6], 'Deleted Messages', { uv: SVC_TRASH_UV, dest: [41] }),
      ...logout(t.next()),
    ]], ids, 'archive', { LIMIT_MAIL_TRASH_PER_DAY: '10' });
    h.connector.assertDone();
    // The same wire, as the IMAP connector reports it per id.
    const outcome: FakeOutcome = {
      results: [
        ok(localOf(ids[0]!)), ok(localOf(ids[1]!), movedLocal('Archive', 300, 21)), ok(localOf(ids[2]!)),
        ok(localOf(ids[3]!), movedLocal('Deleted Messages', SVC_TRASH_UV, 41)), ok(localOf(ids[4]!), movedLocal('Archive', 300, 22)),
      ],
      firstFatal: null,
    };
    const { rec, run } = setup({ view: SVC_VIEW, update: () => outcome }, { caps: { 'mail-trash': 10 } });
    const r = await run(removeArgs(ids), 'archive');
    expect(r).toEqual(result);
    expect(r.results.map((x) => x.removal)).toEqual(['already_archived', 'archived', 'already_in_trash', 'draft_trashed', 'archived']);
    expect(opQuotas(rec)).toEqual(svcQuotas(h));
    expect(opQuotas(rec)).toEqual([['mail-updates', 5], ['mail-trash', 1]]);
    expect(rec.names().filter((n) => n === 'conn.update')).toHaveLength(1);
    expect(rec.calls().at(-1)).toEqual(UPD(ids, {}, { Archive: null, INBOX: 'Archive', 'Deleted Messages': null, Drafts: 'Deleted Messages' }));
  });

  it('a session that breaks after the first group: the later groups fail upstream_unavailable with no command, removal null; the call returns', async () => {
    // The old service: the INBOX group is archived; the Drafts group's SELECT meets a closed connection (that group's ids take the
    // error's code); the session is then unusable, so the Trash group fails upstream_unavailable without a command.
    const t = new Tags();
    const ids = [svcId(5), svcId(6, 'Drafts', SVC_DRAFTS_UV), svcId(4, 'Deleted Messages', SVC_TRASH_UV), svcId(7)];
    const { h, result } = await todays([[
      ...imapLogin(), ...open(t.next(), 'SELECT', 'INBOX'),
      ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }, { uid: 7, raw: smallMessage(7) }]),
      ...copyMove(t, [5, 7], 'Archive', { uv: 300, dest: [21, 22] }),
      { c: `${t.next()} SELECT Drafts` }, { close: true },
    ]], ids, 'archive');
    h.connector.assertDone();
    expect(imapCommands(h, 0).filter((l) => l.includes('Deleted Messages'))).toEqual([]);
    expect(result).not.toBeInstanceOf(BridgeError);
    const today = result as MailUpdateResult;
    const draftError = today.results[1]!.error!;
    expect(today).toEqual({
      results: [
        { id: ids[0], ok: true, newId: svcId(21, 'Archive', 300), error: null, removal: 'archived' },
        { id: ids[1], ok: false, newId: null, error: draftError, removal: null },
        { id: ids[2], ok: false, newId: null, error: 'upstream_unavailable', removal: null },
        { id: ids[3], ok: true, newId: svcId(22, 'Archive', 300), error: null, removal: 'archived' },
      ],
      removeTo: 'archive',
    });
    expect(draftError).toBe('upstream_unavailable');
    const outcome: FakeOutcome = {
      results: [
        ok(localOf(ids[0]!), movedLocal('Archive', 300, 21)), failed(localOf(ids[1]!), draftError),
        failed(localOf(ids[2]!), 'upstream_unavailable'), ok(localOf(ids[3]!), movedLocal('Archive', 300, 22)),
      ],
      firstFatal: { code: draftError, detail: {} },
    };
    const { rec, run } = setup({ view: SVC_VIEW, update: () => outcome });
    expect(await run(removeArgs(ids), 'archive')).toEqual(today);
    expect(opQuotas(rec)).toEqual(svcQuotas(h));
    expect(rec.calls().at(-1)).toEqual(UPD(ids, {}, { INBOX: 'Archive', Drafts: 'Deleted Messages', 'Deleted Messages': null }));
  });

  it('a session that breaks inside the first group\'s move: nothing confirmed, so the call is outcome_unknown for exactly that group\'s ids', async () => {
    const t = new Tags();
    const ids = [svcId(5), svcId(6, 'Drafts', SVC_DRAFTS_UV), svcId(7)];
    const { h, result } = await todays([[
      ...imapLogin(), ...open(t.next(), 'SELECT', 'INBOX'),
      ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }, { uid: 7, raw: smallMessage(7) }]),
      { c: `${t.next()} UID COPY 5,7 Archive` }, { close: true },
    ]], ids, 'archive');
    h.connector.assertDone();
    expect(result).toBeInstanceOf(BridgeError);
    expect(errOf(result as BridgeError)).toEqual({ code: 'outcome_unknown', detail: { ids: [ids[0], ids[2]] } });
    const outcome: FakeOutcome = {
      results: [failed(localOf(ids[0]!), 'outcome_unknown'), failed(localOf(ids[1]!), 'upstream_unavailable'), failed(localOf(ids[2]!), 'outcome_unknown')],
      firstFatal: { code: 'upstream_unavailable', detail: {} },
    };
    const { run } = setup({ view: SVC_VIEW, update: () => outcome });
    expect(errOf(await caught(run(removeArgs(ids), 'archive')))).toEqual(errOf(result as BridgeError));
  });

  it('a batch that starts with drafts: one update, ids in input order, so the connector\'s first group (and first SELECT) is Drafts', async () => {
    const t = new Tags();
    const ids = [svcId(4, 'Drafts', SVC_DRAFTS_UV), svcId(5), svcId(6, 'Drafts', SVC_DRAFTS_UV)];
    const { h, result } = await todays([[
      ...imapLogin(),
      ...open(t.next(), 'SELECT', 'Drafts', SVC_DRAFTS_UV), ...fetchSummaries(t.next(), [{ uid: 4, raw: smallMessage(4) }, { uid: 6, raw: smallMessage(6) }]),
      ...copyMove(t, [4, 6], 'Deleted Messages', { uv: SVC_TRASH_UV, dest: [40, 41] }),
      ...open(t.next(), 'SELECT', 'INBOX'), ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }]),
      ...copyMove(t, [5], 'Archive', { uv: 300, dest: [21] }),
      ...logout(t.next()),
    ]], ids, 'archive', { LIMIT_MAIL_TRASH_PER_DAY: '5' });
    h.connector.assertDone();
    const outcome: FakeOutcome = {
      results: [
        ok(localOf(ids[0]!), movedLocal('Deleted Messages', SVC_TRASH_UV, 40)), ok(localOf(ids[1]!), movedLocal('Archive', 300, 21)),
        ok(localOf(ids[2]!), movedLocal('Deleted Messages', SVC_TRASH_UV, 41)),
      ],
      firstFatal: null,
    };
    const { rec, run } = setup({ view: SVC_VIEW, update: () => outcome }, { caps: { 'mail-trash': 5 } });
    const r = await run(removeArgs(ids), 'archive');
    expect(r).toEqual(result);
    expect(r.results.map((x) => x.removal)).toEqual(['draft_trashed', 'archived', 'draft_trashed']);
    expect(opQuotas(rec)).toEqual(svcQuotas(h));
    expect(opQuotas(rec)).toEqual([['mail-updates', 3], ['mail-trash', 2]]);
    expect(rec.calls()).toEqual([
      LIST, RA, RL('Drafts'), RL('INBOX'), RT, RA, RL('Drafts'), RL('INBOX'), CAPS, QU(3), QT(2),
      UPD(ids, {}, { Drafts: 'Deleted Messages', INBOX: 'Archive' }),
    ]);
  });
});

describe('refusals, each before any quota or write', () => {
  it('no Archive folder with Archive chosen: refused with the Archive hint, for mail and for a batch of drafts only; nothing charged or sent', async () => {
    for (const ids of [[msgId('INBOX', UV, 5), msgId('INBOX', UV, 7)], [msgId('Drafts', DRAFTS_UV, 4)], [msgId('Deleted Messages', TRASH_UV, 4)]]) {
      const { rec, ctx, run } = setup({ view: viewOf(without(ICLOUD_ENTRIES, 'Archive')) });
      expect(errOf(await caught(run(removeArgs(ids, { markRead: true }), 'archive')))).toEqual(MISSING_ARCHIVE);
      expect(rec.calls()).toEqual([LIST, RA]);
      expect(ctx.used.size).toBe(0);
    }
  });

  it('no Archive folder with Trash chosen: Archive is never asked for; the removal goes to Trash', async () => {
    const { rec, run } = setup({ view: viewOf(without(ICLOUD_ENTRIES, 'Archive')), update: movingUpdate() });
    const r = await run(removeArgs([msgId('INBOX', UV, 5)]), 'trash');
    expect(rec.calls().filter((c) => c[0] === 'conn.resolveContainer' && 'role' in (c[1] as object))).toEqual([RT]);
    expect(r.results[0]!.removal).toBe('trashed');
  });

  it('an error other than a missing role while resolving Archive reaches the caller unchanged', async () => {
    const thrown = new BridgeError('upstream_unavailable', { reason: 'timeout' });
    const { rec, run } = setup({ resolve: (ref) => { if ('role' in ref) throw thrown; return undefined; } });
    expect(await caught(run(removeArgs([msgId('INBOX', UV, 5)]), 'archive'))).toBe(thrown);
    expect(rec.calls()).toEqual([LIST, RA]);
  });

  it.each([
    ['an Archive role overridden to Deleted Messages', viewOf(ICLOUD_ENTRIES, { archive: 'Deleted Messages' })],
    ['an Archive folder flagged \\Trash', viewOf([...without(ICLOUD_ENTRIES, 'Archive'), folder('Archive', ['\\Archive', '\\Trash'])])],
    ['an Archive role overridden to a folder named Trash', viewOf([...ICLOUD_ENTRIES, folder('Trash')], { archive: 'Trash' })],
  ])('%s is refused as missing (Archive never quietly means Trash)', async (_label, view) => {
    const { rec, ctx, run } = setup({ view });
    expect(errOf(await caught(run(removeArgs([msgId('INBOX', UV, 5)]), 'archive')))).toEqual(MISSING_ARCHIVE);
    expect(rec.calls()).toEqual([LIST, RA]);
    expect(ctx.used.size).toBe(0);
  });

  it('no Trash folder: refused with the Trash hint when Trash is chosen or a draft is removed; Archive-only removals still work', async () => {
    const view = viewOf(without(ICLOUD_ENTRIES, 'Deleted Messages'));
    const a = setup({ view });
    expect(errOf(await caught(a.run(removeArgs([msgId('INBOX', UV, 5)]), 'trash')))).toEqual(MISSING_TRASH);
    expect(a.rec.calls()).toEqual([LIST, RL('INBOX'), RT]);
    const b = setup({ view });
    expect(errOf(await caught(b.run(removeArgs([msgId('INBOX', UV, 5), msgId('Drafts', DRAFTS_UV, 4)]), 'archive')))).toEqual(MISSING_TRASH);
    expect(b.rec.calls()).toEqual([LIST, RA, RL('INBOX'), RL('Drafts'), RT]);
    for (const s of [a, b]) expect(s.ctx.used.size).toBe(0);
    const c = setup({ view, update: movingUpdate() });
    expect((await c.run(removeArgs([msgId('INBOX', UV, 5)]), 'archive')).results[0]!.removal).toBe('archived');
    expect(c.rec.calls()).toEqual([LIST, RA, RL('INBOX'), CAPS, QU(1), UPD([msgId('INBOX', UV, 5)], {}, { INBOX: 'Archive' })]);
  });

  it.each([
    ['Archive overridden to Drafts', { archive: 'Drafts' }, 'archive', [LIST, RA, RL('INBOX'), GATE]],
    ['Archive overridden to Sent Messages', { archive: 'Sent Messages' }, 'archive', [LIST, RA, RL('INBOX'), GATE]],
    ['Trash overridden to Drafts, Trash chosen', { trash: 'Drafts' }, 'trash', [LIST, RL('INBOX'), RT, RL('INBOX'), GATE]],
    ['Trash overridden to Sent Messages, Trash chosen', { trash: 'Sent Messages' }, 'trash', [LIST, RL('INBOX'), RT, RL('INBOX'), GATE]],
  ] as const)('%s: gate_refused{protected_folder, field remove} with the gate log line, nothing charged', async (_label, overrides, pref, calls) => {
    const { rec, ctx, run } = setup({ view: viewOf(ICLOUD_ENTRIES, overrides) });
    expect(errOf(await caught(run(removeArgs([msgId('INBOX', UV, 5)], { flagged: true }), pref)))).toEqual(PROTECTED);
    expect(rec.calls()).toEqual(calls);
    expect(ctx.used.size).toBe(0);
  });

  it('with Archive chosen and a draft in the batch, a Trash role on Sent Messages is refused after Archive passes its check', async () => {
    const { rec, run } = setup({ view: viewOf(ICLOUD_ENTRIES, { trash: 'Sent Messages' }) });
    const ids = [msgId('INBOX', UV, 5), msgId('Drafts', DRAFTS_UV, 4)];
    expect(errOf(await caught(run(removeArgs(ids), 'archive')))).toEqual(PROTECTED);
    expect(rec.calls()).toEqual([LIST, RA, RL('INBOX'), RL('Drafts'), RT, RA, RL('INBOX'), RL('Drafts'), GATE]);
  });

  it('no move capability: move_unavailable before any quota; a batch that moves nothing does not ask and still works', async () => {
    const a = setup({}, { capabilities: ['mail.draft'] });
    expect(errOf(await caught(a.run(removeArgs([msgId('INBOX', UV, 5)]), 'archive')))).toEqual({ code: 'unsupported', detail: { reason: 'move_unavailable' } });
    expect(a.rec.calls()).toEqual([LIST, RA, RL('INBOX'), CAPS]);
    expect(a.ctx.used.size).toBe(0);
    const b = setup({}, { capabilities: ['mail.draft'] });
    const ids = [msgId('Archive', ARCHIVE_UV, 3), msgId('Deleted Messages', TRASH_UV, 4)];
    const r = await b.run(removeArgs(ids, { markRead: true }), 'archive');
    expect(r.results.map((x) => x.removal)).toEqual(['already_archived', 'already_in_trash']);
    expect(b.rec.calls()).toEqual([LIST, RA, RL('Archive'), RL('Deleted Messages'), QU(2), UPD(ids, { markRead: true }, { Archive: null, 'Deleted Messages': null })]);
  });
});

describe('the refreshed view after resolving Trash (each decided against the REFRESHED view)', () => {
  /** A connector whose Trash resolution re-lists: the view becomes `after` just before Trash is resolved. */
  function refreshing(before: FakeView, after: FakeView, extra: FakeConnectorOptions = {}) {
    const holder: { conn?: { view: FakeView } } = {};
    const s = setup({
      view: before,
      resolve: (ref: MailContainerRef): MailContainerDto | undefined => {
        if ('role' in ref && ref.role === 'trash' && holder.conn !== undefined) holder.conn.view = after;
        return undefined;
      },
      ...extra,
    }, { caps: { 'mail-trash': 10 } });
    holder.conn = s.conn;
    return s;
  }
  const ids = [msgId('INBOX', UV, 5), msgId('Drafts', DRAFTS_UV, 4)];

  it('the Archive role is gone after the re-list: refused with the Archive hint; nothing charged or sent', async () => {
    const { rec, ctx, run } = refreshing(viewOf(ICLOUD_ENTRIES), viewOf(without(ICLOUD_ENTRIES, 'Archive')));
    expect(errOf(await caught(run(removeArgs(ids), 'archive')))).toEqual(MISSING_ARCHIVE);
    expect(rec.calls()).toEqual([LIST, RA, RL('INBOX'), RL('Drafts'), RT, RA]);
    expect(ctx.used.size).toBe(0);
  });

  it('the folder named Archive is flagged \\Trash after the re-list: refused as missing; nothing charged or sent', async () => {
    const after = viewOf([...without(ICLOUD_ENTRIES, 'Archive', 'Deleted Messages'), folder('Archive', ['\\Trash'])]);
    const before = viewOf(without(ICLOUD_ENTRIES, 'Deleted Messages').map((e) => (e.name === 'Archive' ? folder('Archive') : e)));
    // Before the re-list there is no Trash role at all; the re-list's Trash role is the Archive folder itself.
    const { rec, ctx, run } = refreshing(before, after);
    expect(errOf(await caught(run(removeArgs(ids), 'archive')))).toEqual(MISSING_ARCHIVE);
    expect(rec.calls()).toEqual([LIST, RA, RL('INBOX'), RL('Drafts'), RT, RA]);
    expect(ctx.used.size).toBe(0);
  });

  it('the Archive folder keeps its role but gains a \\Trash flag after the re-list (Trash still elsewhere): refused as missing', async () => {
    const after = viewOf([...without(ICLOUD_ENTRIES, 'Archive'), folder('Archive', ['\\Archive', '\\Trash'])]);
    const { rec, ctx, run } = refreshing(viewOf(ICLOUD_ENTRIES), after);
    expect(errOf(await caught(run(removeArgs(ids), 'archive')))).toEqual(MISSING_ARCHIVE);
    expect(rec.calls()).toEqual([LIST, RA, RL('INBOX'), RL('Drafts'), RT, RA]);
    expect(ctx.used.size).toBe(0);
  });

  it('a source folder the re-list newly flags \\Drafts goes to Trash as a draft (Archive chosen)', async () => {
    const before = viewOf([...ICLOUD_ENTRIES, folder('Brouillons')]);
    const after = viewOf([...ICLOUD_ENTRIES, folder('Brouillons', ['\\Drafts'])]);
    const batch = [msgId('Drafts', DRAFTS_UV, 4), msgId('Brouillons', 61, 9)];
    const { rec, ctx, run } = refreshing(before, after, { update: movingUpdate() });
    const r = await run(removeArgs(batch), 'archive');
    expect(r.results.map((x) => x.removal)).toEqual(['draft_trashed', 'draft_trashed']);
    expect(rec.calls().at(-1)).toEqual(UPD(batch, {}, { Drafts: 'Deleted Messages', Brouillons: 'Deleted Messages' }));
    expect(ctx.used.get('mail-trash')).toBe(2);
  });

  it('a source folder the re-list newly flags \\Trash stays (Trash chosen): already_in_trash, never counted', async () => {
    const before = viewOf([...without(ICLOUD_ENTRIES, 'Deleted Messages'), folder('Bin')]);
    const after = viewOf([...without(ICLOUD_ENTRIES, 'Deleted Messages'), folder('Bin', ['\\Trash'])]);
    const binned = msgId('Bin', 62, 8);
    const { rec, ctx, run } = refreshing(before, after);
    const r = await run(removeArgs([binned]), 'trash');
    expect(r.results).toEqual([{ id: binned, ok: true, newId: null, error: null, removal: 'already_in_trash' }]);
    expect(rec.calls()).toEqual([LIST, RL('Bin'), RT, RL('Bin'), QU(1), UPD([binned], {}, { Bin: null })]);
    expect(ctx.used.has('mail-trash')).toBe(false);
  });

  it('a source folder the re-list newly flags \\Trash stays (Archive chosen, the batch needed Trash for a draft)', async () => {
    const before = viewOf([...ICLOUD_ENTRIES, folder('Bin')]);
    const after = viewOf([...ICLOUD_ENTRIES, folder('Bin', ['\\Trash'])]);
    const batch = [msgId('Bin', 62, 8), msgId('Drafts', DRAFTS_UV, 4)];
    const { rec, ctx, run } = refreshing(before, after, { update: movingUpdate() });
    const r = await run(removeArgs(batch), 'archive');
    expect(r.results.map((x) => x.removal)).toEqual(['already_in_trash', 'draft_trashed']);
    expect(rec.calls().at(-1)).toEqual(UPD(batch, {}, { Bin: null, Drafts: 'Deleted Messages' }));
    expect(ctx.used.get('mail-trash')).toBe(1);
  });
});

describe('quotas at the caps', () => {
  it('every id counts as an update, those that stay included: a batch of already-filed messages at the update cap passes exactly; one more is refused', async () => {
    const ids = [msgId('Archive', ARCHIVE_UV, 3), msgId('Deleted Messages', TRASH_UV, 4), msgId('Trash', TRASH_UV, 6)];
    const a = setup({ view: HINTED }, { caps: { 'mail-updates': 3, 'mail-trash': 0 } });
    expect((await a.run(removeArgs(ids), 'archive')).results.map((x) => x.removal)).toEqual(['already_archived', 'already_in_trash', 'already_in_trash']);
    expect(a.ctx.used.get('mail-updates')).toBe(3);
    const b = setup({ view: HINTED }, { caps: { 'mail-updates': 3 }, used: { 'mail-updates': 1 } });
    expect(errOf(await caught(b.run(removeArgs(ids), 'archive')))).toEqual({ code: 'daily_cap_reached', detail: { limit: 3 } });
    expect(b.rec.names()).not.toContain('conn.update');
    expect(b.rec.calls().filter((c) => c[0] === 'ctx.quota')).toEqual([QU(3)]);
  });

  it('the trash cap counts only messages landing in Trash: at the cap it passes; one more draft is refused after the update charge, nothing sent', async () => {
    const two = [msgId('INBOX', UV, 5), msgId('Drafts', DRAFTS_UV, 4), msgId('Deleted Messages', TRASH_UV, 6)];
    const a = setup({}, { caps: { 'mail-trash': 2 }, used: { 'mail-trash': 1 } });
    await a.run(removeArgs(two), 'archive');
    expect(a.rec.calls().filter((c) => c[0] === 'ctx.quota')).toEqual([QU(3), QT(1)]);
    expect(a.ctx.used.get('mail-trash')).toBe(2);
    const b = setup({}, { caps: { 'mail-trash': 2 }, used: { 'mail-trash': 1 } });
    const drafts = [msgId('Drafts', DRAFTS_UV, 4), msgId('Drafts', DRAFTS_UV, 7)];
    expect(errOf(await caught(b.run(removeArgs(drafts), 'archive'))))
      .toEqual({ code: 'daily_cap_reached', detail: { reason: TRASH_CAP_REASON, hint: TRASH_CAP_HINT, limit: 2 } });
    expect(b.ctx.used.get('mail-updates')).toBe(2);
    expect(b.ctx.used.get('mail-trash')).toBe(1);
    expect(b.rec.names()).not.toContain('conn.update');
  });

  it('Trash chosen: Inbox and Archive mail count against the trash cap, mail already in Trash does not', async () => {
    const ids = [msgId('INBOX', UV, 5), msgId('Archive', ARCHIVE_UV, 3), msgId('Deleted Messages', TRASH_UV, 4)];
    const { rec, run } = setup({ update: movingUpdate() }, { caps: { 'mail-trash': 2 } });
    const r = await run(removeArgs(ids), 'trash');
    expect(r.results.map((x) => x.removal)).toEqual(['trashed', 'trashed', 'already_in_trash']);
    expect(rec.calls().filter((c) => c[0] === 'ctx.quota')).toEqual([QU(3), QT(2)]);
  });

  it('a state failure on a capped quota is internal{state_unavailable} before the write', async () => {
    const { rec, run } = setup({}, { caps: { 'mail-updates': 10 }, failing: ['mail-updates'] });
    expect(errOf(await caught(run(removeArgs([msgId('INBOX', UV, 5)]), 'archive')))).toEqual({ code: 'internal', detail: { reason: 'state_unavailable' } });
    expect(rec.names()).not.toContain('conn.update');
  });
});

describe('flags, partial failures and all-failed calls', () => {
  it('flags with remove: one update carries the flag change and every group\'s destination, a group that stays included', async () => {
    const ids = [msgId('INBOX', UV, 5), msgId('Archive', ARCHIVE_UV, 3), msgId('Deleted Messages', TRASH_UV, 4)];
    const { rec, run } = setup({ update: movingUpdate() });
    const r = await run(removeArgs(ids, { markRead: true, flagged: false }), 'archive');
    expect(rec.calls().at(-1)).toEqual(UPD(ids, { markRead: true, flagged: false }, { INBOX: 'Archive', Archive: null, 'Deleted Messages': null }));
    expect(r.results.map((x) => [x.ok, x.removal])).toEqual([[true, 'archived'], [true, 'already_archived'], [true, 'already_in_trash']]);
  });

  it('a stale or missing id fails alone with removal null; the others are removed', async () => {
    const ids = [msgId('INBOX', 999, 6), msgId('INBOX', UV, 5), msgId('INBOX', UV, 8), msgId('Drafts', DRAFTS_UV, 4)];
    const { run } = setup({
      update: (l) => ({
        results: [failed(l[0]!, 'stale_id'), ok(l[1]!, movedLocal('Archive', ARCHIVE_UV, 21)), failed(l[2]!, 'not_found'), ok(l[3]!, movedLocal('Deleted Messages', TRASH_UV, 9))],
        firstFatal: null,
      }),
    });
    expect(await run(removeArgs(ids), 'archive')).toEqual({
      results: [
        { id: ids[0], ok: false, newId: null, error: 'stale_id', removal: null },
        { id: ids[1], ok: true, newId: `m1.${movedLocal('Archive', ARCHIVE_UV, 21)}`, error: null, removal: 'archived' },
        { id: ids[2], ok: false, newId: null, error: 'not_found', removal: null },
        { id: ids[3], ok: true, newId: `m1.${movedLocal('Deleted Messages', TRASH_UV, 9)}`, error: null, removal: 'draft_trashed' },
      ],
      removeTo: 'archive',
    });
  });

  it('an id without a result is internal with removal null', async () => {
    const ids = [msgId('INBOX', UV, 5), msgId('INBOX', UV, 7)];
    const { run } = setup({ update: (l) => ({ results: [ok(l[0]!, movedLocal('Archive', ARCHIVE_UV, 21))], firstFatal: null }) });
    expect((await run(removeArgs(ids), 'archive')).results[1]).toEqual({ id: ids[1], ok: false, newId: null, error: 'internal', removal: null });
  });

  it('nothing succeeds: per-item errors with removal null are returned; an unknown outcome or a fatal error fails the call', async () => {
    const ids = [msgId('Gone', UV, 2), msgId('INBOX', UV, 5)];
    const a = setup({ update: (l) => ({ results: [failed(l[0]!, 'not_found'), failed(l[1]!, 'stale_id')], firstFatal: null }) });
    expect(await a.run(removeArgs(ids), 'trash')).toEqual({
      results: [
        { id: ids[0], ok: false, newId: null, error: 'not_found', removal: null },
        { id: ids[1], ok: false, newId: null, error: 'stale_id', removal: null },
      ],
      removeTo: 'trash',
    });
    const b = setup({ update: (l) => ({ results: [failed(l[0]!, 'upstream_unavailable'), failed(l[1]!, 'outcome_unknown')], firstFatal: { code: 'upstream_unavailable', detail: { reason: 'timeout' } } }) });
    expect(errOf(await caught(b.run(removeArgs(ids), 'archive')))).toEqual({ code: 'outcome_unknown', detail: { ids: [ids[1]] } });
    const c = setup({ update: (l) => ({ results: [failed(l[0]!, 'not_found'), failed(l[1]!, 'upstream_unavailable')], firstFatal: { code: 'upstream_unavailable', detail: { reason: 'timeout' } } }) });
    expect(errOf(await caught(c.run(removeArgs(ids), 'archive')))).toEqual({ code: 'upstream_unavailable', detail: { reason: 'timeout' } });
  });

  it('a folder the listing does not hold (an unlisted source) is routed from its name, and mail in it is archived', async () => {
    const id = msgId('Gone', UV, 2);
    const { rec, run } = setup({ update: (l) => ({ results: [failed(l[0]!, 'not_found')], firstFatal: null }) });
    await run(removeArgs([id]), 'archive');
    expect(rec.calls().at(-1)).toEqual(UPD([id], {}, { Gone: 'Archive' }));
  });
});

describe('fail-closed guards (unreachable through the facade)', () => {
  it.each([
    ['remove false', { ...removeArgs([msgId('INBOX', UV, 5)]), remove: false }, 'archive'],
    ['trash set', { ...removeArgs([msgId('INBOX', UV, 5)]), trash: true }, 'archive'],
    ['moveTo set', { ...removeArgs([msgId('INBOX', UV, 5)]), moveTo: 'Archive' }, 'archive'],
    ['an unknown choice', removeArgs([msgId('INBOX', UV, 5)]), 'Trash'],
    ['a malformed id', { ...removeArgs([msgId('INBOX', UV, 5)]), refs: [{ id: 'x1.abc', mailbox: 'INBOX', uidValidity: 1, uid: 1 }] }, 'archive'],
  ] as const)('%s: internal before any call', async (_label, args, pref) => {
    const { rec, run } = setup();
    expect(errOf(await caught(run(args as MailUpdateArgs, pref as MailRemovePreference)))).toEqual({ code: 'internal', detail: {} });
    expect(rec.calls()).toEqual([]);
  });

  it('a connector without update: unsupported{capability_missing} before any call', async () => {
    const { rec, run } = setup({ withoutUpdate: true });
    expect(errOf(await caught(run(removeArgs([msgId('INBOX', UV, 5)]), 'archive')))).toEqual({ code: 'unsupported', detail: { reason: 'capability_missing' } });
    expect(rec.calls()).toEqual([]);
  });

  it('a connector that describes another container than the one asked for: internal, nothing charged', async () => {
    const { ctx, run } = setup({ resolve: (ref) => ('local' in ref ? viewContainer('Notes') : undefined) });
    expect(errOf(await caught(run(removeArgs([msgId('INBOX', UV, 5)]), 'archive')))).toEqual({ code: 'internal', detail: {} });
    expect(ctx.used.size).toBe(0);
  });
});

function viewContainer(name: string): MailContainerDto {
  return {
    local: boxLocal(name), name, fullName: name, path: [name], kind: 'folder', role: null, roleHints: [], selectable: true, messages: null, unseen: null,
  };
}

// =====================================================================================================================
// The routing oracle: the decision part of the old service's runRemove (src/mail/service.ts at commit 20dd784: runRemove
// up to the quotas, :657-700, and the helpers it calls: groupByMailbox :246-254, refuseProtectedDestination :520-530
// without its log line, removeRole and missingRemoveFolder :619-633, isDraftsIn and isTrashIn :635-649; the capability
// refusal of :696-698 is returned as `moves`), VERBATIM, over one folder view (the session stub answers it; roleFolder is
// the session's requireRole over its roles, so with a static view every re-read returns the same view).

interface FolderView { readonly entries: readonly FolderEntry[]; readonly roles: FolderRoles }
interface Session { folders(): Promise<FolderView>; roleFolder(role: MailboxRole): Promise<string> }
type MailRemoveTarget = 'archive' | 'trash';
type MailRemoval = 'archived' | 'trashed' | 'draft_trashed' | 'already_archived' | 'already_in_trash';
interface MessageRef { id: string; mailbox: string; uidValidity: number; uid: number }

const PROTECTED_ROLES = ['drafts', 'sent'] as const;
const PROTECTED_FLAGS: ReadonlySet<string> = new Set(['\\drafts', '\\sent']);
const PROTECTED_NAMES: ReadonlySet<string> = new Set(['drafts', 'sent', 'sent messages']);
const TRASH_FLAG = '\\trash';
const TRASH_NAMES: ReadonlySet<string> = new Set(['trash', 'deleted messages']);
const DRAFTS_FLAG = '\\drafts';

function groupByMailbox(refs: readonly MessageRef[]): Map<string, MessageRef[]> {
  const groups = new Map<string, MessageRef[]>();
  for (const ref of refs) {
    const g = groups.get(ref.mailbox);
    if (g === undefined) groups.set(ref.mailbox, [ref]);
    else g.push(ref);
  }
  return groups;
}

async function refuseProtectedDestination(s: Session, dest: string, field: 'moveTo' | 'trash' | 'remove'): Promise<void> {
  const view = await s.folders();
  const isRole = PROTECTED_ROLES.some((role) => {
    const r = view.roles[role];
    return r !== null && r !== undefined && sameFolder(r, dest);
  });
  const flagged = view.entries.some((e) => sameFolder(e.name, dest) && e.flags.some((f) => PROTECTED_FLAGS.has(f.toLowerCase())));
  if (!isRole && !flagged && !PROTECTED_NAMES.has(dest.toLowerCase())) return;
  throw new BridgeError('gate_refused', { reason: 'protected_folder', field, hint: PROTECTED_FOLDER_HINT });
}

async function removeRole(s: Session, role: 'archive' | 'trash'): Promise<string> {
  try {
    return await s.roleFolder(role);
  } catch (e) {
    if (e instanceof BridgeError && e.code === 'unsupported' && e.detail.reason === 'folder_role_missing') throw missingRemoveFolder(role);
    throw e;
  }
}

function missingRemoveFolder(role: 'archive' | 'trash'): BridgeError {
  return new BridgeError('unsupported', {
    reason: 'folder_role_missing', field: 'remove', hint: role === 'archive' ? REMOVE_ARCHIVE_MISSING_HINT : REMOVE_TRASH_MISSING_HINT,
  });
}

function isDraftsIn(view: FolderView, name: string): boolean {
  const role = view.roles.drafts;
  if (role !== null && role !== undefined && sameFolder(role, name)) return true;
  if (view.entries.some((e) => sameFolder(e.name, name) && e.flags.some((f) => f.toLowerCase() === DRAFTS_FLAG))) return true;
  return name.toLowerCase() === 'drafts';
}

function isTrashIn(view: FolderView, name: string): boolean {
  const role = view.roles.trash;
  if (role !== null && role !== undefined && sameFolder(role, name)) return true;
  if (view.entries.some((e) => sameFolder(e.name, name) && e.flags.some((f) => f.toLowerCase() === TRASH_FLAG))) return true;
  return TRASH_NAMES.has(name.toLowerCase());
}

/** The old service's runRemove up to the quotas: the destination per mailbox group, the labels, the trash count. */
async function todaysPlan(s: Session, req: { refs: MessageRef[] }, setting: MailRemoveTarget):
Promise<{ dest: Map<string, string | null>; removal: Map<string, MailRemoval>; toTrash: number; moves: boolean }> {
  interface Route { to: 'archive' | 'trash' | null; removal: MailRemoval }
  const groups = groupByMailbox(req.refs);
  let view = await s.folders();
  let archive: string | null = null;
  if (setting === 'archive') {
    archive = await removeRole(s, 'archive');
    view = await s.folders();
    if (isTrashIn(view, archive)) throw missingRemoveFolder('archive');
  }
  const route = (v: FolderView, mailbox: string): Route => {
    if (isTrashIn(v, mailbox)) return { to: null, removal: 'already_in_trash' };
    if (isDraftsIn(v, mailbox)) return { to: 'trash', removal: setting === 'archive' ? 'draft_trashed' : 'trashed' };
    if (setting === 'archive') {
      return archive !== null && sameFolder(mailbox, archive) ? { to: null, removal: 'already_archived' } : { to: 'archive', removal: 'archived' };
    }
    return { to: 'trash', removal: 'trashed' };
  };
  const routeAll = (v: FolderView): Map<string, Route> => new Map([...groups.keys()].map((m) => [m, route(v, m)]));
  let routes = routeAll(view);
  let trash: string | null = null;
  if (setting === 'trash' || [...routes.values()].some((r) => r.to === 'trash')) {
    trash = await removeRole(s, 'trash');
    view = await s.folders();
    if (setting === 'archive') {
      archive = await removeRole(s, 'archive');
      view = await s.folders();
      if (isTrashIn(view, archive)) throw missingRemoveFolder('archive');
    }
    routes = routeAll(view);
  }
  for (const dest of [archive, trash]) if (dest !== null) await refuseProtectedDestination(s, dest, 'remove');
  const destOf = (r: Route): string | null => (r.to === 'archive' ? archive : r.to === 'trash' ? trash : null);
  const needsMove = [...groups.keys()].some((m) => {
    const dest = destOf(routes.get(m)!);
    return dest !== null && !sameFolder(m, dest);
  });
  const toTrash = trash === null ? 0 : req.refs.filter((ref) => routes.get(ref.mailbox)!.to === 'trash' && !sameFolder(ref.mailbox, trash)).length;
  return {
    dest: new Map([...groups.keys()].map((m) => [m, destOf(routes.get(m)!)])),
    removal: new Map([...groups.keys()].map((m) => [m, routes.get(m)!.removal])),
    toTrash, moves: needsMove,
  };
}

describe('the routing decisions equal the old service\'s over generated folder sets', () => {
  const NAMES = [
    'INBOX', 'inbox', `${cp(0x131)}nbox`, 'Drafts', 'drafts', 'DRAFTS', 'Sent Messages', 'Sent', 'sent messages', 'Deleted Messages', 'Trash',
    'trash', 'deleted messages', 'Archive', 'archive', 'Junk', 'Brouillons', 'Bin', 'Notes', `${cp(0xc4)}rger`, `Archiv${cp(0xe9)}`, 'Projects/2026',
  ];
  const FLAGS = ['\\Drafts', '\\Sent', '\\Trash', '\\Junk', '\\Archive', '\\drafts', '\\TRASH', '\\Noselect', '\\HasNoChildren'];

  it('3 seeds x 1,500 folder sets, both choices: same refusal (code and detail) or same destination, label and trash count per id', async () => {
    let compared = 0;
    let refused = 0;
    let moved = 0;
    for (const seed of [0x5eed, 0x20261113, 0xd4c3]) {
      const rnd = prng(seed);
      const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rnd() * xs.length)]!;
      for (let n = 0; n < 1_500; n++) {
        const entries: FolderEntry[] = [];
        for (const name of NAMES) {
          if (rnd() < 0.55) continue;
          const flags: string[] = [];
          for (const f of FLAGS) if (rnd() < 0.08) flags.push(f);
          entries.push(folder(name, flags));
        }
        const overrides: Partial<Record<MailboxRole, string>> = {};
        for (const role of MAILBOX_ROLES) if (rnd() < 0.12) overrides[role] = pick(NAMES);
        const view = viewOf(entries, overrides);
        const count = 1 + Math.floor(rnd() * 5);
        const ids: string[] = [];
        for (let i = 0; i < count; i++) {
          const id = msgId(pick(NAMES), 10 + i, 100 + i);
          if (!ids.includes(id)) ids.push(id);
        }
        for (const to of ['archive', 'trash'] as const) {
          compared++;
          const session: Session = {
            folders: async () => view,
            roleFolder: async (role) => {
              const r = view.roles[role];
              if (r === null || r === undefined) throw new BridgeError('unsupported', { reason: 'folder_role_missing' });
              return r;
            },
          };
          const refs = ids.map((id) => updateArgs([id]).refs[0]!);
          let expected: Awaited<ReturnType<typeof todaysPlan>> | BridgeError;
          try {
            expected = await todaysPlan(session, { refs }, to);
          } catch (e) {
            if (!(e instanceof BridgeError)) throw e;
            expected = e;
          }
          const { rec, run } = setup({ view });
          let actual: MailUpdateResult | BridgeError;
          try {
            actual = await run(removeArgs(ids), to);
          } catch (e) {
            if (!(e instanceof BridgeError)) throw e;
            actual = e;
          }
          const where = JSON.stringify({ seed, n, to, entries, overrides, ids });
          if (expected instanceof BridgeError) {
            refused++;
            expect(actual, where).toBeInstanceOf(BridgeError);
            expect(errOf(actual as BridgeError), where).toEqual(errOf(expected));
            expect(rec.names().filter((x) => x === 'ctx.quota' || x === 'conn.update'), where).toEqual([]);
            continue;
          }
          expect(actual, where).not.toBeInstanceOf(BridgeError);
          const update = rec.events.find((e) => e.method === 'update')!;
          const opts = update.args[2] as MailUpdateOptions;
          for (const ref of refs) {
            const today = expected.dest.get(ref.mailbox)!;
            const mine = destinationOf(opts, mailboxLocalOfMessage(ref.id.slice(3))!);
            expect(mine, where).toBe(today === null ? null : packMailboxLocal(today));
          }
          expect((actual as MailUpdateResult).results.map((x) => x.removal), where).toEqual(refs.map((r) => expected.removal.get(r.mailbox)));
          const trashCharge = rec.calls().find((c) => c[0] === 'ctx.quota' && c[1] === 'mail-trash');
          expect(trashCharge === undefined ? 0 : trashCharge[2], where).toBe(expected.toTrash);
          expect(rec.names().includes('ctx.liveCapabilities'), where).toBe(expected.moves);
          if (expected.moves) moved++;
        }
      }
    }
    expect(compared).toBe(9_000);
    // Both outcomes occur often enough for the comparison to mean something.
    expect(refused).toBeGreaterThan(900);
    expect(compared - refused).toBeGreaterThan(900);
    expect(moved).toBeGreaterThan(900);
  }, 60_000); // CPU-bound (~2 s alone): its own budget so the full parallel suite cannot push it past vitest's 5 s default
});

// =====================================================================================================================
// S2: REST bindings (the trailing MailRestBinding; absent above: iCloud, unchanged)

describe('REST bindings: every id to the chosen container, by role, as one moveTo update', () => {
  const GRAPH = { upstream: 'graph', sentCopy: 'server' } as const;
  const GMAIL = { upstream: 'gmail', sentCopy: 'server' } as const;
  const G1 = 'AAMkAGI2THVSAAA';
  const G2 = 'AAMkAGI2THVSBBB';
  const MOVED1 = 'AAMkMOVEDAAA';
  const MOVED2 = 'AAMkMOVEDBBB';
  const H1 = '18c2f0a1b2c3d4e5';
  const ARCHIVE = restContainer('wk:archive', 'Archive', 'archive');
  const G_ARCHIVE = restContainer('ARCHIVE', 'Archive', 'archive');
  const DELETED = restContainer('wk:deleteditems', 'Deleted Items', 'trash');
  const TRASH = restContainer('TRASH', 'Trash', 'trash');
  const restRemove = (ids: readonly string[], a: { markRead?: boolean; flagged?: boolean } = {}): MailUpdateArgs => ({
    refs: ids.map((id) => ({ id })), trash: false, remove: true,
    ...(a.markRead !== undefined ? { markRead: a.markRead } : {}), ...(a.flagged !== undefined ? { flagged: a.flagged } : {}),
  });
  const byRole = (map: Partial<Record<string, MailContainerDto>>) => (ref: MailContainerRef): MailContainerDto | undefined => {
    if (!('role' in ref)) throw new Error(`unexpected resolution ${JSON.stringify(ref)}`);
    const c = map[ref.role];
    if (c === undefined) throw new BridgeError('unsupported', { reason: 'folder_role_missing' });
    return c;
  };
  function restSetup(rest: typeof GRAPH | typeof GMAIL, c: FakeConnectorOptions = {}, x: FakeContextOptions = {}) {
    const s = setup(c, x);
    return { ...s, run: (args: MailUpdateArgs, to: MailRemovePreference) => runMailRemove(s.ctx, s.conn as CheckedMailConnector, args, to, rest) };
  }

  it('Graph, Archive chosen: no listing, the Archive role, capability, the update quota only, one update with moveTo; labels archived; new ids mo1.', async () => {
    const update = (): FakeOutcome => ({ results: [ok(G1, MOVED1), ok(G2, MOVED2)], firstFatal: null });
    const { rec, ctx, run } = restSetup(GRAPH, { update, resolve: byRole({ archive: ARCHIVE, trash: DELETED }) });
    const r = await run(restRemove([encodeM365MessageId(G1), encodeM365MessageId(G2)], { markRead: true }), 'archive');
    expect(rec.calls()).toEqual([
      ['conn.resolveContainer', { role: 'archive' }],
      ['ctx.liveCapabilities'],
      ['ctx.quota', 'mail-updates', 2],
      ['conn.update', [G1, G2], { markRead: true, moveTo: { local: 'wk:archive' } }],
    ]);
    expect(r).toEqual({
      results: [
        { id: encodeM365MessageId(G1), ok: true, newId: encodeM365MessageId(MOVED1), error: null, removal: 'archived' },
        { id: encodeM365MessageId(G2), ok: true, newId: encodeM365MessageId(MOVED2), error: null, removal: 'archived' },
      ],
      removeTo: 'archive',
    });
    expect(ctx.used.has('mail-trash')).toBe(false);
  });

  it('S2 C-4: a REST remove records its targets (the decoded ids and the chosen container\'s local) right before the connector\'s update', async () => {
    const update = (): FakeOutcome => ({ results: [ok(G1, MOVED1)], firstFatal: null });
    const { rec, ctx, run } = restSetup(GRAPH, { update, resolve: byRole({ archive: ARCHIVE, trash: DELETED }) });
    const recorded: unknown[] = [];
    Object.assign(ctx, { recordWriteTargets: (t: unknown) => { recorded.push(t); rec.record('ctx', 'recordWriteTargets', [t]); } });
    await run(restRemove([encodeM365MessageId(G1)]), 'archive');
    expect(rec.calls().map((c) => c[0]).slice(-2)).toEqual(['ctx.recordWriteTargets', 'conn.update']);
    expect(recorded).toEqual([{ messages: [G1], destination: 'wk:archive' }]);
  });

  it('Gmail, Trash chosen: the Trash role, every id against both caps, one update to TRASH; labels trashed; the ids themselves', async () => {
    const update = (ids: readonly string[]): FakeOutcome => ({ results: ids.map((l) => ok(l, l)), firstFatal: null });
    const { rec, run } = restSetup(GMAIL, { update, resolve: byRole({ archive: G_ARCHIVE, trash: TRASH }) });
    const r = await run(restRemove([encodeGmailMessageId(H1)]), 'trash');
    expect(rec.calls()).toEqual([
      ['conn.resolveContainer', { role: 'trash' }],
      ['ctx.liveCapabilities'],
      ['ctx.quota', 'mail-updates', 1],
      ['ctx.quota', 'mail-trash', 1, { reason: TRASH_CAP_REASON, hint: TRASH_CAP_HINT }],
      ['conn.update', [H1], { moveTo: { local: 'TRASH' } }],
    ]);
    expect(r.results).toEqual([{ id: encodeGmailMessageId(H1), ok: true, newId: encodeGmailMessageId(H1), error: null, removal: 'trashed' }]);
  });

  it('a missing Archive at resolution: unsupported{folder_role_missing, field remove} with the REST hint; nothing charged or sent', async () => {
    const { rec, ctx, run } = restSetup(GRAPH, { resolve: byRole({ trash: DELETED }) });
    const e = await caught(run(restRemove([encodeM365MessageId(G1)]), 'archive'));
    expect(errOf(e)).toEqual({ code: 'unsupported', detail: { reason: 'folder_role_missing', field: 'remove', hint: MAIL_ARCHIVE_MISSING_HINT } });
    expect(MAIL_ARCHIVE_MISSING_HINT).toContain('set the removal default to Trash');
    expect(MAIL_ARCHIVE_MISSING_HINT).not.toBe(REMOVE_ARCHIVE_MISSING_HINT);
    expect(rec.calls()).toEqual([['conn.resolveContainer', { role: 'archive' }]]);
    expect(ctx.used.size).toBe(0);
  });

  it('a missing Archive answered by the move itself (Graph 400/404 on archive): the same refusal with the REST hint', async () => {
    const update = (): FakeOutcome => { throw new BridgeError('unsupported', { reason: 'folder_role_missing' }); };
    const { rec, run } = restSetup(GRAPH, { update, resolve: byRole({ archive: ARCHIVE }) });
    const e = await caught(run(restRemove([encodeM365MessageId(G1)]), 'archive'));
    expect(errOf(e)).toEqual({ code: 'unsupported', detail: { reason: 'folder_role_missing', field: 'remove', hint: MAIL_ARCHIVE_MISSING_HINT } });
    expect(rec.calls().map((c) => c[0])).toEqual(['conn.resolveContainer', 'ctx.liveCapabilities', 'ctx.quota', 'conn.update']);
  });

  it('a missing Trash has the REST trash hint; an Archive that is a Trash folder is refused as missing (Archive never quietly means Trash)', async () => {
    const a = restSetup(GMAIL, { resolve: byRole({}) });
    expect(errOf(await caught(a.run(restRemove([encodeGmailMessageId(H1)]), 'trash')))).toEqual({
      code: 'unsupported', detail: { reason: 'folder_role_missing', field: 'remove', hint: REMOVE_TRASH_MISSING_REST_HINT },
    });
    expect(REMOVE_TRASH_MISSING_REST_HINT).not.toBe(REMOVE_TRASH_MISSING_HINT);
    const b = restSetup(GRAPH, { resolve: byRole({ archive: DELETED }) });
    expect(errOf(await caught(b.run(restRemove([encodeM365MessageId(G1)]), 'archive')))).toEqual({
      code: 'unsupported', detail: { reason: 'folder_role_missing', field: 'remove', hint: MAIL_ARCHIVE_MISSING_HINT },
    });
    expect(b.rec.calls()).toEqual([['conn.resolveContainer', { role: 'archive' }]]);
  });

  it('a protected destination (a role container that is Drafts) is refused with field remove before any quota', async () => {
    const { rec, run } = restSetup(GRAPH, { resolve: byRole({ archive: restContainer('wk:archive', 'Archive', 'archive', ['drafts']) }) });
    const e = await caught(run(restRemove([encodeM365MessageId(G1)]), 'archive'));
    expect(errOf(e)).toEqual({ code: 'gate_refused', detail: { reason: 'protected_folder', field: 'remove', hint: PROTECTED_FOLDER_HINT } });
    expect(rec.calls().map((c) => c[0])).toEqual(['conn.resolveContainer', 'ctx.log']);
  });

  it('a failed item has no removal label; nothing succeeded and unknown → outcome_unknown{ids}', async () => {
    const mixed = (): FakeOutcome => ({ results: [ok(G1, MOVED1), failed(G2, 'not_found')], firstFatal: null });
    const a = restSetup(GRAPH, { update: mixed, resolve: byRole({ archive: ARCHIVE }) });
    const r = await a.run(restRemove([encodeM365MessageId(G1), encodeM365MessageId(G2)]), 'archive');
    expect(r.results.map((x) => x.removal)).toEqual(['archived', null]);
    const unknown = (): FakeOutcome => ({ results: [failed(G1, 'outcome_unknown')], firstFatal: null });
    const b = restSetup(GRAPH, { update: unknown, resolve: byRole({ archive: ARCHIVE }) });
    expect(errOf(await caught(b.run(restRemove([encodeM365MessageId(G1)]), 'archive')))).toEqual({ code: 'outcome_unknown', detail: { ids: [encodeM365MessageId(G1)] } });
  });
});
