// The mail service FACADE (src/mail/service.ts): what each method does before the session, in today's order, and the ONE
// call it then makes through the call context (runMailCall) with ONE category operation. What every tool returns, sends,
// stores and logs is pinned by the suites that drive the service unchanged (service, session, send-recheck,
// legacy-overrides, remove-replay) and by the golden; this file pins the facade's own wiring:
//  - the source holds no IMAP or SMTP use and no orchestration (it moved to the operations, the context and the connector);
//  - every name the module exports is the very value of its new home;
//  - per method: the family check, then the input checks, then (writes) the write policy, then (`remove` only) the owner's
//    removed-mail choice, each failure before any session, connection or other storage call; then exactly one runMailCall
//    with the tool's name, today's session kind and (writes) the very policy object the facade resolved, running the
//    method's operation with the validated arguments and (draft, send) today's logger and correlation id;
//  - a read retry re-runs the operation in a new session; a write is never re-run;
//  - the claim lifetime the facade exports is the context's; the address the family check accepts is the one the call
//    context composes from and submits as the envelope sender.
// The call context and the operations are spied on through vi.mock, each spy delegating to the real implementation.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { requireBindingPolicy } from '../../../src/config/binding-policy';
import { __setGatewayConfigForTest } from '../../../src/config/load';
import { ICLOUD_MAIL_SEED } from '../../../src/categories/mail/conformance';
import * as composeOps from '../../../src/categories/mail/ops/compose';
import * as folderOps from '../../../src/categories/mail/ops/folders';
import * as readOps from '../../../src/categories/mail/ops/read';
import * as removeOps from '../../../src/categories/mail/ops/remove';
import * as searchOps from '../../../src/categories/mail/ops/search';
import * as updateOps from '../../../src/categories/mail/ops/update';
import * as presenter from '../../../src/categories/mail/present/icloud';
import type { ConnectFn } from '../../../src/core/egress';
import { BridgeError } from '../../../src/core/errors';
import { encodeMessageId, queryHash } from '../../../src/core/ids';
import type { MailService } from '../../../src/core/services';
import * as callContext from '../../../src/gateway/call-context';
import { runMailCall } from '../../../src/gateway/call-context';
import * as service from '../../../src/mail/service';
import { createMailService } from '../../../src/mail/service';
import { FakeClock, FakeState } from '../../fakes/fake-state';
import { ScriptedConnector } from '../../fakes/scripted-transport';
import { createTestDeps, type TestDeps } from '../../fakes/test-deps';
import { ScriptedImapServer } from '../../kit/scripted-imap-server';
import { SRC_FILES, stripSource, valueImportClosure } from '../../security/scan-lib';
import { expected, FRIEND, OWNER, pinUuid, smtpSend } from './helpers';

vi.mock('../../../src/gateway/call-context', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../../src/gateway/call-context')>();
  return { ...real, runMailCall: vi.fn(real.runMailCall) };
});
vi.mock('../../../src/config/binding-policy', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../../src/config/binding-policy')>();
  return { ...real, requireBindingPolicy: vi.fn(real.requireBindingPolicy) };
});
vi.mock('../../../src/categories/mail/ops/folders', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../../src/categories/mail/ops/folders')>();
  return { ...real, listMailFolders: vi.fn(real.listMailFolders) };
});
vi.mock('../../../src/categories/mail/ops/search', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../../src/categories/mail/ops/search')>();
  return { ...real, searchMail: vi.fn(real.searchMail) };
});
vi.mock('../../../src/categories/mail/ops/read', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../../src/categories/mail/ops/read')>();
  return { ...real, getMailMessage: vi.fn(real.getMailMessage), getMailAttachment: vi.fn(real.getMailAttachment) };
});
vi.mock('../../../src/categories/mail/ops/update', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../../src/categories/mail/ops/update')>();
  return { ...real, runMailUpdate: vi.fn(real.runMailUpdate) };
});
vi.mock('../../../src/categories/mail/ops/remove', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../../src/categories/mail/ops/remove')>();
  return { ...real, runMailRemove: vi.fn(real.runMailRemove) };
});
vi.mock('../../../src/categories/mail/ops/compose', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../../src/categories/mail/ops/compose')>();
  return { ...real, mailDraft: vi.fn(real.mailDraft), mailSend: vi.fn(real.mailSend) };
});

const runSpy = vi.mocked(runMailCall);
const policySpy = vi.mocked(requireBindingPolicy);
const OPS = {
  listMailFolders: vi.mocked(folderOps.listMailFolders),
  searchMail: vi.mocked(searchOps.searchMail),
  getMailMessage: vi.mocked(readOps.getMailMessage),
  getMailAttachment: vi.mocked(readOps.getMailAttachment),
  runMailUpdate: vi.mocked(updateOps.runMailUpdate),
  runMailRemove: vi.mocked(removeOps.runMailRemove),
  mailDraft: vi.mocked(composeOps.mailDraft),
  mailSend: vi.mocked(composeOps.mailSend),
} as const;
type OpName = keyof typeof OPS;

const IMAP_HOST = 'imap.mail.me.com';

beforeEach(() => {
  runSpy.mockClear();
  policySpy.mockClear();
  for (const s of Object.values(OPS)) s.mockClear();
});
afterEach(() => {
  __setGatewayConfigForTest(null);
  vi.restoreAllMocks();
});

interface Bed extends TestDeps { world: ScriptedImapServer; svc: MailService; clock: FakeClock; smtp: ScriptedConnector }

/** The service over the kit's iCloud world (IMAP) and an optional scripted SMTP transcript. */
function bed(o: { env?: Record<string, string>; smtp?: Parameters<typeof smtpSend>[0][]; smtpScripts?: ConstructorParameters<typeof ScriptedConnector>[0] } = {}): Bed {
  const world = new ScriptedImapServer(ICLOUD_MAIL_SEED);
  const smtp = new ScriptedConnector(o.smtpScripts ?? []);
  const connect: ConnectFn = (addr, opts) => (addr.hostname === IMAP_HOST ? world.connect(addr, opts) : smtp.connect(addr, opts));
  const clock = new FakeClock();
  const state = new FakeState({ now: clock.now });
  const t = createTestDeps({ connect, state, now: clock.now, ...(o.env !== undefined ? { env: o.env } : {}) });
  return { ...t, world, svc: createMailService(t.deps, t.sctx), clock, smtp };
}

const READ_ONLY = { version: 1, tags: { personal: { policy: { readOnly: true } }, work: {} }, accounts: [] };

async function rejection(p: Promise<unknown>): Promise<BridgeError> {
  const e = await p.then(() => null, (x: unknown) => x);
  expect(e).toBeInstanceOf(BridgeError);
  return e as BridgeError;
}

/** Nothing reached a session: no runMailCall, no state call, no connection, no operation. */
function expectNothingStarted(b: Bed): void {
  expect(runSpy).not.toHaveBeenCalled();
  expect(b.state.calls).toEqual([]);
  expect(b.egressCalls).toEqual([]);
  for (const [name, s] of Object.entries(OPS)) expect(s, name).not.toHaveBeenCalled();
}

/** The one runMailCall of the call and the one operation it ran. */
function oneCall(b: Bed, tool: string, kind: 'read' | 'write', op: OpName): { spec: Parameters<typeof runMailCall>[2]; args: unknown[] } {
  expect(runSpy).toHaveBeenCalledTimes(1);
  const [deps, sctx, spec, fn] = runSpy.mock.calls[0]!;
  expect(deps).toBe(b.deps);
  expect(sctx).toBe(b.sctx);
  expect(spec.tool).toBe(tool);
  expect(spec.kind).toBe(kind);
  expect(typeof fn).toBe('function');
  for (const [name, s] of Object.entries(OPS)) expect(s, name).toHaveBeenCalledTimes(name === op ? 1 : 0);
  const args = OPS[op].mock.calls[0]! as unknown[];
  const ctx = args[0] as { tool: string; policy: unknown };
  expect(ctx.tool).toBe(tool);
  return { spec, args };
}

/** The policy object the facade resolved (requireBindingPolicy's one result). */
function resolvedPolicy(): unknown {
  expect(policySpy).toHaveBeenCalledTimes(1);
  const r = policySpy.mock.results[0]!;
  expect(r.type).toBe('return');
  return r.value;
}

const inbox = (b: Bed, uid: number): string => encodeMessageId('INBOX', b.world.uidValidityOf('INBOX')!, uid);

// =====================================================================================================================

describe('the facade holds no session work', () => {
  // D6b stage 1: the facade's code moved to src/categories/mail/entry.ts (src/mail/service.ts is a shim); its iCloud part is
  // the file up to the Microsoft 365 section's header (the linked facades follow it).
  const whole = SRC_FILES.get('src/categories/mail/entry.ts')!;
  const cut = whole.indexOf('// =============================================================================================\n// Microsoft 365 (was src/linked/graph.ts).');
  const raw = cut < 0 ? '' : whole.slice(0, cut);
  const code = stripSource(raw).noComments;

  it('the iCloud part is not vacuous: it holds createIcloudMailEntry and no other entry factory', () => {
    expect(code.match(/\bexport function create\w+Entry\(/g)).toEqual(['export function createIcloudMailEntry(']);
  });

  it('no IMAP or SMTP use, no client, no session module, no orchestration helper', () => {
    for (const re of [/\bs\.imap\b/, /\bwithImapSession\b/, /\bsubmitSmtp\b/, /\bImapClient\b/, /\.client\b/, /\bImapSession\b/,
      /['"]\.\/session['"]/, /sessions\/imap/, /protocols\/(imap|smtp|mime)\//, /\bcomposeMessage\b/, /\bdecideRecipientsFor\b/,
      /\b(updateGroup|runUpdate|runRemove|envelopeOf|storeDraft|saveSentCopy|checkedRecipients|refuseProtectedDestination|isTrashDestination|isDraftsIn|isTrashIn|loadOriginal|examineRef|examineFolder|consumeDaily|sendAllowedToday)\b/]) {
      expect(re.test(code), String(re)).toBe(false);
    }
    // The source text too (comments included): no reference to the session handle's methods at all.
    expect(/\bs\.imap\.\w+/.test(raw)).toBe(false);
  });

  it('its only storage call is the removed-mail setting, through stateCall', () => {
    expect([...code.matchAll(/\bstate\.\w+\s*\(/g)]).toEqual([]);
    expect([...code.matchAll(/\b(countQuota|consumeQuota|claimOnce|releaseOnce|cacheGet|cachePut|cacheDelete)\b/g)]).toEqual([]);
    const calls = [...code.matchAll(/\bstateCall\(\s*state\s*,\s*'([A-Za-z]+)'/g)].map((m) => m[1]);
    expect(calls).toEqual(['getMailRemoveDefault']);
  });

  it('one runMailCall per method (two for update: with and without remove)', () => {
    expect([...code.matchAll(/\brunMailCall\(/g)].length).toBe(8);
  });

  it('loads no Workers-runtime module and not the egress (the Node integration tests import it)', () => {
    const closure = valueImportClosure(SRC_FILES, 'src/categories/mail/entry.ts').modules;
    for (const f of ['src/core/egress.ts', 'src/state/bridge-state.ts', 'src/mail/session.ts']) expect(closure.has(f), f).toBe(false);
    expect(closure.has('src/gateway/call-context.ts')).toBe(true);
  });
});

describe('every exported name is its new home\'s value', () => {
  it('re-exports', () => {
    expect(service.LIST_ADDRESSES_MAX).toBe(presenter.LIST_ADDRESSES_MAX);
    expect(service.GET_ADDRESSES_MAX).toBe(presenter.GET_ADDRESSES_MAX);
    expect(service.ATTACHMENTS_LISTED_MAX).toBe(presenter.ATTACHMENTS_LISTED_MAX);
    expect(service.FOLDERS_LISTED_MAX).toBe(folderOps.FOLDERS_LISTED_MAX);
    expect(service.PROTECTED_FOLDER_HINT).toBe(updateOps.PROTECTED_FOLDER_HINT);
    expect(service.TRASH_CAP_REASON).toBe(updateOps.TRASH_CAP_REASON);
    expect(service.TRASH_CAP_HINT).toBe(updateOps.TRASH_CAP_HINT);
    expect(service.REMOVE_ARCHIVE_MISSING_HINT).toBe(removeOps.REMOVE_ARCHIVE_MISSING_HINT);
    expect(service.REMOVE_TRASH_MISSING_HINT).toBe(removeOps.REMOVE_TRASH_MISSING_HINT);
    expect(service.uncertainSendHint).toBe(composeOps.uncertainSendHint);
    expect(service.SENT_CLAIM_TTL_SEC).toBe(callContext.SENT_CLAIM_TTL_SEC);
    expect(Object.keys(service).sort()).toEqual([
      'ATTACHMENTS_LISTED_MAX', 'FOLDERS_LISTED_MAX', 'GET_ADDRESSES_MAX', 'LIST_ADDRESSES_MAX', 'PROTECTED_FOLDER_HINT',
      'REMOVE_ARCHIVE_MISSING_HINT', 'REMOVE_TRASH_MISSING_HINT', 'SENT_CLAIM_TTL_SEC', 'STATUS_MAX', 'TRASH_CAP_HINT', 'TRASH_CAP_REASON',
      'createMailService', 'uncertainSendHint',
    ]);
  });

  it('the Sent-copy claim lifetime is today\'s 7 days, the one the call context claims with', async () => {
    expect(service.SENT_CLAIM_TTL_SEC).toBe(604_800);
    pinUuid();
    const b = bed({ smtpScripts: [] });
    const m = expected('send', b.clock, { to: [FRIEND], subject: 'Hi', body: 'Text' });
    const s = bed({ smtpScripts: [smtpSend(m.bytes, [FRIEND])] });
    const r = await s.svc.send({ to: [FRIEND], subject: 'Hi', body: 'Text' });
    expect(r.disposition).toBe('sent');
    const claims = s.state.calls.filter((c) => c.method === 'claimOnce');
    expect(claims).toEqual([{ method: 'claimOnce', args: ['sent-append', m.messageIdHeader, service.SENT_CLAIM_TTL_SEC] }]);
  });

  it('STATUS_MAX is today\'s value (the frozen oracle\'s) and the connector\'s STATUS bound: a listing of more selectable folders asks exactly that many', async () => {
    // Today's constant comes from the frozen copy of the old service (test/oracle/mail-service-head.ts exports
    // STATUS_MAX = 200), never from the facade itself, so a change to the facade's export cannot pass by agreeing with itself.
    const oracle = await import('../../oracle/mail-service-head');
    expect(oracle.STATUS_MAX).toBe(200);
    expect(service.STATUS_MAX).toBe(oracle.STATUS_MAX);
    // The connector's private bound (src/connectors/imap/index.ts STATUS_MAX) is tied by behaviour: one more folder than
    // today's bound, plus spares, and exactly today's bound of STATUS commands.
    const b = bed();
    for (let i = 0; i < oracle.STATUS_MAX + 3; i++) {
      b.world.addMailbox({ name: `F${i}`, delimiter: '/', attributes: ['\\HasNoChildren'], uidValidity: 9000 + i, listed: true, messages: [] });
    }
    const folders = await b.svc.listFolders();
    expect(folders.length).toBeGreaterThan(oracle.STATUS_MAX);
    expect(b.world.sent('STATUS').length).toBe(oracle.STATUS_MAX);
  });
});

// =====================================================================================================================

describe('each method: one call, its session kind, its operation and arguments', () => {
  it('listFolders: mail_list_folders, read, listMailFolders(ctx, conn); no policy', async () => {
    const b = bed();
    const out = await b.svc.listFolders();
    const { spec, args } = oneCall(b, 'mail_list_folders', 'read', 'listMailFolders');
    expect('policy' in spec).toBe(false);
    expect(args.length).toBe(2);
    expect(await OPS.listMailFolders.mock.results[0]!.value).toBe(out);
    expect(policySpy).not.toHaveBeenCalled();
  });

  it('search: mail_search, read, searchMail(ctx, conn, today\'s validated query with its hash and cursor)', async () => {
    const b = bed();
    const out = await b.svc.search({ folder: 'inbox', from: 'friend', limit: 2, includeSnippets: true, unreadOnly: true });
    const { spec, args } = oneCall(b, 'mail_search', 'read', 'searchMail');
    expect('policy' in spec).toBe(false);
    const qh = await queryHash({ folder: 'inbox', from: 'friend', to: undefined, subject: undefined, text: undefined, since: undefined, before: undefined, unreadOnly: true, flaggedOnly: undefined });
    expect(args[2]).toEqual({
      folder: 'inbox', terms: { from: 'friend', to: undefined, subject: undefined, text: undefined }, since: undefined, before: undefined,
      unreadOnly: true, flaggedOnly: false, limit: 2, includeSnippets: true, queryHash: qh, cursor: null,
    });
    expect(await OPS.searchMail.mock.results[0]!.value).toBe(out);
    // The next page: the cursor is decoded before the session and handed over as its fields.
    if (out.nextCursor !== null) {
      runSpy.mockClear();
      OPS.searchMail.mockClear();
      await b.svc.search({ folder: 'inbox', from: 'friend', limit: 2, includeSnippets: true, unreadOnly: true, cursor: out.nextCursor });
      const next = OPS.searchMail.mock.calls[0]![2];
      expect(next.cursor).toEqual({ f: 'INBOX', uv: b.world.uidValidityOf('INBOX'), u: expect.any(Number) });
    }
  });

  it('get: mail_get, read, getMailMessage(ctx, conn, today\'s message ref, maxChars)', async () => {
    const b = bed();
    const id = inbox(b, 1);
    const out = await b.svc.get(id, { maxChars: 4000 });
    const { spec, args } = oneCall(b, 'mail_get', 'read', 'getMailMessage');
    expect('policy' in spec).toBe(false);
    expect(args.slice(2)).toEqual([{ id, mailbox: 'INBOX', uidValidity: b.world.uidValidityOf('INBOX'), uid: 1 }, 4000]);
    expect(await OPS.getMailMessage.mock.results[0]!.value).toBe(out);
  });

  it('getAttachment: mail_get_attachment, read, getMailAttachment(ctx, conn, ref, index, maxChars)', async () => {
    const b = bed();
    const id = inbox(b, 1);
    await b.svc.getAttachment(id, 0, { maxChars: 5000 }).catch(() => undefined);
    const { spec, args } = oneCall(b, 'mail_get_attachment', 'read', 'getMailAttachment');
    expect('policy' in spec).toBe(false);
    expect(args.slice(2)).toEqual([{ id, mailbox: 'INBOX', uidValidity: b.world.uidValidityOf('INBOX'), uid: 1 }, 0, 5000]);
  });

  it('update (no remove): mail_update, write, the very policy object, runMailUpdate(ctx, conn, today\'s request)', async () => {
    const b = bed();
    const ids = [inbox(b, 1), inbox(b, 2)];
    const out = await b.svc.update({ ids, markRead: true, flagged: false });
    const { spec, args } = oneCall(b, 'mail_update', 'write', 'runMailUpdate');
    const policy = resolvedPolicy();
    expect(spec.policy).toBe(policy);
    expect((args[0] as { policy: unknown }).policy).toBe(policy);
    expect(args[2]).toEqual({
      refs: ids.map((id, i) => ({ id, mailbox: 'INBOX', uidValidity: b.world.uidValidityOf('INBOX'), uid: i + 1 })),
      trash: false, remove: false, markRead: true, flagged: false,
    });
    expect(await OPS.runMailUpdate.mock.results[0]!.value).toBe(out);
    expect(b.state.calls.some((c) => c.method === 'getMailRemoveDefault')).toBe(false);
  });

  it.each(['archive', 'trash'] as const)('update with remove: the owner\'s choice (%s) read after the policy and before the session, passed to runMailRemove', async (to) => {
    const b = bed();
    b.state.mailRemoveTo = to;
    const ids = [inbox(b, 1)];
    const out = await b.svc.update({ ids, remove: true });
    const { spec, args } = oneCall(b, 'mail_update', 'write', 'runMailRemove');
    const policy = resolvedPolicy();
    expect(spec.policy).toBe(policy);
    expect((args[0] as { policy: unknown }).policy).toBe(policy);
    expect(args[2]).toEqual({ refs: [{ id: ids[0], mailbox: 'INBOX', uidValidity: b.world.uidValidityOf('INBOX'), uid: 1 }], trash: false, remove: true });
    expect(args[3]).toBe(to);
    expect(out.removeTo).toBe(to);
    // The read is the call's first storage call (no session before it), and it is read once.
    expect(b.state.calls[0]!.method).toBe('getMailRemoveDefault');
    expect(b.state.callCount('getMailRemoveDefault')).toBe(1);
    expect(policySpy.mock.invocationCallOrder[0]!).toBeLessThan(runSpy.mock.invocationCallOrder[0]!);
  });

  it('saveDraft: mail_draft, write, the very policy, mailDraft(ctx, conn, today\'s request)', async () => {
    pinUuid();
    const b = bed();
    await b.svc.saveDraft({ to: [FRIEND], subject: 'Hi', body: 'Text' });
    const { spec, args } = oneCall(b, 'mail_draft', 'write', 'mailDraft');
    const policy = resolvedPolicy();
    expect(spec.policy).toBe(policy);
    expect((args[0] as { policy: unknown }).policy).toBe(policy);
    expect(args[2]).toEqual({ to: [FRIEND], subject: 'Hi', body: 'Text' });
    expect(args).toHaveLength(3);   // no fourth argument: the lines go through the context's log
  });

  it('send: mail_send, write, the very policy, mailSend(ctx, conn, request); From and MAIL FROM are the address the family check accepted', async () => {
    pinUuid();
    // A mixed-case MAIL_ADDRESS: the family check normalizes it, and the call context composes and submits from that form.
    const probe = bed({ env: { MAIL_ADDRESS: 'Owner@iCloud.COM' } });
    const m = expected('send', probe.clock, { to: [FRIEND], subject: 'Hi', body: 'Text' });
    const b = bed({ env: { MAIL_ADDRESS: 'Owner@iCloud.COM' }, smtpScripts: [smtpSend(m.bytes, [FRIEND])] });
    const out = await b.svc.send({ to: [FRIEND], subject: 'Hi', body: 'Text' });
    b.smtp.assertDone();   // MAIL FROM:<owner@icloud.com> and the message bytes (From: owner@icloud.com), byte for byte
    expect(out).toMatchObject({ disposition: 'sent', messageIdHeader: m.messageIdHeader, sentCopySaved: true });
    const { spec, args } = oneCall(b, 'mail_send', 'write', 'mailSend');
    const policy = resolvedPolicy();
    expect(spec.policy).toBe(policy);
    const ctx = args[0] as { policy: unknown; account: { address: string | null } };
    expect(ctx.policy).toBe(policy);
    expect(ctx.account.address).toBe(OWNER);
    expect(args[2]).toEqual({ to: [FRIEND], subject: 'Hi', body: 'Text' });
    expect(args).toHaveLength(3);   // no fourth argument: the lines go through the context's log
  });
});

// =====================================================================================================================

describe('before the session, in today\'s order: each failure stops the call before any session or storage call', () => {
  const bad = { folder: '', limit: 0, includeSnippets: 'x' };

  it.each([
    ['listFolders', 'CAP_MAIL_READ', (s: MailService) => s.listFolders()],
    ['search', 'CAP_MAIL_READ', (s: MailService) => s.search(bad as never)],
    ['get', 'CAP_MAIL_READ', (s: MailService) => s.get('nope', { maxChars: 1 })],
    ['getAttachment', 'CAP_MAIL_READ', (s: MailService) => s.getAttachment('nope', -1, { maxChars: 1 })],
    ['update', 'CAP_MAIL_WRITE', (s: MailService) => s.update({ ids: [] } as never)],
    ['update remove', 'CAP_MAIL_WRITE', (s: MailService) => s.update({ ids: ['x'], remove: true } as never)],
    ['saveDraft', 'CAP_MAIL_WRITE', (s: MailService) => s.saveDraft({ to: 'x' } as never)],
    ['send', 'CAP_MAIL_SEND', (s: MailService) => s.send({ to: [] } as never)],
  ] as const)('%s: the family check comes first (disabled, even for invalid input)', async (_m, flag, call) => {
    const b = bed({ env: { [flag]: 'false' } });
    const e = await rejection(call(b.svc));
    expect([e.code, e.detail]).toEqual(['disabled', {}]);
    expectNothingStarted(b);
    expect(policySpy).not.toHaveBeenCalled();
  });

  it.each([
    ['search', (s: MailService) => s.search(bad as never), 'folder'],
    ['get', (s: MailService) => s.get('nope', { maxChars: 4000 }), 'id'],
    ['get maxChars', (s: MailService) => s.get('m1.SU5CT1g.1.1', { maxChars: 1 }), 'maxChars'],
    ['getAttachment', (s: MailService) => s.getAttachment('m1.SU5CT1g.1.1', 100, { maxChars: 4000 }), 'index'],
  ] as const)('%s: the input checks come before the session', async (_m, call, field) => {
    const b = bed();
    const e = await rejection(call(b.svc));
    expect([e.code, e.detail]).toEqual(['invalid_input', { field }]);
    expectNothingStarted(b);
  });

  it.each([
    ['update', (s: MailService) => s.update({ ids: ['m1.SU5CT1g.1.1'] } as never), 'action'],
    ['update remove', (s: MailService) => s.update({ ids: ['m1.SU5CT1g.1.1'], remove: true, trash: true } as never), 'remove'],
    ['saveDraft', (s: MailService) => s.saveDraft({ to: ['nope'], subject: 's', body: 'b' }), 'to'],
    ['send', (s: MailService) => s.send({ to: [FRIEND], subject: 'x'.repeat(501), body: 'b' }), 'subject'],
    ['send without any recipient or reply', (s: MailService) => s.send({ to: [], subject: 's', body: 'b' }), 'to'],
  ] as const)('%s: the input checks come before the write policy (a read-only policy is not even resolved)', async (_m, call, field) => {
    const b = bed();
    __setGatewayConfigForTest(READ_ONLY);
    const e = await rejection(call(b.svc));
    expect([e.code, e.detail]).toEqual(['invalid_input', { field }]);
    expect(policySpy).not.toHaveBeenCalled();
    expectNothingStarted(b);
  });

  it.each([
    ['update', (s: MailService) => s.update({ ids: ['m1.SU5CT1g.1.1'], markRead: true })],
    ['update remove', (s: MailService) => s.update({ ids: ['m1.SU5CT1g.1.1'], remove: true } as never)],
    ['saveDraft', (s: MailService) => s.saveDraft({ to: [FRIEND], subject: 's', body: 'b' })],
    ['send', (s: MailService) => s.send({ to: [FRIEND], subject: 's', body: 'b' })],
  ] as const)('%s: the write policy comes before the removed-mail setting and the session', async (_m, call) => {
    const b = bed();
    __setGatewayConfigForTest(READ_ONLY);
    const e = await rejection(call(b.svc));
    expect([e.code, e.detail]).toEqual(['disabled', { reason: 'read_only' }]);
    expect(policySpy).toHaveBeenCalledTimes(1);
    expectNothingStarted(b);   // no getMailRemoveDefault either
  });

  it('remove: a setting that cannot be read fails closed before any session (its read is the only storage call)', async () => {
    const b = bed();
    b.state.failNext('getMailRemoveDefault');
    const e = await rejection(b.svc.update({ ids: ['m1.SU5CT1g.1.1'], remove: true } as never));
    expect([e.code, e.detail]).toEqual(['internal', { reason: 'state_unavailable' }]);
    expect(b.state.calls.map((c) => c.method)).toEqual(['getMailRemoveDefault']);
    expect(runSpy).not.toHaveBeenCalled();
    expect(b.egressCalls).toEqual([]);
  });

  it('an update without remove never reads the setting (even one that would fail)', async () => {
    const b = bed();
    b.state.failNext('getMailRemoveDefault');
    await b.svc.update({ ids: [inbox(b, 1)], flagged: true });
    expect(b.state.callCount('getMailRemoveDefault')).toBe(0);
    expect(OPS.runMailUpdate).toHaveBeenCalledTimes(1);
  });

  it('reads never resolve the write policy', async () => {
    const b = bed();
    __setGatewayConfigForTest(READ_ONLY);
    await b.svc.listFolders();
    await b.svc.get(inbox(b, 1), { maxChars: 2000 });
    expect(policySpy).not.toHaveBeenCalled();
  });
});

// =====================================================================================================================

describe('the read retry re-runs the operation; a write is never re-run', () => {
  it('a read whose connection breaks after login runs its operation again in a new session (one runMailCall)', async () => {
    const b = bed();
    b.world.dropAt('EXAMINE', 1);
    const out = await b.svc.get(inbox(b, 1), { maxChars: 2000 });
    expect(out.id).toBe(inbox(b, 1));
    expect(runSpy).toHaveBeenCalledTimes(1);
    expect(OPS.getMailMessage).toHaveBeenCalledTimes(2);
    expect(b.world.connections).toBe(2);
    expect(b.records().some((r) => r.reason === 'retry_session')).toBe(true);
  });

  it('a write whose connection breaks is reported, not re-run', async () => {
    const b = bed();
    b.world.dropAt('SELECT', 1);
    await b.svc.update({ ids: [inbox(b, 1)], flagged: true }).catch(() => undefined);
    expect(runSpy).toHaveBeenCalledTimes(1);
    expect(OPS.runMailUpdate).toHaveBeenCalledTimes(1);
    expect(b.world.connections).toBe(1);
  });
});
