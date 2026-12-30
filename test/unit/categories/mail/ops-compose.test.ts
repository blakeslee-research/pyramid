// The mail compose operations (src/categories/mail/ops/compose.ts): mailDraft and mailSend.
//
// Part 1 pins, with recording fakes (./compose-fakes.ts), the exact sequence of connector, call-context and log calls,
// with their arguments, in every branch: plain, reply and forward drafts; a send allowed; refused by the allowlist,
// draft-only, an invalid allowlist or the daily send cap, each turning into a draft with the same Message-ID; the
// recipient re-check failing; submission failing definitely or with an unknown outcome; every Sent-copy path; every
// error path of the original's fetch.
//
// Part 2 is the differential proof: the same tool inputs over the same scripted IMAP and SMTP transcripts, once through
// the OLD real service (createMailService from the frozen test oracle test/oracle/mail-service-head.ts:
// src/mail/service.ts as it was at commit 20dd784, before it became a facade; `today` in the code) and once through the
// operations over reference connector and context implementations built from that service's statements
// (compose-fakes.ts). Every Durable Object call (with its arguments, in order), every byte written on every connection,
// every log record and the result or error must be identical.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const override = vi.hoisted(() => ({ policy: null as unknown }));
vi.mock('../../../../src/config/binding-policy', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../../../src/config/binding-policy')>();
  return {
    ...real,
    requireBindingPolicy: (...a: Parameters<typeof real.requireBindingPolicy>) =>
      (override.policy as ReturnType<typeof real.requireBindingPolicy> | null) ?? real.requireBindingPolicy(...a),
  };
});

import { requireBindingPolicy } from '../../../../src/config/binding-policy';
import { normalizeAddress } from '../../../../src/core/address';
import { BridgeError } from '../../../../src/core/errors';
import { decodeMessageId, encodeM365MessageId, encodeMessageId } from '../../../../src/core/ids';
import { LIMITS } from '../../../../src/core/limits';
import type { EffectivePolicy } from '../../../../src/core/policy';
import type { ComposeRequest as ToolComposeRequest } from '../../../../src/core/services';
import type { QuotaKey, QuotaResult } from '../../../../src/core/state';
import type { LocalId } from '../../../../src/gateway/contract';
import { mailDraft, mailSend, uncertainSendHint, type MailComposeArgs } from '../../../../src/categories/mail/ops/compose';
import { mailbox as wireMailbox } from '../../../../src/protocols/imap/commands';
import { encodeFolderCache, type FolderEntry } from '../../../../src/protocols/imap/folders';
import { createMailService, uncertainSendHint as todayUncertainSendHint } from '../../../oracle/mail-service-head';
import { withImapSession } from '../../../../src/mail/session';
import { originalFromParsed } from '../../../../src/protocols/mime/compose';
import { parseMessage } from '../../../../src/protocols/mime/parse';
import { FakeClock, FakeState } from '../../../fakes/fake-state';
import type { ScriptStep } from '../../../fakes/scripted-transport';
import { ICLOUD_LIST } from '../../../fixtures/mail/imap/icloud';
import { ATTACKER, FRIEND_ORIGINAL, REPLY_TO_ATTACKER } from '../../../fixtures/mail/service/originals';
import { PLAIN_EHLO, QUIT, STARTTLS, tlsEhlo } from '../../../fixtures/mail/smtp/transcripts';
import {
  append, expected, fetchBody, fetchSize, FIXED_MESSAGE_ID, harness, ICLOUD_FOLDERS, imapLogin, list, logout, open, originalOf, OWNER, pinUuid, PW,
  smtpAuth, smtpLogin, smtpSend, smtpTransaction, Tags, text, UV, type Harness,
} from '../../mail/helpers';
import {
  CallLog, DRAFTS, FAKE_MESSAGE_ID, FAKE_NOW, FAKE_UUID, fails, fakeConnector, fakeContext, FRIEND, ORIGINAL_RAW, ownerAddress, policyOf,
  referenceConnector, referenceContext, SENT, STRANGER, type Call, type FakeConnectorScript, type FakeContextScript,
} from './compose-fakes';

beforeEach(() => {
  pinUuid();
  override.policy = null;
});
afterEach(() => {
  vi.restoreAllMocks();
  override.policy = null;
});

const enc = new TextEncoder();
const DRAFTS_UV = 33;
const SENT_UV = 55;
const CID = 'cid-fake-0001';

// =====================================================================================================================
// Part 1: the call sequence, with recording fakes

const idOf = (uid: number, mailbox = 'INBOX', uv = UV): string => encodeMessageId(mailbox, uv, uid);
const refOf = (id: string) => ({ id, ...decodeMessageId(id) });
const localOf = (id: string): LocalId => id.slice(3) as LocalId;

async function parsedOriginal(raw: string) {
  const b = enc.encode(raw);
  return originalFromParsed(await parseMessage(b, { sizeBytes: b.byteLength, maxChars: LIMITS.composeBodyMax }));
}

type Outcome<T> = { ok: true; value: T } | { ok: false; error: BridgeError };

async function settle<T>(p: Promise<T>): Promise<Outcome<T>> {
  try {
    return { ok: true, value: await p };
  } catch (e) {
    if (!(e instanceof BridgeError)) throw e;
    return { ok: false, error: e };
  }
}

function setup(conn: FakeConnectorScript = {}, ctx: FakeContextScript = {}) {
  const log = new CallLog();
  return { log, conn: fakeConnector(log, conn), ctx: fakeContext(log, ctx) };
}

async function draftWith(req: MailComposeArgs, conn: FakeConnectorScript = {}, ctx: FakeContextScript = {}) {
  const s = setup(conn, ctx);
  const out = await settle(mailDraft(s.ctx, s.conn, req));
  return { ...s, out };
}

async function sendWith(req: MailComposeArgs, conn: FakeConnectorScript = {}, ctx: FakeContextScript = {}) {
  const s = setup(conn, ctx);
  const out = await settle(mailSend(s.ctx, s.conn, req));
  return { ...s, out };
}

function errorOf<T>(o: Outcome<T>): { code: string; detail: unknown } {
  if (o.ok) throw new Error('expected a refusal');
  return { code: o.error.code, detail: { ...o.error.detail } };
}

function valueOf<T>(o: Outcome<T>): T {
  if (!o.ok) throw new Error(`unexpected refusal ${o.error.code}`);
  return o.value;
}

const D = (local: LocalId) => ({ container: { local } });
const RESOLVE_DRAFTS: Call = ['conn.resolveContainer', { role: 'drafts' }];
const RESOLVE_SENT: Call = ['conn.resolveContainer', { role: 'sent' }];
const LIST: Call = ['conn.listContainers', { counts: false }];
const DRAFT_LOCAL = 'RHJhZnRz.33.4' as LocalId;
const PLAN: MailComposeArgs = { to: [FRIEND], subject: 'Plan', body: 'Draft body' };

describe('mailDraft: the call sequence', () => {
  it('a plain draft: Drafts (fail early), compose in draft mode, Drafts again, the drafts quota, the append', async () => {
    const r = await draftWith({ ...PLAN, cc: ['cc@example.org'], bcc: [ATTACKER] }, { saveDraft: { local: DRAFT_LOCAL } });
    const [m] = r.ctx.composed;
    expect(r.log.calls).toEqual([
      RESOLVE_DRAFTS,
      ['ctx.compose', 'draft', { to: [FRIEND], cc: ['cc@example.org'], bcc: [ATTACKER], subject: 'Plan', body: 'Draft body' }],
      RESOLVE_DRAFTS,
      ['ctx.quota', 'drafts', 1],
      ['conn.saveDraft', m, D(DRAFTS.local)],
    ]);
    expect(m!.mode).toBe('draft');
    expect(valueOf(r.out)).toEqual({ draftId: `m1.${DRAFT_LOCAL}`, messageIdHeader: FAKE_MESSAGE_ID });
  });

  it('no APPENDUID → draftId null', async () => {
    const r = await draftWith(PLAN);
    expect(valueOf(r.out)).toEqual({ draftId: null, messageIdHeader: FAKE_MESSAGE_ID });
  });

  it('a reply draft fetches the original in original mode with field replyToId, parsed with the old service\'s parser', async () => {
    const id = idOf(6);
    const r = await draftWith({ to: [], subject: '', body: 'Will do.', reply: refOf(id), quoteOriginal: false });
    const orig = await parsedOriginal(ORIGINAL_RAW);
    expect(r.log.calls).toEqual([
      RESOLVE_DRAFTS,
      ['conn.fetchMessage', localOf(id), { mode: 'original', field: 'replyToId' }],
      ['ctx.compose', 'draft', { to: [], subject: '', body: 'Will do.', reply: orig, quoteOriginal: false }],
      RESOLVE_DRAFTS,
      ['ctx.quota', 'drafts', 1],
      ['conn.saveDraft', r.ctx.composed[0], D(DRAFTS.local)],
    ]);
    expect(text(r.ctx.composed[0]!.bytes)).toContain('In-Reply-To: <lunch-9@example.org>');
  });

  it('a forward draft fetches the original with field forwardId and composes a forward', async () => {
    const id = idOf(7, 'Projects/2026', 42);
    const r = await draftWith({ to: [FRIEND], subject: '', body: 'FYI', forward: refOf(id) });
    expect(r.log.calls.slice(0, 3)).toEqual([
      RESOLVE_DRAFTS,
      ['conn.fetchMessage', localOf(id), { mode: 'original', field: 'forwardId' }],
      ['ctx.compose', 'draft', { to: [FRIEND], subject: '', body: 'FYI', forward: await parsedOriginal(ORIGINAL_RAW) }],
    ]);
    expect(text(r.ctx.composed[0]!.bytes)).toContain('---------- Forwarded message ----------');
    expect(r.out.ok).toBe(true);
  });

  it('no Drafts folder: refused before anything else', async () => {
    const r = await draftWith({ ...PLAN, reply: refOf(idOf(6)) }, { resolveContainer: fails('unsupported', { reason: 'folder_role_missing' }) });
    expect(errorOf(r.out)).toEqual({ code: 'unsupported', detail: { reason: 'folder_role_missing' } });
    expect(r.log.calls).toEqual([RESOLVE_DRAFTS]);
  });

  it('the drafts cap: refused after the second resolution, nothing appended', async () => {
    const r = await draftWith(PLAN, {}, { quota: fails('daily_cap_reached', { limit: 100 }) });
    expect(errorOf(r.out)).toEqual({ code: 'daily_cap_reached', detail: { limit: 100 } });
    expect(r.log.names()).toEqual(['conn.resolveContainer', 'ctx.compose', 'conn.resolveContainer', 'ctx.quota']);
  });

  it('a lost APPEND → outcome_unknown keeping its detail, with the old service\'s "check Drafts" hint', async () => {
    const r = await draftWith(PLAN, { saveDraft: fails('outcome_unknown', { reason: 'connection_lost' }) });
    expect(errorOf(r.out)).toEqual({ code: 'outcome_unknown', detail: { reason: 'connection_lost', hint: `check Drafts for ${FAKE_MESSAGE_ID}` } });
  });

  it('a definite APPEND failure is rethrown unchanged (no hint)', async () => {
    for (const code of ['not_found', 'upstream_unavailable', 'too_large'] as const) {
      const r = await draftWith(PLAN, { saveDraft: fails(code, { reason: 'x_y' }) });
      expect(errorOf(r.out)).toEqual({ code, detail: { reason: 'x_y' } });
    }
  });

  it('a connector without saveDraft: unsupported{capability_missing} before the quota', async () => {
    const r = await draftWith(PLAN, { omit: ['saveDraft'] });
    expect(errorOf(r.out)).toEqual({ code: 'unsupported', detail: { reason: 'capability_missing' } });
    expect(r.log.names()).toEqual(['conn.resolveContainer', 'ctx.compose']);
  });

  describe('every error of the original fetch is rethrown as the connector raised it, with the right field asked for', () => {
    const errors: [string, () => never][] = [
      ['stale_id{field}', fails('stale_id', { field: 'replyToId' })],
      ['not_found{field}', fails('not_found', { field: 'replyToId' })],
      ['upstream_unavailable', fails('upstream_unavailable', { reason: 'connection_lost' })],
      ['busy', fails('busy')],
    ];
    it.each(errors)('reply: %s', async (_l, f) => {
      const r = await draftWith({ ...PLAN, reply: refOf(idOf(6)) }, { fetchMessage: f });
      const e = errorOf(r.out);
      expect(r.log.calls).toEqual([RESOLVE_DRAFTS, ['conn.fetchMessage', localOf(idOf(6)), { mode: 'original', field: 'replyToId' }]]);
      expect(e.code).toBe(errorOf(await settle(Promise.resolve().then(f))).code);
    });
    it.each(errors)('forward (draft and send): %s', async (_l, f) => {
      const d = await draftWith({ ...PLAN, forward: refOf(idOf(6)) }, { fetchMessage: f });
      expect(d.log.calls[1]).toEqual(['conn.fetchMessage', localOf(idOf(6)), { mode: 'original', field: 'forwardId' }]);
      expect(d.log.calls).toHaveLength(2);
      const s = await sendWith({ ...PLAN, forward: refOf(idOf(6)) }, { fetchMessage: f });
      expect(s.log.calls).toEqual([LIST, ['conn.fetchMessage', localOf(idOf(6)), { mode: 'original', field: 'forwardId' }]]);
      expect(errorOf(s.out).code).toBe(errorOf(d.out).code);
    });
    it('a fetch answering another mode → upstream_unavailable{connector_output_invalid}, nothing composed', async () => {
      const r = await draftWith({ ...PLAN, reply: refOf(idOf(6)) }, { fetchMessage: { mode: 'attachment', bytes: enc.encode('x'), sizeBytes: 1 } });
      expect(errorOf(r.out)).toEqual({ code: 'upstream_unavailable', detail: { reason: 'connector_output_invalid' } });
      expect(r.ctx.composed).toEqual([]);
    });
    it('a reference whose id is not a legacy message id → invalid_input{field}, nothing fetched', async () => {
      const r = await draftWith({ ...PLAN, forward: { ...refOf(idOf(6)), id: 'mo1.abc' } });
      expect(errorOf(r.out)).toEqual({ code: 'invalid_input', detail: { field: 'forwardId' } });
      expect(r.log.calls).toEqual([RESOLVE_DRAFTS]);
    });
  });
});

describe('mailSend: the call sequence', () => {
  const STATUS: MailComposeArgs = { to: [FRIEND], subject: 'Status', body: 'All good.' };
  const SENT_LINE: Call = ['log.info', 'upstream', { cid: CID, upstream: 'smtp', reason: 'sent', count: 1 }];

  it('allowed: listing, compose(send), gate, send quota, re-check, outbound, send, log, Sent: resolve, claim, append', async () => {
    const r = await sendWith(STATUS);
    const [m] = r.ctx.composed;
    expect(r.log.calls).toEqual([
      LIST,
      ['ctx.compose', 'send', { to: [FRIEND], subject: 'Status', body: 'All good.' }],
      ['ctx.quotaAllows', 'send', 1],
      ['ctx.outbound', { kind: 'email', recipients: [FRIEND] }],
      ['ctx.send', { message: m }],
      SENT_LINE,
      RESOLVE_SENT,
      ['ctx.claimOnce', 'sent-append', FAKE_MESSAGE_ID],
      ['conn.saveSentCopy', m, D(SENT.local)],
    ]);
    expect(m!.mode).toBe('send');
    expect(valueOf(r.out)).toEqual({
      disposition: 'sent', gate: { decision: 'send', recipients: [FRIEND] }, messageIdHeader: FAKE_MESSAGE_ID, draftId: null, sentCopySaved: true,
    });
  });

  it('a reply: the original is fetched with field replyToId right after the listing; the reply default is gated', async () => {
    const id = idOf(6);
    const r = await sendWith({ to: [], subject: '', body: 'Yes!', reply: refOf(id) });
    expect(r.log.calls.slice(0, 4)).toEqual([
      LIST,
      ['conn.fetchMessage', localOf(id), { mode: 'original', field: 'replyToId' }],
      ['ctx.compose', 'send', { to: [], subject: '', body: 'Yes!', reply: await parsedOriginal(ORIGINAL_RAW) }],
      ['ctx.quotaAllows', 'send', 1],
    ]);
    expect(valueOf(r.out)).toMatchObject({ disposition: 'sent', gate: { decision: 'send', recipients: [FRIEND] } });
  });

  function expectDraftFallback(r: Awaited<ReturnType<typeof sendWith>>, prefix: Call[], req: object): void {
    const [sendForm, draft] = r.ctx.composed;
    expect(r.log.calls).toEqual([
      ...prefix,
      ['ctx.compose', 'draft', req],
      RESOLVE_DRAFTS,
      ['ctx.quota', 'drafts', 1],
      ['conn.saveDraft', draft, D(DRAFTS.local)],
    ]);
    expect([sendForm!.mode, draft!.mode]).toEqual(['send', 'draft']);
    // The draft saved in place of the send carries the SAME Message-ID and Date (one uuid and clock per call).
    const header = (b: Uint8Array, name: string) => text(b).split('\r\n').find((l) => l.startsWith(`${name}: `));
    expect(draft!.messageIdHeader).toBe(sendForm!.messageIdHeader);
    expect(header(draft!.bytes, 'Message-ID')).toBe(header(sendForm!.bytes, 'Message-ID'));
    expect(header(draft!.bytes, 'Date')).toBe(header(sendForm!.bytes, 'Date'));
    expect(r.ctx.decisions).toEqual([]);
  }

  it('not allowlisted → a draft with the same Message-ID; no send quota, no outbound decision, no submission', async () => {
    const req = { to: [FRIEND, STRANGER], subject: 'Hello', body: 'Hi both.' };
    const r = await sendWith(req, { saveDraft: { local: DRAFT_LOCAL } });
    expectDraftFallback(r, [LIST, ['ctx.compose', 'send', req]], req);
    expect(valueOf(r.out)).toEqual({
      disposition: 'draft', gate: { decision: 'draft', reason: 'not_allowlisted', notAllowlisted: [STRANGER] }, messageIdHeader: FAKE_MESSAGE_ID,
      draftId: `m1.${DRAFT_LOCAL}`, sentCopySaved: null,
    });
  });

  it.each([
    ['draft-only', 'draft_only', policyOf({ draftOnly: true }), [FRIEND]],
    ['an invalid allowlist', 'allowlist_invalid', policyOf({ invalid: true }), [FRIEND]],
    ['an empty allowlist', 'not_allowlisted', policyOf({ allow: [] }), [FRIEND]],
  ] as const)('%s → a draft{%s} with the same Message-ID', async (_l, reason, policy, notAllowlisted) => {
    const r = await sendWith(STATUS, {}, { policy });
    expectDraftFallback(r, [LIST, ['ctx.compose', 'send', STATUS]], STATUS);
    expect(valueOf(r.out)).toEqual({ disposition: 'draft', gate: { decision: 'draft', reason, notAllowlisted }, messageIdHeader: FAKE_MESSAGE_ID, draftId: null, sentCopySaved: null });
  });

  it('the send quota refuses → draft{daily_send_cap, notAllowlisted: []} with the same Message-ID', async () => {
    const r = await sendWith(STATUS, {}, { quotaAllows: false });
    expectDraftFallback(r, [LIST, ['ctx.compose', 'send', STATUS], ['ctx.quotaAllows', 'send', 1]], STATUS);
    expect(valueOf(r.out)).toMatchObject({ disposition: 'draft', gate: { decision: 'draft', reason: 'daily_send_cap', notAllowlisted: [] } });
  });

  it('the send quota store fails → its error, nothing sent, no draft', async () => {
    const r = await sendWith(STATUS, {}, { quotaAllows: fails('internal', { reason: 'state_unavailable' }) });
    expect(errorOf(r.out)).toEqual({ code: 'internal', detail: { reason: 'state_unavailable' } });
    expect(r.log.names()).toEqual(['conn.listContainers', 'ctx.compose', 'ctx.quotaAllows']);
  });

  it.each([
    ['a recipient no longer allowed', (p: { allowlist: { set: Set<string> } }) => { p.allowlist.set.delete(FRIEND); }],
    ['draft-only now', (p: { draftOnly: boolean }) => { p.draftOnly = true; }],
    ['the allowlist now invalid', (p: { allowlist: { invalid: boolean } }) => { p.allowlist.invalid = true; }],
  ] as const)('the recipient re-check fails (%s) → internal{gate_mismatch}: nothing recorded, submitted or claimed', async (_l, change) => {
    const policy = policyOf();
    const r = await sendWith(STATUS, {}, { policy, quotaAllows: () => { change(policy as never); return true; } });
    expect(errorOf(r.out)).toEqual({ code: 'internal', detail: { reason: 'gate_mismatch' } });
    expect(r.log.names()).toEqual(['conn.listContainers', 'ctx.compose', 'ctx.quotaAllows']);
  });

  it('a definite submission failure → its error unchanged: no sent line, no Sent copy, no claim', async () => {
    const r = await sendWith(STATUS, {}, { send: fails('upstream_auth_failed') });
    expect(errorOf(r.out)).toEqual({ code: 'upstream_auth_failed', detail: {} });
    expect(r.log.names()).toEqual(['conn.listContainers', 'ctx.compose', 'ctx.quotaAllows', 'ctx.outbound', 'ctx.send']);
  });

  it('an unknown submission outcome → outcome_unknown with the old service\'s hint replacing the recipe\'s; no Sent copy, no claim', async () => {
    const r = await sendWith(STATUS, {}, { send: fails('outcome_unknown', { reason: 'connection_lost', hint: 'the recipe hint' }) });
    expect(errorOf(r.out)).toEqual({ code: 'outcome_unknown', detail: { reason: 'connection_lost', hint: uncertainSendHint(FAKE_MESSAGE_ID) } });
    expect(r.log.names()).toEqual(['conn.listContainers', 'ctx.compose', 'ctx.quotaAllows', 'ctx.outbound', 'ctx.send']);
  });

  const SENT_PREFIX = ['conn.listContainers', 'ctx.compose', 'ctx.quotaAllows', 'ctx.outbound', 'ctx.send', 'log.info'];
  const failedLine = (code: string): Call => ['log.warn', 'upstream', { cid: CID, upstream: 'imap', reason: 'sent_copy_failed', code }];

  it('no Sent folder → still sent, sentCopySaved false, the failure logged; nothing claimed', async () => {
    const r = await sendWith(STATUS, {
      resolveContainer: (ref) => { if ('role' in ref && ref.role === 'sent') throw new BridgeError('unsupported', { reason: 'folder_role_missing' }); return DRAFTS; },
    });
    expect(valueOf(r.out)).toMatchObject({ disposition: 'sent', sentCopySaved: false, draftId: null });
    expect(r.log.calls.slice(SENT_PREFIX.length)).toEqual([RESOLVE_SENT, failedLine('unsupported')]);
  });

  it('the claim already taken → the claimed line, no append', async () => {
    const r = await sendWith(STATUS, {}, { claimOnce: false });
    expect(valueOf(r.out)).toMatchObject({ disposition: 'sent', sentCopySaved: false });
    expect(r.log.calls.slice(SENT_PREFIX.length)).toEqual([
      RESOLVE_SENT, ['ctx.claimOnce', 'sent-append', FAKE_MESSAGE_ID], ['log.warn', 'upstream', { cid: CID, upstream: 'imap', reason: 'sent_copy_claimed' }],
    ]);
  });

  it('the claim store failing → the failure line with the constructor name, no append', async () => {
    const r = await sendWith(STATUS, {}, { claimOnce: () => { throw new TypeError('down'); } });
    expect(valueOf(r.out)).toMatchObject({ disposition: 'sent', sentCopySaved: false });
    expect(r.log.calls.slice(SENT_PREFIX.length)).toEqual([RESOLVE_SENT, ['ctx.claimOnce', 'sent-append', FAKE_MESSAGE_ID], failedLine('TypeError')]);
  });

  it('a definite append failure → the claim is released, then the failure line (a release failure is swallowed)', async () => {
    for (const releaseOnce of [undefined, () => { throw new Error('release down'); }]) {
      const r = await sendWith(STATUS, { saveSentCopy: fails('upstream_unavailable', { reason: 'over_quota' }) }, releaseOnce ? { releaseOnce } : {});
      expect(valueOf(r.out)).toMatchObject({ disposition: 'sent', sentCopySaved: false });
      expect(r.log.calls.slice(SENT_PREFIX.length)).toEqual([
        RESOLVE_SENT, ['ctx.claimOnce', 'sent-append', FAKE_MESSAGE_ID], ['conn.saveSentCopy', r.ctx.composed[0], D(SENT.local)],
        ['ctx.releaseOnce', 'sent-append', FAKE_MESSAGE_ID], failedLine('upstream_unavailable'),
      ]);
    }
  });

  it('an unknown append outcome → the claim is KEPT (the copy may exist), the failure line', async () => {
    const r = await sendWith(STATUS, { saveSentCopy: fails('outcome_unknown', { reason: 'connection_lost' }) });
    expect(valueOf(r.out)).toMatchObject({ disposition: 'sent', sentCopySaved: false });
    expect(r.log.calls.slice(SENT_PREFIX.length)).toEqual([
      RESOLVE_SENT, ['ctx.claimOnce', 'sent-append', FAKE_MESSAGE_ID], ['conn.saveSentCopy', r.ctx.composed[0], D(SENT.local)], failedLine('outcome_unknown'),
    ]);
  });

  it('a connector without saveSentCopy → still sent, the failure line, nothing claimed', async () => {
    const r = await sendWith(STATUS, { omit: ['saveSentCopy'] });
    expect(valueOf(r.out)).toMatchObject({ disposition: 'sent', sentCopySaved: false });
    expect(r.log.calls.slice(SENT_PREFIX.length)).toEqual([failedLine('unsupported')]);
  });

  it('the listing failing → its error before anything else', async () => {
    const r = await sendWith(STATUS, { listContainers: fails('upstream_unavailable', { reason: 'connection_lost' }) });
    expect(errorOf(r.out)).toEqual({ code: 'upstream_unavailable', detail: { reason: 'connection_lost' } });
    expect(r.log.calls).toEqual([LIST]);
  });

  it('no recipients after reply defaults → compose\'s invalid_input{to}, nothing gated', async () => {
    const r = await sendWith({ to: [], subject: 'x', body: 'y', reply: refOf(idOf(6)) }, {
      fetchMessage: { mode: 'original', bytes: enc.encode('Subject: no sender\r\n\r\nbody\r\n'), sizeBytes: 30 },
    });
    expect(errorOf(r.out)).toEqual({ code: 'invalid_input', detail: { field: 'to' } });
    expect(r.log.names()).toEqual(['conn.listContainers', 'conn.fetchMessage', 'ctx.compose']);
  });

  it('the bytes submitted are the send form composed in this call, and the decision is exactly its envelope', async () => {
    const r = await sendWith({ to: [FRIEND], cc: [OWNER], bcc: [FRIEND], subject: 'S', body: 'B' });
    expect(r.ctx.decisions).toEqual([{ kind: 'email', recipients: r.ctx.composed[0]!.envelopeRecipients }]);
    expect(r.ctx.composed[0]!.envelopeRecipients).toEqual([FRIEND, OWNER]);
    expect(valueOf(r.out).gate).toEqual({ decision: 'send', recipients: [FRIEND, OWNER] });
  });

  it('the old service\'s uncertain-send hint, moved byte for byte', () => {
    for (const id of [FAKE_MESSAGE_ID, FIXED_MESSAGE_ID, '<x@y>']) expect(uncertainSendHint(id)).toBe(todayUncertainSendHint(id));
  });

  it('the fake context composes with one uuid and clock per call', async () => {
    const r = await sendWith({ to: [STRANGER], subject: 'a', body: 'b' }, {}, { uuid: FAKE_UUID, now: FAKE_NOW });
    expect(r.ctx.composed.map((m) => m.messageIdHeader)).toEqual([FAKE_MESSAGE_ID, FAKE_MESSAGE_ID]);
  });
});

// =====================================================================================================================
// Part 2: the operations against the old service, on the same transcripts

/** the old service's composeArg output for a valid tool request (addresses normalized, references decoded). */
function argsOf(r: ToolComposeRequest): MailComposeArgs {
  const norm = (l: readonly string[]): string[] => l.map((a) => normalizeAddress(a)!);
  return {
    to: norm(r.to), ...(r.cc !== undefined ? { cc: norm(r.cc) } : {}), ...(r.bcc !== undefined ? { bcc: norm(r.bcc) } : {}),
    subject: r.subject, body: r.body,
    ...(r.replyToId !== undefined ? { reply: refOf(r.replyToId) } : {}), ...(r.forwardId !== undefined ? { forward: refOf(r.forwardId) } : {}),
    ...(r.quoteOriginal !== undefined ? { quoteOriginal: r.quoteOriginal } : {}),
  };
}

interface LivePolicy { readOnly: boolean; draftOnly: boolean; allowlist: { set: Set<string>; invalid: boolean }; caps: readonly never[] }
const livePolicy = (o: Partial<LivePolicy> = {}): LivePolicy =>
  ({ readOnly: false, draftOnly: false, allowlist: { set: new Set([OWNER, FRIEND]), invalid: false }, caps: [], ...o });

interface Scenario {
  tool: 'draft' | 'send';
  req: ToolComposeRequest;
  scripts: (clock: FakeClock) => Promise<(ScriptStep[] | { openError: true })[]> | (ScriptStep[] | { openError: true })[];
  env?: Record<string, string>;
  state?: (clock: FakeClock) => Promise<FakeState>;
  prep?: (h: Harness) => Promise<void> | void;
  /** A policy object returned by requireBindingPolicy for the run (fresh per run). */
  policy?: () => LivePolicy;
  /** What the scenario must have produced (a sanity check that it exercised the intended branch). */
  expect: (o: Outcome<unknown>) => void;
}

/** Bare outcome data for comparison. */
function plain(o: Outcome<unknown>): unknown {
  return o.ok ? { ok: true, value: o.value } : { ok: false, code: o.error.code, detail: { ...o.error.detail } };
}

async function harnessFor(s: Scenario): Promise<Harness> {
  const clock = new FakeClock();
  const state = s.state !== undefined ? await s.state(clock) : undefined;
  const h = await harness(await s.scripts(clock), { clock, ...(state !== undefined ? { state } : {}), ...(s.env !== undefined ? { env: s.env } : {}) });
  await s.prep?.(h);
  override.policy = s.policy !== undefined ? s.policy() : null;
  return h;
}

/** Everything observable: Durable Object calls (lease holders' random part masked), connections, wire bytes, log records. */
function effects(h: Harness): unknown {
  const mask = (v: unknown): unknown => (typeof v === 'string' && v.startsWith(`${h.sctx.correlationId}.`) ? '<holder>' : v);
  return {
    state: h.state.calls.map((c) => ({ method: c.method, args: c.args.map(mask) })),
    connects: h.connector.calls,
    wire: h.connector.transports.map((t) => t.written()),
    logs: h.records(),
  };
}

async function runToday(s: Scenario): Promise<{ h: Harness; out: Outcome<unknown> }> {
  const h = await harnessFor(s);
  const svc = createMailService(h.deps, h.sctx);
  const out = await settle<unknown>(s.tool === 'draft' ? svc.saveDraft(s.req) : svc.send(s.req));
  return { h, out };
}

async function runOps(s: Scenario): Promise<{ h: Harness; out: Outcome<unknown> }> {
  const h = await harnessFor(s);
  const policy = requireBindingPolicy(h.deps, 'mail') as EffectivePolicy;   // the facade's writePolicy(), before the session
  const args = argsOf(s.req);
  const address = ownerAddress(h.deps);
  const out = await settle<unknown>(withImapSession(h.deps, h.sctx, 'write', (sess) => {
    const ctx = referenceContext(h.deps, h.sctx, address, policy);
    const conn = referenceConnector(sess);
    return s.tool === 'draft' ? mailDraft(ctx, conn, args) : mailSend(ctx, conn, args);
  }));
  return { h, out };
}

const id6 = idOf(6);
const originalSteps = (t: Tags, raw: string | Uint8Array, uid = 6, mailbox = 'INBOX'): ScriptStep[] => {
  const b = typeof raw === 'string' ? enc.encode(raw) : raw;
  return [...open(t.next(), 'EXAMINE', mailbox), ...fetchSize(t.next(), uid, b.byteLength), ...fetchBody(t.next(), uid, raw)];
};
const folderCache = (entries: readonly FolderEntry[]): string => encodeFolderCache(entries)!;
const without = (name: string): FolderEntry[] => ICLOUD_FOLDERS.filter((f) => f.name !== name);
const okWith = (m: object) => (o: Outcome<unknown>) => { expect(o.ok).toBe(true); expect(o.ok && o.value).toMatchObject(m); };
const errWith = (code: string, detail: object = {}) => (o: Outcome<unknown>) => {
  expect(o.ok).toBe(false);
  if (!o.ok) expect([o.error.code, o.error.detail]).toEqual([code, expect.objectContaining(detail)]);
};

/** A state whose `send` quota store is down. */
class SendQuotaDown extends FakeState {
  override async consumeQuota(key: QuotaKey, amount: number, limit: number, window: 'utc-day' | 'minute'): Promise<QuotaResult> {
    if (key === 'send') throw new Error('state object unavailable');
    return super.consumeQuota(key, amount, limit, window);
  }
}

/** A state whose send counter, reached between the gate and the re-check, removes FRIEND from the live policy. */
class ChangesPolicyAfterGate extends FakeState {
  override async countQuota(key: Parameters<FakeState['countQuota']>[0], amount: number): Promise<{ used: number }> {
    if ((key as QuotaKey) === 'send') (override.policy as LivePolicy).allowlist.set.delete(FRIEND);
    return super.countQuota(key, amount);
  }
}

const SCENARIOS: Record<string, Scenario> = {
  'draft: plain, with Cc and Bcc, APPENDUID': {
    tool: 'draft', req: { to: [FRIEND], cc: ['cc@example.org'], bcc: [ATTACKER], subject: 'Plan', body: 'Draft body' },
    scripts: (c) => [[...imapLogin(), ...append('a2', 'Drafts', '\\Seen \\Draft',
      expected('draft', c, { to: [FRIEND], cc: ['cc@example.org'], bcc: [ATTACKER], subject: 'Plan', body: 'Draft body' }).bytes, { uv: DRAFTS_UV, uid: 4 }), ...logout('a3')]],
    expect: okWith({ draftId: idOf(4, 'Drafts', DRAFTS_UV), messageIdHeader: FIXED_MESSAGE_ID }),
  },
  'draft: reply (Reply-To attacker), no APPENDUID': {
    tool: 'draft', req: { to: [], subject: '', body: 'Will do.', replyToId: id6 },
    scripts: async (c) => {
      const d = expected('draft', c, { to: [], subject: '', body: 'Will do.', reply: await originalOf(REPLY_TO_ATTACKER) });
      const t = new Tags();
      return [[...imapLogin(), ...originalSteps(t, REPLY_TO_ATTACKER), ...append(t.next(), 'Drafts', '\\Seen \\Draft', d.bytes), ...logout(t.next())]];
    },
    expect: okWith({ draftId: null }),
  },
  'draft: forward': {
    tool: 'draft', req: { to: [FRIEND], subject: '', body: 'FYI', forwardId: id6 },
    scripts: async (c) => {
      const d = expected('draft', c, { to: [FRIEND], subject: '', body: 'FYI', forward: await originalOf(FRIEND_ORIGINAL) });
      const t = new Tags();
      return [[...imapLogin(), ...originalSteps(t, FRIEND_ORIGINAL), ...append(t.next(), 'Drafts', '\\Seen \\Draft', d.bytes, { uv: DRAFTS_UV, uid: 8 }), ...logout(t.next())]];
    },
    expect: okWith({ draftId: idOf(8, 'Drafts', DRAFTS_UV) }),
  },
  'draft: the drafts cap reached': {
    tool: 'draft', req: { to: [FRIEND], subject: 'Plan', body: 'Draft body' }, env: { LIMIT_DRAFTS_PER_DAY: '100' },
    state: async (c) => { const s = new FakeState({ now: c.now }); await s.consumeQuota('drafts', 100, 100, 'utc-day'); return s; },
    scripts: () => [[...imapLogin(), ...logout('a2')]],
    expect: errWith('daily_cap_reached', { limit: 100 }),
  },
  'draft: stale original': {
    tool: 'draft', req: { to: [FRIEND], subject: 'Plan', body: 'b', replyToId: id6 },
    scripts: () => [[...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX', 999), ...logout('a3')]],
    expect: errWith('stale_id', { field: 'replyToId' }),
  },
  'draft: original gone (no size)': {
    tool: 'draft', req: { to: [FRIEND], subject: 'Plan', body: 'b', forwardId: id6 },
    scripts: () => [[...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'), ...fetchSize('a3', 6, null), ...logout('a4')]],
    expect: errWith('not_found', { field: 'forwardId' }),
  },
  'draft: original mailbox gone (cache dropped)': {
    tool: 'draft', req: { to: [FRIEND], subject: 'Plan', body: 'b', replyToId: id6 },
    scripts: () => [[...imapLogin(), { c: `a2 EXAMINE ${wireMailbox('INBOX')}` }, { s: 'a2 NO [NONEXISTENT] Mailbox does not exist' }, ...logout('a3')]],
    expect: errWith('not_found', { field: 'replyToId' }),
  },
  'draft: no Drafts folder (after a fresh LIST)': {
    tool: 'draft', req: { to: [FRIEND], subject: 'Plan', body: 'b', replyToId: id6 },
    prep: async (h) => { await h.state.cachePut('mail:folders', folderCache(without('Drafts')), 600); h.state.calls.length = 0; },
    scripts: () => [[...imapLogin(), ...list('a2', ICLOUD_LIST.filter((l) => !l.includes('Drafts'))), ...logout('a3')]],
    expect: errWith('unsupported', { reason: 'folder_role_missing' }),
  },
  'draft: lost APPEND': {
    tool: 'draft', req: { to: [FRIEND], subject: 'Plan', body: 'Draft body' },
    scripts: (c) => {
      const d = expected('draft', c, { to: [FRIEND], subject: 'Plan', body: 'Draft body' });
      return [[...imapLogin(), { c: `a2 APPEND Drafts (\\Seen \\Draft) {${d.bytes.byteLength}+}\r\n${text(d.bytes)}\r\n`, raw: true }, { close: true }]];
    },
    expect: errWith('outcome_unknown', { hint: `check Drafts for ${FIXED_MESSAGE_ID}` }),
  },
  'draft: APPEND refused, mailbox missing (cache dropped)': {
    tool: 'draft', req: { to: [FRIEND], subject: 'Plan', body: 'Draft body' },
    scripts: (c) => {
      const d = expected('draft', c, { to: [FRIEND], subject: 'Plan', body: 'Draft body' });
      return [[...imapLogin(), { c: `a2 APPEND Drafts (\\Seen \\Draft) {${d.bytes.byteLength}+}\r\n${text(d.bytes)}\r\n`, raw: true },
        { s: 'a2 NO [TRYCREATE] No such mailbox' }, ...logout('a3')]];
    },
    expect: (o) => { expect(o.ok).toBe(false); },
  },
  'send: allowed, Sent copy': {
    tool: 'send', req: { to: [FRIEND], subject: 'Status', body: 'All good.' },
    scripts: (c) => {
      const m = expected('send', c, { to: [FRIEND], subject: 'Status', body: 'All good.' });
      return [[...imapLogin(), ...append('a2', 'Sent Messages', '\\Seen', m.bytes, { uv: SENT_UV, uid: 9 }), ...logout('a3')], smtpSend(m.bytes, [FRIEND])];
    },
    expect: okWith({ disposition: 'sent', gate: { decision: 'send', recipients: [FRIEND] }, draftId: null, sentCopySaved: true }),
  },
  'send: a case variant and Cc, Bcc': {
    tool: 'send', req: { to: ['FRIEND@Example.ORG'], cc: [OWNER], bcc: ['Friend@example.org'], subject: 'Case', body: 'x' },
    scripts: (c) => {
      const m = expected('send', c, { to: [FRIEND], cc: [OWNER], bcc: [FRIEND], subject: 'Case', body: 'x' });
      return [[...imapLogin(), ...append('a2', 'Sent Messages', '\\Seen', m.bytes), ...logout('a3')], smtpSend(m.bytes, [FRIEND, OWNER])];
    },
    expect: okWith({ disposition: 'sent', gate: { decision: 'send', recipients: [FRIEND, OWNER] }, sentCopySaved: true }),
  },
  'send: reply to an allowlisted sender': {
    tool: 'send', req: { to: [], subject: '', body: 'Yes!', replyToId: id6 },
    scripts: async (c) => {
      const m = expected('send', c, { to: [], subject: '', body: 'Yes!', reply: await originalOf(FRIEND_ORIGINAL) });
      const t = new Tags();
      return [[...imapLogin(), ...originalSteps(t, FRIEND_ORIGINAL), ...append(t.next(), 'Sent Messages', '\\Seen', m.bytes), ...logout(t.next())], smtpSend(m.bytes, [FRIEND])];
    },
    expect: okWith({ disposition: 'sent', gate: { decision: 'send', recipients: [FRIEND] } }),
  },
  'send: Reply-To attacker → draft, same Message-ID': {
    tool: 'send', req: { to: [], subject: '', body: 'Here it is.', replyToId: id6 },
    scripts: async (c) => {
      const d = expected('draft', c, { to: [], subject: '', body: 'Here it is.', reply: await originalOf(REPLY_TO_ATTACKER) });
      const t = new Tags();
      return [[...imapLogin(), ...originalSteps(t, REPLY_TO_ATTACKER), ...append(t.next(), 'Drafts', '\\Seen \\Draft', d.bytes, { uv: DRAFTS_UV, uid: 5 }), ...logout(t.next())]];
    },
    expect: okWith({ disposition: 'draft', gate: { decision: 'draft', reason: 'not_allowlisted', notAllowlisted: [ATTACKER] }, messageIdHeader: FIXED_MESSAGE_ID }),
  },
  'send: not allowlisted → draft': {
    tool: 'send', req: { to: [FRIEND, STRANGER], subject: 'Hello', body: 'Hi both.' },
    scripts: (c) => [[...imapLogin(), ...append('a2', 'Drafts', '\\Seen \\Draft',
      expected('draft', c, { to: [FRIEND, STRANGER], subject: 'Hello', body: 'Hi both.' }).bytes, { uv: DRAFTS_UV, uid: 5 }), ...logout('a3')]],
    expect: okWith({ disposition: 'draft', draftId: idOf(5, 'Drafts', DRAFTS_UV), sentCopySaved: null }),
  },
  'send: the daily send cap → draft': {
    tool: 'send', req: { to: [FRIEND], subject: 'More', body: 'x' }, env: { LIMIT_SEND_PER_DAY: '25' },
    state: async (c) => { const s = new FakeState({ now: c.now }); await s.consumeQuota('send', 25, 25, 'utc-day'); return s; },
    scripts: (c) => [[...imapLogin(), ...append('a2', 'Drafts', '\\Seen \\Draft', expected('draft', c, { to: [FRIEND], subject: 'More', body: 'x' }).bytes), ...logout('a3')]],
    expect: okWith({ disposition: 'draft', gate: { decision: 'draft', reason: 'daily_send_cap', notAllowlisted: [] } }),
  },
  'send: LIMIT_SEND_PER_DAY=0 → draft': {
    tool: 'send', req: { to: [FRIEND], subject: 'x', body: 'y' }, env: { LIMIT_SEND_PER_DAY: '0' },
    scripts: (c) => [[...imapLogin(), ...append('a2', 'Drafts', '\\Seen \\Draft', expected('draft', c, { to: [FRIEND], subject: 'x', body: 'y' }).bytes), ...logout('a3')]],
    expect: okWith({ gate: { decision: 'draft', reason: 'daily_send_cap', notAllowlisted: [] } }),
  },
  'send: an invalid allowlist → draft': {
    tool: 'send', req: { to: [FRIEND], subject: 'x', body: 'y' }, env: { OUTBOUND_ALLOWLIST: `${FRIEND},not an address` },
    scripts: (c) => [[...imapLogin(), ...append('a2', 'Drafts', '\\Seen \\Draft', expected('draft', c, { to: [FRIEND], subject: 'x', body: 'y' }).bytes), ...logout('a3')]],
    expect: okWith({ gate: { decision: 'draft', reason: 'allowlist_invalid' } }),
  },
  'send: draft-only policy → draft': {
    tool: 'send', req: { to: [FRIEND], subject: 'x', body: 'y' },
    policy: () => livePolicy({ draftOnly: true, allowlist: { set: new Set(), invalid: false } }),
    scripts: (c) => [[...imapLogin(), ...append('a2', 'Drafts', '\\Seen \\Draft', expected('draft', c, { to: [FRIEND], subject: 'x', body: 'y' }).bytes), ...logout('a3')]],
    expect: okWith({ gate: { decision: 'draft', reason: 'draft_only', notAllowlisted: [FRIEND] } }),
  },
  'send: the send quota store down → internal, no SMTP, no draft': {
    tool: 'send', req: { to: [FRIEND], subject: 'x', body: 'y' }, env: { LIMIT_SEND_PER_DAY: '25' },
    state: async (c) => new SendQuotaDown({ now: c.now }),
    scripts: () => [[...imapLogin(), ...logout('a2')]],
    expect: errWith('internal', { reason: 'state_unavailable' }),
  },
  'send: counting the send fails → logged, still sent': {
    tool: 'send', req: { to: [FRIEND], subject: 'Status', body: 'All good.' },
    prep: (h) => { h.state.failNext('countQuota'); },
    scripts: (c) => {
      const m = expected('send', c, { to: [FRIEND], subject: 'Status', body: 'All good.' });
      return [[...imapLogin(), ...append('a2', 'Sent Messages', '\\Seen', m.bytes, { uv: SENT_UV, uid: 9 }), ...logout('a3')], smtpSend(m.bytes, [FRIEND])];
    },
    expect: okWith({ disposition: 'sent', sentCopySaved: true }),
  },
  'send: the recipient re-check fails (policy changed after the gate)': {
    tool: 'send', req: { to: [FRIEND], subject: 'x', body: 'y' },
    policy: () => livePolicy(),
    state: async (c) => new ChangesPolicyAfterGate({ now: c.now }),
    scripts: () => [[...imapLogin(), ...logout('a2')]],
    expect: errWith('internal', { reason: 'gate_mismatch' }),
  },
  'send: Sent APPEND refused → claim released': {
    tool: 'send', req: { to: [OWNER], subject: 'Note to self', body: 'Remember.' },
    scripts: (c) => {
      const b = expected('send', c, { to: [OWNER], subject: 'Note to self', body: 'Remember.' }).bytes;
      return [[...imapLogin(), { c: `a2 APPEND "Sent Messages" (\\Seen) {${b.byteLength}+}\r\n${text(b)}\r\n`, raw: true }, { s: 'a2 NO [OVERQUOTA] Mailbox full' }, ...logout('a3')],
        smtpSend(b, [OWNER])];
    },
    expect: okWith({ disposition: 'sent', sentCopySaved: false }),
  },
  'send: Sent APPEND lost → claim kept': {
    tool: 'send', req: { to: [OWNER], subject: 'Note to self', body: 'Remember.' },
    scripts: (c) => {
      const b = expected('send', c, { to: [OWNER], subject: 'Note to self', body: 'Remember.' }).bytes;
      return [[...imapLogin(), { c: `a2 APPEND "Sent Messages" (\\Seen) {${b.byteLength}+}\r\n${text(b)}\r\n`, raw: true }, { close: true }], smtpSend(b, [OWNER])];
    },
    expect: okWith({ disposition: 'sent', sentCopySaved: false }),
  },
  'send: the Message-ID already claimed': {
    tool: 'send', req: { to: [OWNER], subject: 'Note to self', body: 'Remember.' },
    state: async (c) => { const s = new FakeState({ now: c.now }); await s.claimOnce('sent-append', FIXED_MESSAGE_ID, 604_800); return s; },
    scripts: (c) => [[...imapLogin(), ...logout('a2')], smtpSend(expected('send', c, { to: [OWNER], subject: 'Note to self', body: 'Remember.' }).bytes, [OWNER])],
    expect: okWith({ disposition: 'sent', sentCopySaved: false }),
  },
  'send: the claim store fails': {
    tool: 'send', req: { to: [OWNER], subject: 'Note to self', body: 'Remember.' },
    prep: (h) => { h.state.failNext('claimOnce'); },
    scripts: (c) => [[...imapLogin(), ...logout('a2')], smtpSend(expected('send', c, { to: [OWNER], subject: 'Note to self', body: 'Remember.' }).bytes, [OWNER])],
    expect: okWith({ disposition: 'sent', sentCopySaved: false }),
  },
  'send: no Sent folder': {
    tool: 'send', req: { to: [OWNER], subject: 'Note to self', body: 'Remember.' },
    prep: async (h) => { await h.state.cachePut('mail:folders', folderCache(without('Sent Messages')), 600); h.state.calls.length = 0; },
    scripts: (c) => [[...imapLogin(), ...list('a2', ICLOUD_LIST.filter((l) => !l.includes('Sent Messages'))), ...logout('a3')],
      smtpSend(expected('send', c, { to: [OWNER], subject: 'Note to self', body: 'Remember.' }).bytes, [OWNER])],
    expect: okWith({ disposition: 'sent', sentCopySaved: false }),
  },
  'send: the connection lost after DATA → outcome_unknown, the old service\'s hint, no copy': {
    tool: 'send', req: { to: [FRIEND], subject: 'Lost', body: 'x' },
    scripts: (c) => {
      const tx = smtpTransaction(expected('send', c, { to: [FRIEND], subject: 'Lost', body: 'x' }).bytes, [FRIEND]);
      return [[...imapLogin(), ...logout('a2')], [...smtpLogin(), ...tx.slice(0, -1), { close: true }]];
    },
    expect: errWith('outcome_unknown', { hint: uncertainSendHint(FIXED_MESSAGE_ID) }),
  },
  'send: SMTP auth failure': {
    tool: 'send', req: { to: [FRIEND], subject: 'x', body: 'y' },
    scripts: () => [[...imapLogin(), ...logout('a2')], [...PLAIN_EHLO, ...STARTTLS, ...tlsEhlo(), ...smtpAuth(OWNER, PW, '535 5.7.8 Error: authentication failed')]],
    expect: errWith('upstream_auth_failed'),
  },
  'send: a refused recipient': {
    tool: 'send', req: { to: [FRIEND], subject: 'x', body: 'y' },
    scripts: () => [[...imapLogin(), ...logout('a2')],
      [...smtpLogin(), { c: /^MAIL FROM:<owner@icloud\.com> SIZE=\d+$/ }, { s: '250 OK' }, { c: `RCPT TO:<${FRIEND}>` }, { s: '550 5.7.1 Rejected' },
        { c: 'RSET' }, { s: '250 OK' }, ...QUIT]],
    expect: errWith('upstream_unavailable', { reason: 'recipient_rejected' }),
  },
  'send: a reply with no usable sender → invalid_input{to}': {
    tool: 'send', req: { to: [], subject: 'x', body: 'y', replyToId: id6 },
    scripts: () => {
      const t = new Tags();
      return [[...imapLogin(), ...originalSteps(t, 'Subject: no sender\r\nMessage-ID: <n@example.org>\r\n\r\nbody\r\n'), ...logout(t.next())]];
    },
    expect: errWith('invalid_input', { field: 'to' }),
  },
  'send: forward with a stale original': {
    tool: 'send', req: { to: [FRIEND], subject: 'x', body: 'y', forwardId: id6 },
    scripts: () => [[...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX', 999), ...logout('a3')]],
    expect: errWith('stale_id', { field: 'forwardId' }),
  },
};

describe('the operations equal the old service on the same transcripts (DO calls, wire, logs, result)', () => {
  it.each(Object.keys(SCENARIOS))('%s', async (name) => {
    const s = SCENARIOS[name]!;
    const today = await runToday(s);
    s.expect(today.out);
    today.h.connector.assertDone();
    const ops = await runOps(s);
    ops.h.connector.assertDone();
    expect(plain(ops.out)).toEqual(plain(today.out));
    expect(effects(ops.h)).toEqual(effects(today.h));
  });
});

// =====================================================================================================================
// Part 3 (S2): REST bindings, the trailing MailRestBinding (absent above: iCloud, unchanged)

describe('REST bindings: the trailing MailRestBinding', () => {
  const GRAPH = { upstream: 'graph', sentCopy: 'server' } as const;
  const GMAIL = { upstream: 'gmail', sentCopy: 'server' } as const;
  const GID = 'AAMkAGI2THVSAAA';
  const HEX = '18c2f0a1b2c3d4e5';
  const THREAD = '18c2f0a1b2c3d4ff';
  const STATUS: MailComposeArgs = { to: [FRIEND], subject: 'Status', body: 'All good.' };
  const sentLine = (upstream: 'graph' | 'gmail'): Call => ['log.info', 'upstream', { cid: CID, upstream, reason: 'sent', count: 1 }];

  async function restSend(req: MailComposeArgs, rest: typeof GRAPH | typeof GMAIL, conn: FakeConnectorScript = {}, ctx: FakeContextScript = {}) {
    const s = setup(conn, ctx);
    const out = await settle(mailSend(s.ctx, s.conn, req, rest));
    return { ...s, out };
  }
  async function restDraft(req: MailComposeArgs, rest: typeof GRAPH | typeof GMAIL, conn: FakeConnectorScript = {}, ctx: FakeContextScript = {}) {
    const s = setup(conn, ctx);
    const out = await settle(mailDraft(s.ctx, s.conn, req, rest));
    return { ...s, out };
  }

  it('Graph send: no listing first, the recipe accepted (not confirmed), no Sent copy, sentCopySaved null, the sent line names graph', async () => {
    const r = await restSend(STATUS, GRAPH, { omit: ['threadRef'] }, { send: { confirmed: false } });
    const [m] = r.ctx.composed;
    expect(r.log.calls).toEqual([
      ['ctx.compose', 'send', { to: [FRIEND], subject: 'Status', body: 'All good.' }],
      ['ctx.quotaAllows', 'send', 1],
      ['ctx.outbound', { kind: 'email', recipients: [FRIEND] }],
      ['ctx.send', { message: m }],
      sentLine('graph'),
    ]);
    expect(valueOf(r.out)).toEqual({
      disposition: 'sent', gate: { decision: 'send', recipients: [FRIEND] }, messageIdHeader: FAKE_MESSAGE_ID, draftId: null, sentCopySaved: null,
    });
  });

  it('Gmail send: confirmed → sentCopySaved true, the sent line names gmail; no claim, no append', async () => {
    const r = await restSend(STATUS, GMAIL, {}, { send: { confirmed: true } });
    expect(r.log.names()).toEqual(['ctx.compose', 'ctx.quotaAllows', 'ctx.outbound', 'ctx.send', 'log.info']);
    expect(r.log.calls[4]).toEqual(sentLine('gmail'));
    expect(valueOf(r.out)).toMatchObject({ disposition: 'sent', sentCopySaved: true });
  });

  it('Gmail reply: the original (legacy mg1. id decoded), then its thread, which ctx.send carries', async () => {
    const r = await restSend({ to: [], subject: '', body: 'Yes!', reply: { id: `mg1.${HEX}` } }, GMAIL, { threadRef: THREAD }, { send: { confirmed: true } });
    const [m] = r.ctx.composed;
    expect(r.log.calls.slice(0, 3)).toEqual([
      ['conn.fetchMessage', HEX, { mode: 'original', field: 'replyToId' }],
      ['conn.threadRef', HEX],
      ['ctx.compose', 'send', { to: [], subject: '', body: 'Yes!', reply: await parsedOriginal(ORIGINAL_RAW) }],
    ]);
    expect(r.log.calls).toContainEqual(['ctx.send', { message: m, threadRef: THREAD }]);
  });

  it('Gmail reply to a recipient outside the allowlist: the draft joins the thread (MailAppendOptions.threadRef), draftId mg1.', async () => {
    const r = await restSend({ to: [STRANGER], subject: 'Re', body: 'x', reply: { id: `mg1.${HEX}` } }, GMAIL, { threadRef: THREAD, saveDraft: { local: 'abcdef0123' as LocalId } });
    const draft = r.ctx.composed[1];
    expect(r.log.calls).toContainEqual(['conn.saveDraft', draft, { container: { local: DRAFTS.local }, threadRef: THREAD }]);
    expect(r.log.names()).not.toContain('ctx.send');
    expect(valueOf(r.out)).toMatchObject({ disposition: 'draft', draftId: 'mg1.abcdef0123', sentCopySaved: null });
  });

  it('a forward never asks for a thread; a Graph reply has no threadRef to ask (the connector lacks it)', async () => {
    const fwd = await restSend({ to: [FRIEND], subject: 'Fwd', body: 'see below', forward: { id: `mg1.${HEX}` } }, GMAIL, { threadRef: THREAD });
    expect(fwd.log.names()).not.toContain('conn.threadRef');
    const graph = await restSend({ to: [], subject: '', body: 'ok', reply: { id: encodeM365MessageId(GID) } }, GRAPH, { omit: ['threadRef'] }, { send: { confirmed: false } });
    expect(graph.log.calls[0]).toEqual(['conn.fetchMessage', GID, { mode: 'original', field: 'replyToId' }]);
    expect(graph.log.names()).not.toContain('conn.threadRef');
  });

  it('an unknown REST outcome keeps the recipe\'s own hint (the iCloud Sent-copy hint does not apply)', async () => {
    const r = await restSend(STATUS, GRAPH, { omit: ['threadRef'] }, { send: fails('outcome_unknown', { reason: 'm365_write_unknown', hint: 'the recipe hint' }) });
    expect(errorOf(r.out)).toEqual({ code: 'outcome_unknown', detail: { reason: 'm365_write_unknown', hint: 'the recipe hint' } });
    expect(r.log.names()).toEqual(['ctx.compose', 'ctx.quotaAllows', 'ctx.outbound', 'ctx.send']);
  });

  it('drafts: the legacy REST id of the saved draft (Graph mo1., Gmail mg1.); null when the local cannot form one', async () => {
    const g = await restDraft(PLAN, GRAPH, { omit: ['threadRef'], saveDraft: { local: GID as LocalId } });
    expect(valueOf(g.out).draftId).toBe(encodeM365MessageId(GID));
    expect(g.log.calls).toEqual([
      RESOLVE_DRAFTS,
      ['ctx.compose', 'draft', { to: [FRIEND], subject: 'Plan', body: 'Draft body' }],
      RESOLVE_DRAFTS,
      ['ctx.quota', 'drafts', 1],
      ['conn.saveDraft', g.ctx.composed[0], D(DRAFTS.local)],
    ]);
    const m = await restDraft(PLAN, GMAIL, { saveDraft: { local: HEX as LocalId } });
    expect(valueOf(m.out).draftId).toBe(`mg1.${HEX}`);
    const bad = await restDraft(PLAN, GMAIL, { saveDraft: { local: 'NOT-HEX' as LocalId } });
    expect(valueOf(bad.out).draftId).toBeNull();
  });

  it('a malformed legacy id is invalid_input{field} before the original is fetched', async () => {
    const r = await restDraft({ to: [], subject: '', body: 'x', reply: { id: 'm1.not-rest' } }, GMAIL);
    expect(errorOf(r.out)).toEqual({ code: 'invalid_input', detail: { field: 'replyToId' } });
    expect(r.log.calls).toEqual([RESOLVE_DRAFTS]);
    const f = await restDraft({ to: [FRIEND], subject: '', body: 'x', forward: { id: `mg1.${HEX}` } }, GRAPH, { omit: ['threadRef'] });
    expect(errorOf(f.out)).toEqual({ code: 'invalid_input', detail: { field: 'forwardId' } });
  });
});
