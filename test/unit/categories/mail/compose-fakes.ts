// Test helpers for the mail compose operations (src/categories/mail/ops/compose.ts).
//
// Two kinds of stand-ins:
//  1. RECORDING FAKES: a checked mail connector, a call context and the service context's logger that append every
//     call, in order, to one shared log, and can be scripted per method (a value, a definite failure, an unknown
//     outcome). They pin the operation's exact sequence of connector and context calls in every branch.
//  2. REFERENCE IMPLEMENTATIONS over the OLD service's code: a connector over the IMAP session (src/mail/session.ts)
//     and a call context over the deps' state object, composeMessage and submitSmtp, each method a verbatim restatement
//     of the statements of the old src/mail/service.ts it replaces (at commit 20dd784, before it became a facade; that
//     version is kept as the test oracle test/oracle/mail-service-head.ts, and "service.ts:N" below is its line N at
//     that commit) (examineRef, loadOriginal's fetches, appendWithHint's APPEND and cache drop, the Sent APPEND,
//     consumeDaily, sendAllowedToday, claimOnce with SENT_CLAIM_TTL_SEC, releaseOnce, composeMessage with one uuid and
//     clock per call, submitSmtp to the recorded decision's recipients). Driving the operations through them over the
//     scripted IMAP and SMTP transports lets a test compare every Durable Object call, every wire byte, every log
//     record and the result with the old real service run on the same transcripts.
import { normalizeAddress } from '../../../../src/core/address';
import type { AppDeps, ServiceContext } from '../../../../src/core/context';
import { BridgeError } from '../../../../src/core/errors';
import { LIMITS } from '../../../../src/core/limits';
import type { LogEvent, LogFields } from '../../../../src/core/log';
import { capFor, type EffectivePolicy } from '../../../../src/core/policy';
import type { MailboxRole } from '../../../../src/core/config';
import type {
  CallContext, CallPolicy, Checked, ComposedMessage, ComposeRequest, LocalId, MailCapability, OutboundDecision, QuotaActionName,
  QuotaRefusalDetail, SendOutcome, SendRequest, ToolLogLine,
} from '../../../../src/gateway/contract';
import { mailboxLocalOfMessage, packMailboxLocal, packMessageLocal, unpackMailboxLocal, unpackMessageLocal } from '../../../../src/protocols/imap/local-id';
import { composeMessage } from '../../../../src/protocols/mime/compose';
import { isFullParse } from '../../../../src/protocols/mime/parse';
import type {
  MailAppendedDto, MailAppendOptions, MailConnector, MailContainerDto, MailContainerListDto, MailContainerRef, MailFetchedDto,
  MailFetchOptions, MailRole,
} from '../../../../src/categories/mail/dto';
import { submitSmtp, type WriteImapSession } from '../../../../src/mail/session';

/** One recorded call: its name (`conn.x`, `ctx.x`, `log.level`) and its arguments as passed. */
export type Call = readonly [string, ...unknown[]];

/** A scripted answer: a value, or a function that returns one or throws. */
export type Script<A extends unknown[], R> = R | ((...args: A) => R);

const enc = new TextEncoder();
export const OWNER = 'owner@icloud.com';
export const FRIEND = 'friend@example.org';
export const STRANGER = 'stranger@example.net';
export const FAKE_UUID = '11111111-2222-4333-8444-555555555555';
export const FAKE_NOW = Date.UTC(2026, 10, 11, 12, 0, 0);
export const FAKE_MESSAGE_ID = `<${FAKE_UUID}@icloud.com>`;

/** A container DTO as an IMAP connector would describe a listed folder. */
export function containerDto(name: string, role: MailRole | null, roleHints: readonly MailRole[] = []): MailContainerDto {
  const local = packMailboxLocal(name);
  if (local === null) throw new Error('compose-fakes: bad folder name');
  return {
    local: local as LocalId, name, fullName: name, path: [name], kind: 'folder', role, roleHints: [...roleHints], selectable: true,
    messages: null, unseen: null,
  };
}

export const DRAFTS = containerDto('Drafts', 'drafts');
export const SENT = containerDto('Sent Messages', 'sent');
export const INBOX = containerDto('INBOX', 'inbox');

/** A plain original message (the bytes a fetch in `original` mode returns). */
export const ORIGINAL_RAW = [
  'From: Friend <friend@example.org>', 'To: owner@icloud.com', 'Subject: Lunch on Friday?', 'Date: Tue, 10 Nov 2026 09:00:00 +0000',
  'Message-ID: <lunch-9@example.org>', 'References: <lunch-1@example.org>', 'Content-Type: text/plain; charset=utf-8', '',
  'Shall we meet at noon?', '',
].join('\r\n');

// =====================================================================================================================
// Recording fakes

/** The shared, ordered call log of one test. */
export class CallLog {
  readonly calls: Call[] = [];
  push(...c: Call): void { this.calls.push(c); }
  names(): string[] { return this.calls.map((c) => c[0]); }
}

function answer<A extends unknown[], R>(s: Script<A, R>, args: A): R {
  return typeof s === 'function' ? (s as (...a: A) => R)(...args) : s;
}

/** A thrown error for a script: the function form, so the error is thrown when the call happens. */
export function fails(code: ConstructorParameters<typeof BridgeError>[0], detail: ConstructorParameters<typeof BridgeError>[1] = {}): () => never {
  return () => { throw new BridgeError(code, detail); };
}

export interface FakeConnectorScript {
  listContainers?: Script<[o?: unknown], MailContainerListDto>;
  resolveContainer?: Script<[ref: MailContainerRef], MailContainerDto>;
  fetchMessage?: Script<[id: LocalId, o: MailFetchOptions], MailFetchedDto>;
  saveDraft?: Script<[m: ComposedMessage, o: MailAppendOptions], MailAppendedDto>;
  saveSentCopy?: Script<[m: ComposedMessage, o: MailAppendOptions], MailAppendedDto>;
  /** S2: the Gmail thread reference of a reply's original (absent: an unexpected call). */
  threadRef?: Script<[id: LocalId], string | null>;
  /** Methods the connector does not have. */
  omit?: readonly ('saveDraft' | 'saveSentCopy' | 'threadRef')[];
}

/** The role keyword's container: Drafts, Sent, or a role_missing refusal. */
function defaultResolve(ref: MailContainerRef): MailContainerDto {
  if ('role' in ref && ref.role === 'drafts') return DRAFTS;
  if ('role' in ref && ref.role === 'sent') return SENT;
  throw new BridgeError('unsupported', { reason: 'folder_role_missing' });
}

/** A checked mail connector that records every call (`conn.<method>`, with its arguments) and answers from `script`. */
export function fakeConnector(log: CallLog, script: FakeConnectorScript = {}): Checked<MailConnector> {
  const call = async <A extends unknown[], R>(name: string, s: Script<A, R> | undefined, dflt: (...a: A) => R, args: A): Promise<R> => {
    log.push(`conn.${name}`, ...args);
    return s === undefined ? dflt(...args) : answer(s, args);
  };
  const omit = new Set(script.omit ?? []);
  const unexpected = (name: string) => async (...args: unknown[]): Promise<never> => {
    log.push(`conn.${name}`, ...args);
    throw new Error(`compose-fakes: unexpected conn.${name}`);
  };
  const conn: MailConnector = {
    listContainers: (o) => call<[o?: unknown], MailContainerListDto>('listContainers', script.listContainers, () => [INBOX, SENT, DRAFTS], [o]),
    resolveContainer: (ref) => call('resolveContainer', script.resolveContainer, defaultResolve, [ref]),
    search: unexpected('search'),
    fetchMessage: (id, o) => call('fetchMessage', script.fetchMessage,
      () => ({ mode: 'original' as const, bytes: enc.encode(ORIGINAL_RAW), sizeBytes: enc.encode(ORIGINAL_RAW).byteLength }), [id, o]),
    update: unexpected('update'),
    ...(omit.has('saveDraft') ? {} : { saveDraft: (m: ComposedMessage, o: MailAppendOptions) => call('saveDraft', script.saveDraft, () => ({ local: null }), [m, o]) }),
    ...(omit.has('saveSentCopy') ? {} : { saveSentCopy: (m: ComposedMessage, o: MailAppendOptions) => call('saveSentCopy', script.saveSentCopy, () => ({ local: null }), [m, o]) }),
    ...(omit.has('threadRef') ? {} : {
      threadRef: script.threadRef === undefined ? unexpected('threadRef') : (id: LocalId) => call('threadRef', script.threadRef, () => null, [id]),
    }),
  };
  return conn;
}

export interface FakeContextScript {
  policy?: CallPolicy;
  quota?: Script<[action: QuotaActionName, n: number, detail?: QuotaRefusalDetail], void>;
  quotaAllows?: Script<[action: QuotaActionName, n: number], boolean>;
  send?: Script<[r: SendRequest], SendOutcome>;
  claimOnce?: Script<[purpose: 'sent-append', key: string], boolean>;
  releaseOnce?: Script<[purpose: 'sent-append', key: string], void>;
  /** The uuid and clock the context takes at its first compose. */
  uuid?: string;
  now?: number;
  from?: string;
}

/** The default policy: allowlist {owner, friend}, valid, not draft-only, no caps. */
export function policyOf(o: { allow?: readonly string[]; draftOnly?: boolean; invalid?: boolean } = {}): CallPolicy {
  const draftOnly = o.draftOnly ?? false;
  const invalid = o.invalid ?? false;
  return {
    readOnly: false, draftOnly,
    allowlist: { set: new Set(draftOnly || invalid ? [] : (o.allow ?? [OWNER, FRIEND])), invalid },
    caps: [],
  };
}

export interface FakeContext extends CallContext<MailCapability> {
  /** Every message this context composed, in order (its compose registry). */
  readonly composed: readonly ComposedMessage[];
  /** The decisions recorded with outbound(), in order. */
  readonly decisions: readonly OutboundDecision[];
}

/**
 * A call context that records every call (`ctx.<member>`) and answers from `script`. compose() runs the real
 * composeMessage with the script's sender, and one uuid and clock taken at the first compose of the call (contract
 * amendment B3). send() applies the contract's gate-match rule (bytes composed in send mode in this call, an email
 * decision recorded, its recipients equal to the envelope) and refuses with internal{gate_mismatch} before the script.
 */
export function fakeContext(log: CallLog, script: FakeContextScript = {}): FakeContext {
  const composed: ComposedMessage[] = [];
  const decisions: OutboundDecision[] = [];
  let drawn: { uuid: string; now: number } | null = null;
  const from = script.from ?? OWNER;
  const unexpected = (name: string) => (...args: unknown[]): never => {
    log.push(`ctx.${name}`, ...args);
    throw new Error(`compose-fakes: unexpected ctx.${name}`);
  };
  const ctx: FakeContext = {
    tool: 'mail_send',
    account: { id: 'icloud', label: 'iCloud', tags: [], address: from, selfAddresses: [], timeZone: 'UTC' },
    caps: new Set<MailCapability>(),
    policy: script.policy ?? policyOf(),
    ids: { encode: unexpected('ids.encode') },
    deadlineAt: FAKE_NOW + 60_000,
    signal: new AbortController().signal,
    budget: { expansionIterations: { take: () => true, remaining: 1000 } },
    log: {
      event: (code, f) => { log.push('ctx.log.event', code, f); },
      // The recorded form is the old trace logger's: `log.<level>`, the event, the fields with the correlation id.
      line: (l) => { const r = toolLogRecord(l, FAKE_CID); log.push(`log.${r.level}`, r.event, r.fields); },
    },
    idempotencyKey: null,
    clientId: unexpected('clientId'),
    quota: async (action, n, detail) => {
      log.push('ctx.quota', action, n, ...(detail !== undefined ? [detail] : []));
      if (script.quota !== undefined) answer(script.quota, [action, n, detail]);
    },
    quotaAllows: async (action, n) => {
      log.push('ctx.quotaAllows', action, n);
      return script.quotaAllows === undefined ? true : answer(script.quotaAllows, [action, n]);
    },
    outbound: (d) => {
      log.push('ctx.outbound', d);
      decisions.push(d);
    },
    compose: (mode, request: ComposeRequest) => {
      log.push('ctx.compose', mode, request);
      if (drawn === null) drawn = { uuid: script.uuid ?? FAKE_UUID, now: script.now ?? FAKE_NOW };
      const { uuid, now } = drawn;
      const r = composeMessage({ ...request, mode, from, now, uuid: () => uuid });
      const m: ComposedMessage = { mode, bytes: r.bytes, messageIdHeader: r.messageIdHeader, from, envelopeRecipients: r.envelopeRecipients };
      composed.push(m);
      return m;
    },
    snapshotOf: unexpected('snapshotOf'),
    backup: unexpected('backup'),
    send: async (r) => {
      log.push('ctx.send', r);
      const mismatch = (): BridgeError => new BridgeError('internal', { reason: 'gate_mismatch' });
      const mine = composed.find((c) => c.mode === 'send' && c === r.message);
      const d = decisions[decisions.length - 1];
      if (mine === undefined || d === undefined || d.kind !== 'email') throw mismatch();
      const env = r.message.envelopeRecipients;
      if (d.recipients.length !== env.length || d.recipients.some((x, i) => x !== env[i])) throw mismatch();
      return script.send === undefined ? { confirmed: true } : answer(script.send, [r]);
    },
    claimOnce: async (purpose, key) => {
      log.push('ctx.claimOnce', purpose, key);
      return script.claimOnce === undefined ? true : answer(script.claimOnce, [purpose, key]);
    },
    releaseOnce: async (purpose, key) => {
      log.push('ctx.releaseOnce', purpose, key);
      if (script.releaseOnce !== undefined) answer(script.releaseOnce, [purpose, key]);
    },
    liveCapabilities: async () => { log.push('ctx.liveCapabilities'); throw new Error('compose-fakes: unexpected ctx.liveCapabilities'); },
    get composed() { return composed; },
    get decisions() { return decisions; },
  };
  return ctx;
}

/** The correlation id the fake context's log lines carry. */
export const FAKE_CID = 'cid-fake-0001';

/**
 * The line a ToolLog `line` call writes, as the logger receives it (the old service's level, event and fields): the
 * correlation id unless `cid: false`, the `code` of a thrown value as a BridgeError's code, else its constructor name.
 */
export function toolLogRecord(l: ToolLogLine, cid: string): { readonly level: 'info' | 'warn' | 'error'; readonly event: LogEvent; readonly fields: LogFields } {
  const fields: LogFields = {};
  if (l.cid !== false) fields.cid = cid;
  if (l.upstream !== undefined) fields.upstream = l.upstream;
  if (l.decision !== undefined) fields.decision = l.decision;
  if (l.reason !== undefined) fields.reason = l.reason;
  if ('codeOf' in l) fields.code = l.codeOf instanceof BridgeError ? l.codeOf.code : errName(l.codeOf);
  if (l.count !== undefined) fields.count = l.count;
  return { level: l.level, event: l.event, fields };
}

// =====================================================================================================================
// Reference implementations over the old service's code

/** errName as the old service computed it. */
function errName(e: unknown): string {
  return e !== null && typeof e === 'object' && typeof (e as { constructor?: unknown }).constructor === 'function'
    ? (e as { constructor: { name: string } }).constructor.name : typeof e;
}

/**
 * The mail connector methods the compose operations use, over the write session `s`, each the statements of the old
 * src/mail/service.ts it replaces. Containers are described by the name the session answered (kept per local, as an
 * IMAP connector resolves a container's local back to the name it resolved).
 */
export function referenceConnector(s: WriteImapSession): Checked<MailConnector> {
  const names = new Map<string, string>();
  const describe = (name: string): MailContainerDto => {
    const c = containerDto(name, null);
    names.set(c.local, name);
    return c;
  };
  const nameOf = (local: LocalId): string => {
    const n = names.get(local) ?? unpackMailboxLocal(local);
    if (n === null) throw new BridgeError('internal');
    return n;
  };
  const appended = (mailbox: string, a: { uidValidity: number; uid: number } | null): MailAppendedDto => {
    if (a === null) return { local: null };
    const local = packMessageLocal(mailbox, a.uidValidity, a.uid);
    return { local: local as LocalId | null };
  };
  const unused = async (): Promise<never> => { throw new Error('compose-fakes: not part of the compose reference'); };
  return {
    // s.folders() (service.ts:904); the operations ignore the listing itself.
    listContainers: async () => (await s.folders()).entries.map((e) => describe(e.name)),
    // s.roleFolder(role) (:889, :402, :414).
    resolveContainer: async (ref) => {
      if (!('role' in ref)) throw new Error('compose-fakes: only role resolution is part of the compose reference');
      return describe(await s.roleFolder(ref.role as MailboxRole));
    },
    search: unused,
    // examineRef with a field (:342-353), then loadOriginal's fetches (:371-374).
    fetchMessage: async (id, o) => {
      if (o.mode !== 'original') throw new Error('compose-fakes: only original mode is part of the compose reference');
      const ref = unpackMessageLocal(id);
      if (ref === null || mailboxLocalOfMessage(id) === null) throw new BridgeError('internal');
      const field = o.field;
      try {
        await s.imap.examine(ref.mailbox, { expectUidValidity: ref.uidValidity });
      } catch (e) {
        if (e instanceof BridgeError && e.code === 'not_found') {
          await s.forgetFolders();
          throw new BridgeError('not_found', { field });
        }
        if (e instanceof BridgeError && e.code === 'stale_id') throw new BridgeError('stale_id', { field });
        throw e;
      }
      const size = await s.imap.fetchSize(ref.uid);
      if (size === null) throw new BridgeError('not_found', { field });
      const raw = await s.imap.fetchBody(ref.uid, isFullParse(size) ? {} : { partialBytes: LIMITS.partialFetchBytes });
      if (raw === null) throw new BridgeError('not_found', { field });
      return { mode: 'original', bytes: raw, sizeBytes: size };
    },
    update: unused,
    // appendWithHint's APPEND and cache drop (:390-398) without the hint, and the id's parts (:405).
    saveDraft: async (m, o) => {
      const mailbox = nameOf(o.container.local);
      try {
        return appended(mailbox, await s.imap.append(mailbox, m.bytes, ['\\Seen', '\\Draft']));
      } catch (e) {
        if (e instanceof BridgeError && e.code === 'not_found') await s.forgetFolders();
        throw e;
      }
    },
    // The Sent APPEND (:420).
    saveSentCopy: async (m, o) => {
      const mailbox = nameOf(o.container.local);
      return appended(mailbox, await s.imap.append(mailbox, m.bytes, ['\\Seen']));
    },
    threadRef: unused,
  };
}

/** The old service's SENT_CLAIM_TTL_SEC (service.ts:66). */
export const SENT_CLAIM_TTL = 604_800;

/**
 * The call-context members the compose operations use, over the deps: the quota helpers of service.ts:296-337 with
 * the policy's caps, composeMessage with the account address and one uuid (crypto.randomUUID) and clock (deps.now) per
 * call, submitSmtp to exactly the recorded decision's recipients, claimOnce with the old service's TTL, releaseOnce. `policy` is
 * the very object the facade resolved (so a test that changes it mid-call is seen by the gate re-check, as in the old service).
 */
export function referenceContext(deps: AppDeps, sctx: ServiceContext, address: string, policy: EffectivePolicy): CallContext<MailCapability> {
  const { state } = deps;
  const log = sctx.log;
  const cid = sctx.correlationId;
  type Key = 'send' | 'drafts' | 'mail-updates' | 'mail-trash';
  async function countOnly(key: Key, amount: number): Promise<void> {
    try {
      await state.countQuota(key, amount);
    } catch (e) {
      log.warn('quota', { cid, reason: key, decision: 'count_failed', errName: errName(e) });
    }
  }
  async function consume(key: Key, amount: number, limit: number) {
    try {
      return await state.consumeQuota(key, amount, limit, 'utc-day');
    } catch (e) {
      log.error('quota', { cid, reason: key, errName: errName(e) });
      throw new BridgeError('internal', { reason: 'state_unavailable' });
    }
  }
  let drawn: { uuid: string; now: number } | null = null;
  const composed: ComposedMessage[] = [];
  let decision: OutboundDecision | null = null;
  const no = (): never => { throw new Error('compose-fakes: not part of the compose reference'); };
  return {
    tool: 'mail', account: { id: 'icloud', label: 'iCloud', tags: [], address, selfAddresses: [], timeZone: 'UTC' },
    caps: new Set<MailCapability>(), policy, ids: { encode: no }, deadlineAt: sctx.deadlineAt, signal: sctx.signal,
    budget: { expansionIterations: { take: () => true, remaining: 0 } }, idempotencyKey: null, clientId: no,
    log: { event: no, line: (l) => { const r = toolLogRecord(l, cid); log[r.level](r.event, r.fields); } },
    quota: async (action, n, detail = {}) => {
      const key = action as Key;
      const limit = capFor(policy, key);
      if (limit === null) {
        await countOnly(key, n);
        return;
      }
      const r = await consume(key, n, limit);
      if (r?.allowed !== true) {
        log.warn('quota', { cid, reason: key, count: Number(r?.used) });
        throw new BridgeError('daily_cap_reached', { ...detail, limit: typeof r?.limit === 'number' ? r.limit : limit });
      }
    },
    quotaAllows: async () => {
      const limit = capFor(policy, 'send');
      if (limit === null) {
        await countOnly('send', 1);
        return true;
      }
      const r = await consume('send', 1, limit);
      if (r?.allowed === true) return true;
      log.warn('quota', { cid, reason: 'send', count: Number(r?.used) });
      return false;
    },
    outbound: (d) => { decision = d; },
    compose: (mode, request) => {
      if (drawn === null) drawn = { uuid: crypto.randomUUID(), now: deps.now() };
      const { uuid, now } = drawn;
      const r = composeMessage({ ...request, mode, from: address, now, uuid: () => uuid });
      const m: ComposedMessage = { mode, bytes: r.bytes, messageIdHeader: r.messageIdHeader, from: address, envelopeRecipients: r.envelopeRecipients };
      composed.push(m);
      return m;
    },
    snapshotOf: no, backup: no,
    send: async (r) => {
      const d = decision;
      const env = r.message.envelopeRecipients;
      if (!composed.some((c) => c === r.message && c.mode === 'send') || d === null || d.kind !== 'email'
        || d.recipients.length !== env.length || d.recipients.some((x, i) => x !== env[i])) {
        throw new BridgeError('internal', { reason: 'gate_mismatch' });
      }
      await submitSmtp(deps, sctx, { from: address, recipients: d.recipients, message: r.message.bytes, messageIdHeader: r.message.messageIdHeader });
      return { confirmed: true };
    },
    claimOnce: (purpose, key) => state.claimOnce(purpose, key, SENT_CLAIM_TTL),
    releaseOnce: (purpose, key) => state.releaseOnce(purpose, key),
    liveCapabilities: no,
  };
}

/** The old service's requireFamily address (service.ts:274-279). */
export function ownerAddress(deps: AppDeps): string {
  const a = deps.cfg.mail === null ? null : normalizeAddress(deps.cfg.mail.address);
  if (a === null) throw new Error('compose-fakes: no mail address');
  return a;
}
