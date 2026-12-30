// The mail filter cannot be walked around: an operation of a mail tool gets its connector only at the two sites of
// src/gateway/call-context.ts, through mailConnectorFor. Three proofs:
//  - the source: each site hands on what mailConnectorFor answered, and nothing else reads the checked connector;
//  - the identity: without a filter (none stored, or one that catches nothing here) the operation holds the checked
//    connector itself, and the call makes the same storage calls and lines as before;
//  - a tripwire: in a mailbox where every message is hidden, every mail tool of the three kinds of account is run through
//    its real entry, and no method that opens, changes or threads a message is ever called with one of its ids.
// Also here: the iCloud session does not run a read again because the filter could not decide, and a Gmail account whose
// All Mail is hidden still lists its folders.
import { afterEach, describe, expect, it } from 'vitest';
import type { MailConnector, MailContainerDto, MailContainerRef, MailEnvelopeDto } from '../../../../src/categories/mail/dto';
import { createIcloudMailEntry, createRestMailEntry } from '../../../../src/categories/mail/entry';
import { listGmailFolders } from '../../../../src/categories/mail/ops/linked-gmail';
import { gmailMail } from '../../../../src/connectors/gmail-mail/manifest';
import { graphMail } from '../../../../src/connectors/graph-mail/manifest';
import { icloudMail } from '../../../../src/connectors/icloud-mail/manifest';
import { withSettings } from '../../../../src/core/config';
import type { AppDeps, ServiceContext } from '../../../../src/core/context';
import type { Env } from '../../../../src/core/env';
import { BridgeError } from '../../../../src/core/errors';
import { encodeGmailMessageId, encodeM365MessageId } from '../../../../src/core/ids';
import type { MailService } from '../../../../src/core/services';
import { visibleBindings } from '../../../../src/gateway/accounts';
import { __setMailConnectorsForTest, runMailCall } from '../../../../src/gateway/call-context';
import type { AnyConnectorManifest, Checked, LocalId } from '../../../../src/gateway/contract';
import { defineConnector } from '../../../../src/gateway/kit';
import { createMailFilterRuntime, MAIL_FILTER_UNCHECKED_HINT, mailConnectorFor } from '../../../../src/gateway/mail-filter/enforce';
import { forgetAccessTokens } from '../../../../src/gateway/oauth/access';
import { packMailboxLocal, packMessageLocal, unpackMailboxLocal } from '../../../../src/protocols/imap/local-id';
import { mailFilterViewOf, newFilterPolicy, newMailFilterItems, type FilterPolicy, type FilterRule, type MailFilterView } from '../../../../src/settings/mail-filter-doc';
import { loadSettings } from '../../../../src/settings/store';
import { FakeAi } from '../../../fakes/fake-ai';
import { harness, imapLogin, logout } from '../../mail/helpers';
import { doCalls } from '../call-context-fakes';
import { G_APP, linkedDeps, MS_APP, panelAccount, seedAppSecret, seedLink, seedSettings } from '../oauth/helpers';

afterEach(() => __setMailConnectorsForTest(null));

// =====================================================================================================================
// The source

const RAW = {
  ...import.meta.glob('/src/gateway/call-context.ts', { query: '?raw', import: 'default', eager: true }),
  ...import.meta.glob('/src/gateway/mail-filter/enforce.ts', { query: '?raw', import: 'default', eager: true }),
} as Record<string, string>;
const codeOf = (file: string): string => (RAW[file] ?? '').split('\n').filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).join('\n');

describe('the source of the call sites', () => {
  const code = codeOf('/src/gateway/call-context.ts');

  it('the checked connector is read only as the argument of mailConnectorFor, at exactly two sites', () => {
    const reads = [...code.matchAll(/\b(?:conn|checked)\.conn\b/g)].map((m) => code.slice(Math.max(0, (m.index ?? 0) - 'mailConnectorFor('.length), m.index ?? 0));
    expect(reads).toEqual(['mailConnectorFor(', 'mailConnectorFor(']);
    expect([...code.matchAll(/mailConnectorFor\((?:conn|checked)\.conn, deps\.mailFilter, \{/g)]).toHaveLength(2);
  });

  it('each operation is handed what mailConnectorFor answered, and the filter\'s end is awaited', () => {
    expect(code).toContain('return await a.fn(context.ctx, given);');
    expect(code).toContain('return await fn(context.ctx, given, rest);');
    expect([...code.matchAll(/const ending = endMailFilter\(given\);\s*if \(ending !== undefined\) await ending;/g)]).toHaveLength(2);
  });

  it('a missing filter member is refused before anything else is decided', () => {
    const body = codeOf('/src/gateway/mail-filter/enforce.ts').split('export function mailConnectorFor(')[1]!.split('\n').slice(1).map((l) => l.trim());
    expect(body[0]).toBe('if (filterUnwired(runtime, isTestMode())) {');
    expect(body[2]).toBe("throw new BridgeError('internal', { reason: 'mail_filter_unwired' });");
  });
});

// =====================================================================================================================
// Filters and connectors

const HIDDEN_FROM = 'alerts@bank.example';
const ALL_HIDDEN: FilterPolicy = { ...newFilterPolicy(), rules: [{ kind: 'domain', value: 'bank.example', effect: 'block', field: 'from' }] };
function viewOf(policy: FilterPolicy): MailFilterView {
  return mailFilterViewOf({ ...newMailFilterItems(), defaults: policy });
}
function filter(deps: AppDeps, view: MailFilterView | null, ai: FakeAi | null = FakeAi.forbidden()): void {
  deps.mailFilter = createMailFilterRuntime(view, { env: (ai === null ? {} : { AI: ai }) as unknown as Env, state: deps.state, now: deps.now });
}

type Kind = 'icloud' | 'm365' | 'gmail';
const UV = 1_700_000_001;
const LOCAL: Readonly<Record<Kind, LocalId>> = {
  icloud: packMessageLocal('INBOX', UV, 5) as LocalId, m365: 'AAMkAGI2THVSAAA' as LocalId, gmail: '18c2f0a1b2c3d4e5' as LocalId,
};
const LEGACY: Readonly<Record<Kind, string>> = { icloud: `m1.${LOCAL.icloud}`, m365: encodeM365MessageId(LOCAL.m365), gmail: encodeGmailMessageId(LOCAL.gmail) };
const enc = new TextEncoder();

/** A connector whose one message (LOCAL, from a hidden sender) sits in the Inbox; every call is recorded. */
function connector(kind: Kind, calls: { method: string; args: readonly unknown[] }[]): MailConnector {
  // Gmail's envelopes carry every label of the message; UNREAD is one no listing shows.
  const labels = kind === 'gmail' ? ['UNREAD' as LocalId] : [];
  const folder = (role: 'inbox' | 'drafts' | 'sent' | 'trash' | 'archive', name: string): MailContainerDto => ({
    local: (kind === 'icloud' ? packMailboxLocal(name) : `id:${role}`) as LocalId, name, fullName: name, path: [name], kind: 'folder', role, roleHints: [], selectable: true, messages: null, unseen: null,
  });
  const folders = [folder('inbox', 'INBOX'), folder('drafts', 'Drafts'), folder('sent', 'Sent Messages'), folder('trash', 'Deleted Messages'), folder('archive', 'Archive')];
  const common = {
    local: LOCAL[kind], containers: [folders[0]!.local, ...labels], containerName: 'INBOX', receivedAt: '2026-12-30T08:00:00.000Z',
    flags: { seen: false, flagged: false, answered: false, draft: false }, sizeBytes: 10, hasAttachments: null, snippet: null,
  };
  const envelope: MailEnvelopeDto = kind === 'm365'
    ? { ...common, addresses: { from: [{ name: null, address: HIDDEN_FROM }], to: [], cc: [] }, subject: 's', headersDecoded: true }
    : { ...common, headerBlock: enc.encode(`From: ${HIDDEN_FROM}\r\nSubject: s\r\n\r\n`) };
  const bytes = enc.encode(`From: ${HIDDEN_FROM}\r\nSubject: s\r\n\r\nbody`);
  const impl: MailConnector = {
    listContainers: async () => folders,
    resolveContainer: async (ref: MailContainerRef) => {
      const hit = 'local' in ref ? folders.find((f) => f.local === ref.local || (kind === 'icloud' && f.fullName === unpackMailboxLocal(ref.local)))
        : folders.find((f) => f.role === ('role' in ref ? ref.role : ref.ref.toLowerCase()));
      if (hit === undefined) throw new BridgeError('not_found');
      return hit;
    },
    search: async () => ({ items: [envelope], next: null }),
    fetchMessage: async (_id, o) => (o.mode === 'get' ? { mode: 'get', bytes, sizeBytes: bytes.length, envelope } : { mode: o.mode, bytes, sizeBytes: bytes.length }),
    describe: async (ids) => ({ items: ids.map((local) => (local === LOCAL[kind] ? { local, found: true as const, envelope } : { local, found: false as const, error: 'not_found' as const })) }),
    update: async (ids) => ({ results: ids.map((local) => ({ local, ok: true, newLocal: null, error: null })), firstFatal: null }),
    saveDraft: async () => ({ local: null }),
    ...(kind === 'icloud' ? { saveSentCopy: async () => ({ local: null }) } : {}),
    ...(kind === 'gmail' ? { threadRef: async () => '18c2f0a1b2c3d4ff' } : {}),
  };
  const out: Record<string, unknown> = {};
  for (const [name, f] of Object.entries(impl)) {
    out[name] = async (...args: unknown[]) => {
      calls.push({ method: name, args: structuredClone(args) });
      return (f as (...a: unknown[]) => Promise<unknown>)(...args);
    };
  }
  return out as unknown as MailConnector;
}

/** Installs the recording connectors for the three kinds of account. */
function install(calls: { method: string; args: readonly unknown[] }[]): void {
  const icloud = defineConnector(icloudMail, { capabilities: async () => [...icloudMail.baseCapabilities, 'mail.update.move'], create: () => connector('icloud', calls) });
  const graph = defineConnector(graphMail, { capabilities: async () => graphMail.baseCapabilities.slice(), create: () => connector('m365', calls) });
  const gmail = defineConnector(gmailMail, { capabilities: async () => gmailMail.baseCapabilities.slice(), create: () => connector('gmail', calls) });
  __setMailConnectorsForTest({ 'icloud-mail': icloud as unknown as AnyConnectorManifest, 'graph-mail': graph as unknown as AnyConnectorManifest, 'gmail-mail': gmail as unknown as AnyConnectorManifest });
}

const ACCOUNT = { m365: 'work', gmail: 'home' } as const;
/** The real entry of one account over the recording connector, and the deps its calls run with. */
async function entryOf(kind: Kind, sessions: number): Promise<{ readonly deps: AppDeps; readonly entry: () => MailService; readonly records: () => Record<string, unknown>[] }> {
  if (kind === 'icloud') {
    const h = await harness(Array.from({ length: sessions }, () => [...imapLogin(), ...logout('a2')]));
    return { deps: h.deps, entry: () => createIcloudMailEntry(h.deps, h.sctx), records: h.records };
  }
  forgetAccessTokens();
  const t = linkedDeps({ env: { PANEL_SETTINGS: 'on' } });
  for (const app of [MS_APP, G_APP]) await seedAppSecret(t.env, t.state, app);
  await seedSettings(t.state, [MS_APP, G_APP], [panelAccount('work', 'ms'), panelAccount('home', 'google')]);
  await seedLink(t.env, t.state, 'work', MS_APP, {});
  await seedLink(t.env, t.state, 'home', G_APP, {});
  t.deps.cfg = withSettings(t.deps.cfg, await loadSettings(t.deps, 'cid-structure'));
  const vb = visibleBindings(t.deps, { tags: '*' }, 'mail').find((b) => b.account === ACCOUNT[kind])!;
  const sctx = (): ServiceContext => ({ correlationId: 'cid-structure', deadlineAt: Date.now() + 120_000, signal: new AbortController().signal, log: t.log });
  return { deps: t.deps, entry: () => createRestMailEntry(t.deps, sctx(), vb), records: t.records };
}

async function refusal(run: Promise<unknown>): Promise<unknown> {
  try {
    return { answered: await run };
  } catch (e) {
    return e instanceof BridgeError ? [e.code, { ...e.detail }] : e;
  }
}

// =====================================================================================================================

describe('without a filter the operation holds the checked connector itself', () => {
  /** The connector the operation got (the checked one has `describe`, a filtered one never does), the storage calls and the lines. */
  async function observe(view: MailFilterView | null | undefined): Promise<{ held: boolean; storage: unknown; lines: unknown; ai: number }> {
    const h = await harness([[...imapLogin(), ...logout('a2')]]);
    const calls: { method: string; args: readonly unknown[] }[] = [];
    const ai = FakeAi.forbidden();
    install(calls);
    if (view !== undefined) filter(h.deps, view, ai);
    let held: Checked<MailConnector> | null = null;
    await runMailCall(h.deps, h.sctx, { tool: 'mail_search', kind: 'read' }, async (_ctx, conn) => {
      held = conn;
      await conn.search({ container: packMailboxLocal('INBOX') as LocalId, includeSnippets: false }, { limit: 5, position: null });
    });
    return { held: (held as unknown as MailConnector).describe !== undefined, storage: doCalls(h.state), lines: h.records().map((r) => r.event), ai: ai.calls.length };
  }

  it('none stored, or one that catches nothing for this account: same connector, same storage calls, same lines, no model call', async () => {
    const before = await observe(undefined);
    expect(before.held).toBe(true);
    for (const view of [null, viewOf(newFilterPolicy())]) expect(await observe(view)).toEqual(before);
  });

  it('a filter that applies: another connector, without describe', async () => {
    expect((await observe(viewOf(ALL_HIDDEN))).held).toBe(false);
  });
});

describe('the tripwire: a mailbox where every message is hidden', () => {
  const MAIL = { to: ['friend@example.org'], subject: 'Re', body: 'Hello' };
  const NOT_FOUND = ['not_found', {}];
  for (const kind of ['icloud', 'm365', 'gmail'] as const) {
    it(`${kind}: no tool opens, changes or threads a hidden message`, async () => {
      const calls: { method: string; args: readonly unknown[] }[] = [];
      const b = await entryOf(kind, 9);
      install(calls);
      filter(b.deps, viewOf(ALL_HIDDEN));
      const id = LEGACY[kind];
      expect(await refusal(b.entry().search({ folder: 'inbox', limit: 5, includeSnippets: true } as never))).toEqual({ answered: { items: [], nextCursor: null } });
      expect(await refusal(b.entry().get(id, { maxChars: 2_000 }))).toEqual(NOT_FOUND);
      expect(await refusal(b.entry().getAttachment(id, 0, { maxChars: 2_000 }))).toEqual(NOT_FOUND);
      const item = { id, ok: false, newId: null, error: 'not_found' };
      expect(await refusal(b.entry().update({ ids: [id], markRead: true }))).toEqual({ answered: { results: [item] } });
      expect(await refusal(b.entry().update({ ids: [id], trash: true }))).toEqual({ answered: { results: [item] } });
      expect(await refusal(b.entry().update({ ids: [id], remove: true }))).toEqual({ answered: { results: [{ ...item, removal: null }], removeTo: 'archive' } });
      expect(await refusal(b.entry().saveDraft({ ...MAIL, replyToId: id }))).toEqual(['not_found', { field: 'replyToId' }]);
      expect(await refusal(b.entry().saveDraft({ ...MAIL, forwardId: id }))).toEqual(['not_found', { field: 'forwardId' }]);
      expect(await refusal(b.entry().send({ ...MAIL, replyToId: id }))).toEqual(['not_found', { field: 'replyToId' }]);
      const opened = calls.filter((c) => ['fetchMessage', 'update', 'threadRef', 'saveDraft', 'saveSentCopy'].includes(c.method));
      expect(opened).toEqual([]);
      expect(calls.filter((c) => c.method === 'describe')).toHaveLength(8);
      expect(b.records().filter((r) => r.event === 'mail_filter')).toHaveLength(9);
    });
  }
});

describe('around the filter', () => {
  // Guards the `labels` member at both sites: without it Gmail would be held to the rule for connectors with folders.
  it('a folder block rule leaves a message of another folder alone on every kind of account, Gmail\'s unlisted labels included', async () => {
    expect([...codeOf('/src/gateway/call-context.ts').matchAll(/labels: (?:a\.)?w\.baseCaps\.includes\('mail\.containers\.labels'\)/g)]).toHaveLength(2);
    for (const kind of ['icloud', 'm365', 'gmail'] as const) {
      const b = await entryOf(kind, 1);
      const calls: { method: string; args: readonly unknown[] }[] = [];
      install(calls);
      filter(b.deps, viewOf({ ...newFilterPolicy(), rules: [{ kind: 'folder', value: 'Private', effect: 'block' }] }));
      expect(await refusal(b.entry().update({ ids: [LEGACY[kind]], markRead: true })), kind).toMatchObject({ answered: { results: [{ id: LEGACY[kind], ok: true }] } });
    }
  });

  it('an iCloud read the filter could not decide is not run again in a second session', async () => {
    const h = await harness([[...imapLogin(), ...logout('a2')]]);
    const calls: { method: string; args: readonly unknown[] }[] = [];
    install(calls);
    filter(h.deps, viewOf({ ...newFilterPolicy(), categories: ['medical'], ai: true }), null);
    expect(await refusal(createIcloudMailEntry(h.deps, h.sctx).get(LEGACY.icloud, { maxChars: 2_000 })))
      .toEqual(['upstream_unavailable', { reason: 'mail_filter_unavailable', hint: MAIL_FILTER_UNCHECKED_HINT }]);
    expect(calls.map((c) => c.method)).toEqual(['describe']);
    expect(h.records().filter((r) => r.reason === 'retry_session')).toEqual([]);
  });

  it('a Gmail account whose All Mail is hidden lists the folders that are left', async () => {
    const label = (local: string, name: string, kind: 'label' | 'virtual'): MailContainerDto => ({
      local: local as LocalId, name, fullName: name, path: [name], kind, role: null, roleHints: [], selectable: true, messages: null, unseen: null,
    });
    const conn = Object.freeze({ listContainers: async () => [label('Label_1', 'Work', 'label'), label('*', 'All Mail', 'virtual')] }) as unknown as Checked<MailConnector>;
    const h = await harness([]);
    const only: FilterRule = { kind: 'folder', value: 'Work', effect: 'allow' };
    filter(h.deps, viewOf({ ...newFilterPolicy(), mode: 'allow', rules: [only] }));
    const given = mailConnectorFor(conn, h.deps.mailFilter, { account: 'home', connector: 'gmail-mail', labels: true, tool: 'mail_list_folders', sctx: h.sctx, log: h.log });
    expect(await listGmailFolders(given, true)).toEqual([{ id: 'Label_1', name: 'Work', path: ['Work'], kind: 'label', role: null, messages: null, unseen: null }]);
    // Unfiltered, the list is as it always was, All Mail last.
    expect((await listGmailFolders(conn, true)).map((f) => f.name)).toEqual(['Work', 'All Mail']);
    expect((await listGmailFolders(conn)).map((f) => f.name)).toEqual(['Work', 'All Mail']);
  });
});
