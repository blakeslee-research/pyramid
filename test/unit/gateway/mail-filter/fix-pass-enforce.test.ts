// The fix pass after the review of the mail filter, at the enforcement point (src/gateway/mail-filter/enforce.ts):
//  - a message whose folder the listing does not hold is a missing message under a folder block rule, on IMAP (an id that
//    spells its mailbox another way) and on Graph (a parent folder below the walk), and not where containers are labels;
//  - in a known outage of the model the answer to a search does not depend on how many unchecked messages match it;
//  - a Graph search folder shows nothing under a folder rule;
//  - a role word covers the folders inside its folder;
//  - the withheld counter holds the messages that could not be checked too;
//  - an update of visible, hidden, missing and unchecked ids.
// The IMAP connector runs over the kit's real handles and scripted server, the Graph connector over scripted answers; the
// paging cases use a small mailbox in memory. Each `describe` names the line it guards.
import { afterEach, describe, expect, it } from 'vitest';
import type { MailWorldSeed } from '../../../../src/categories/mail/conformance';
import { MailContainerListDto, type MailConnector, type MailContainerDto, type MailContainerRef, type MailEnvelopeDto, type MailRole } from '../../../../src/categories/mail/dto';
import { createGraphMail } from '../../../../src/connectors/graph-mail/index';
import { icloudMailConnector } from '../../../../src/connectors/icloud-mail/index';
import type { ServiceContext } from '../../../../src/core/context';
import type { Env } from '../../../../src/core/env';
import { BridgeError } from '../../../../src/core/errors';
import type { AnyConnectorManifest, Checked, ConnectorHandles, HttpRequest, HttpResponse, LocalId } from '../../../../src/gateway/contract';
import { __closeCircuitForTest, noteResult } from '../../../../src/gateway/mail-filter/classifier';
import { createMailFilterRuntime, endMailFilter, MAIL_FILTER_UNCHECKED_HINT, mailConnectorFor } from '../../../../src/gateway/mail-filter/enforce';
import type { FilterPolicy, FilterRule, MailFilterConnectorId } from '../../../../src/gateway/mail-filter/types';
import { packMailboxLocal, packMessageLocal, unpackMailboxLocal, unpackMessageLocal } from '../../../../src/protocols/imap/local-id';
import { mailFilterViewOf, newFilterPolicy, newMailFilterItems, type FilterAi } from '../../../../src/settings/mail-filter-doc';
import { FakeAi } from '../../../fakes/fake-ai';
import { FakeState } from '../../../fakes/fake-state';
import { captureLogger, testServiceContext } from '../../../fakes/test-deps';
import { fakeHandles } from '../../../kit/fake-handles';
import { ICLOUD_CAPABILITIES } from '../../../kit/scripted-imap-server';

afterEach(() => __closeCircuitForTest());

// =====================================================================================================================
// A filtered call

const BANK = 'alerts@bank.example';
const PAL = 'pal@friends.example';
const enc = new TextEncoder();
const policyOf = (over: Partial<FilterPolicy>): FilterPolicy => ({ ...newFilterPolicy(), ...over });
const folderRule = (value: string, effect: 'block' | 'allow' = 'block'): FilterRule => ({ kind: 'folder', value, effect });
const sender = (value: string, effect: 'block' | 'allow' = 'block'): FilterRule => ({ kind: 'address', value, effect, field: 'from' });
const BLOCK_PRIVATE = policyOf({ rules: [folderRule('Private')] });
/** A filter that applies and has no folder rule. */
const NO_FOLDER_RULE = policyOf({ rules: [sender(BANK)] });
const ASK = policyOf({ categories: ['financial'], ai: true });

interface CallOptions {
  readonly connector?: MailFilterConnectorId; readonly labels?: boolean; readonly ai?: FakeAi | null; readonly settings?: Partial<FilterAi>;
  readonly state?: FakeState; readonly budgetMs?: number;
}
interface Call { readonly conn: MailConnector; readonly state: FakeState; readonly sctx: ServiceContext; end(): Promise<void> }

function call(made: MailConnector, policy: FilterPolicy, o: CallOptions = {}): Call {
  const items = newMailFilterItems();
  items.accounts.icloud = policy;
  items.ai = { ...items.ai, ...o.settings };
  const state = o.state ?? new FakeState();
  const log = captureLogger();
  const sctx: ServiceContext = { ...testServiceContext(log.log, o.budgetMs ?? 120_000), notes: { undecided: new Map() } };
  const ai = o.ai === undefined ? FakeAi.forbidden() : o.ai;
  const runtime = createMailFilterRuntime(mailFilterViewOf(items), { env: (ai === null ? {} : { AI: ai }) as unknown as Env, state, now: () => Date.now() });
  const conn = mailConnectorFor(made as unknown as Checked<MailConnector>, runtime, {
    account: 'icloud', connector: o.connector ?? 'icloud-mail', tool: 'mail_get', sctx, log: log.log, ...(o.labels === undefined ? {} : { labels: o.labels }),
  });
  expect(conn).not.toBe(made);
  return { conn: conn as MailConnector, state, sctx, end: async () => { await endMailFilter(conn); } };
}

/** What a call answered, without the id it was given: an error's code and detail, an update's results, or the kind of read. */
async function outcome(run: Promise<unknown>): Promise<unknown> {
  try {
    const v = await run as { readonly mode?: string; readonly results?: readonly { ok: boolean; newLocal: string | null; error: string | null }[] };
    return v.results !== undefined ? v.results.map((r) => [r.ok, r.newLocal, r.error]) : { opened: v.mode };
  } catch (e) {
    if (e instanceof BridgeError) return { code: e.code, detail: { ...e.detail } };
    throw e;
  }
}
const UNCHECKED = { code: 'upstream_unavailable', detail: { reason: 'mail_filter_unavailable', hint: MAIL_FILTER_UNCHECKED_HINT } };

/** Every way a tool names a stored message by id; `to` is where the update moves it. */
type Way = (c: MailConnector, id: LocalId, to: LocalId) => Promise<unknown>;
const WAYS: Readonly<Record<string, Way>> = {
  read: (c, id) => c.fetchMessage(id, { mode: 'get' }),
  attachment: (c, id) => c.fetchMessage(id, { mode: 'attachment' }),
  reply: (c, id) => c.fetchMessage(id, { mode: 'original', field: 'replyToId' }),
  forward: (c, id) => c.fetchMessage(id, { mode: 'original', field: 'forwardId' }),
  'update (move)': (c, id, to) => c.update!([id], { moveTo: { local: to } }),
};

const mime = (from: string, subject: string): string =>
  `From: Someone <${from}>\r\nTo: owner@icloud.com\r\nSubject: ${subject}\r\nDate: Tue, 10 Nov 2026 09:00:00 +0000\r\nMessage-ID: <1@mail.example>\r\nContent-Type: text/plain\r\n\r\nBody.\r\n`;

// =====================================================================================================================
// IMAP

const mailbox = (name: string): LocalId => packMailboxLocal(name) as LocalId;
const message = (name: string, uid: number, uv = 4007): LocalId => packMessageLocal(name, uv, uid) as LocalId;

/** The server opens PRIVATE, another spelling of the listed Private, and does not list it. */
const IMAP_SEED: MailWorldSeed = {
  capabilities: ICLOUD_CAPABILITIES, canaries: [],
  mailboxes: (['INBOX', 'Archive', 'Private', 'PRIVATE'] as const).map((name) => ({
    name, delimiter: '/', attributes: ['\\HasNoChildren'], uidValidity: 4007, listed: name !== 'PRIVATE',
    messages: [{ uid: 1, flags: [], internalDate: '10-Nov-2026 09:00:00 +0000', raw: mime(PAL, 'plan'), size: null }],
  })),
};

/** One call over a fresh server: what `run` answered and the commands it took. `policy` null: the connector itself. */
async function overImap(policy: FilterPolicy | null, run: (c: MailConnector) => Promise<unknown>): Promise<{ answer: unknown; commands: string[] }> {
  const f = fakeHandles(icloudMailConnector as unknown as AnyConnectorManifest, { mode: 'write', seed: IMAP_SEED });
  try {
    const made = icloudMailConnector.create(f.handles as never) as unknown as MailConnector;
    const answer = await outcome(run(policy === null ? made : call(made, policy).conn));
    return { answer, commands: f.world.commands().map((c) => c.verb) };
  } finally {
    await f.end();
  }
}

// Guards `inGoneMailbox` (folder === undefined) and its use in `access`.
describe('IMAP: an id whose mailbox the listing does not hold, under a folder block rule', () => {
  for (const [name, way] of Object.entries(WAYS)) {
    const ask = (policy: FilterPolicy | null, id: LocalId) => overImap(policy, (c) => way(c, id, mailbox('Archive')));

    it(`${name}: answers as a mailbox that does not exist, after the same commands, whatever the id holds`, async () => {
      const missing = await ask(BLOCK_PRIVATE, message('Nowhere', 1));
      // What the connector itself says of a mailbox that is not there.
      expect(missing.answer).toEqual((await ask(null, message('Nowhere', 1))).answer);
      for (const id of [message('PRIVATE', 1), message('PRIVATE', 9), message('PRIVATE', 1, 3), message('Private', 1), message('Private', 9), message('Private', 1, 3)]) {
        expect(await ask(BLOCK_PRIVATE, id), id).toEqual(missing);
      }
      expect(missing.commands.filter((v) => /SELECT|EXAMINE|FETCH|MOVE|COPY/.test(v))).toEqual([]);
    });

    it(`${name}: without a folder rule nothing changes`, async () => {
      for (const id of [message('PRIVATE', 1), message('PRIVATE', 1, 3), message('Nowhere', 1)]) {
        expect((await ask(NO_FOLDER_RULE, id)).answer, id).toEqual((await ask(null, id)).answer);
      }
      // The server does open that spelling, so the first test is about something.
      expect(JSON.stringify((await ask(null, message('PRIVATE', 1))).answer)).toMatch(/opened|true/);
    });

    it(`${name}: a message in a listed folder the rule does not name is still there`, async () => {
      expect((await ask(BLOCK_PRIVATE, message('INBOX', 1))).answer).toEqual((await ask(null, message('INBOX', 1))).answer);
    });
  }

  it('allow mode: a folder allow rule never matches an unlisted folder, whose ids answer as a missing mailbox too', async () => {
    const policy = policyOf({ mode: 'allow', rules: [folderRule('Private', 'allow')] });
    const get = (id: LocalId) => overImap(policy, (c) => c.fetchMessage(id, { mode: 'get' }));
    expect((await get(message('Private', 1))).answer).toEqual({ opened: 'get' });
    const missing = await get(message('Nowhere', 1));
    for (const id of [message('PRIVATE', 1), message('PRIVATE', 1, 3), message('INBOX', 1)]) expect(await get(id), id).toEqual(missing);
  });

  it('a local id of it is described as any unlisted folder is, and it cannot be searched', async () => {
    const { answer } = await overImap(BLOCK_PRIVATE, async (c) => {
      expect(await c.resolveContainer({ local: mailbox('PRIVATE') })).toEqual({ ...(await c.resolveContainer({ local: mailbox('Nowhere') })), local: mailbox('PRIVATE'), name: 'PRIVATE', fullName: 'PRIVATE', path: ['PRIVATE'] });
      return c.search({ container: mailbox('PRIVATE'), includeSnippets: false }, { limit: 5, position: null });
    });
    expect(answer).toEqual({ code: 'not_found', detail: {} });
  });
});

// =====================================================================================================================
// Graph

const F = { inbox: 'AAMkInbox0001', private: 'AAMkPrivate01', archive: 'AAMkArchive01', saved: 'AAMkSearch0001', deep: 'AAMkDeepBelow1' } as const;
const G = { open: 'AAMkMsgOpen01', deep: 'AAMkMsgDeep01', blocked: 'AAMkMsgBlock1', absent: 'AAMkMsgNone01' } as const;
const PARENT: Readonly<Record<string, string>> = { [G.open]: F.inbox, [G.deep]: F.deep, [G.blocked]: F.private };

/** The real Graph connector: `Unread mail` is a search folder over every folder; the folder of G.deep is in no listing. */
function graph(): { readonly conn: MailConnector; readonly routes: string[] } {
  const routes: string[] = [];
  const reply = (status: number, json: unknown): HttpResponse => ({ status, headers: {}, body: enc.encode(typeof json === 'string' ? json : JSON.stringify(json)) }) as unknown as HttpResponse;
  const meta = (id: string) => ({
    id, parentFolderId: PARENT[id], receivedDateTime: '2026-11-10T09:30:00Z', subject: 'plan', bodyPreview: 'Body.', isRead: false, isDraft: false, flag: { flagStatus: 'notFlagged' },
    hasAttachments: false, from: { emailAddress: { name: 'Pal', address: PAL } }, toRecipients: [], ccRecipients: [],
  });
  const folder = (id: string, displayName: string) => ({ id, displayName, childFolderCount: 0, totalItemCount: 1, unreadItemCount: 1 });
  const http = async (r: HttpRequest): Promise<HttpResponse> => {
    routes.push(r.route);
    const id = /\/messages\/([^/?]+)/.exec(r.path)?.[1] ?? '';
    switch (r.route) {
      case 'folders': return reply(200, { value: [
        folder(F.inbox, 'Inbox'), folder(F.private, 'Private'), folder(F.archive, 'Archive'), { '@odata.type': '#microsoft.graph.mailSearchFolder', ...folder(F.saved, 'Unread mail') },
      ] });
      case 'well-known': return r.path.includes('/inbox?') ? reply(200, folder(F.inbox, 'Inbox')) : r.path.includes('/archive?') ? reply(200, folder(F.archive, 'Archive')) : reply(404, {});
      case 'messages-list': return reply(200, { value: r.path.includes(F.saved) ? [meta(G.blocked), meta(G.open)] : [meta(G.open)] });
      case 'folder-get': return reply(200, { displayName: 'Some folder' });
      case 'message-meta': return PARENT[id] === undefined ? reply(404, {}) : reply(200, meta(id));
      case 'message-raw': return PARENT[id] === undefined ? reply(404, {}) : reply(200, mime(PAL, 'plan'));
      case 'message-move': return PARENT[id] === undefined ? reply(404, {}) : reply(201, { id: 'AAMkMoved0001' });
      default: return reply(500, {});
    }
  };
  return { conn: createGraphMail({ http, log: { event: () => undefined } } as unknown as ConnectorHandles<unknown>), routes };
}
const L = (s: string): LocalId => s as LocalId;

// Guards the first check of `judgeAll` (a container that is not known).
describe('Graph: a message whose parent folder the listing does not hold, under a folder block rule', () => {
  for (const [name, way] of Object.entries(WAYS)) {
    const ask = async (policy: FilterPolicy | null, id: string) => {
      const g = graph();
      const conn = policy === null ? g.conn : call(g.conn, policy, { connector: 'graph-mail', labels: false }).conn;
      return { answer: await outcome(way(conn, L(id), L(`id:${F.archive}`))), routes: g.routes };
    };

    it(`${name}: answers what a missing message answers, after the same requests`, async () => {
      const missing = await ask(BLOCK_PRIVATE, G.absent);
      expect(missing.answer).toMatchObject(name.startsWith('update') ? [[false, null, 'not_found']] : { code: 'not_found' });
      for (const id of [G.deep, G.blocked]) expect(await ask(BLOCK_PRIVATE, id), id).toEqual(missing);
    });

    it(`${name}: without a folder rule, and in a listed folder, nothing changes`, async () => {
      const opened = (await ask(null, G.open)).answer;
      expect(JSON.stringify(opened)).toMatch(/opened|true/);
      expect((await ask(BLOCK_PRIVATE, G.open)).answer).toEqual(opened);
      expect((await ask(NO_FOLDER_RULE, G.deep)).answer).toEqual(opened);
    });
  }
});

// Guards `isView`, and in `search` the empty page of a view.
describe('Graph: a search folder shows mail of other folders', () => {
  const searchIn = async (policy: FilterPolicy | null) => {
    const g = graph();
    const conn = policy === null ? g.conn : call(g.conn, policy, { connector: 'graph-mail', labels: false }).conn;
    const at = await conn.resolveContainer({ ref: 'Unread mail', field: 'folder' });
    const page = await conn.search({ container: at.local, includeSnippets: false }, { limit: 1, position: null });
    return { ids: page.items.map((m) => m.local as string), next: page.next, listed: g.routes.filter((r) => r === 'messages-list').length };
  };

  it('with a folder block rule nothing comes from it, and no page of it is read', async () => {
    expect(await searchIn(BLOCK_PRIVATE)).toEqual({ ids: [], next: null, listed: 0 });
  });

  it('nor when it is itself the one folder allowed: what it shows is not in it', async () => {
    expect(await searchIn(policyOf({ mode: 'allow', rules: [folderRule('Unread mail', 'allow')] }))).toEqual({ ids: [], next: null, listed: 0 });
  });

  it('without a folder rule, or without a filter, it is searched as ever', async () => {
    for (const policy of [null, NO_FOLDER_RULE]) expect((await searchIn(policy)).ids).toEqual([G.blocked]);
  });

  it('the marker is the connector\'s own: the kind the tools show stays `folder`, and the other folders carry none', async () => {
    const list = MailContainerListDto.parse(await graph().conn.listContainers());
    expect(list.map((x) => [x.fullName, x.kind, x.searchFolder])).toEqual([
      ['Inbox', 'folder', undefined], ['Private', 'folder', undefined], ['Archive', 'folder', undefined], ['Unread mail', 'folder', true],
    ]);
  });
});

// =====================================================================================================================
// A mailbox in memory

interface Msg { readonly uid: number; readonly subject: string; readonly from?: string; readonly folder?: string; readonly noHeader?: true; readonly containers?: readonly string[] }
type Folder = readonly [string, MailRole | null];
const PLAIN: readonly Folder[] = [['INBOX', 'inbox'], ['Archive', 'archive'], ['Private', null]];

function memory(messages: readonly Msg[], folders: () => readonly Folder[] = () => PLAIN): { readonly conn: MailConnector; readonly calls: string[]; readonly updated: LocalId[] } {
  const calls: string[] = [];
  const updated: LocalId[] = [];
  const of = ([name, role]: Folder): MailContainerDto => ({
    local: mailbox(name), name: name.split('/').at(-1)!, fullName: name, path: name.split('/'), kind: 'folder', role, roleHints: [], selectable: true, messages: null, unseen: null,
  });
  const envelope = (m: Msg): MailEnvelopeDto => ({
    local: message(m.folder ?? 'INBOX', m.uid), containers: (m.containers ?? [mailbox(m.folder ?? 'INBOX')]) as LocalId[], containerName: m.folder ?? 'INBOX', receivedAt: null,
    flags: { seen: false, flagged: false, answered: false, draft: false }, sizeBytes: 10, hasAttachments: null, snippet: null,
    headerBlock: m.noHeader === true ? null : enc.encode(`From: <${m.from ?? PAL}>\r\nSubject: ${m.subject}\r\n\r\n`),
  });
  const conn: MailConnector = {
    listContainers: async () => { calls.push('list'); return folders().map(of); },
    resolveContainer: async (ref: MailContainerRef) => {
      calls.push('resolve');
      const hit = folders().find(([name, role]) => ('role' in ref ? role === ref.role : name === ('ref' in ref ? ref.ref : unpackMailboxLocal(ref.local))));
      if (hit === undefined) throw 'role' in ref ? new BridgeError('unsupported', { reason: 'folder_role_missing' }) : new BridgeError('not_found', 'ref' in ref ? { field: ref.field } : {});
      return of(hit);
    },
    search: async (q, page) => {
      calls.push('search');
      const below = page.position !== null && 'u' in page.position ? page.position.u : Infinity;
      const found = messages.filter((m) => mailbox(m.folder ?? 'INBOX') === q.container && m.uid < below).sort((a, b) => b.uid - a.uid);
      const items = found.slice(0, page.limit);
      return { items: items.map(envelope), next: found.length > items.length ? { f: 'INBOX', uv: 4007, u: items.at(-1)!.uid } : null };
    },
    fetchMessage: async () => ({ mode: 'attachment', bytes: enc.encode('x'), sizeBytes: 1 }),
    describe: async (ids) => {
      calls.push('describe');
      return { items: ids.map((local) => {
        const m = messages.find((x) => message(x.folder ?? 'INBOX', x.uid) === local);
        return m === undefined ? { local, found: false as const, error: 'not_found' as const } : { local, found: true as const, envelope: envelope(m) };
      }) };
    },
    update: async (ids) => {
      calls.push('update');
      updated.push(...ids);
      return { results: ids.map((local) => ({ local, ok: true, newLocal: null, error: null })), firstFatal: null };
    },
  };
  return { conn, calls, updated };
}
const inInbox = { container: mailbox('INBOX'), includeSnippets: false } as const;

// Guards `knownOnly` (ctx.labels) and the relisting in `resolveContainer`.
describe('which containers are known', () => {
  it('where containers are labels, a message with a label no listing shows is judged by the listed ones, as before', async () => {
    const at = (over: Partial<Msg>) => memory([{ uid: 1, subject: 's', ...over }]).conn;
    const read = (c: MailConnector, labels: boolean) => outcome(call(c, BLOCK_PRIVATE, { connector: 'gmail-mail', labels }).conn.fetchMessage(message('INBOX', 1), { mode: 'attachment' }));
    const open = at({ containers: [mailbox('INBOX'), 'UNREAD'] });
    expect(await read(open, true)).toEqual({ opened: 'attachment' });
    expect(await read(at({ containers: ['UNREAD', mailbox('Private')] }), true)).toEqual({ code: 'not_found', detail: {} });
    // A connector that does not say so is held to the stricter rule.
    expect(await read(open, false)).toEqual({ code: 'not_found', detail: {} });
  });

  it('IMAP: a folder made since the listing was cached is known once the connector has found it, and a rule can still hide it', async () => {
    const search = async (policy: FilterPolicy) => {
      let found = false;
      const w = memory([{ uid: 1, subject: 's', folder: 'New' }], () => (found ? [...PLAIN, ['New', null]] : PLAIN));
      const fresh: MailConnector = { ...w.conn, resolveContainer: async (ref) => { found = true; return w.conn.resolveContainer(ref); } };
      const c = call(fresh, policy).conn;
      return { answer: await outcome((async () => {
        const at = await c.resolveContainer({ ref: 'New', field: 'folder' });
        return { mode: String((await c.search({ container: at.local, includeSnippets: false }, { limit: 5, position: null })).items.length) };
      })()), lists: w.calls.filter((x) => x === 'list').length };
    };
    expect(await search(BLOCK_PRIVATE)).toEqual({ answer: { opened: '1' }, lists: 2 });
    expect((await search(policyOf({ rules: [folderRule('New')] }))).answer).toEqual({ code: 'not_found', detail: { field: 'folder' } });
  });
});

// Guards `listingFactsOf` in `list` and the use of its facts.
describe('a role word covers the folders inside its folder', () => {
  const TREE: readonly Folder[] = [['INBOX', 'inbox'], ['INBOX/Club', null], ['Deleted Messages', 'trash'], ['Deleted Messages/Old', null], ['Deleted Messages/Old/Older', null], ['Work', null]];
  const names = async (policy: FilterPolicy) => (await call(memory([], () => TREE).conn, policy).conn.listContainers()).map((x) => x.fullName);

  it('blocked: neither the folder nor what is inside it is listed, resolved, searched or read; `inbox` is the Inbox alone', async () => {
    const trash = policyOf({ rules: [folderRule('trash')] });
    expect(await names(trash)).toEqual(['INBOX', 'INBOX/Club', 'Work']);
    expect(await names(policyOf({ rules: [folderRule('inbox')] }))).toEqual(['INBOX/Club', 'Deleted Messages', 'Deleted Messages/Old', 'Deleted Messages/Old/Older', 'Work']);
    const c = call(memory([{ uid: 1, subject: 's', folder: 'Deleted Messages/Old' }], () => TREE).conn, trash).conn;
    expect(await outcome(c.resolveContainer({ ref: 'Deleted Messages/Old', field: 'folder' }))).toEqual({ code: 'not_found', detail: { field: 'folder' } });
    expect(await outcome(c.search({ container: mailbox('Deleted Messages/Old'), includeSnippets: false }, { limit: 5, position: null }))).toEqual({ code: 'not_found', detail: {} });
    expect(await outcome(c.fetchMessage(message('Deleted Messages/Old', 1), { mode: 'get' }))).toEqual({ code: 'not_found', detail: { reason: 'mailbox' } });
  });

  it('allowed: the folder and what is inside it are all there is', async () => {
    const allow = (value: string) => policyOf({ mode: 'allow', rules: [folderRule(value, 'allow')] });
    expect(await names(allow('trash'))).toEqual(['Deleted Messages', 'Deleted Messages/Old', 'Deleted Messages/Old/Older']);
    expect(await names(allow('inbox'))).toEqual(['INBOX']);
    const c = call(memory([{ uid: 1, subject: 's', folder: 'Deleted Messages/Old' }], () => TREE).conn, allow('trash')).conn;
    expect(await outcome(c.fetchMessage(message('Deleted Messages/Old', 1), { mode: 'attachment' }))).toEqual({ opened: 'attachment' });
  });
});

// =====================================================================================================================
// A known outage

/** The ways the model is known to be out before a search looks at a message. */
const OUTAGES: Readonly<Record<string, () => CallOptions>> = {
  'the budget is spent': () => ({ ai: FakeAi.forbidden(), settings: { dailyCalls: 0 } }),
  'the circuit is open': () => { for (let i = 0; i < 3; i++) noteResult({ kind: 'failed', reason: 'busy' }, Date.now()); return { ai: FakeAi.forbidden() }; },
  'there is no binding': () => ({ ai: null }),
  'too little time is left': () => ({ ai: FakeAi.forbidden(), budgetMs: 9_000 }),
};

// Guards, in `search`: `knownOutage()` before the first page, the mark, and the outage branch of the loop.
describe('a search while the model is known to be out', () => {
  for (const [name, outage] of Object.entries(OUTAGES)) {
    it(`${name}: 0, 1, 2 and many unchecked matches give the same marks and the same end`, async () => {
      for (const limit of [1, 2, 20]) {
        for (const n of [0, 1, 2, 60, 200]) {
          const w = memory(Array.from({ length: n }, (_, i) => ({ uid: i + 1, subject: `lamp ${i}` })));
          const c = call(w.conn, ASK, outage());
          expect(await c.conn.search(inInbox, { limit, position: null }), `limit ${limit}, ${n} matches`).toEqual({ items: [], next: null });
          expect(c.sctx.notes!.undecided.has('icloud'), `limit ${limit}, ${n} matches`).toBe(true);
          __closeCircuitForTest();
        }
      }
    });
  }

  it('what a rule hides neither is shown nor shows in the end of the page', async () => {
    const policy = policyOf({ ...ASK, rules: [sender(BANK)] });
    for (const from of [BANK, PAL]) {
      const w = memory(Array.from({ length: 30 }, (_, i) => ({ uid: i + 1, subject: `lamp ${i}`, from })));
      expect(await call(w.conn, policy, OUTAGES['the budget is spent']!()).conn.search(inInbox, { limit: 1, position: null })).toEqual({ items: [], next: null });
    }
  });

  for (const name of ['the budget is spent', 'the circuit is open']) {
    it(`${name}: messages with a cached verdict are all shown, and a next page always holds one`, async () => {
      for (const shown of [1, 2, 3, 26, 27]) {
        for (const limit of [1, 2, 25]) {
          for (const unchecked of [0, 1, 2]) {
            for (const older of [true, false]) {
              const known: Msg[] = Array.from({ length: shown }, (_, i) => ({ uid: 100 + i, subject: `known ${i}` }));
              const state = new FakeState();
              const warm = call(memory(known).conn, ASK, { ai: new FakeAi({ score: () => 0.01 }), state });
              expect((await warm.conn.search(inInbox, { limit: 50, position: null })).items).toHaveLength(shown);
              await warm.end();
              const w = memory([...known, ...Array.from({ length: unchecked }, (_, i) => ({ uid: (older ? 1 : 500) + i, subject: `new ${i}` }))]);
              const at = `${shown} shown, limit ${limit}, ${unchecked} unchecked ${older ? 'older' : 'newer'}`;
              const uids: number[] = [];
              let position: Awaited<ReturnType<MailConnector['search']>>['next'] = null;
              do {
                const c = call(w.conn, ASK, { ...OUTAGES[name]!(), state });
                const page: Awaited<ReturnType<MailConnector['search']>> = await c.conn.search(inInbox, { limit, position });
                expect(page.items.length, `${at}: an empty page`).toBeGreaterThan(0);
                expect(c.sctx.notes!.undecided.has('icloud'), at).toBe(true);
                uids.push(...page.items.map((m) => unpackMessageLocal(m.local)!.uid));
                position = page.next;
              } while (position !== null);
              expect(uids, at).toEqual(known.map((m) => m.uid).reverse());
              __closeCircuitForTest();
            }
          }
        }
      }
    }, 60_000);
  }

  it('with the model at work a search that finds nothing is not marked', async () => {
    const c = call(memory([]).conn, ASK, { ai: new FakeAi() });
    expect(await c.conn.search(inInbox, { limit: 1, position: null })).toEqual({ items: [], next: null });
    expect(c.sctx.notes!.undecided.size).toBe(0);
  });
});

// Guards the refill check in `search` (judgeCallsLeft): the model calls of a request are shared by its accounts.
it('a search reads no further page than the request\'s model calls can still judge, whichever account used them', async () => {
  const items = newMailFilterItems();
  items.accounts.icloud = ASK;
  items.accounts.work = ASK;
  const ai = new FakeAi({ score: (id, s) => (id !== 'instruction_like' && /zebra/.test(s.subject) ? 0.95 : 0.01) });
  const runtime = createMailFilterRuntime(mailFilterViewOf(items), { env: { AI: ai } as unknown as Env, state: new FakeState(), now: () => Date.now() });
  const log = captureLogger();
  const sctx: ServiceContext = { ...testServiceContext(log.log, 120_000), notes: { undecided: new Map() } };
  const search = (account: string, subject: string, n: number, limit: number) => {
    const { conn } = memory(Array.from({ length: n }, (_, i) => ({ uid: i + 1, subject: `${subject} ${i}` })));
    const filtered = mailConnectorFor(conn as unknown as Checked<MailConnector>, runtime, { account, connector: 'icloud-mail', tool: 'mail_search', sctx, log: log.log });
    return (filtered as MailConnector).search(inInbox, { limit, position: null });
  };
  expect((await search('icloud', 'lamp', 80, 80)).items).toHaveLength(80);
  // One more call for the first page (a hidden message): 19 are left, fewer than a refill page of 25 may need. The search stops
  // there and the next page goes on; reading on would leave messages unchecked that the next request can judge.
  const page = await search('work', 'zebra', 60, 1);
  expect(page.items).toEqual([]);
  expect(page.next).toMatchObject({ u: 60 });
  expect(sctx.notes!.undecided.size).toBe(0);
  expect(ai.calls).toHaveLength(81);
});

// =====================================================================================================================
// The counter and a mixed update

const MIXED: readonly Msg[] = [
  { uid: 1, subject: 'a' }, { uid: 2, subject: 'b', from: BANK }, { uid: 3, subject: 'c' }, { uid: 4, subject: 'd', noHeader: true }, { uid: 5, subject: 'e', from: BANK },
];

// Guards `withheld` in `ending`.
it('the withheld counter holds the hidden messages and the ones that could not be checked', async () => {
  const c = call(memory(MIXED).conn, NO_FOLDER_RULE);
  expect((await c.conn.search(inInbox, { limit: 10, position: null })).items).toHaveLength(2);
  await c.end();
  expect(c.state.quotaUsed('mf-withheld@m:icloud', 'utc-day')).toBe(3);
  const asked = call(memory([{ uid: 1, subject: 'lamp' }]).conn, ASK, OUTAGES['the budget is spent']!());
  await asked.conn.search(inInbox, { limit: 10, position: null });
  await asked.end();
  expect(asked.state.quotaUsed('mf-withheld@m:icloud', 'utc-day')).toBe(1);
});

// Guards the order of the results in `update`, and its check for an undecided id before the write.
describe('an update of mixed ids', () => {
  const policy = policyOf({ rules: [sender(BANK), folderRule('Private')] });
  const id = (uid: number): LocalId => message('INBOX', uid);
  const [seen, hidden, seenToo, unchecked] = [id(1), id(2), id(3), id(4)];
  const others = [id(77), message('PRIVATE', 1), message('Private', 1)] as const;

  it('visible, hidden and missing ids: only the visible ones are written, and every result is in its place', async () => {
    const w = memory(MIXED);
    const ids = [others[0], seenToo, hidden, others[1], seen, others[2]];
    const got = await call(w.conn, policy).conn.update!(ids, { markRead: true });
    expect(got.results.map((r) => [r.local, r.ok, r.error])).toEqual([
      [others[0], false, 'not_found'], [seenToo, true, null], [hidden, false, 'not_found'], [others[1], false, 'not_found'], [seen, true, null], [others[2], false, 'not_found'],
    ]);
    expect(w.updated).toEqual([seenToo, seen]);
  });

  it('one id that could not be checked, wherever it stands, stops the call before any write', async () => {
    for (const at of [0, 2, 5]) {
      const w = memory(MIXED);
      const ids = [seen, hidden, others[0], others[1], seenToo];
      ids.splice(at, 0, unchecked);
      expect(await outcome(call(w.conn, policy).conn.update!(ids, { markRead: true })), `at ${at}`).toEqual(UNCHECKED);
      expect(w.calls).not.toContain('update');
    }
  });

  it('nothing but ids of hidden and unlisted mailboxes: the connector is asked for the listing alone', async () => {
    const w = memory(MIXED);
    expect(await outcome(call(w.conn, policy).conn.update!([others[1], others[2]], { flagged: true }))).toEqual([[false, null, 'not_found'], [false, null, 'not_found']]);
    expect(w.calls).toEqual(['list']);
  });
});
