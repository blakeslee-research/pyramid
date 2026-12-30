// The mail filter against each connector's own limits (src/gateway/mail-filter/missing.ts rawPageBound and the
// declarations' limits.requestsPerCall), and against Gmail's All Mail.
//
// The work accounts run through the real REST entry (src/categories/mail/entry.ts): the vault, the checked connector over
// real handles with the compiled route checker and the request ceiling, the write inspectors, the filter. The IMAP
// connectors run over real handles and the scripted IMAP server. So "no request is refused" is read off the provider: the
// count it saw equals what the call had to send.
import { beforeEach, describe, expect, it } from 'vitest';
import { ruleValueReason } from '../../../../src/auth/mail-filter-form';
import { ICLOUD_MAIL_SEED } from '../../../../src/categories/mail/conformance';
import type { MailConnector } from '../../../../src/categories/mail/dto';
import { gmailMailImpl } from '../../../../src/connectors/gmail-mail/index';
import { gmailMail } from '../../../../src/connectors/gmail-mail/manifest';
import { createGraphMail } from '../../../../src/connectors/graph-mail/index';
import { graphMail } from '../../../../src/connectors/graph-mail/manifest';
import { icloudMailConnector } from '../../../../src/connectors/icloud-mail/index';
import { imapConnector } from '../../../../src/connectors/imap/index';
import { encodeGmailMessageId, encodeM365MessageId } from '../../../../src/core/ids';
import { LIMITS } from '../../../../src/core/limits';
import type { AnyConnectorManifest, Checked, ConnectorHandles, HttpRequest, HttpResponse, Json, LocalId } from '../../../../src/gateway/contract';
import { createMailFilterRuntime, endMailFilter, mailConnectorFor, MAX_RAW_PAGES, REFILL_PAGE_MIN } from '../../../../src/gateway/mail-filter/enforce';
import { rawPageBound, searchCost } from '../../../../src/gateway/mail-filter/missing';
import type { MailFilterConnectorId } from '../../../../src/gateway/mail-filter/types';
import { forgetAccessTokens } from '../../../../src/gateway/oauth/access';
import { packMailboxLocal } from '../../../../src/protocols/imap/local-id';
import { ALL_MAIL } from '../../../../src/protocols/mailrest/gmail';
import { GRAPH_FOLDER_REQUESTS_MAX } from '../../../../src/protocols/mailrest/graph';
import { canonicalRuleValue, mailFilterViewOf, newFilterPolicy, newMailFilterItems, type FilterPolicy, type FilterRule } from '../../../../src/settings/mail-filter-doc';
import { FakeLinked, gmailB64, rawMessage } from '../../../fakes/fake-linked';
import { FakeState } from '../../../fakes/fake-state';
import { bearerResponse, fakeBearer } from '../../../kit/fake-bearer';
import { fakeHandles } from '../../../kit/fake-handles';
import { captureLogger, testServiceContext, type TestDeps } from '../../../fakes/test-deps';
import { linkRest, restAccount, restDeps, restEntry } from '../../categories/mail/linked-fakes';
import { G_WRITE_SCOPES, MS_SEND_SCOPES } from '../oauth/helpers';

beforeEach(() => forgetAccessTokens());

const LARGEST = LIMITS.mailSearchMax;
/** Nothing is visible: allow mode with a sender no message has. */
const HIDE_ALL: Partial<FilterPolicy> = { mode: 'allow', rules: [{ kind: 'address', value: 'nobody@example.com', effect: 'allow', field: 'from' }] };
const folderRule = (value: string): FilterRule => ({ kind: 'folder', value, effect: 'block' });
const viewOf = (over: Partial<FilterPolicy>) => mailFilterViewOf({ ...newMailFilterItems(), defaults: { ...newFilterPolicy(), ...over } });

// =====================================================================================================================
// The arithmetic

describe('rawPageBound', () => {
  const bound = (c: MailFilterConnectorId, ceiling: number | undefined, size: number): number => rawPageBound(c, ceiling, size, MAX_RAW_PAGES);
  const gmail = gmailMail.limits.requestsPerCall!;
  const graph = graphMail.limits.requestsPerCall!;

  it('the costs: Gmail reads each hit, Graph lists once per page after its two folder walks, IMAP counts nothing', () => {
    expect(searchCost('gmail-mail', 50)).toEqual({ before: 1, perPage: 51 });
    expect(searchCost('graph-mail', 50)).toEqual({ before: 2 * GRAPH_FOLDER_REQUESTS_MAX + 6, perPage: 1 });
    for (const c of ['icloud-mail', 'imap'] as const) expect(searchCost(c, 50)).toEqual({ before: 0, perPage: 0 });
  });

  it('Gmail at its ceiling of 160: three pages of 50, five of 30 or less', () => {
    expect(gmail).toBe(160);
    const table = [REFILL_PAGE_MIN, 30, 31, 38, 39, 40, LARGEST].map((size) => [size, bound('gmail-mail', gmail, size)]);
    expect(table).toEqual([[25, 5], [30, 5], [31, 4], [38, 4], [39, 3], [40, 3], [50, 3]]);
  });

  it('at every page size the pages a bound allows fit below the ceiling, and one more would not (or is past the maximum)', () => {
    for (const [c, ceiling] of [['gmail-mail', gmail], ['graph-mail', graph]] as const) {
      for (let size = REFILL_PAGE_MIN; size <= LARGEST; size++) {
        const { before, perPage } = searchCost(c, size);
        const pages = bound(c, ceiling, size);
        expect(before + pages * perPage, `${c} ${size}`).toBeLessThanOrEqual(ceiling);
        if (pages < MAX_RAW_PAGES) expect(before + (pages + 1) * perPage, `${c} ${size}`).toBeGreaterThan(ceiling);
      }
    }
  });

  it('Graph never needs fewer than the maximum; without a ceiling every connector reads the maximum; never under one page', () => {
    for (let size = REFILL_PAGE_MIN; size <= LARGEST; size++) expect(bound('graph-mail', graph, size)).toBe(MAX_RAW_PAGES);
    for (const c of ['icloud-mail', 'imap', 'graph-mail', 'gmail-mail'] as const) expect(bound(c, undefined, LARGEST)).toBe(MAX_RAW_PAGES);
    expect(bound('gmail-mail', 10, LARGEST)).toBe(1);
  });
});

// =====================================================================================================================
// The work accounts, over the real entry

interface Seen { readonly method: string; readonly url: URL }
interface Rest { readonly t: TestDeps; readonly seen: Seen[] }
type Answer = (url: URL, method: string) => { status?: number; json?: unknown };

/** The account `p` linked with write scopes over a provider answering with `answer`, under the filter `policy`. */
async function rest(p: 'm365' | 'gmail', policy: Partial<FilterPolicy>, answer: Answer): Promise<Rest> {
  const fake = new FakeLinked();
  fake.tokens[p].scope = (p === 'm365' ? MS_SEND_SCOPES : G_WRITE_SCOPES).join(' ');
  const seen: Seen[] = [];
  for (const method of ['GET', 'POST', 'PATCH']) {
    fake.route(p === 'm365' ? 'graph.microsoft.com' : 'gmail.googleapis.com', /^\/(?:v1\.0\/me|gmail\/v1\/users\/me)\/.+/, (r) => {
      seen.push({ method, url: r.url });
      const a = answer(r.url, method);
      return new Response(JSON.stringify(a.json ?? {}), { status: a.status ?? 200, headers: { 'Content-Type': 'application/json' } });
    }, method);
  }
  const t = await restDeps({ fetch: fake.fetch, accounts: [restAccount('m365', 'ms'), restAccount('gmail', 'google')] });
  await linkRest(t, fake, p);
  t.deps.mailFilter = createMailFilterRuntime(viewOf(policy), { env: t.env, state: t.deps.state, now: t.deps.now });
  return { t, seen };
}
const filterLine = (t: TestDeps): Record<string, unknown> => t.records().find((r) => r.event === 'mail_filter') as Record<string, unknown>;
const refusals = (t: TestDeps): string[] => t.logs.filter((l) => /route_refused|host_refused/.test(l));

// ----- Gmail -----

const gid = (i: number): string => `18c2f0a1b2c3${String(i).padStart(4, '0')}`;
const LABELS = { labels: [{ id: 'INBOX', name: 'INBOX', type: 'system' }, { id: 'TRASH', name: 'TRASH', type: 'system' }, { id: 'Label_7', name: 'Work', type: 'user' }] };
const metadata = (id: string, labelIds: readonly string[]): unknown => ({
  id, threadId: id, labelIds, snippet: 'Numbers attached.', sizeEstimate: 300, internalDate: '1794400000000',
  payload: { mimeType: 'text/plain', headers: [{ name: 'From', value: 'Pal <pal@friends.example>' }, { name: 'Subject', value: 'Lunch' }] },
});
/** A Gmail mailbox whose every list page is full and has a next one; each message carries `labelsOf` its id. */
const endlessGmail = (labelsOf: (id: string) => readonly string[] = () => ['Label_7']): Answer => {
  let listed = 0;
  return (url, method) => {
    const segs = url.pathname.split('/').slice(5);
    if (method === 'POST') return { json: { id: segs[1] } };
    if (segs[0] === 'labels') return { json: LABELS };
    if (segs.length === 1) {
      const n = Number(url.searchParams.get('maxResults'));
      return { json: { messages: Array.from({ length: n }, () => ({ id: gid(++listed) })), nextPageToken: `p${listed}` } };
    }
    return { json: metadata(segs[1]!, labelsOf(segs[1]!)) };
  };
};

describe('Gmail: the request ceiling', () => {
  it('a filtered search at the largest page reads three pages and no request is refused (five would need 256)', async () => {
    const g = await rest('gmail', { ...HIDE_ALL, rules: [...HIDE_ALL.rules!, folderRule('Personal')] }, endlessGmail());
    const out = await restEntry(g.t, 'gmail').search({ folder: 'Work', limit: LARGEST, includeSnippets: false });
    expect(out.items).toEqual([]);
    expect(out.nextCursor).toBeDefined();
    expect(g.seen).toHaveLength(1 + 3 * (LARGEST + 1));
    expect(1 + MAX_RAW_PAGES * (LARGEST + 1)).toBeGreaterThan(gmailMail.limits.requestsPerCall!);
    expect(refusals(g.t)).toEqual([]);
    expect(filterLine(g.t)).toMatchObject({ rawPages: 3, hidden: 3 * LARGEST, undecided: 0 });
  });

  it('a filtered update of the most ids one call takes: the label list, a read and two writes per id, 151 in all', async () => {
    const g = await rest('gmail', { rules: [folderRule('Personal')] }, endlessGmail());
    const ids = Array.from({ length: LIMITS.mailUpdateMaxIds }, (_, i) => encodeGmailMessageId(gid(i)));
    const out = await restEntry(g.t, 'gmail').update({ ids, trash: true, markRead: true });
    expect(out.results.map((r) => r.ok)).toEqual(ids.map(() => true));
    expect(g.seen).toHaveLength(1 + 50 + 100);
    expect(g.seen.filter((s) => s.method === 'POST')).toHaveLength(100);
    expect(refusals(g.t)).toEqual([]);
  });
});

// ----- Graph -----

const WORK = 'AAMkWorkFolder0001';
const graphId = (i: number): string => `AAMkMsg${String(i).padStart(6, '0')}`;
const graphMessage = (id: string): unknown => ({
  id, parentFolderId: WORK, receivedDateTime: '2026-11-10T09:30:00Z', subject: 'Lunch', bodyPreview: 'Numbers attached.', isRead: false, isDraft: false,
  flag: { flagStatus: 'notFlagged' }, hasAttachments: false, from: { emailAddress: { name: 'Pal', address: 'pal@friends.example' } }, toRecipients: [], ccRecipients: [],
});
/** A Graph mailbox whose folder walk takes its 60 requests (the folder `Work` on the last page), with no well-known folder
 *  and endless message pages. */
const largestGraph = (): Answer => {
  let listed = 0;
  return (url, method) => {
    const segs = url.pathname.split('/').slice(3);
    if (method === 'PATCH') return { json: { id: segs[1] } };
    if (method === 'POST') return { status: 201, json: { id: segs[1] } };
    if (segs[0] === 'mailFolders' && segs.length === 1) {
      const page = Number(url.searchParams.get('$skiptoken')?.slice(1) ?? '0');
      const last = page === GRAPH_FOLDER_REQUESTS_MAX - 1;
      const folder = { id: last ? WORK : `AAMkFolder${page}`, displayName: last ? 'Work' : `F${page}`, childFolderCount: 0, totalItemCount: 1, unreadItemCount: 0 };
      return { json: { value: [folder], ...(last ? {} : { '@odata.nextLink': `https://graph.microsoft.com/v1.0/me/mailFolders?$skiptoken=p${page + 1}` }) } };
    }
    if (segs[0] === 'mailFolders' && segs[2] === 'messages') {
      const top = Number(url.searchParams.get('$top'));
      const value = Array.from({ length: top }, () => graphMessage(graphId(++listed)));
      return { json: { value, '@odata.nextLink': `https://graph.microsoft.com/v1.0/me/mailFolders/${WORK}/messages?$skip=${listed}` } };
    }
    if (segs[0] === 'messages') return { json: graphMessage(decodeURIComponent(segs[1]!)) };
    return { status: 404, json: { error: { code: 'ErrorItemNotFound' } } };
  };
};

describe('Graph: the request ceiling', () => {
  it('a filtered search at the largest page reads all five pages and no request is refused', async () => {
    const g = await rest('m365', { ...HIDE_ALL, rules: [...HIDE_ALL.rules!, folderRule('Personal')] }, largestGraph());
    const out = await restEntry(g.t, 'm365').search({ folder: 'Work', limit: LARGEST, includeSnippets: false });
    expect(out.items).toEqual([]);
    expect(out.nextCursor).toBeDefined();
    // The walk that resolves the path, the filter's listing (walk and six well-known reads), five pages.
    expect(g.seen).toHaveLength(GRAPH_FOLDER_REQUESTS_MAX + (GRAPH_FOLDER_REQUESTS_MAX + 6) + MAX_RAW_PAGES);
    expect(refusals(g.t)).toEqual([]);
    expect(filterLine(g.t)).toMatchObject({ rawPages: MAX_RAW_PAGES, hidden: MAX_RAW_PAGES * LARGEST });
  });

  it('a filtered update of the most ids one call takes, to a folder named by path: 283 requests, above the old 240', async () => {
    const g = await rest('m365', { rules: [folderRule('Personal')] }, largestGraph());
    const ids = Array.from({ length: LIMITS.mailUpdateMaxIds }, (_, i) => encodeM365MessageId(graphId(i)));
    const out = await restEntry(g.t, 'm365').update({ ids, moveTo: 'Work', markRead: true });
    expect(out.results.map((r) => r.ok)).toEqual(ids.map(() => true));
    // The destination (walk, six well-known reads, Outbox), the filter's listing, one read and two writes per id.
    expect(g.seen).toHaveLength(67 + 66 + 50 + 100);
    expect(g.seen.filter((s) => s.method !== 'GET')).toHaveLength(100);
    expect(g.seen.length).toBeGreaterThan(240);
    expect(g.seen.length).toBeLessThanOrEqual(graphMail.limits.requestsPerCall!);
    expect(refusals(g.t)).toEqual([]);
  });

  it('with a folder rule the connector still knows a destination named by path is Outbox, and refuses the move itself', async () => {
    const OUTBOX = 'AAMkOutboxFolder01';
    const writes: string[] = [];
    const answer = (status: number, json: unknown): HttpResponse => ({ status, headers: {}, body: new TextEncoder().encode(JSON.stringify(json)) }) as unknown as HttpResponse;
    const http = async (r: HttpRequest): Promise<HttpResponse> => {
      if (r.method !== 'GET') writes.push(r.route);
      if (r.route === 'folders') return answer(200, { value: [{ id: OUTBOX, displayName: 'Outbox', childFolderCount: 0 }, { id: WORK, displayName: 'Work', childFolderCount: 0 }] });
      if (r.route === 'well-known') return r.path.includes('outbox') ? answer(200, { id: OUTBOX, displayName: 'Outbox', childFolderCount: 0 }) : answer(404, {});
      if (r.route === 'message-meta') return answer(200, graphMessage(graphId(1)));
      return answer(201, { id: graphId(2) });
    };
    const made = createGraphMail({ http, log: { event: () => undefined } } as unknown as ConnectorHandles<unknown>) as unknown as Checked<MailConnector>;
    const log = captureLogger();
    const conn = mailConnectorFor(made, createMailFilterRuntime(viewOf({ rules: [folderRule('Personal')] }), { env: {} as never, state: {} as never, now: () => Date.now() }), {
      account: 'm365', connector: 'graph-mail', tool: 'mail_update', sctx: testServiceContext(log.log), log: log.log,
    });
    expect(conn).not.toBe(made);
    const to = await conn.resolveContainer({ ref: 'Outbox', field: 'moveTo' });
    expect(to.role).toBe('outbox');
    await expect(conn.update!([graphId(1) as LocalId], { moveTo: { local: to.local } })).rejects.toMatchObject({ code: 'internal' });
    expect(writes).toEqual([]);
  });
});

// ----- IMAP: no ceiling -----

describe('IMAP connectors: no request ceiling, so a filtered search reads the maximum', () => {
  const base = ICLOUD_MAIL_SEED.mailboxes.find((b) => b.name === 'INBOX')!;
  const seed = {
    ...ICLOUD_MAIL_SEED,
    mailboxes: ICLOUD_MAIL_SEED.mailboxes.map((b) => (b.name !== 'INBOX' ? b
      : { ...b, messages: Array.from({ length: (MAX_RAW_PAGES + 1) * LARGEST }, (_, i) => ({ ...base.messages[0]!, uid: i + 1 })) })),
  };
  const settings = { imapHost: 'imap.example.com', smtpHost: 'smtp.example.com' };

  const connectors: readonly (readonly ['icloud-mail' | 'imap', AnyConnectorManifest])[] = [
    ['icloud-mail', icloudMailConnector as unknown as AnyConnectorManifest], ['imap', imapConnector as unknown as AnyConnectorManifest],
  ];
  for (const [id, connector] of connectors) {
    it(`${id}: five pages of the largest size`, async () => {
      expect(connector.decl.limits.requestsPerCall).toBeUndefined();
      const f = fakeHandles(connector, { mode: 'read', seed, settings: id === 'imap' ? settings : {} });
      try {
        const log = captureLogger();
        const made = connector.create(f.handles) as unknown as Checked<MailConnector>;
        const conn = mailConnectorFor(made, createMailFilterRuntime(viewOf(HIDE_ALL), { env: {} as never, state: {} as never, now: () => Date.now() }), {
          account: id === 'imap' ? 'work' : 'icloud', connector: id, tool: 'mail_search', sctx: testServiceContext(log.log), log: log.log,
          requestsPerCall: connector.decl.limits.requestsPerCall,
        });
        const out = await conn.search({ container: packMailboxLocal('INBOX') as LocalId, includeSnippets: false }, { limit: LARGEST, position: null });
        expect(out.items).toEqual([]);
        expect(out.next).not.toBeNull();
        expect(f.world.commands().filter((c) => c.verb === 'UID FETCH')).toHaveLength(MAX_RAW_PAGES);
        await endMailFilter(conn);
        expect(log.records().find((r) => r.event === 'mail_filter')).toMatchObject({ rawPages: MAX_RAW_PAGES });
      } finally {
        await f.end();
      }
    });
  }
});

// =====================================================================================================================
// Gmail's All Mail

describe('All Mail holds every message, so no folder rule is about it', () => {
  it('a new folder rule may not name it, in any letter case or spacing, whatever its effect', () => {
    for (const value of [ALL_MAIL, 'all mail', 'ALL MAIL', ' All Mail ']) {
      for (const effect of ['block', 'allow'] as const) expect(canonicalRuleValue('folder', effect, value), value).toEqual({ ok: false, reason: 'all_mail' });
    }
    for (const value of ['All', 'All Mail 2', 'Work/All Mail', '[Gmail]/All Mail']) expect(canonicalRuleValue('folder', 'block', value).ok, value).toBe(true);
    expect(canonicalRuleValue('subject', 'block', 'All Mail').ok).toBe(true);
    expect(ruleValueReason('folder', 'all_mail')).toBe('All Mail holds every message, so it cannot be used in a rule.');
  });

  const labelled = gid(1);
  const plain = gid(2);
  const mailbox: Answer = (url) => {
    const segs = url.pathname.split('/').slice(5);
    if (segs[0] === 'labels') return { json: LABELS };
    if (segs.length === 1) return { json: { messages: [{ id: labelled }, { id: plain }] } };
    const id = segs[1]!;
    const labels = id === labelled ? ['INBOX', 'Label_7'] : ['INBOX'];
    const format = url.searchParams.get('format');
    if (format === 'raw') return { json: { id, raw: gmailB64(rawMessage({ from: 'Pal <pal@friends.example>' })) } };
    if (format === 'minimal') return { json: { id, labelIds: labels, sizeEstimate: 300, internalDate: '1794400000000' } };
    return { json: metadata(id, labels) };
  };

  /** What a search of All Mail shows, and which of the two messages can be read by id, under one folder block rule. The
   *  folder is resolved on the unfiltered connector, so the message facts alone decide (a stored rule naming All Mail,
   *  which no edit writes, would still hide the folder itself). */
  async function seenUnder(value: string): Promise<{ listed: string[]; read: string[] }> {
    const f = fakeBearer(gmailMail, (path) => {
      const a = mailbox(new URL(`https://gmail.googleapis.com${path}`), 'GET');
      return bearerResponse(200, a.json as Json);
    });
    const made = gmailMailImpl().create(f.handles) as unknown as Checked<MailConnector>;
    const all = await made.resolveContainer({ ref: ALL_MAIL, field: 'folder' });
    const log = captureLogger();
    const conn = mailConnectorFor(made, createMailFilterRuntime(viewOf({ rules: [folderRule(value)] }), { env: {} as never, state: new FakeState(), now: () => Date.now() }), {
      account: 'gmail', connector: 'gmail-mail', labels: true, tool: 'mail_search', sctx: testServiceContext(log.log), log: log.log,
    });
    const listed = (await conn.search({ container: all.local, includeSnippets: false }, { limit: 10, position: null })).items.map((m) => m.local as string);
    const read: string[] = [];
    for (const id of [labelled, plain]) {
      try {
        await conn.fetchMessage(id as LocalId, { mode: 'get' });
        read.push(id);
      } catch (e) {
        expect((e as { code?: string }).code).toBe('not_found');
      }
    }
    await endMailFilter(conn);
    return { listed, read };
  }

  it('a rule naming it matches no message, in a search of All Mail and by id alike', async () => {
    expect(await seenUnder(ALL_MAIL)).toEqual({ listed: [labelled, plain], read: [labelled, plain] });
  });

  it('a label rule still hides its messages from a search of All Mail and by id', async () => {
    expect(await seenUnder('Work')).toEqual({ listed: [plain], read: [plain] });
  });
});
