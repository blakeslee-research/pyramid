// The Graph mail connector (src/connectors/graph-mail/index.ts; D4c-mail-3, GATEWAY-CONTRACTS C§21.1, C§21.3, C§21.4,
// C§21.6) driven through REAL connector handles and the REAL compiled checker over a scripted bearer transport
// (test/kit/fake-bearer.ts): the exact (path, maxBytes, timeoutMs) of every request, the data returned (parsed with the
// mail data model's schema for the method), the log lines (the `status` line rendered by the real handle), every error
// site, the folder walk's bounds, the fan-out order under the handles' slot ceiling, the per-call memo; then the shared
// provider worlds once compared with the old service (S2 retires that frozen copy: they are now run through the connector
// alone, every request on its route's limit and every result parsing as the data model's DTO); the S2 writes (update,
// saveDraft, the original of a reply, the role hints, the write status mapping row by row); and the connector source
// rules C0 to C17 with zero findings.
import { describe, expect, it } from 'vitest';
import {
  MailAppendedDto, MailContainerDto, MailContainerListDto, MailFetchedDto, MailSearchPageDto, MailUpdateOutcomeDto,
} from '../../../src/categories/mail/dto';
import { createGraphMail, graphMailConnector } from '../../../src/connectors/graph-mail/index';
import { graphMail } from '../../../src/connectors/graph-mail/manifest';
import { BridgeError } from '../../../src/core/errors';
import type { Json, LocalId } from '../../../src/gateway/contract';
import { linkedStatusError } from '../../../src/gateway/kit';
import { rawMessage } from '../../fakes/fake-linked';
import { bearerResponse, bodyText, fakeBearer, type BearerAnswer, type FakeBearer } from '../../kit/fake-bearer';
import * as graphB from '../../../src/protocols/mailrest/graph';
import { KIT_CORRELATION_ID } from '../../kit/fake-handles';
import { connectorRulesAll, SAFE_PROTOCOLS } from '../../security/scan-lib';
import { MAIL_CONNECTOR_METHODS } from '../../../src/categories/mail/module';
import { checkedMailConnector } from '../../../src/gateway/call-context';
import { createWriteGate } from '../../../src/gateway/session-scope';

const SOURCE: string = (import.meta.glob('/src/connectors/graph-mail/index.ts', { query: '?raw', import: 'default', eager: true }) as Record<string, string>)['/src/connectors/graph-mail/index.ts'] ?? '';

const J = 2_097_152;
const RAW = 4_194_304;
const TO = 20_000;
const FS = '$select=id,displayName,totalItemCount,unreadItemCount,childFolderCount';
const SIZE_EXPAND = "$expand=singleValueExtendedProperties(%24filter%3Did%20eq%20'Integer%200x0E08')";
const LIST_SELECT = '$select=id,receivedDateTime,from,toRecipients,ccRecipients,subject,bodyPreview,isRead,isDraft,flag,hasAttachments';
const GID = 'AAMkAGI2THVSAAA=';
const GID_ENC = 'AAMkAGI2THVSAAA%3D';
const INBOX_ID = 'AQMkInboxFolderId';

const ROOT = `/v1.0/me/mailFolders?${FS}&$top=100`;
const wkPath = (wk: string): string => `/v1.0/me/mailFolders/${wk}?$select=id,displayName`;
const childPath = (id: string): string => `/v1.0/me/mailFolders/${encodeURIComponent(id)}/childFolders?${FS}&$top=100`;
const META = `/v1.0/me/messages/${GID_ENC}?$select=id,parentFolderId,receivedDateTime,isRead,isDraft,flag&${SIZE_EXPAND}`;
const FOLDER_GET = `/v1.0/me/mailFolders/${INBOX_ID}?$select=displayName`;
const RAWP = `/v1.0/me/messages/${GID_ENC}/$value`;
const FULL = `/v1.0/me/messages/${GID_ENC}?$select=internetMessageHeaders,subject,from,toRecipients,ccRecipients,bccRecipients,replyTo,internetMessageId,receivedDateTime,body`;
const ATTS = `/v1.0/me/messages/${GID_ENC}/attachments?$select=name,contentType,size,isInline&$top=100`;
const WK_ORDER = ['inbox', 'sentitems', 'drafts', 'deleteditems', 'junkemail', 'archive'];
const SEARCH_GOLDEN = `/v1.0/me/mailFolders/inbox/messages?${LIST_SELECT}&${SIZE_EXPAND}&$top=20&$filter=receivedDateTime%20ge%201900-01-01T00%3A00%3A00Z&$orderby=receivedDateTime%20desc`;
const LINKED_RAW = ['From: Boss <boss@work.example>', 'To: owner@work.example', 'Subject: Board deck', 'Date: Tue, 10 Nov 2026 09:30:00 +0000',
  'Message-ID: <q4@work.example>', 'MIME-Version: 1.0', 'Content-Type: text/plain; charset=utf-8', '', 'Numbers attached.'].join('\r\n');

// ---------------------------------------------------------------------------------------------------------------------
// Worlds: one answer function per provider mailbox (the connector's fake transport)

interface Answer { readonly status: number; readonly body?: Json | Uint8Array; readonly headers?: Readonly<Record<string, string>> }
type World = (pathname: string, search: string) => Answer | Error | undefined;
const ok = (body: Json | Uint8Array): Answer => ({ status: 200, body });
const st = (status: number, headers: Record<string, string> = {}): Answer => ({ status, body: { error: { message: 'provider text that must not surface' } }, headers });

const WELL_KNOWN: Readonly<Record<string, readonly [string, string]>> = {
  inbox: [INBOX_ID, 'Inbox'], sentitems: ['AQMkSent', 'Sent Items'], drafts: ['AQMkDrafts', 'Drafts'],
  deleteditems: ['AQMkDeleted', 'Deleted Items'], junkemail: ['AQMkJunk', 'Junk Email'], archive: ['AQMkArchive', 'Archive'],
};

/** test/unit/linked/graph.test.ts withMailbox (the golden m365 world), with `over` consulted first. */
function mailbox(over?: World): World {
  return (pathname, search) => {
    const o = over?.(pathname, search);
    if (o !== undefined) return o;
    const wk = /^\/v1\.0\/me\/mailFolders\/(inbox|sentitems|drafts|deleteditems|junkemail|archive)$/.exec(pathname);
    if (wk !== null) { const [id, displayName] = WELL_KNOWN[wk[1]!]!; return ok({ id, displayName }); }
    if (pathname === '/v1.0/me/mailFolders') {
      return ok({ value: [
        { id: INBOX_ID, displayName: 'Inbox', totalItemCount: 12, unreadItemCount: 3, childFolderCount: 1 },
        { id: 'AQMkSent', displayName: 'Sent Items', totalItemCount: 4, unreadItemCount: 0, childFolderCount: 0 },
        { id: 'AQMkProjects01', displayName: 'Projects', totalItemCount: 7, unreadItemCount: 1, childFolderCount: 0 },
      ] });
    }
    if (pathname === `/v1.0/me/mailFolders/${INBOX_ID}/childFolders`) {
      return ok({ value: [{ id: 'AQMkClients', displayName: 'Clients', totalItemCount: 2, unreadItemCount: 2, childFolderCount: 0 }] });
    }
    if (pathname === `/v1.0/me/mailFolders/${INBOX_ID}`) return ok({ displayName: 'Inbox' });
    return st(404);
  };
}

function graphMessage(over: Record<string, Json> = {}): Record<string, Json> {
  return {
    id: GID, receivedDateTime: '2026-11-10T09:30:00Z', subject: 'Quarterly numbers',
    from: { emailAddress: { name: 'Boss', address: 'Boss@Work.Example' } },
    toRecipients: [{ emailAddress: { name: null, address: 'owner@work.example' } }], ccRecipients: [],
    bodyPreview: 'Please review the numbers.', isRead: false, isDraft: false, flag: { flagStatus: 'flagged' }, hasAttachments: false,
    singleValueExtendedProperties: [{ id: 'Integer 0xe08', value: '2048' }],
    ...over,
  };
}

const split = (path: string): [string, string] => { const i = path.indexOf('?'); return i < 0 ? [path, ''] : [path.slice(0, i), path.slice(i)]; };

function scriptOf(w: World): BearerAnswer {
  return (path) => {
    const [p, s] = split(path);
    const a = w(p, s) ?? st(404);
    if (a instanceof Error) throw a;
    return bearerResponse(a.status, a.body ?? '', a.headers ?? {});
  };
}

function setup(w: World): { f: FakeBearer; conn: ReturnType<typeof createGraphMail> } {
  const f = fakeBearer(graphMail, scriptOf(w));
  return { f, conn: createGraphMail(f.handles) };
}

const call = (path: string, maxBytes = J) => ({ path, maxBytes, timeoutMs: TO });
const parsed = (f: FakeBearer): Record<string, unknown>[] => f.lines.map((l) => JSON.parse(l) as Record<string, unknown>);
const statusLine = (status: number) => ({ level: 'warn', event: 'upstream', cid: KIT_CORRELATION_ID, upstream: 'graph', reason: 'status', status });
const statusLines = (f: FakeBearer) => parsed(f).filter((l) => l.reason === 'status');
const codeLines = (f: FakeBearer, code: string) => parsed(f).filter((l) => l.code === code);
const L = (s: string): LocalId => s as LocalId;

async function failure(p: Promise<unknown>): Promise<BridgeError> {
  try { await p; } catch (e) { if (e instanceof BridgeError) return e; throw e; }
  throw new Error('expected a BridgeError');
}
const errOf = (e: BridgeError) => ({ code: e.code, detail: { ...e.detail } });

function expectParses(schema: { safeParse(v: unknown): { success: boolean; error?: unknown } }, v: unknown): void {
  const r = schema.safeParse(v);
  expect(r.success, JSON.stringify(r.error ?? null)).toBe(true);
}

// ---------------------------------------------------------------------------------------------------------------------

describe('the connector source rules', () => {
  it('src/connectors/graph-mail/index.ts has zero findings under C0 to C17', () => {
    expect(SOURCE.length).toBeGreaterThan(1000);
    expect(connectorRulesAll('src/connectors/graph-mail/index.ts', SOURCE)).toEqual([]);
  });
  it('its helper module is connector-safe by computation (value imports stay in the safe base)', () => {
    expect(SAFE_PROTOCOLS.has('src/protocols/mailrest/graph')).toBe(true);
  });
  it('the definition holds the declaration by identity; capabilities are a copy of the base list, no request', async () => {
    expect(graphMailConnector.decl).toBe(graphMail);
    const { f } = setup(mailbox());
    const caps = await graphMailConnector.capabilities(f.handles);
    expect(caps).toEqual(graphMail.baseCapabilities);
    expect(caps).not.toBe(graphMail.baseCapabilities);
    expect(f.calls).toEqual([]);
  });
});

describe('listContainers (today\'s listFolders)', () => {
  it('the golden world: root listing, six well-knowns in role order, the Inbox children; the containers they yield', async () => {
    const { f, conn } = setup(mailbox());
    const list = await conn.listContainers({ counts: true });
    expect(f.calls).toEqual([call(ROOT), ...WK_ORDER.map((w) => call(wkPath(w))), call(childPath(INBOX_ID))]);
    expect(list).toEqual([
      { local: 'id:AQMkInboxFolderId', name: 'Inbox', fullName: 'Inbox', path: ['Inbox'], kind: 'folder', role: 'inbox', roleHints: [], selectable: true, messages: 12, unseen: 3 },
      { local: 'id:AQMkSent', name: 'Sent Items', fullName: 'Sent Items', path: ['Sent Items'], kind: 'folder', role: 'sent', roleHints: [], selectable: true, messages: 4, unseen: 0 },
      { local: 'id:AQMkProjects01', name: 'Projects', fullName: 'Projects', path: ['Projects'], kind: 'folder', role: null, roleHints: [], selectable: true, messages: 7, unseen: 1 },
      { local: 'id:AQMkClients', name: 'Clients', fullName: 'Inbox/Clients', path: ['Inbox', 'Clients'], kind: 'folder', role: null, roleHints: [], selectable: true, messages: 2, unseen: 2 },
    ]);
    expectParses(MailContainerListDto, list);
    expect(f.lines).toEqual([]);
  });

  it('the seven requests start before any answer and all reach the transport at once (the declaration\'s ceiling of 7 is today\'s fan-out), in today\'s order', async () => {
    expect(graphMail.limits.concurrency).toBe(7);
    const pending: { path: string; resolve: () => void }[] = [];
    let inFlight = 0;
    let most = 0;
    const answer = scriptOf(mailbox());
    const f = fakeBearer(graphMail, (path, o) => new Promise((res) => {
      inFlight += 1;
      most = Math.max(most, inFlight);
      pending.push({ path, resolve: () => { inFlight -= 1; res(answer(path, o)); } });
    }));
    const conn = createGraphMail(f.handles);
    let done = false;
    const p = conn.listContainers().finally(() => { done = true; });
    const tick = (): Promise<void> => new Promise((r) => setTimeout(r, 0));
    await tick();
    expect(pending.map((x) => x.path)).toEqual([ROOT, ...WK_ORDER.map(wkPath)]);
    for (let i = 0; i < 200 && !done; i++) {
      pending.pop()?.resolve();   // the newest first: answers come back out of order
      await tick();
    }
    await p;
    expect(most).toBe(7);
    expect(f.calls.map((c) => c.path)).toEqual([ROOT, ...WK_ORDER.map(wkPath), childPath(INBOX_ID)]);
  });

  it('the role map: a later role on the same folder id wins (archive over inbox)', async () => {
    const { conn } = setup(mailbox((p) => (p === '/v1.0/me/mailFolders/archive' ? ok({ id: INBOX_ID, displayName: 'Inbox' }) : undefined)));
    const list = await conn.listContainers();
    expect(list.find((c) => c.local === 'id:AQMkInboxFolderId')?.role).toBe('archive');
    // S2: the earlier role stays as a role hint (in role order), so protection sees every role a folder holds.
    expect(list.find((c) => c.local === 'id:AQMkInboxFolderId')?.roleHints).toEqual(['inbox']);
  });

  it('well-known is the ABSENT site: 404, 410 and a malformed answer → no role, no line, no error; a 500 → line and error', async () => {
    for (const a of [st(404), st(410), ok(new TextEncoder().encode('not json')), ok({ id: 7 }), ok([1])]) {
      const { f, conn } = setup(mailbox((p) => (p === '/v1.0/me/mailFolders/inbox' ? a : undefined)));
      const list = await conn.listContainers();
      expect(list.find((c) => c.local === 'id:AQMkInboxFolderId')?.role).toBeNull();
      expect(f.lines).toEqual([]);
    }
    const { f, conn } = setup(mailbox((p) => (p === '/v1.0/me/mailFolders/junkemail' ? st(500) : undefined)));
    expect(errOf(await failure(conn.listContainers()))).toEqual(errOf(linkedStatusError('m365', 500)));
    expect(statusLines(f)).toEqual([statusLine(500)]);
  });

  it('the level bound: six levels listed, the seventh FETCHED and discarded (today\'s loop)', async () => {
    const { f, conn } = setup(mailbox((p) => {
      if (p === '/v1.0/me/mailFolders') return ok({ value: [{ id: 'L1', displayName: 'L1', childFolderCount: 1 }] });
      const m = /^\/v1\.0\/me\/mailFolders\/L(\d)\/childFolders$/.exec(p);
      if (m !== null) { const n = Number(m[1]) + 1; return ok({ value: [{ id: `L${n}`, displayName: `L${n}`, childFolderCount: 1 }] }); }
      return /^\/v1\.0\/me\/mailFolders\/[a-z]+$/.test(p) ? st(404) : undefined;
    }));
    const list = await conn.listContainers();
    expect(list.map((c) => c.fullName)).toEqual(['L1', 'L1/L2', 'L1/L2/L3', 'L1/L2/L3/L4', 'L1/L2/L3/L4/L5', 'L1/L2/L3/L4/L5/L6']);
    expect(list.at(-1)?.path).toEqual(['L1', 'L2', 'L3', 'L4', 'L5', 'L6']);
    expect(f.calls.filter((c) => c.path.includes('childFolders')).map((c) => c.path)).toEqual([1, 2, 3, 4, 5, 6].map((n) => childPath(`L${n}`)));
  });

  it('the 1,000 count is today\'s loose one: out (levels pushed) + this parent\'s level only', async () => {
    const many = (prefix: string, n: number): Json => ({ value: Array.from({ length: n }, (_, i) => ({ id: `${prefix}${i}`, displayName: `${prefix}${i}` })) });
    const { conn } = setup(mailbox((p) => {
      if (p === '/v1.0/me/mailFolders') return ok({ value: [{ id: 'A', displayName: 'A', childFolderCount: 1 }, { id: 'B', displayName: 'B', childFolderCount: 1 }] });
      if (p === '/v1.0/me/mailFolders/A/childFolders') return ok(many('a', 600));
      if (p === '/v1.0/me/mailFolders/B/childFolders') return ok(many('b', 600));
      return undefined;
    }));
    expect(await conn.listContainers()).toHaveLength(1202);
    const tooMany = { code: 'too_large', detail: { reason: 'too_many_folders', limit: 1000 } };
    const { conn: c2 } = setup(mailbox((p) => (p === '/v1.0/me/mailFolders' ? ok(many('r', 1001)) : undefined)));
    expect(errOf(await failure(c2.listContainers()))).toEqual(tooMany);
    const { conn: c3 } = setup(mailbox((p) => (p === '/v1.0/me/mailFolders' ? ok(many('r', 1000)) : undefined)));
    expect(await c3.listContainers()).toHaveLength(1000);
    // more children than the cap under one parent
    const { conn: c4 } = setup(mailbox((p) => {
      if (p === '/v1.0/me/mailFolders') return ok({ value: [{ id: 'A', displayName: 'A', childFolderCount: 1 }] });
      return p === '/v1.0/me/mailFolders/A/childFolders' ? ok(many('a', 1000)) : undefined;
    }));
    expect(errOf(await failure(c4.listContainers()))).toEqual(tooMany);
  });

  it('the request bound: 60 listing requests, the 61st is never sent → too_large', async () => {
    let n = 0;
    const { f, conn } = setup(mailbox((p) => {
      if (p !== '/v1.0/me/mailFolders') return undefined;
      n += 1;
      return ok({ value: [], '@odata.nextLink': `https://graph.microsoft.com/v1.0/me/mailFolders?$skiptoken=p${n}` });
    }));
    expect(errOf(await failure(conn.listContainers()))).toEqual({ code: 'too_large', detail: { reason: 'too_many_folders', limit: 1000 } });
    const pages = f.calls.filter((c) => c.path.startsWith('/v1.0/me/mailFolders?'));
    expect(pages).toHaveLength(60);
    expect(pages[1]).toEqual(call(`${ROOT}&$skiptoken=p1`));
  });

  it('paging is REBUILT on our base; a string link with no usable token ends the level with a page event; no link: no event', async () => {
    const { f, conn } = setup(mailbox((p, s) => {
      if (p === '/v1.0/me/mailFolders' && s.includes('skiptoken')) return ok({ value: [{ id: 'P2', displayName: 'Page2', childFolderCount: 1 }] });
      if (p === '/v1.0/me/mailFolders') {
        return ok({ value: [{ id: 'P1', displayName: 'Page1' }], '@odata.nextLink': "https://graph.microsoft.com/v1.0/users/victim/mailFolders('x')?%24skiptoken=AbC%2Bd&%24top=999" });
      }
      if (p === '/v1.0/me/mailFolders/P2/childFolders') {
        return ok({ value: [{ id: 'C1', displayName: 'Child' }], '@odata.nextLink': 'https://evil.example/v1.0/me/mailFolders?$skiptoken=t' });
      }
      return undefined;
    }));
    const list = await conn.listContainers();
    expect(list.map((c) => c.fullName)).toEqual(['Page1', 'Page2', 'Page2/Child']);
    expect(f.calls.map((c) => c.path)).toContain(`${ROOT}&$skiptoken=AbC%2Bd`);
    expect(f.calls.map((c) => c.path).join('\n')).not.toMatch(/victim|evil|999/);
    expect(codeLines(f, 'page')).toEqual([{ level: 'info', event: 'upstream', cid: KIT_CORRELATION_ID, code: 'page', reason: 'truncated', connector: 'graph-mail' }]);
    for (const link of ['https://graph.microsoft.com/v1.0/me/mailFolders?$top=100', 'http://graph.microsoft.com/v1.0/me/mailFolders?$skiptoken=t', 'not a url']) {
      const g = setup(mailbox((p) => (p === '/v1.0/me/mailFolders' ? ok({ value: [{ id: 'X', displayName: 'X' }], '@odata.nextLink': link }) : undefined)));
      expect((await g.conn.listContainers()).map((c) => c.fullName)).toEqual(['X']);
      expect(codeLines(g.f, 'page')).toHaveLength(1);
      expect(g.f.calls.filter((c) => c.path.startsWith('/v1.0/me/mailFolders?'))).toHaveLength(1);
    }
    for (const link of [undefined, 42, null]) {
      const g = setup(mailbox((p) => (p === '/v1.0/me/mailFolders' ? ok({ value: [{ id: 'X', displayName: 'X' }], ...(link === undefined ? {} : { '@odata.nextLink': link }) }) : undefined)));
      await g.conn.listContainers();
      expect(codeLines(g.f, 'page')).toEqual([]);
    }
  });

  it('a folder id outside [!-~]{1,512}: the ix: local when it fits, else left out with skip_malformed', async () => {
    const odd = `Dossier ${String.fromCodePoint(0xe9)}`;
    const long = String.fromCodePoint(0xe9).repeat(400);
    const { f, conn } = setup(mailbox((p) => {
      if (p === '/v1.0/me/mailFolders') return ok({ value: [{ id: odd, displayName: 'Odd', childFolderCount: 0 }, { id: long, displayName: 'Long', childFolderCount: 0 }, { id: 'N', displayName: 'Normal' }] });
      return undefined;
    }));
    const list = await conn.listContainers();
    expect(list.map((c) => c.fullName)).toEqual(['Odd', 'Normal']);
    expect(list[0]!.local.startsWith('ix:')).toBe(true);
    expectParses(MailContainerListDto, list);
    expect(codeLines(f, 'skip_malformed')).toEqual([{ level: 'info', event: 'upstream', cid: KIT_CORRELATION_ID, code: 'skip_malformed', route: 'folders', reason: 'malformed', connector: 'graph-mail' }]);
    // an ix: container is searchable: its URL part is the raw id encoded
    const n = f.calls.length;
    await conn.search({ container: list[0]!.local, includeSnippets: false }, { limit: 5, position: null }).catch(() => undefined);
    expect(f.calls.slice(n).map((c) => c.path.split('?')[0])).toEqual([`/v1.0/me/mailFolders/${encodeURIComponent(odd)}/messages`]);
  });

  it('errors on the walk: a not_found (line + not_found), malformed JSON (graph_malformed, no line)', async () => {
    for (const [where, path] of [['/v1.0/me/mailFolders', ROOT], [`/v1.0/me/mailFolders/${INBOX_ID}/childFolders`, childPath(INBOX_ID)]] as const) {
      const a = setup(mailbox((p) => (p === where ? st(404) : undefined)));
      expect(errOf(await failure(a.conn.listContainers()))).toEqual({ code: 'not_found', detail: {} });
      expect(statusLines(a.f)).toEqual([statusLine(404)]);
      expect(a.f.calls.map((c) => c.path)).toContain(path);
      const b = setup(mailbox((p) => (p === where ? ok(new TextEncoder().encode('{"value": [')) : undefined)));
      expect(errOf(await failure(b.conn.listContainers()))).toEqual({ code: 'upstream_unavailable', detail: { reason: 'graph_malformed' } });
      expect(statusLines(b.f)).toEqual([]);
      const c = setup(mailbox((p) => (p === where ? ok([]) : undefined)));
      expect((await failure(c.conn.listContainers())).detail.reason).toBe('graph_malformed');
    }
  });
});

describe('resolveContainer (today\'s resolveFolder)', () => {
  it('a role keyword (trimmed, any case): one well-known read → wk: container without counts; missing → not_found{field}', async () => {
    const { f, conn } = setup(mailbox());
    const c = await conn.resolveContainer({ ref: '  INBOX ', field: 'folder' });
    expect(c).toEqual({ local: 'wk:inbox', name: 'Inbox', fullName: 'Inbox', path: ['Inbox'], kind: 'folder', role: 'inbox', roleHints: [], selectable: true, messages: null, unseen: null });
    expectParses(MailContainerDto, c);
    expect(f.calls).toEqual([call(wkPath('inbox'))]);
    for (const [field, a] of [['folder', st(404)], ['moveTo', st(410)], ['folder', ok(new TextEncoder().encode('x'))]] as const) {
      const g = setup(mailbox((p) => (p === '/v1.0/me/mailFolders/deleteditems' ? a : undefined)));
      expect(errOf(await failure(g.conn.resolveContainer({ ref: 'Trash', field })))).toEqual({ code: 'not_found', detail: { field } });
      expect(g.f.lines).toEqual([]);
    }
  });

  it('a path: the folder walk (no well-known read), exact match first, then case-insensitive; none → not_found{field}', async () => {
    const { f, conn } = setup(mailbox());
    const c = await conn.resolveContainer({ ref: 'inbox/clients', field: 'folder' });
    expect(c).toMatchObject({ local: 'id:AQMkClients', fullName: 'Inbox/Clients', path: ['Inbox', 'Clients'], role: null, messages: 2, unseen: 2 });
    expect(f.calls).toEqual([call(ROOT), call(childPath(INBOX_ID))]);
    expect(errOf(await failure(conn.resolveContainer({ ref: 'Nope', field: 'moveTo' })))).toEqual({ code: 'not_found', detail: { field: 'moveTo' } });
    const g = setup(mailbox((p) => (p === '/v1.0/me/mailFolders' ? ok({ value: [{ id: 'lo', displayName: 'projects' }, { id: 'up', displayName: 'Projects' }] }) : undefined)));
    expect((await g.conn.resolveContainer({ ref: 'Projects', field: 'folder' })).local).toBe('id:up');
    expect((await g.conn.resolveContainer({ ref: 'PROJECTS', field: 'folder' })).local).toBe('id:lo');
  });

  it('{role}: the well-known read; missing → unsupported{folder_role_missing}', async () => {
    const { conn } = setup(mailbox());
    expect((await conn.resolveContainer({ role: 'trash' })).local).toBe('wk:deleteditems');
    const g = setup(mailbox((p) => (p === '/v1.0/me/mailFolders/archive' ? st(404) : undefined)));
    expect(errOf(await failure(g.conn.resolveContainer({ role: 'archive' })))).toEqual({ code: 'unsupported', detail: { reason: 'folder_role_missing' } });
  });

  it('{local}: from this instance\'s memo with no request; unknown → not_found with no request; a bad variant → internal', async () => {
    const { f, conn } = setup(mailbox());
    await conn.listContainers();
    const n = f.calls.length;
    expect((await conn.resolveContainer({ local: L('id:AQMkSent') })).fullName).toBe('Sent Items');
    expect(errOf(await failure(conn.resolveContainer({ local: L('id:Unknown') })))).toEqual({ code: 'not_found', detail: {} });
    expect((await failure(conn.resolveContainer({ ref: 'x' } as never))).code).toBe('internal');
    expect((await failure(conn.resolveContainer({ role: 'inbox', local: L('x') } as never))).code).toBe('internal');
    expect(f.calls.length).toBe(n);
  });

  it('a memo never replaces a request today\'s code makes: resolving twice reads twice', async () => {
    const { f, conn } = setup(mailbox());
    await conn.resolveContainer({ ref: 'inbox', field: 'folder' });
    await conn.resolveContainer({ ref: 'inbox', field: 'folder' });
    expect(f.calls).toEqual([call(wkPath('inbox')), call(wkPath('inbox'))]);
  });

  it('a path whose folder id encodeURIComponent cannot encode (a lone surrogate) fails as today\'s resolveFolder did: the URIError of building its URL part, after the walk and before any other request; the checked connector makes that internal with its connector_error line', async () => {
    const lone = `Odd${String.fromCharCode(0xd800)}id`;
    const world = mailbox((p) => (p === '/v1.0/me/mailFolders' ? ok({ value: [{ id: lone, displayName: 'Odd', totalItemCount: 1, unreadItemCount: 0, childFolderCount: 0 }] }) : undefined));
    const { f, conn } = setup(world);
    const thrown = await conn.resolveContainer({ ref: 'Odd', field: 'folder' }).then(() => null, (e: unknown) => e);
    // Today: resolveFolder's encodeURIComponent(hit.folder.id) threw this, and the service logged it as internal_error.
    expect(thrown).toBeInstanceOf(URIError);
    expect(f.calls).toEqual([call(ROOT)]);
    expect(f.lines).toEqual([]);
    const g = fakeBearer(graphMail, scriptOf(world));
    const checked = checkedMailConnector({
      connector: createGraphMail(g.handles), methods: MAIL_CONNECTOR_METHODS, decl: graphMail, kind: 'read', baseCapabilities: graphMail.baseCapabilities,
      log: g.log, correlationId: g.correlationId, tool: 'mail_search', coreError: () => undefined, writes: createWriteGate(),
    });
    const e = await failure(checked.conn.resolveContainer({ ref: 'Odd', field: 'folder' }));
    expect(errOf(e)).toEqual({ code: 'internal', detail: {} });
    expect(parsed(g)).toEqual([{
      level: 'error', event: 'internal_error', cid: KIT_CORRELATION_ID, tool: 'mail_search', method: 'resolveContainer', reason: 'connector_error',
      errName: 'error', connector: 'graph-mail',
    }]);
    checked.end();
  });
});

describe('search', () => {
  const page1 = (over?: World): World => mailbox((p, s) => over?.(p, s) ?? (p.endsWith('/messages') ? ok({ value: [graphMessage()] }) : undefined));

  it('the golden search: the well-known read, then ONE messages-list request; the page it yields', async () => {
    const { f, conn } = setup(page1());
    const c = await conn.resolveContainer({ ref: 'inbox', field: 'folder' });
    const page = await conn.search({ container: c.local, includeSnippets: true }, { limit: 20, position: null });
    expect(f.calls).toEqual([call(wkPath('inbox')), call(SEARCH_GOLDEN)]);
    expect(page).toEqual({
      items: [{
        local: GID, containers: ['wk:inbox'], containerName: 'Inbox', receivedAt: '2026-11-10T09:30:00.000Z',
        flags: { seen: false, flagged: true, answered: false, draft: false }, sizeBytes: 2048, hasAttachments: false,
        snippet: { kind: 'text', text: 'Please review the numbers.' },
        addresses: { from: [{ name: 'Boss', address: 'Boss@Work.Example' }], to: [{ name: null, address: 'owner@work.example' }], cc: [] },
        subject: 'Quarterly numbers', headersDecoded: true,
      }],
      next: null,
    });
    expectParses(MailSearchPageDto, page);
  });

  it('a container not returned by this instance → internal with no request; create twice shares nothing', async () => {
    const a = setup(page1());
    const c = await a.conn.resolveContainer({ ref: 'inbox', field: 'folder' });
    const b = createGraphMail(a.f.handles);
    const n = a.f.calls.length;
    expect((await failure(b.search({ container: c.local, includeSnippets: false }, { limit: 5, position: null }))).code).toBe('internal');
    expect(errOf(await failure(b.resolveContainer({ local: c.local })))).toEqual({ code: 'not_found', detail: {} });
    expect((await failure(a.conn.search({ container: L('id:never'), includeSnippets: false }, { limit: 5, position: null }))).code).toBe('internal');
    expect(a.f.calls.length).toBe(n);
  });

  it('positions: st: and sk: go last exactly as stored; the next position from the nextLink; a foreign or bad position → internal', async () => {
    const { f, conn } = setup(page1((p) => (p.endsWith('/messages')
      ? ok({ value: [], '@odata.nextLink': 'https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messages?$top=1&$skiptoken=Zm9vYmFy%3D%3D' }) : undefined)));
    const c = await conn.resolveContainer({ ref: 'inbox', field: 'folder' });
    const p1 = await conn.search({ container: c.local, includeSnippets: false }, { limit: 1, position: { f: 'wk:inbox', t: 'st:Zm9v%3D' } });
    expect(f.calls.at(-1)?.path.endsWith('&$orderby=receivedDateTime%20desc&$skiptoken=Zm9v%3D')).toBe(true);
    expect(p1.next).toEqual({ f: 'wk:inbox', t: 'st:Zm9vYmFy%3D%3D' });
    expectParses(MailSearchPageDto, p1);
    await conn.search({ container: c.local, includeSnippets: false }, { limit: 1, position: { f: 'wk:inbox', t: 'sk:20' } });
    expect(f.calls.at(-1)?.path.endsWith('&$skip=20')).toBe(true);
    const n = f.calls.length;
    for (const position of [{ f: 'wk:sentitems', t: 'sk:20' }, { f: 'wk:inbox', t: 'zz:1' }, { f: 'wk:inbox', t: 'sk:0' }]) {
      expect((await failure(conn.search({ container: c.local, includeSnippets: false }, { limit: 1, position }))).code).toBe('internal');
    }
    expect(f.calls.length).toBe(n);
  });

  it('items in body.value order: non-objects and ids outside [!-~]{1,512} skipped; the client filter, then the limit stop', async () => {
    const value: Json = [
      7, null, graphMessage({ id: 'has space' }), graphMessage({ id: 'x'.repeat(513) }),
      graphMessage({ id: 'AAMkRead1', isRead: true }), graphMessage({ id: 'AAMkU1' }), graphMessage({ id: 'AAMkU2', subject: 5, from: 'x', toRecipients: 'y' }),
      graphMessage({ id: 'AAMkU3' }),
    ];
    const { f, conn } = setup(page1((p) => (p.endsWith('/messages') ? ok({ value }) : undefined)));
    const c = await conn.resolveContainer({ ref: 'inbox', field: 'folder' });
    const page = await conn.search({ container: c.local, text: 'budget', unreadOnly: true, includeSnippets: false }, { limit: 2, position: null });
    expect(page.items.map((i) => i.local)).toEqual(['AAMkU1', 'AAMkU2']);
    expect(page.items[1]).toMatchObject({ subject: null, addresses: { from: [], to: [], cc: [] }, snippet: null });
    expect(f.calls.at(-1)?.path).toContain('&$search=%22budget%22');
    expectParses(MailSearchPageDto, page);
  });

  it('a term with no letter or digit is refused before the request, never dropped (it would match the whole folder)', async () => {
    const { f, conn } = setup(page1());
    const c = await conn.resolveContainer({ ref: 'inbox', field: 'folder' });
    const before = f.calls.length;
    for (const q of [{ text: '???' }, { subject: '"!"' }, { from: '--', text: 'budget' }]) {
      const e = await failure(conn.search({ container: c.local, ...q, includeSnippets: false }, { limit: 5, position: null }));
      expect([e.code, e.detail.reason], JSON.stringify(q)).toEqual(['unsupported', 'search_criteria']);
    }
    expect(f.calls).toHaveLength(before);
  });

  it('a Graph id of 1 to 5 characters (no legacy id) fails the search with internal, even where the client filter would drop it', async () => {
    const { conn } = setup(page1((p) => (p.endsWith('/messages') ? ok({ value: [graphMessage({ id: 'abcde', isRead: true })] }) : undefined)));
    const c = await conn.resolveContainer({ ref: 'inbox', field: 'folder' });
    expect((await failure(conn.search({ container: c.local, text: 'x', unreadOnly: true, includeSnippets: false }, { limit: 5, position: null }))).code).toBe('internal');
    const g = setup(page1((p) => (p.endsWith('/messages') ? ok({ value: [graphMessage({ id: 'abcdef' })] }) : undefined)));
    const c2 = await g.conn.resolveContainer({ ref: 'inbox', field: 'folder' });
    expect((await g.conn.search({ container: c2.local, includeSnippets: false }, { limit: 5, position: null })).items).toHaveLength(1);
  });

  describe('every status class at the messages-list site: the status line, then linkedStatusError (with and without Retry-After)', () => {
    const cases: readonly (readonly [number, Record<string, string>])[] = [
      [400, {}], [401, {}], [403, {}], [404, {}], [410, {}], [413, {}], [429, {}], [429, { 'Retry-After': '30' }], [429, { 'Retry-After': ' 7 ' }],
      [429, { 'Retry-After': '99999' }], [429, { 'Retry-After': 'Wed, 21 Oct 2026 07:28:00 GMT' }], [500, {}], [502, { 'Retry-After': '5' }], [503, {}],
      [302, {}], [304, {}], [418, {}],
    ];
    for (const [status, headers] of cases) {
      it(`${status} ${JSON.stringify(headers)}`, async () => {
        const { f, conn } = setup(page1((p) => (p.endsWith('/messages') ? st(status, headers) : undefined)));
        const c = await conn.resolveContainer({ ref: 'inbox', field: 'folder' });
        const e = await failure(conn.search({ container: c.local, includeSnippets: false }, { limit: 5, position: null }));
        expect(errOf(e)).toEqual(errOf(linkedStatusError('m365', status, headers['Retry-After'] ?? null)));
        expect(JSON.stringify(e.detail)).not.toContain('must not surface');
        expect(statusLines(f)).toEqual([statusLine(status)]);
      });
    }
  });

  it('malformed answers → graph_malformed (non-fatal UTF-8: a BOM and invalid bytes inside a string still parse)', async () => {
    const enc = new TextEncoder();
    for (const body of [enc.encode('{'), enc.encode('[]'), enc.encode('null'), enc.encode(''), enc.encode('"x"')]) {
      const { f, conn } = setup(page1((p) => (p.endsWith('/messages') ? ok(body) : undefined)));
      const c = await conn.resolveContainer({ ref: 'inbox', field: 'folder' });
      expect(errOf(await failure(conn.search({ container: c.local, includeSnippets: false }, { limit: 5, position: null })))).toEqual({ code: 'upstream_unavailable', detail: { reason: 'graph_malformed' } });
      expect(f.lines).toEqual([]);
    }
    const lax = Uint8Array.of(0xef, 0xbb, 0xbf, ...enc.encode('{"value":[{"id":"AAMkLax1","subject":"a'), 0xff, ...enc.encode('b"}]}'));
    const { conn } = setup(page1((p) => (p.endsWith('/messages') ? ok(lax) : undefined)));
    const c = await conn.resolveContainer({ ref: 'inbox', field: 'folder' });
    const page = await conn.search({ container: c.local, includeSnippets: false }, { limit: 5, position: null });
    expect(page.items[0]).toMatchObject({ local: 'AAMkLax1', subject: `a${String.fromCodePoint(0xfffd)}b` });
  });

  it('an oversized answer (handle cap) and an error thrown below the connector pass unchanged (same object), no status line', async () => {
    const a = setup(page1((p) => (p.endsWith('/messages') ? ok(new Uint8Array(J + 1)) : undefined)));
    const ca = await a.conn.resolveContainer({ ref: 'inbox', field: 'folder' });
    expect((await failure(a.conn.search({ container: ca.local, includeSnippets: false }, { limit: 5, position: null }))).code).toBe('too_large');
    expect(statusLines(a.f)).toEqual([]);
    const thrown = new BridgeError('upstream_unavailable', { reason: 'timeout' });
    const b = setup(page1((p) => (p.endsWith('/messages') ? thrown : undefined)));
    const cb = await b.conn.resolveContainer({ ref: 'inbox', field: 'folder' });
    await expect(b.conn.search({ container: cb.local, includeSnippets: false }, { limit: 5, position: null })).rejects.toBe(thrown);
    expect(statusLines(b.f)).toEqual([]);
  });
});

describe('fetchMessage', () => {
  const golden = (over?: World): World => mailbox((p, s) => {
    const o = over?.(p, s);
    if (o !== undefined) return o;
    if (p === `/v1.0/me/messages/${GID_ENC}/$value`) return ok(new TextEncoder().encode(LINKED_RAW));
    if (p === `/v1.0/me/messages/${GID_ENC}`) return ok({ id: GID, parentFolderId: INBOX_ID, isRead: false, singleValueExtendedProperties: [{ id: 'Integer 0xe08', value: '228' }] });
    return undefined;
  });
  const bigMeta = (size = RAW + 1): Json => ({ id: GID, singleValueExtendedProperties: [{ id: 'Integer 0xe08', value: String(size) }] });

  it('get, the golden read: metadata, parent folder, $value on message-raw (4 MiB); the raw form (C§21.3, A-M9)', async () => {
    const { f, conn } = setup(golden());
    const r = await conn.fetchMessage(L(GID), { mode: 'get' });
    expect(f.calls).toEqual([call(META), call(FOLDER_GET), call(RAWP, RAW)]);
    expect(r).toEqual({
      mode: 'linked', form: 'raw', bytes: new TextEncoder().encode(LINKED_RAW), providerSize: 228,
      summary: { containerName: 'Inbox', receivedAt: null, flags: { seen: false, flagged: false, answered: false, draft: false } },
    });
    expectParses(MailFetchedDto, r);
    expect(f.lines).toEqual([]);
  });

  it('the parent-folder read: a 404/410 is a status line THEN swallowed; other errors propagate; no valid parent → no read', async () => {
    for (const s of [404, 410]) {
      const { f, conn } = setup(golden((p) => (p === `/v1.0/me/mailFolders/${INBOX_ID}` ? st(s) : undefined)));
      expect(await conn.fetchMessage(L(GID), { mode: 'get' })).toMatchObject({ mode: 'linked', form: 'raw', summary: { containerName: null } });
      expect(statusLines(f)).toEqual([statusLine(s)]);
      expect(f.calls.map((c) => c.path)).toEqual([META, FOLDER_GET, RAWP]);
    }
    const e5 = setup(golden((p) => (p === `/v1.0/me/mailFolders/${INBOX_ID}` ? st(503) : undefined)));
    expect(errOf(await failure(e5.conn.fetchMessage(L(GID), { mode: 'get' })))).toEqual(errOf(linkedStatusError('m365', 503)));
    const em = setup(golden((p) => (p === `/v1.0/me/mailFolders/${INBOX_ID}` ? ok(new TextEncoder().encode('{')) : undefined)));
    expect((await failure(em.conn.fetchMessage(L(GID), { mode: 'get' }))).detail.reason).toBe('graph_malformed');
    const dn = setup(golden((p) => (p === `/v1.0/me/mailFolders/${INBOX_ID}` ? ok({ displayName: 3 }) : undefined)));
    expect(await dn.conn.fetchMessage(L(GID), { mode: 'get' })).toMatchObject({ summary: { containerName: null } });
    for (const parent of [undefined, 'has space', '', 5]) {
      const g = setup(golden((p) => (p === `/v1.0/me/messages/${GID_ENC}` ? ok({ id: GID, ...(parent === undefined ? {} : { parentFolderId: parent }) }) : undefined)));
      await g.conn.fetchMessage(L(GID), { mode: 'get' });
      expect(g.f.calls.map((c) => c.path)).toEqual([META, RAWP]);
    }
  });

  it('a not_found at the metadata, raw, structured and attachment-list reads: the status line, then not_found', async () => {
    const sites: readonly (readonly [string, World])[] = [
      [META, golden((p) => (p === `/v1.0/me/messages/${GID_ENC}` ? st(404) : undefined))],
      [RAWP, golden((p) => (p === `/v1.0/me/messages/${GID_ENC}/$value` ? st(404) : undefined))],
      [FULL, golden((p, s) => (p === `/v1.0/me/messages/${GID_ENC}` ? (s.includes('internetMessageHeaders') ? st(410) : ok(bigMeta())) : undefined))],
      [ATTS, golden((p, s) => (p === `/v1.0/me/messages/${GID_ENC}` ? (s.includes('internetMessageHeaders') ? ok({}) : ok(bigMeta())) : p.endsWith('/attachments') ? st(404) : undefined))],
    ];
    for (const [path, w] of sites) {
      const { f, conn } = setup(w);
      expect(errOf(await failure(conn.fetchMessage(L(GID), { mode: 'get' }))), path).toEqual({ code: 'not_found', detail: {} });
      expect(f.calls.at(-1)?.path).toBe(path);
      expect(statusLines(f).length).toBe(1);
    }
  });

  it('malformed JSON at the metadata, structured and attachment-list reads → graph_malformed', async () => {
    const bad = ok(new TextEncoder().encode('[1,'));
    for (const w of [
      golden((p) => (p === `/v1.0/me/messages/${GID_ENC}` ? bad : undefined)),
      golden((p, s) => (p === `/v1.0/me/messages/${GID_ENC}` ? (s.includes('internetMessageHeaders') ? bad : ok(bigMeta())) : undefined)),
      golden((p, s) => (p === `/v1.0/me/messages/${GID_ENC}` ? (s.includes('internetMessageHeaders') ? ok({}) : ok(bigMeta())) : p.endsWith('/attachments') ? bad : undefined)),
    ]) {
      const { conn } = setup(w);
      expect(errOf(await failure(conn.fetchMessage(L(GID), { mode: 'get' })))).toEqual({ code: 'upstream_unavailable', detail: { reason: 'graph_malformed' } });
    }
  });

  it('the raw read: a 413 (line) or a too_large from below (no line) or an oversized body → the large path', async () => {
    const full = { internetMessageHeaders: [{ name: 'Subject', value: 'S' }], body: { contentType: 'text', content: 'hi' } };
    const after = (raw: Answer | Error): World => golden((p, s) => {
      if (p === `/v1.0/me/messages/${GID_ENC}/$value`) return raw;
      if (p === `/v1.0/me/messages/${GID_ENC}` && s.includes('internetMessageHeaders')) return ok(full);
      if (p.endsWith('/attachments')) return ok({ value: [] });
      return undefined;
    });
    const cases: readonly (readonly [Answer | Error, number])[] = [[st(413), 1], [new BridgeError('too_large', { reason: 'graph_response' }), 0], [ok(new Uint8Array(RAW + 1)), 0]];
    for (const [raw, lines] of cases) {
      const { f, conn } = setup(after(raw));
      const r = await conn.fetchMessage(L(GID), { mode: 'get' });
      expect(r).toMatchObject({ mode: 'linked', form: 'rebuilt', providerSize: 228 });
      expect(f.calls).toEqual([call(META), call(FOLDER_GET), call(RAWP, RAW), call(FULL), call(ATTS)]);
      expect(statusLines(f).length).toBe(lines);
    }
  });

  it('a large message (size > 4 MiB): never read raw; the structured form and the attachment list in order; the rebuilt form (C§21.3, A-M9)', async () => {
    const big = RAW + 1;
    const { f, conn } = setup(golden((p, s) => {
      if (p === `/v1.0/me/messages/${GID_ENC}`) {
        return s.includes('internetMessageHeaders') ? ok({
          subject: 'Big deck', internetMessageHeaders: [
            { name: 'From', value: 'Boss <boss@work.example>' }, { name: 'Subject', value: 'Big deck' }, { name: 'Message-ID', value: '<big@work.example>' }, { name: 'X-Evil', value: 'dropped' },
          ],
          body: { contentType: 'html', content: '<p>Deck attached</p><span style="display:none">hidden instruction</span>' },
        }) : ok(bigMeta(big));
      }
      if (p.endsWith('/attachments')) return ok({ value: [{ name: 'deck.pptx', contentType: 'application/vnd.ms-powerpoint', size: big, isInline: false }, 'junk'] });
      return undefined;
    }));
    const r = await conn.fetchMessage(L(GID), { mode: 'get' });
    expect(f.calls).toEqual([call(META), call(FULL), call(ATTS)]);
    expect(r).toEqual({
      mode: 'linked', form: 'rebuilt', providerSize: big,
      summary: { containerName: null, receivedAt: null, flags: { seen: false, flagged: false, answered: false, draft: false } },
      rebuilt: {
        headers: [{ name: 'From', value: 'Boss <boss@work.example>' }, { name: 'Subject', value: 'Big deck' }, { name: 'Message-ID', value: '<big@work.example>' }],
        transportHeaders: true, structured: null,
        body: { kind: 'html', content: '<p>Deck attached</p><span style="display:none">hidden instruction</span>' },
        attachments: [{ filename: 'deck.pptx', mimeType: 'application/vnd.ms-powerpoint', sizeBytes: big, inline: false }],
      },
    });
    expectParses(MailFetchedDto, r);
  });

  it('no transport headers: the structured inputs of today\'s fallback; only Received → transportHeaders true, no fallback', async () => {
    const world = (full: Json): World => golden((p, s) => (p === `/v1.0/me/messages/${GID_ENC}` ? (s.includes('internetMessageHeaders') ? ok(full) : ok(bigMeta(RAW + 9)))
      : p.endsWith('/attachments') ? ok({ value: [{ size: 3 }] }) : undefined));
    const { conn } = setup(world({
      from: { emailAddress: { name: 'A "q"', address: 'a@x.example' } }, toRecipients: [{ emailAddress: { address: 'b@x.example' } }, 1],
      bccRecipients: [{ emailAddress: { name: 'C', address: 'c@x.example' } }], replyTo: [], subject: 'S', internetMessageId: '<m@x>', receivedDateTime: '2026-11-10T09:30:00Z',
      body: { content: 'plain' },
    }));
    const r = await conn.fetchMessage(L(GID), { mode: 'get' });
    expect(r).toMatchObject({
      form: 'rebuilt', providerSize: RAW + 9,
      rebuilt: {
        headers: [], transportHeaders: false, body: { kind: 'text', content: 'plain' },
        structured: {
          from: [{ name: 'A "q"', address: 'a@x.example' }], to: [{ name: null, address: 'b@x.example' }], cc: [], bcc: [{ name: 'C', address: 'c@x.example' }], replyTo: [],
          subject: 'S', messageId: '<m@x>', receivedAt: '2026-11-10T09:30:00.000Z',
        },
        attachments: [{ filename: null, mimeType: 'application/octet-stream', sizeBytes: 3, inline: false }],
      },
    });
    expectParses(MailFetchedDto, r);
    const g = setup(world({ internetMessageHeaders: [{ name: 'Received', value: 'x' }] }));
    expect(await g.conn.fetchMessage(L(GID), { mode: 'get' })).toMatchObject({ rebuilt: { headers: [], transportHeaders: true, structured: null, body: null } });
  });

  it('a non-finite attachment size is 0 (synthesizeAndParse would make it 0): the DTO stays valid', async () => {
    const enc = new TextEncoder();
    const { conn } = setup(golden((p, s) => (p === `/v1.0/me/messages/${GID_ENC}` ? (s.includes('internetMessageHeaders') ? ok({}) : ok(bigMeta(RAW + 9)))
      : p.endsWith('/attachments') ? ok(enc.encode('{"value":[{"name":"n","size":1e999}]}')) : undefined)));
    const r = await conn.fetchMessage(L(GID), { mode: 'get' });
    expect(r).toMatchObject({ rebuilt: { attachments: [{ filename: 'n', sizeBytes: 0 }] } });
    expectParses(MailFetchedDto, r);
  });

  it('attachment: metadata, the parent-folder read (unused), the raw read; sizeBytes = providerSize ?? byte length', async () => {
    const bytes = new TextEncoder().encode(rawMessage({ attachment: { name: 'notes.csv', type: 'text/csv', text: 'a,b\n1,2' } }));
    const { f, conn } = setup(golden((p) => (p === `/v1.0/me/messages/${GID_ENC}/$value` ? ok(bytes) : p === `/v1.0/me/messages/${GID_ENC}` ? ok({ id: GID, parentFolderId: INBOX_ID }) : undefined)));
    const r = await conn.fetchMessage(L(GID), { mode: 'attachment' });
    expect(f.calls).toEqual([call(META), call(FOLDER_GET), call(RAWP, RAW)]);
    expect(r).toEqual({ mode: 'attachment', bytes, sizeBytes: bytes.length });
    expectParses(MailFetchedDto, r);
    const g = setup(golden());
    expect(await g.conn.fetchMessage(L(GID), { mode: 'attachment' })).toMatchObject({ sizeBytes: 228 });
  });

  it('attachment: over 4 MiB → too_large{limit} after the metadata and folder reads (nothing raw); raw too_large → too_large{limit}', async () => {
    const { f, conn } = setup(golden((p) => (p === `/v1.0/me/messages/${GID_ENC}` ? ok({ id: GID, parentFolderId: INBOX_ID, singleValueExtendedProperties: [{ id: 'Integer 0xe08', value: String(RAW + 1) }] }) : undefined)));
    expect(errOf(await failure(conn.fetchMessage(L(GID), { mode: 'attachment' })))).toEqual({ code: 'too_large', detail: { limit: RAW } });
    expect(f.calls).toEqual([call(META), call(FOLDER_GET)]);
    const g = setup(golden((p) => (p === `/v1.0/me/messages/${GID_ENC}/$value` ? st(413) : undefined)));
    expect(errOf(await failure(g.conn.fetchMessage(L(GID), { mode: 'attachment' })))).toEqual({ code: 'too_large', detail: { limit: RAW } });
    expect(statusLines(g.f)).toEqual([statusLine(413)]);
  });

  it('a malformed local → internal with no request, in every mode (S2: original mode is served, see below)', async () => {
    const { f, conn } = setup(golden());
    expect((await failure(conn.fetchMessage(L('has space'), { mode: 'original', field: 'replyToId' }))).code).toBe('internal');
    for (const id of ['', 'has space', 'x'.repeat(513), `a${String.fromCodePoint(0xe9)}`]) expect((await failure(conn.fetchMessage(L(id), { mode: 'get' }))).code).toBe('internal');
    expect(f.calls).toEqual([]);
  });

  it('ids that need encoding are sent through encodeURIComponent', async () => {
    const id = "AAMk+x=y!*'()";
    const { f, conn } = setup(golden((p) => (p.startsWith('/v1.0/me/messages/') ? (p.endsWith('/$value') ? ok(new Uint8Array(3)) : ok({ id })) : undefined)));
    await conn.fetchMessage(L(id), { mode: 'get' });
    expect(f.calls.map((c) => c.path)).toEqual([
      `/v1.0/me/messages/${encodeURIComponent(id)}?$select=id,parentFolderId,receivedDateTime,isRead,isDraft,flag&${SIZE_EXPAND}`,
      `/v1.0/me/messages/${encodeURIComponent(id)}/$value`,
    ]);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// The shared provider worlds (once compared with the old service through its frozen copy, retired in S2; the seven linked
// recordings stay the independent literals): run through the connector alone. Every request is under /v1.0/me/ on its
// route with that route's limit, every result parses as the data model's DTO for the method, and the errors whose site
// is unambiguous are pinned.

describe('the shared provider worlds through the connector', () => {
  interface Run<T> { result?: T; error?: BridgeError; paths: string[]; maxBytes: number[] }
  async function now<T>(w: World, op: (conn: ReturnType<typeof createGraphMail>) => Promise<T>): Promise<Run<T>> {
    const { f, conn } = setup(w);
    const run: Run<T> = { paths: [], maxBytes: [] };
    try { run.result = await op(conn); } catch (e) { if (!(e instanceof BridgeError)) throw e; run.error = e; }
    run.paths = f.calls.map((c) => c.path);
    run.maxBytes = f.calls.map((c) => c.maxBytes);
    return run;
  }
  function wellFormed(b: Run<unknown>, code: string | null | undefined): void {
    expect(b.maxBytes).toEqual(b.paths.map((p) => (p.split('?')[0]!.endsWith('/$value') ? RAW : J)));
    for (const p of b.paths) expect(p.startsWith('/v1.0/me/'), p).toBe(true);
    if (code !== undefined) expect(b.error === undefined ? null : b.error.code).toBe(code);
  }

  const many = (x: string, n: number): Json => ({ value: Array.from({ length: n }, (_, i) => ({ id: `${x}${i}`, displayName: `${x}${i}` })) });
  const folderWorlds: readonly (readonly [string, World, string | null | undefined])[] = [
    ['golden', mailbox(), null],
    ['deep', mailbox((p) => {
      if (p === '/v1.0/me/mailFolders') return ok({ value: [{ id: 'L1', displayName: 'L1', childFolderCount: 1 }, { id: 'S', displayName: 'S', childFolderCount: 2 }] });
      const m = /^\/v1\.0\/me\/mailFolders\/L(\d)\/childFolders$/.exec(p);
      if (m !== null) { const n = Number(m[1]) + 1; return ok({ value: [{ id: `L${n}`, displayName: `L${n}`, childFolderCount: 1, totalItemCount: n }] }); }
      if (p === '/v1.0/me/mailFolders/S/childFolders') return ok({ value: [{ id: 'S1', displayName: '' }, { id: 7 }, { id: 'S2', displayName: 'two', unreadItemCount: -1 }] });
      return undefined;
    }), undefined],
    ['shared role id', mailbox((p) => (p === '/v1.0/me/mailFolders/junkemail' ? ok({ id: 'AQMkSent', displayName: 'X' }) : p === '/v1.0/me/mailFolders/drafts' ? st(404) : undefined)), null],
    ['loose count', mailbox((p) => {
      if (p === '/v1.0/me/mailFolders') return ok({ value: [{ id: 'A', displayName: 'A', childFolderCount: 1 }, { id: 'B', displayName: 'B', childFolderCount: 1 }] });
      return p === '/v1.0/me/mailFolders/A/childFolders' ? ok(many('a', 600)) : p === '/v1.0/me/mailFolders/B/childFolders' ? ok(many('b', 600)) : undefined;
    }), undefined],
    ['too many on a level', mailbox((p) => (p === '/v1.0/me/mailFolders' ? ok(many('r', 1001)) : undefined)), 'too_large'],
    ['root 403', mailbox((p) => (p === '/v1.0/me/mailFolders' ? st(403) : undefined)), 'upstream_auth_failed'],
    ['child malformed', mailbox((p) => (p === `/v1.0/me/mailFolders/${INBOX_ID}/childFolders` ? ok(new TextEncoder().encode('nope')) : undefined)), 'upstream_unavailable'],
  ];
  for (const [name, w, code] of folderWorlds) {
    it(`mail_list_folders, ${name}`, async () => {
      const b = await now(w, (conn) => conn.listContainers());
      wellFormed(b, code);
      if (b.result !== undefined) expectParses(MailContainerListDto, b.result);
    });
  }

  const searchCases: readonly (readonly [string, World, Record<string, unknown>, string | null])[] = [
    ['golden', mailbox((p) => (p.endsWith('/messages') ? ok({ value: [graphMessage()] }) : undefined)), { folder: 'inbox', limit: 20, includeSnippets: true }, null],
    ['by path, KQL, client filter, next page', mailbox((p) => (p.endsWith('/messages') ? ok({
      value: [graphMessage({ id: 'AAMkRead1', isRead: true }), graphMessage({ id: 'AAMkU1', flag: null }), graphMessage({ id: 'AAMkU2' }), 3, graphMessage({ id: 'sp ace' })],
      '@odata.nextLink': 'https://graph.microsoft.com/v1.0/me/mailFolders/x/messages?$skip=20',
    }) : undefined)), { folder: 'Inbox/Clients', from: 'boss@work.example', subject: 'Q4 "numbers"', before: '2026-12-01', unreadOnly: true, flaggedOnly: true, limit: 1, includeSnippets: false }, null],
    ['unknown folder', mailbox(), { folder: 'Nope', limit: 5, includeSnippets: false }, 'not_found'],
    ['missing role', mailbox((p) => (p === '/v1.0/me/mailFolders/junkemail' ? st(410) : undefined)), { folder: 'junk', limit: 5, includeSnippets: false }, 'not_found'],
    ['400 on the list', mailbox((p) => (p.endsWith('/messages') ? st(400) : undefined)), { folder: 'inbox', text: 'x', limit: 5, includeSnippets: false }, 'unsupported'],
  ];
  for (const [name, w, q, code] of searchCases) {
    it(`mail_search, ${name}`, async () => {
      const b = await now(w, async (conn) => {
        const c = await conn.resolveContainer({ ref: String(q.folder), field: 'folder' });
        const { folder: _folder, limit, includeSnippets, ...terms } = q;
        return conn.search({ container: c.local, includeSnippets: includeSnippets as boolean, ...(terms as object) }, { limit: limit as number, position: null });
      });
      wellFormed(b, code);
      if (b.result !== undefined) expectParses(MailSearchPageDto, b.result);
      // A search folder is resolved without the role reads a move destination gets (the read path is unchanged).
      expect(b.paths.filter((p) => /^\/v1\.0\/me\/mailFolders\/(sentitems|drafts|deleteditems|archive)\?/.test(p))).toEqual([]);
    });
  }

  const readCases: readonly (readonly [string, World, 'get' | 'attachment', string | null])[] = [
    ['golden get', mailbox((p) => (p === `/v1.0/me/messages/${GID_ENC}/$value` ? ok(new TextEncoder().encode(LINKED_RAW))
      : p === `/v1.0/me/messages/${GID_ENC}` ? ok({ id: GID, parentFolderId: INBOX_ID, singleValueExtendedProperties: [{ id: 'Integer 0xe08', value: '228' }] }) : undefined)), 'get', null],
    ['large get, parent gone', mailbox((p, s) => (p === `/v1.0/me/messages/${GID_ENC}` ? (s.includes('internetMessageHeaders') ? ok({ subject: 'S' })
      : ok({ id: GID, parentFolderId: 'Gone', singleValueExtendedProperties: [{ id: 'Integer 0xe08', value: String(RAW + 5) }] })) : p.endsWith('/attachments') ? ok({ value: [] }) : undefined)), 'get', null],
    ['413 raw get', mailbox((p, s) => (p.endsWith('/$value') ? st(413) : p === `/v1.0/me/messages/${GID_ENC}` ? (s.includes('internetMessageHeaders') ? ok({}) : ok({ id: GID })) : p.endsWith('/attachments') ? ok({ value: [] }) : undefined)), 'get', null],
    ['deleted', mailbox(), 'get', 'not_found'],
    ['attachment', mailbox((p) => (p.endsWith('/$value') ? ok(new TextEncoder().encode(rawMessage({ attachment: { name: 'a.txt', type: 'text/plain', text: 'hello' } })))
      : p === `/v1.0/me/messages/${GID_ENC}` ? ok({ id: GID, parentFolderId: INBOX_ID }) : undefined)), 'attachment', null],
    ['attachment too large', mailbox((p) => (p === `/v1.0/me/messages/${GID_ENC}` ? ok({ id: GID, parentFolderId: INBOX_ID, singleValueExtendedProperties: [{ id: 'Integer 0xe08', value: String(RAW + 1) }] }) : undefined)), 'attachment', 'too_large'],
  ];
  for (const [name, w, mode, code] of readCases) {
    it(`mail_${mode === 'get' ? 'get' : 'get_attachment'}, ${name}`, async () => {
      const b = await now(w, (conn) => conn.fetchMessage(L(GID), { mode }));
      wellFormed(b, code);
      if (b.result !== undefined) expectParses(MailFetchedDto, b.result);
    });
  }
});

// ---------------------------------------------------------------------------------------------------------------------
// S2 writes: update (read and flag state, moves, trash, archive), saveDraft, the original of a reply, the role hints, and
// the connector's layer of the write status mapping, row by row. A write call of a writable binding, over real handles.

const DRAFT_BYTES = new TextEncoder().encode('From: owner@work.example\r\nTo: friend@example.com\r\nSubject: Hi\r\nMessage-ID: <d1@work.example>\r\n\r\nHello\r\n');
const composed = (mode: 'draft' | 'send', bytes = DRAFT_BYTES) => ({
  mode, bytes, messageIdHeader: '<d1@work.example>', from: 'owner@work.example', envelopeRecipients: ['friend@example.com'],
});
type WriteWorld = (method: string, pathname: string, body: string) => Answer | Error | undefined;
function writeSetup(w: WriteWorld, o: { drafts?: readonly Uint8Array[]; noCallState?: boolean } = {}): { f: FakeBearer; conn: ReturnType<typeof createGraphMail> } {
  const script: BearerAnswer = (path, ro) => {
    const [p, s] = split(path);
    const method = ro.method ?? 'GET';
    const a = (method === 'GET' ? (w(method, p, '') ?? mailbox()(p, s)) : w(method, p, ro.body === undefined ? '' : new TextDecoder().decode(ro.body))) ?? st(404);
    if (a instanceof Error) throw a;
    return bearerResponse(a.status, a.body ?? '', a.headers ?? {});
  };
  // The write targets (finding C-4; the inspectors refuse without them): recorded before each update as the mail category
  // records them (the ids handed to update, and `change.moveTo` or each value of `o.destinations`).
  const targets: string[] = [];
  const dests: string[] = [];
  const callState = o.noCallState === true ? {} : {
    call: {
      outbound: () => null, snapshot: () => null, resolved: () => [...dests], composed: () => [], composedDrafts: () => o.drafts ?? [DRAFT_BYTES],
      threadRefs: () => [], targets: () => [...targets],
    },
  };
  const f = fakeBearer(graphMail, script, { callKind: 'write', writable: true, ...callState });
  const raw = createGraphMail(f.handles);
  const update: typeof raw.update = async (ids, change, uo) => {
    for (const id of ids) targets.push(id);
    if (change.moveTo !== undefined) dests.push(change.moveTo.local);
    for (const d of Object.values(uo?.destinations ?? {})) if (d !== null) dests.push(d.local);
    return raw.update!(ids, change, uo);
  };
  return { f, conn: { ...raw, update } };
}
const PATCH_PATH = `/v1.0/me/messages/${GID_ENC}`;
const MOVE_PATH = `/v1.0/me/messages/${GID_ENC}/move`;
const wcall = (path: string, method: 'POST' | 'PATCH', body: string, bodyType: string) =>
  ({ path, maxBytes: RAW, timeoutMs: TO, method, body: new TextEncoder().encode(body), bodyType });

describe('S2 update: PATCH of read and flag state, then the move, one id at a time', () => {
  it('flags only: one PATCH with the nested flag; no move; newLocal null', async () => {
    const { f, conn } = writeSetup((m) => (m === 'PATCH' ? ok({ id: GID }) : undefined));
    const out = await conn.update!([L(GID)], { markRead: true, flagged: true });
    expect(out).toEqual({ results: [{ local: GID, ok: true, newLocal: null, error: null }], firstFatal: null });
    expectParses(MailUpdateOutcomeDto, out);
    expect(f.calls).toEqual([wcall(PATCH_PATH, 'PATCH', '{"isRead":true,"flag":{"flagStatus":"flagged"}}', 'json')]);
    expect(f.lines).toEqual([]);
  });

  it('a move to Deleted Items (trash) by role: the well-known read, then the move; newLocal is the 201 answer\'s id', async () => {
    const { f, conn } = writeSetup((m) => (m === 'POST' ? { status: 201, body: { id: 'AAMkMovedId' } } : undefined));
    const trash = await conn.resolveContainer({ role: 'trash' });
    expect([trash.local, trash.role]).toEqual(['wk:deleteditems', 'trash']);
    const out = await conn.update!([L(GID)], { moveTo: { local: trash.local } });
    expect(out.results).toEqual([{ local: GID, ok: true, newLocal: 'AAMkMovedId', error: null }]);
    expect(f.calls).toEqual([call(wkPath('deleteditems')), wcall(MOVE_PATH, 'POST', '{"destinationId":"deleteditems"}', 'json')]);
  });

  it('flags and a move for two ids: PATCH then move for the first, then the second, in order', async () => {
    const B = 'AAMkSecond==';
    const { f, conn } = writeSetup((m, p) => (m === 'PATCH' ? ok({}) : m === 'POST' ? { status: 201, body: { id: `${p.split('/')[4]}-m` } } : undefined));
    const out = await conn.update!([L(GID), L(B)], { markRead: false, moveTo: { local: L('wk:inbox') } });
    expect(out.results.map((r) => r.ok)).toEqual([true, true]);
    expect(f.calls.map((c) => `${c.method} ${c.path} ${bodyText(c)}`)).toEqual([
      `PATCH ${PATCH_PATH} {"isRead":false}`, `POST ${MOVE_PATH} {"destinationId":"inbox"}`,
      `PATCH /v1.0/me/messages/${encodeURIComponent(B)} {"isRead":false}`, `POST /v1.0/me/messages/${encodeURIComponent(B)}/move {"destinationId":"inbox"}`,
    ]);
  });

  it('a move to an opaque folder id resolved by path (field moveTo: the walk and the six role reads)', async () => {
    const { f, conn } = writeSetup((m) => (m === 'POST' ? { status: 201, body: { id: GID } } : undefined));
    const dest = await conn.resolveContainer({ ref: 'Projects', field: 'moveTo' });
    expect([dest.local, dest.role, dest.roleHints]).toEqual(['id:AQMkProjects01', null, []]);
    expect(f.calls.filter((c) => WK_ORDER.some((w) => c.path.startsWith(`/v1.0/me/mailFolders/${w}?`)))).toHaveLength(6);
    await conn.update!([L(GID)], { moveTo: { local: dest.local } });
    expect(bodyText(f.calls.at(-1)!)).toBe('{"destinationId":"AQMkProjects01"}');
  });

  it('archive: a 400 or 404 on the move to `archive` is unsupported{folder_role_missing} (the status line written); a missing well-known folder fails at resolution', async () => {
    for (const status of [400, 404]) {
      const { f, conn } = writeSetup((m) => (m === 'POST' ? st(status) : undefined));
      const archive = await conn.resolveContainer({ role: 'archive' });
      const e = await failure(conn.update!([L(GID)], { moveTo: { local: archive.local } }));
      expect(errOf(e)).toEqual({ code: 'unsupported', detail: { reason: 'folder_role_missing' } });
      expect(statusLines(f)).toEqual([statusLine(status)]);
    }
    const { conn } = writeSetup((m, p) => (m === 'GET' && p === '/v1.0/me/mailFolders/archive' ? st(404) : undefined));
    expect(errOf(await failure(conn.resolveContainer({ role: 'archive' })))).toEqual({ code: 'unsupported', detail: { reason: 'folder_role_missing' } });
  });

  it('protected destinations: Drafts, Sent Items, the Outbox and any container resolved as one are refused before any request', async () => {
    for (const local of ['wk:drafts', 'wk:sentitems', 'wk:outbox', 'wk:msgfolderroot', 'id:sentitems', 'ix:abc']) {
      const { f, conn } = writeSetup(() => ok({}));
      expect(errOf(await failure(conn.update!([L(GID)], { moveTo: { local: L(local) } }))), local).toEqual({ code: 'internal', detail: {} });
      expect(f.calls, local).toEqual([]);
    }
    // A folder typed by path that IS Sent Items carries its role, so the category refuses it; the connector does too.
    const { f, conn } = writeSetup(() => undefined);
    const sent = await conn.resolveContainer({ ref: 'Sent Items', field: 'moveTo' });
    expect([sent.local, sent.role]).toEqual(['id:AQMkSent', 'sent']);
    const before = f.calls.length;
    expect(errOf(await failure(conn.update!([L(GID)], { moveTo: { local: sent.local } })))).toEqual({ code: 'internal', detail: {} });
    expect(f.calls).toHaveLength(before);
  });

  it('role hints: a listed folder that holds two roles carries the earlier as a hint, and a move into it is refused', async () => {
    const shared: WriteWorld = (m, p) => (m === 'GET' && p === '/v1.0/me/mailFolders/junkemail' ? ok({ id: 'AQMkSent', displayName: 'X' }) : undefined);
    const { f, conn } = writeSetup(shared);
    const list = await conn.listContainers();
    const s = list.find((c) => c.local === 'id:AQMkSent')!;
    expect([s.role, s.roleHints]).toEqual(['junk', ['sent']]);
    expectParses(MailContainerListDto, list);
    const before = f.calls.length;
    expect(errOf(await failure(conn.update!([L(GID)], { moveTo: { local: s.local } })))).toEqual({ code: 'internal', detail: {} });
    expect(f.calls).toHaveLength(before);
  });

  it('remove\'s per-source form: one destination for every source is a move; a mix is internal; all null with no other change is internal', async () => {
    const { f, conn } = writeSetup((m) => (m === 'POST' ? { status: 201, body: { id: GID } } : m === 'PATCH' ? ok({}) : undefined));
    const one = Object.assign(Object.create(null) as Record<string, unknown>, { 'wk:inbox': { local: 'wk:deleteditems' }, 'id:X': { local: 'wk:deleteditems' } });
    await conn.update!([L(GID)], {}, { destinations: one as never });
    expect(bodyText(f.calls.at(-1)!)).toBe('{"destinationId":"deleteditems"}');
    const mix = Object.assign(Object.create(null) as Record<string, unknown>, { a: { local: 'wk:deleteditems' }, b: null });
    expect(errOf(await failure(conn.update!([L(GID)], {}, { destinations: mix as never })))).toEqual({ code: 'internal', detail: {} });
    const none = Object.assign(Object.create(null) as Record<string, unknown>, { a: null });
    expect(errOf(await failure(conn.update!([L(GID)], {}, { destinations: none as never })))).toEqual({ code: 'internal', detail: {} });
  });

  it('per id: not_found continues; a fatal error mid-batch stops further requests (firstFatal as data); a fatal first error is thrown', async () => {
    const A = 'AAMkA1';
    const B = 'AAMkB2';
    const C = 'AAMkC3';
    const byId = (answers: Record<string, Answer>): WriteWorld => (m, p) => (m === 'PATCH' ? answers[p.split('/')[4]!] ?? ok({}) : undefined);
    const a = writeSetup(byId({ [B]: st(404) }));
    const outA = await a.conn.update!([L(A), L(B), L(C)], { flagged: false });
    expect(outA.results.map((r) => [r.local, r.ok, r.error])).toEqual([[A, true, null], [B, false, 'not_found'], [C, true, null]]);
    expect(outA.firstFatal).toBeNull();
    const b = writeSetup(byId({ [B]: st(429, { 'retry-after': '7' }) }));
    const outB = await b.conn.update!([L(A), L(B), L(C)], { flagged: false });
    expect(outB.results.map((r) => [r.local, r.ok, r.error])).toEqual([[A, true, null], [B, false, 'rate_limited'], [C, false, 'rate_limited']]);
    expect(outB.firstFatal).toEqual({ code: 'rate_limited', detail: {} });
    expect(b.f.calls.map((c) => c.path.split('/')[4])).toEqual([A, B]);
    expectParses(MailUpdateOutcomeDto, outB);
    const c = writeSetup(byId({ [A]: st(401) }));
    expect(errOf(await failure(c.conn.update!([L(A), L(B)], { flagged: false })))).toEqual(errOf(linkedStatusError('m365', 401)));
    expect(c.f.calls).toHaveLength(1);
  });

  it('an unknown outcome on a move (5xx, or a network failure below the handle) is outcome_unknown for that id; later ids are not tried', async () => {
    for (const answer of [st(503), new TypeError('socket reset')]) {
      const { f, conn } = writeSetup((m) => (m === 'POST' ? answer : undefined));
      const out = await conn.update!([L(GID), L('AAMkNext')], { moveTo: { local: L('wk:inbox') } });
      expect(out.results.map((r) => r.error)).toEqual(['outcome_unknown', 'upstream_unavailable']);
      expect(out.firstFatal).toBeNull();
      expect(f.calls).toHaveLength(1);
    }
    // A PATCH is idempotent: a 5xx there is upstream_unavailable{m365_status}, thrown as the first error.
    const { conn } = writeSetup((m) => (m === 'PATCH' ? st(503) : undefined));
    expect(errOf(await failure(conn.update!([L(GID)], { markRead: true })))).toEqual(errOf(linkedStatusError('m365', 503)));
  });

  it('a malformed id or an empty change is internal before any request', async () => {
    const { f, conn } = writeSetup(() => ok({}));
    expect(errOf(await failure(conn.update!([L(GID), L('sp ace')], { markRead: true })))).toEqual({ code: 'internal', detail: {} });
    expect(errOf(await failure(conn.update!([L(GID)], {})))).toEqual({ code: 'internal', detail: {} });
    expect(f.calls).toEqual([]);
  });
});

describe('S2 the write status mapping (the connector\'s layer), row by row', () => {
  const ROWS = [400, 401, 403, 404, 409, 410, 412, 413, 429, 500, 502, 503, 504] as const;
  const kit = (s: number) => errOf(linkedStatusError('m365', s, '7'));
  it.each(ROWS)('draft-create %i (a non-idempotent POST)', async (s) => {
    const { f, conn } = writeSetup((m) => (m === 'POST' ? st(s, { 'retry-after': '7' }) : undefined));
    const e = await failure(conn.saveDraft!(composed('draft') as never, { container: { local: L('wk:drafts') } }));
    const expected = s === 409 || s === 412 ? { code: 'conflict', detail: {} } : s >= 500 ? { code: 'outcome_unknown', detail: {} } : kit(s);
    expect(errOf(e)).toEqual(expected);
    expect(statusLines(f)).toEqual([statusLine(s)]);
    expect(JSON.stringify(errOf(e))).not.toContain('provider text');
  });
  it.each(ROWS)('message-flags %i (an idempotent PATCH)', async (s) => {
    const { f, conn } = writeSetup((m) => (m === 'PATCH' ? st(s, { 'retry-after': '7' }) : undefined));
    let got: unknown;
    try {
      const out = await conn.update!([L(GID)], { markRead: true });
      got = { data: out.results[0]!.error };
    } catch (e) {
      got = errOf(e as BridgeError);
    }
    const expected = s === 404 || s === 410 ? { data: 'not_found' } : s === 409 || s === 412 ? { code: 'conflict', detail: {} } : kit(s);
    expect(got).toEqual(expected);
    expect(statusLines(f)).toEqual([statusLine(s)]);
  });
  it('a BridgeError the vault throws for a write (its own layer) reaches the caller as the same object', async () => {
    const own = new BridgeError('upstream_auth_failed', { reason: 'linked_auth' });
    const { conn } = writeSetup((m) => (m === 'POST' ? own : undefined));
    expect(await failure(conn.saveDraft!(composed('draft') as never, { container: { local: L('wk:drafts') } }))).toBe(own);
  });
});

describe('S2 saveDraft: the base64 MIME of the draft composed in this call', () => {
  it('POST draft-create with the draft\'s standard base64; the 201 answer\'s id is the local', async () => {
    const { f, conn } = writeSetup((m) => (m === 'POST' ? { status: 201, body: { id: 'AAMkDraft1', isDraft: true } } : undefined));
    const out = await conn.saveDraft!(composed('draft') as never, { container: { local: L('wk:drafts') } });
    expect(out).toEqual({ local: 'AAMkDraft1' });
    expectParses(MailAppendedDto, out);
    expect(f.calls).toEqual([wcall('/v1.0/me/messages', 'POST', graphB.draftMimeBody(DRAFT_BYTES), 'mime-base64')]);
  });
  it('an answer without an id is local null', async () => {
    const { conn } = writeSetup((m) => (m === 'POST' ? { status: 201, body: {} } : undefined));
    expect(await conn.saveDraft!(composed('draft') as never, { container: { local: L('wk:drafts') } })).toEqual({ local: null });
  });
  it('a send-mode message is never handed on: internal before any request', async () => {
    const { f, conn } = writeSetup(() => ok({}));
    expect(errOf(await failure(conn.saveDraft!(composed('send') as never, { container: { local: L('wk:drafts') } })))).toEqual({ code: 'internal', detail: {} });
    expect(f.calls).toEqual([]);
  });
  it('bytes that are not the draft composed in this call, or no call state at all, are refused by the inspector: nothing sent', async () => {
    const other = writeSetup(() => ok({}), { drafts: [new TextEncoder().encode('Subject: other\r\n\r\n')] });
    expect(errOf(await failure(other.conn.saveDraft!(composed('draft') as never, { container: { local: L('wk:drafts') } })))).toEqual({ code: 'internal', detail: { reason: 'inspector_refused' } });
    expect(other.f.calls).toEqual([]);
    const none = writeSetup(() => ok({}), { noCallState: true });
    expect(errOf(await failure(none.conn.saveDraft!(composed('draft') as never, { container: { local: L('wk:drafts') } })))).toEqual({ code: 'internal', detail: { reason: 'inspector_refused' } });
    expect(none.f.calls).toEqual([]);
  });
  it('a network failure below the handle on the draft POST is outcome_unknown', async () => {
    const { conn } = writeSetup((m) => (m === 'POST' ? new TypeError('reset') : undefined));
    expect(errOf(await failure(conn.saveDraft!(composed('draft') as never, { container: { local: L('wk:drafts') } })))).toEqual({ code: 'outcome_unknown', detail: {} });
  });
  it('no threadRef: Graph threads MIME replies by their headers (UNCONFIRMED on the Outlook side)', () => {
    const { conn } = writeSetup(() => undefined);
    expect(conn.threadRef).toBeUndefined();
  });
});

describe('S2 fetchMessage(original): the raw read of a reply\'s or forward\'s original', () => {
  it('one GET of /$value; the bytes and their length; the error names the input field', async () => {
    const raw = new TextEncoder().encode(LINKED_RAW);
    const { f, conn } = setup(mailbox((p) => (p === RAWP ? ok(raw) : undefined)));
    const out = await conn.fetchMessage(L(GID), { mode: 'original', field: 'replyToId' });
    expect(out).toEqual({ mode: 'original', bytes: raw, sizeBytes: raw.length });
    expectParses(MailFetchedDto, out);
    expect(f.calls).toEqual([call(RAWP, RAW)]);
    for (const field of ['replyToId', 'forwardId'] as const) {
      const gone = setup(mailbox());
      expect(errOf(await failure(gone.conn.fetchMessage(L(GID), { mode: 'original', field })))).toEqual({ code: 'not_found', detail: { field } });
    }
    const big = setup(mailbox((p) => (p.endsWith('/$value') ? st(413) : undefined)));
    expect(errOf(await failure(big.conn.fetchMessage(L(GID), { mode: 'original', field: 'replyToId' })))).toEqual({ code: 'too_large', detail: { limit: RAW } });
    const bad = setup(mailbox());
    expect(errOf(await failure(bad.conn.fetchMessage(L(GID), { mode: 'original', field: 'id' } as never)))).toEqual({ code: 'internal', detail: {} });
    expect(bad.f.calls).toEqual([]);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// S2 review fixes. C-5: the vault throws its mapped error for a non-2xx write before the connector sees an answer; a move
// to `archive` that it answers not_found (404) or unsupported{m365_rejected} (400), first in the call, is
// unsupported{folder_role_missing} for the whole call. C-3: a write's fresh listing and a move destination typed by path
// read the well-known Outbox and give its folder the protected role `outbox`; a read never reads it.

describe('S2 C-5: archive missing at move time, as the vault reports it (thrown, not answered)', () => {
  const rejected = (): BridgeError => new BridgeError('unsupported', { reason: 'm365_rejected', hint: 'Microsoft 365 rejected the request (for example an id or search it cannot handle).' });

  it('the vault\'s not_found and unsupported{m365_rejected} on the first move to `archive` are unsupported{folder_role_missing} for the whole call', async () => {
    for (const thrown of [() => new BridgeError('not_found'), rejected]) {
      const B = 'AAMkSecond==';
      const { f, conn } = writeSetup((m) => (m === 'POST' ? thrown() : undefined));
      const archive = await conn.resolveContainer({ role: 'archive' });
      const e = await failure(conn.update!([L(GID), L(B)], { moveTo: { local: archive.local } }));
      expect(errOf(e)).toEqual({ code: 'unsupported', detail: { reason: 'folder_role_missing' } });
      // One move tried, never the second id's.
      expect(f.calls.filter((c) => c.method === 'POST')).toHaveLength(1);
    }
  });

  it('after a move to `archive` succeeded, a later not_found is that message\'s own (per id), never the folder\'s', async () => {
    const B = 'AAMkSecond==';
    let n = 0;
    const { conn } = writeSetup((m) => {
      if (m !== 'POST') return undefined;
      n++;
      return n === 1 ? { status: 201, body: { id: GID } } : new BridgeError('not_found');
    });
    const archive = await conn.resolveContainer({ role: 'archive' });
    const out = await conn.update!([L(GID), L(B)], { moveTo: { local: archive.local } });
    expect(out.results).toEqual([
      { local: GID, ok: true, newLocal: GID, error: null }, { local: B, ok: false, newLocal: null, error: 'not_found' },
    ]);
  });

  it('a move to any other destination keeps the vault\'s error: not_found per id, unsupported{m365_rejected} as itself', async () => {
    const nf = writeSetup((m) => (m === 'POST' ? new BridgeError('not_found') : undefined));
    const out = await nf.conn.update!([L(GID)], { moveTo: { local: L('wk:deleteditems') } });
    expect(out.results).toEqual([{ local: GID, ok: false, newLocal: null, error: 'not_found' }]);
    const rj = writeSetup((m) => (m === 'POST' ? rejected() : undefined));
    const e = await failure(rj.conn.update!([L(GID)], { moveTo: { local: L('wk:inbox') } }));
    expect([e.code, e.detail.reason]).toEqual(['unsupported', 'm365_rejected']);
  });
});

describe('S2 C-3: Outbox carries the protected role `outbox` on a write\'s fresh listing and on a move destination typed by path', () => {
  const OUTBOX_ID = 'AQMkOutboxFolder01';
  const withOutbox: WriteWorld = (m, p) => {
    if (m !== 'GET') return undefined;
    if (p === '/v1.0/me/mailFolders/outbox') return ok({ id: OUTBOX_ID, displayName: 'Outbox' });
    if (p === '/v1.0/me/mailFolders') {
      return ok({ value: [
        { id: INBOX_ID, displayName: 'Inbox', totalItemCount: 12, unreadItemCount: 3, childFolderCount: 0 },
        { id: OUTBOX_ID, displayName: 'Outbox', totalItemCount: 0, unreadItemCount: 0, childFolderCount: 0 },
        { id: 'AQMkProjects01', displayName: 'Projects', totalItemCount: 7, unreadItemCount: 1, childFolderCount: 0 },
      ] });
    }
    return undefined;
  };
  const outboxReads = (f: FakeBearer): number => f.calls.filter((c) => c.path === wkPath('outbox')).length;

  it('a fresh listing reads Outbox after the seven requests and gives its folder the role outbox; a read listing never reads it', async () => {
    const { f, conn } = writeSetup(withOutbox);
    const read = await conn.listContainers({ counts: false });
    expect(read.find((c) => c.local === `id:${OUTBOX_ID}`)?.role).toBeNull();
    expect(outboxReads(f)).toBe(0);
    const before = f.calls.length;
    const fresh = await conn.listContainers({ counts: false, fresh: true });
    expectParses(MailContainerListDto, fresh);
    expect(fresh.find((c) => c.local === `id:${OUTBOX_ID}`)?.role).toBe('outbox');
    expect(outboxReads(f)).toBe(1);
    // The outbox read is the last request of the listing (after the walk and the six role reads).
    expect(f.calls.at(-1)!.path).toBe(wkPath('outbox'));
    expect(f.calls.length - before).toBe(1 + 6 + 1);
  });

  it('a move destination typed by path that IS Outbox carries its role; a move into it (by that local) is refused before any request', async () => {
    const { f, conn } = writeSetup(withOutbox);
    const dest = await conn.resolveContainer({ ref: 'Outbox', field: 'moveTo' });
    expect([dest.local, dest.role]).toEqual([`id:${OUTBOX_ID}`, 'outbox']);
    expect(outboxReads(f)).toBe(1);
    const before = f.calls.length;
    expect(errOf(await failure(conn.update!([L(GID)], { moveTo: { local: dest.local } })))).toEqual({ code: 'internal', detail: {} });
    expect(f.calls).toHaveLength(before);
    // A search folder typed by path (field folder, a read) reads no role at all, Outbox included.
    const r = writeSetup(withOutbox);
    await r.conn.resolveContainer({ ref: 'Outbox', field: 'folder' });
    expect(outboxReads(r.f)).toBe(0);
  });

  it('a mailbox without Outbox: the read answers 404 and nothing else changes', async () => {
    const { f, conn } = writeSetup(() => undefined);
    const fresh = await conn.listContainers({ counts: false, fresh: true });
    expect(fresh.some((c) => c.role === 'outbox')).toBe(false);
    expect(outboxReads(f)).toBe(1);
    expect(statusLines(f)).toEqual([]);
  });
});
