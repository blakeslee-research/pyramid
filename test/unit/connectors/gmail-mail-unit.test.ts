// The gmail-mail connector (src/connectors/gmail-mail/index.ts) over REAL handles and the REAL compiled checker
// (test/kit/fake-bearer.ts): per method, the exact requests in order with their route limits and timeouts, the returned data
// (parsed with the mail model's schema for that method), the log lines (the `status` event rendered as the vault's line),
// every error site of today's Gmail service, the two fan-outs (width KIT_LIMITS.linkedConcurrency, equal to the
// declaration's request ceiling of 5, issued in index order), what happens after one request of a fan-out failed, the `archive` reference, the
// per-call memo, and the source rules C0 to C17 with zero findings. The data and paths come from today's fixtures
// (test/unit/linked/gmail.test.ts, test/unit/gateway/equivalence.test.ts gmailFake) and the recorded golden scenarios.
// S2: the writes (update through modify and trash, the archive container, saveDraft with the recorded thread, threadRef,
// the original of a reply) and the connector's layer of the write status mapping, row by row.
import { describe, expect, it } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import type { ConnectorHandles, HttpRequest, Json, LocalId } from '../../../src/gateway/contract';
import { KIT_LIMITS, linkedStatusError } from '../../../src/gateway/kit';
import { checkedMailConnector } from '../../../src/gateway/call-context';
import { createWriteGate } from '../../../src/gateway/session-scope';
import { MailConnectorErrorDto, type MailConnector } from '../../../src/categories/mail/dto';
import { MAIL_CONNECTOR_METHODS } from '../../../src/categories/mail/module';
import { gmailMailConnector, gmailMailImpl } from '../../../src/connectors/gmail-mail/index';
import { gmailMail } from '../../../src/connectors/gmail-mail/manifest';
import { bearerResponse, fakeBearer, type BearerAnswer, type BearerScript, type FakeBearerOptions } from '../../kit/fake-bearer';
import type { LinkedHttpResponse } from '../../../src/core/egress';
import { connectorRulesAll, connectorSafeProtocols, SRC_FILES } from '../../security/scan-lib';

const FILE = 'src/connectors/gmail-mail/index.ts';
const GMAIL_ACCOUNT = Object.freeze({ id: 'gmail', address: 'owner@corp.example', selfAddresses: Object.freeze([]) as readonly string[], timeZone: 'Europe/Paris' });
const ID1 = '18c2f0a1b2c3d4e5';
const ID2 = '18c2f0a1b2c3d4e6';
const J = 2_097_152;
const R = 6_291_456;
const T = 20_000;
const META = 'format=metadata&metadataHeaders=From&metadataHeaders=To&metadataHeaders=Cc&metadataHeaders=Subject&metadataHeaders=Date&metadataHeaders=Message-ID&metadataHeaders=Content-Type';
const STATUS_LINE = (status: number): string => `{"level":"warn","event":"upstream","cid":"cid-kit-0001","upstream":"gmail","reason":"status","status":${status}}`;

const LINKED_RAW = ['From: Boss <boss@work.example>', 'To: owner@work.example', 'Subject: Board deck', 'Date: Tue, 10 Nov 2026 09:30:00 +0000',
  'Message-ID: <q4@work.example>', 'MIME-Version: 1.0', 'Content-Type: text/plain; charset=utf-8', '', 'Numbers attached.', ''].join('\r\n');

const enc = new TextEncoder();
function b64u(bytes: Uint8Array, pad: boolean): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  const s = btoa(bin).replace(/\+/g, '-').replace(/\//g, '_');
  return pad ? s : s.replace(/=+$/, '');
}
const local = (s: string): LocalId => s as LocalId;

const LABELS = { labels: [
  { id: 'INBOX', name: 'INBOX', type: 'system' }, { id: 'SENT', name: 'SENT', type: 'system' }, { id: 'UNREAD', name: 'UNREAD', type: 'system' },
  { id: 'CATEGORY_PROMOTIONS', name: 'CATEGORY_PROMOTIONS', type: 'system' }, { id: 'SPAM', name: 'SPAM', type: 'system' },
  { id: 'Label_7', name: 'Clients/Acme', type: 'user' }, { id: '../evil', name: 'bad id', type: 'user' },
] };

function metadata(id: string, over: Record<string, unknown> = {}): Json {
  return <Json>{
    id, labelIds: ['INBOX', 'UNREAD', 'STARRED'], snippet: 'Lunch &amp; numbers', sizeEstimate: 3000, internalDate: '1794400000000',
    payload: { mimeType: 'multipart/mixed', headers: [
      { name: 'From', value: 'Boss <boss@corp.example>' }, { name: 'To', value: 'owner@corp.example' },
      { name: 'Subject', value: 'Plan\r\nBcc: injected@evil.example' }, { name: 'Date', value: 'Tue, 10 Nov 2026 09:30:00 +0000' },
    ] },
    ...over,
  };
}

/** A connector over real handles; `issued` records every h.http call the connector made (before the slot). */
function setup(script: BearerScript, o: FakeBearerOptions = {}) {
  const f = fakeBearer(gmailMail, script, { account: GMAIL_ACCOUNT, ...o });
  const issued: string[] = [];
  const handles: ConnectorHandles<unknown> = { ...f.handles, http: (req: HttpRequest) => { issued.push(`${req.route} ${req.path}`); return f.handles.http(req); } };
  const conn = gmailMailConnector.create(handles);
  const calls = (): string[] => f.calls.map((c) => `${c.path} ${c.maxBytes} ${c.timeoutMs}`);
  return { f, conn, issued, calls };
}

async function failure(p: Promise<unknown>): Promise<BridgeError> {
  try {
    await p;
  } catch (e) {
    if (e instanceof BridgeError) return e;
    throw e;
  }
  throw new Error('expected a BridgeError');
}
const shape = (e: BridgeError): unknown => ({ code: e.code, detail: { ...e.detail } });
const flush = async (n = 50): Promise<void> => { for (let i = 0; i < n; i++) await Promise.resolve(); };

/** A deferred answer: the request waits until release(). */
function deferred(answer: (path: string) => LinkedHttpResponse) {
  const waiting: (() => void)[] = [];
  const fn: BearerAnswer = (path) => new Promise<LinkedHttpResponse>((resolve) => { waiting.push(() => resolve(answer(path))); });
  return { fn, waiting, releaseAll: (): void => { while (waiting.length > 0) waiting.shift()!(); } };
}

const parse = {
  list: (v: unknown) => MAIL_CONNECTOR_METHODS.listContainers.output.parse(v),
  container: (v: unknown) => MAIL_CONNECTOR_METHODS.resolveContainer.output.parse(v),
  page: (v: unknown) => MAIL_CONNECTOR_METHODS.search.output.parse(v),
  fetched: (v: unknown) => MAIL_CONNECTOR_METHODS.fetchMessage.output.parse(v),
};

// ---------------------------------------------------------------------------------------------------------------------

describe('listContainers', () => {
  it('golden gmail.list_folders: the label list, then four counts in label order, each on its route with its limit', async () => {
    const counts: BearerAnswer = (path) => {
      const id = decodeURIComponent(path.split('/').pop()!);
      return bearerResponse(200, { id, messagesTotal: id === 'INBOX' ? 40 : 3, messagesUnread: id === 'INBOX' ? 5 : 0 });
    };
    const { conn, calls, f } = setup((path, o) => (path === '/gmail/v1/users/me/labels'
      ? bearerResponse(200, { labels: LABELS.labels.filter((l) => ['INBOX', 'SENT', 'SPAM', 'Label_7'].includes(l.id)) }) : counts(path, o)));
    const out = await conn.listContainers({ counts: true });
    expect(calls()).toEqual([
      `/gmail/v1/users/me/labels ${J} ${T}`, `/gmail/v1/users/me/labels/INBOX ${J} ${T}`, `/gmail/v1/users/me/labels/SENT ${J} ${T}`,
      `/gmail/v1/users/me/labels/SPAM ${J} ${T}`, `/gmail/v1/users/me/labels/Label_7 ${J} ${T}`,
    ]);
    const c = (local: string, name: string, role: string | null, messages: number | null, unseen: number | null, kind = 'label') =>
      ({ local, name, fullName: name, path: [name], kind, role, roleHints: [], selectable: true, messages, unseen });
    expect(parse.list(out)).toEqual([
      c('INBOX', 'INBOX', 'inbox', 40, 5), c('SENT', 'SENT', 'sent', 3, 0), c('SPAM', 'SPAM', 'junk', 3, 0), c('Label_7', 'Clients/Acme', null, 3, 0),
      c('*', 'All Mail', null, null, null, 'virtual'),
    ]);
    expect(f.lines).toEqual([]);
  });

  it('drops views (system labels outside the listed set) and malformed ids; type defaults to user; counts only when asked', async () => {
    const { conn, calls } = setup([bearerResponse(200, { labels: [...LABELS.labels, { id: 'X', name: 'no type' }, { id: 'Y' }, 'junk'] })]);
    const out = parse.list(await conn.listContainers());
    expect(out.map((x) => x.local)).toEqual(['INBOX', 'SENT', 'SPAM', 'Label_7', 'X', '*']);
    expect(out.every((x) => x.messages === null && x.unseen === null)).toBe(true);
    expect(calls()).toEqual([`/gmail/v1/users/me/labels ${J} ${T}`]);
  });

  it('a count answered 404 or 410 or malformed is null with no line; the 51st label is not counted; 1,001 labels → too_large, no count', async () => {
    const labels = Array.from({ length: 52 }, (_, i) => ({ id: `Label_${i}`, name: `L${i}` }));
    const { conn, calls, f } = setup((path) => {
      if (path.endsWith('/labels')) return bearerResponse(200, { labels });
      if (path.endsWith('/Label_0')) return bearerResponse(404, {});
      if (path.endsWith('/Label_1')) return bearerResponse(410, {});
      if (path.endsWith('/Label_2')) return bearerResponse(200, 'not json');
      if (path.endsWith('/Label_3')) return bearerResponse(200, [1]);
      return bearerResponse(200, { messagesTotal: 1.5, messagesUnread: 2 });
    });
    const out = parse.list(await conn.listContainers({ counts: true }));
    expect(calls().length).toBe(1 + 50);
    expect(calls().at(-1)).toBe(`/gmail/v1/users/me/labels/Label_49 ${J} ${T}`);
    expect(out.slice(0, 5).map((x) => [x.messages, x.unseen])).toEqual([[null, null], [null, null], [null, null], [null, null], [null, 2]]);
    expect(out.slice(50, 52).map((x) => x.unseen)).toEqual([null, null]);
    expect(f.lines).toEqual([]);

    const many = Array.from({ length: 1001 }, (_, i) => ({ id: `Label_${i}`, name: `L${i}` }));
    const big = setup([bearerResponse(200, { labels: many })]);
    expect(shape(await failure(big.conn.listContainers({ counts: true })))).toEqual({ code: 'too_large', detail: { reason: 'too_many_folders', limit: 1000 } });
    expect(big.calls().length).toBe(1);
    // 1,000 kept labels are fine (the system filter runs first).
    const ok = setup([bearerResponse(200, { labels: [...many.slice(0, 1000), { id: 'UNREAD', name: 'UNREAD', type: 'system' }] })]);
    expect((await ok.conn.listContainers()).length).toBe(1001);
  });

  it('the 5 s reserve: under it no count request is made (counts null); at exactly 5 s the request goes out', async () => {
    const short = setup([bearerResponse(200, { labels: LABELS.labels.slice(0, 2) })], { deadlineMs: 4_999 });
    expect(parse.list(await short.conn.listContainers({ counts: true })).map((x) => x.messages)).toEqual([null, null, null]);
    expect(short.calls().length).toBe(1);
    const edge = setup((p) => (p.endsWith('/labels') ? bearerResponse(200, { labels: LABELS.labels.slice(0, 1) }) : bearerResponse(200, { messagesTotal: 1 })), { deadlineMs: 5_000 });
    expect(parse.list(await edge.conn.listContainers({ counts: true })).at(0)?.messages).toBe(1);
    expect(edge.calls().length).toBe(2);
  });

  it('fan-out: five count requests issued at once in label order (the width), all five reach the transport at once (the declaration\'s ceiling is the width: nothing waits)', async () => {
    expect(gmailMail.limits.concurrency).toBe(KIT_LIMITS.linkedConcurrency);
    expect(gmailMail.limits.concurrency).toBe(5);
    const labels = Array.from({ length: 7 }, (_, i) => ({ id: `Label_${i}`, name: `L${i}` }));
    const d = deferred(() => bearerResponse(200, { messagesTotal: 1, messagesUnread: 0 }));
    const { conn, calls, issued, f } = setup((path, o) => (path.endsWith('/labels') ? bearerResponse(200, { labels }) : d.fn(path, o)));
    const p = conn.listContainers({ counts: true });
    await flush();
    expect(issued.slice(1)).toEqual([0, 1, 2, 3, 4].map((i) => `label /gmail/v1/users/me/labels/Label_${i}`));
    expect(calls().slice(1).map((c) => c.split(' ')[0])).toEqual([0, 1, 2, 3, 4].map((i) => `/gmail/v1/users/me/labels/Label_${i}`));
    // The reserve is read when a worker claims a label: labels claimed after the clock passed it are not counted.
    f.clock.advance(116_000);   // 4 s left: under the reserve, still before the handles' deadline
    while (d.waiting.length > 0) { d.releaseAll(); await flush(); }
    const out = parse.list(await p);
    expect(calls().slice(1).map((c) => c.split(' ')[0])).toEqual([0, 1, 2, 3, 4].map((i) => `/gmail/v1/users/me/labels/Label_${i}`));
    expect(out.map((x) => x.messages)).toEqual([1, 1, 1, 1, 1, null, null, null]);
  });

  it('a count answered with another status: the status line, then the vault error; the first failure rejects the listing', async () => {
    const { conn, f } = setup((path) => {
      if (path.endsWith('/labels')) return bearerResponse(200, LABELS);
      return path.endsWith('/SENT') ? bearerResponse(503, {}) : bearerResponse(200, { messagesTotal: 1 });
    });
    const e = await failure(conn.listContainers({ counts: true }));
    expect(shape(e)).toEqual(shape(linkedStatusError('gmail', 503, null)));
    expect(f.lines).toEqual([STATUS_LINE(503)]);
  });
});

describe('resolveContainer', () => {
  it('All Mail, role keywords (any case, trimmed) resolve with no request; the archive reference is not_found{field} with no request and no hint', async () => {
    const { conn, calls } = setup([]);
    expect(parse.container(await conn.resolveContainer({ ref: ' All Mail ', field: 'folder' }))).toMatchObject({ local: '*', kind: 'virtual', name: 'All Mail' });
    expect(parse.container(await conn.resolveContainer({ ref: 'all', field: 'folder' }))).toMatchObject({ local: '*' });
    expect(parse.container(await conn.resolveContainer({ ref: 'Inbox', field: 'folder' }))).toEqual({
      local: 'INBOX', name: 'INBOX', fullName: 'INBOX', path: ['INBOX'], kind: 'label', role: 'inbox', roleHints: [], selectable: true, messages: null, unseen: null,
    });
    expect(parse.container(await conn.resolveContainer({ ref: 'JUNK', field: 'folder' }))).toMatchObject({ local: 'SPAM', name: 'SPAM', role: 'junk' });
    expect(parse.container(await conn.resolveContainer({ ref: 'drafts', field: 'folder' }))).toMatchObject({ local: 'DRAFT', role: 'drafts' });
    const archive = await failure(conn.resolveContainer({ ref: ' Archive', field: 'moveTo' }));
    expect(shape(archive)).toEqual({ code: 'not_found', detail: { field: 'moveTo' } });
    expect(calls()).toEqual([]);
  });

  it('other references: one label list, then name, then id, then the lower-cased name (today\'s order); none → not_found{field}', async () => {
    const labels = { labels: [
      { id: 'Label_1', name: 'Work', type: 'user' }, { id: 'Work', name: 'Other', type: 'user' },
      { id: 'Label_2', name: 'Label_3', type: 'user' }, { id: 'Label_3', name: 'Third', type: 'user' },
      { id: 'Label_4', name: 'MiXeD', type: 'user' }, { id: 'mixed', name: 'id only', type: 'user' },
      { id: 'UNREAD', name: 'UNREAD', type: 'system' },
    ] };
    const name = setup([bearerResponse(200, labels)]);
    expect((await name.conn.resolveContainer({ ref: 'Work', field: 'folder' })).local).toBe('Label_1');           // name before id
    expect(name.calls()).toEqual([`/gmail/v1/users/me/labels ${J} ${T}`]);
    expect((await setup([bearerResponse(200, labels)]).conn.resolveContainer({ ref: 'Label_3', field: 'folder' })).local).toBe('Label_2');   // name before id
    expect((await setup([bearerResponse(200, labels)]).conn.resolveContainer({ ref: 'Third', field: 'folder' })).local).toBe('Label_3');
    expect((await setup([bearerResponse(200, labels)]).conn.resolveContainer({ ref: 'mixed', field: 'folder' })).local).toBe('mixed');      // id before lower-cased name
    const ci = parse.container(await setup([bearerResponse(200, labels)]).conn.resolveContainer({ ref: 'MIXED', field: 'folder' }));
    expect(ci).toMatchObject({ local: 'Label_4', name: 'MiXeD', fullName: 'MiXeD', path: ['MiXeD'], kind: 'label', role: null });
    expect((await setup([bearerResponse(200, labels)]).conn.resolveContainer({ ref: 'UNREAD', field: 'folder' })).local).toBe('UNREAD');  // no system filter
    expect(shape(await failure(setup([bearerResponse(200, labels)]).conn.resolveContainer({ ref: 'Nope', field: 'folder' })))).toEqual({ code: 'not_found', detail: { field: 'folder' } });
    // Inherited names are not role keywords (today's plain lookup answered them; see the report): a label list is read.
    const ctor = setup([bearerResponse(200, labels)]);
    expect(shape(await failure(ctor.conn.resolveContainer({ ref: 'constructor', field: 'folder' })))).toEqual({ code: 'not_found', detail: { field: 'folder' } });
    expect(ctor.calls().length).toBe(1);
  });

  it('{role}: the role label, archive the virtual archive container (S2); {local}: the memo, else a role label or *, else not_found; all with no request', async () => {
    const { conn, calls } = setup([bearerResponse(200, LABELS)]);
    expect((await conn.resolveContainer({ role: 'trash' })).local).toBe('TRASH');
    expect((await conn.resolveContainer({ role: 'archive' })).local).toBe('~archive');
    expect((await conn.resolveContainer({ local: local('SENT') })).name).toBe('SENT');
    expect((await conn.resolveContainer({ local: local('*') })).name).toBe('All Mail');
    expect(shape(await failure(conn.resolveContainer({ local: local('Label_7') })))).toEqual({ code: 'not_found', detail: {} });
    expect(calls()).toEqual([]);
    await conn.resolveContainer({ ref: 'Clients/Acme', field: 'folder' });
    expect((await conn.resolveContainer({ local: local('Label_7') })).name).toBe('Clients/Acme');
    // The label list is read once per call.
    await conn.listContainers();
    expect(calls()).toEqual([`/gmail/v1/users/me/labels ${J} ${T}`]);
  });

  it('a label list answered with a status or malformed JSON', async () => {
    for (const [res, want, lines] of [
      [bearerResponse(403, {}), shape(linkedStatusError('gmail', 403, null)), [STATUS_LINE(403)]],
      [bearerResponse(200, '{"labels": ['), { code: 'upstream_unavailable', detail: { reason: 'gmail_malformed' } }, []],
      [bearerResponse(200, '[]'), { code: 'upstream_unavailable', detail: { reason: 'gmail_malformed' } }, []],
    ] as const) {
      const { conn, f } = setup([res]);
      expect(shape(await failure(conn.resolveContainer({ ref: 'Clients/Acme', field: 'folder' })))).toEqual(want);
      expect(f.lines).toEqual(lines);
    }
  });
});

describe('search', () => {
  const golden = (): BearerScript => (path) => {
    if (path.startsWith('/gmail/v1/users/me/messages?')) return bearerResponse(200, { messages: [{ id: ID1 }] });
    return bearerResponse(200, {
      id: ID1, labelIds: ['INBOX', 'UNREAD'], snippet: 'Numbers attached.', sizeEstimate: 3000, internalDate: '1794400000000',
      payload: { mimeType: 'text/plain', headers: [
        { name: 'From', value: 'Boss <boss@corp.example>' }, { name: 'To', value: 'owner@corp.example' },
        { name: 'Subject', value: 'Board deck' }, { name: 'Date', value: 'Tue, 10 Nov 2026 09:30:00 +0000' },
      ] },
    });
  };

  it('golden gmail.search: the page, then one metadata read; block-form envelopes', async () => {
    const { conn, calls, f } = setup(golden());
    const c = await conn.resolveContainer({ ref: 'inbox', field: 'folder' });
    const page = parse.page(await conn.search({ container: c.local, includeSnippets: true }, { limit: 20, position: null }));
    expect(calls()).toEqual([`/gmail/v1/users/me/messages?maxResults=20&labelIds=INBOX ${J} ${T}`, `/gmail/v1/users/me/messages/${ID1}?${META} ${J} ${T}`]);
    const block = 'From: Boss <boss@corp.example>\r\nTo: owner@corp.example\r\nSubject: Board deck\r\nDate: Tue, 10 Nov 2026 09:30:00 +0000';
    expect(page).toEqual({ next: null, items: [{
      local: ID1, containers: ['INBOX', 'UNREAD'], containerName: 'INBOX', receivedAt: '2026-11-11T12:26:40.000Z',
      flags: { seen: false, flagged: false, answered: false, draft: false }, sizeBytes: 3000, hasAttachments: null,
      snippet: { kind: 'text', text: 'Numbers attached.' }, headerBlock: enc.encode(block),
    }] });
    expect(block.length).toBe(114);
    expect(f.lines).toEqual([]);
  });

  it('today\'s query terms and key order; non-hex ids dropped; a 404 hit skipped silently; the page token; snippet still escaped', async () => {
    const c2 = setup((path) => {
      if (path.endsWith('/labels')) return bearerResponse(200, LABELS);
      if (path.startsWith('/gmail/v1/users/me/messages?')) return bearerResponse(200, { messages: [{ id: ID1 }, { id: ID2 }, { id: 'NOT-HEX' }, 7, { id: 'abcdef' }], nextPageToken: '0987654321' });
      if (path.includes(ID2)) return bearerResponse(404, {});
      if (path.includes('abcdef')) return bearerResponse(410, {});
      return bearerResponse(200, metadata(ID1));
    });
    const c = await c2.conn.resolveContainer({ ref: 'Clients/Acme', field: 'folder' });
    const page = parse.page(await c2.conn.search({
      container: c.local, from: 'boss "x" (y)', subject: 'plan', text: 'q4 budget', since: '2026-11-01', before: '2026-11-15',
      unreadOnly: true, flaggedOnly: true, includeSnippets: true,
    }, { limit: 3, position: null }));
    const q = `from:"boss x (y)" subject:"plan" "q4 budget" after:${Date.UTC(2026, 10, 1) / 1000 - 1} before:${Date.UTC(2026, 10, 15) / 1000} is:unread is:starred`;
    expect(c2.calls()).toEqual([
      `/gmail/v1/users/me/labels ${J} ${T}`,
      `/gmail/v1/users/me/messages?maxResults=3&labelIds=Label_7&q=${encodeURIComponent(q)} ${J} ${T}`,
      `/gmail/v1/users/me/messages/${ID1}?${META} ${J} ${T}`, `/gmail/v1/users/me/messages/${ID2}?${META} ${J} ${T}`,
      `/gmail/v1/users/me/messages/abcdef?${META} ${J} ${T}`,
    ]);
    expect(page.items.map((x) => x.local)).toEqual([ID1]);
    expect(page.items.at(0)).toMatchObject({ containerName: 'Clients/Acme', hasAttachments: true, snippet: { kind: 'text', text: 'Lunch &amp; numbers' }, flags: { seen: false, flagged: true } });
    expect(page.next).toEqual({ f: 'Label_7', t: '0987654321' });
    expect(c2.f.lines).toEqual([]);   // the two absent hits write no line

    // Page 2 carries the token; All Mail searches without a label; a token that is not Gmail's form is never produced.
    const p2 = setup([bearerResponse(200, { nextPageToken: 'bad token!' })]);
    const all = await p2.conn.resolveContainer({ ref: 'All Mail', field: 'folder' });
    expect(parse.page(await p2.conn.search({ container: all.local, includeSnippets: false }, { limit: 5, position: { f: '*', t: 'tok_-9' } }))).toEqual({ items: [], next: null });
    expect(p2.calls()).toEqual([`/gmail/v1/users/me/messages?maxResults=5&pageToken=tok_-9 ${J} ${T}`]);
  });

  it('includeSnippets false, odd metadata (no payload, malformed, non-object JSON → skipped), sizes and dates', async () => {
    const { conn, f } = setup((path) => {
      if (path.startsWith('/gmail/v1/users/me/messages?')) return bearerResponse(200, { messages: [{ id: 'aaaaaa' }, { id: 'bbbbbb' }, { id: 'cccccc' }, { id: 'dddddd' }] });
      if (path.includes('aaaaaa')) return bearerResponse(200, { id: 'aaaaaa', sizeEstimate: -1, internalDate: 'x', labelIds: [1, 'DRAFT'] });
      if (path.includes('bbbbbb')) return bearerResponse(200, 'oops');
      if (path.includes('cccccc')) return bearerResponse(200, '"str"');
      return bearerResponse(200, metadata('dddddd', { internalDate: 9_000_000_000_000_000, sizeEstimate: 1.5 }));
    });
    const c = await conn.resolveContainer({ ref: 'sent', field: 'folder' });
    const page = parse.page(await conn.search({ container: c.local, includeSnippets: false }, { limit: 50, position: null }));
    expect(page.items.map((x) => x.local)).toEqual(['aaaaaa', 'dddddd']);
    expect(page.items.at(0)).toMatchObject({ sizeBytes: null, receivedAt: null, snippet: null, hasAttachments: null, flags: { seen: true, draft: true }, headerBlock: new Uint8Array(0) });
    // internalDate above 8.64e15: today the fallback was only computed without a Date header; here it is null (see the report).
    expect(page.items.at(1)).toMatchObject({ receivedAt: null, sizeBytes: null });
    expect(f.lines).toEqual([]);
  });

  it('fan-out: five metadata reads issued at once in index order, all five reach the transport at once (the ceiling is the width), the rest in order; items in index order', async () => {
    const ids = Array.from({ length: 8 }, (_, i) => `aaaaa${i}`);
    const d = deferred((path) => bearerResponse(200, metadata(path.split('/').pop()!.split('?')[0]!)));
    const { conn, calls, issued } = setup((path, o) => (path.startsWith('/gmail/v1/users/me/messages?')
      ? bearerResponse(200, { messages: ids.map((id) => ({ id })) }) : d.fn(path, o)));
    const c = await conn.resolveContainer({ ref: 'inbox', field: 'folder' });
    const p = conn.search({ container: c.local, includeSnippets: false }, { limit: 50, position: null });
    await flush();
    expect(issued.slice(1).map((x) => x.split('?')[0])).toEqual(ids.slice(0, KIT_LIMITS.linkedConcurrency).map((id) => `message /gmail/v1/users/me/messages/${id}`));
    expect(KIT_LIMITS.linkedConcurrency).toBe(5);
    expect(gmailMail.limits.concurrency).toBe(KIT_LIMITS.linkedConcurrency);
    expect(calls().slice(1).map((x) => x.split('?')[0])).toEqual(ids.slice(0, 5).map((id) => `/gmail/v1/users/me/messages/${id}`));
    // Answer in REVERSE order of arrival: the items keep index order.
    while (d.waiting.length > 0) { d.waiting.pop()!(); await flush(); }
    const page = parse.page(await p);
    expect(calls().slice(1).map((x) => x.split('?')[0])).toEqual(ids.map((id) => `/gmail/v1/users/me/messages/${id}`));
    expect(page.items.map((x) => x.local)).toEqual(ids);
  });

  it('a hit answered with another status: one status line and the vault error; what is requested after the failure (pinned)', async () => {
    const ids = Array.from({ length: 8 }, (_, i) => `bbbbb${i}`);
    const script: BearerScript = (path) => {
      if (path.startsWith('/gmail/v1/users/me/messages?')) return bearerResponse(200, { messages: ids.map((id) => ({ id })) });
      return path.includes('bbbbb1') ? bearerResponse(500, {}, { 'retry-after': '7' }) : bearerResponse(200, metadata('bbbbb0'));
    };
    // Handles still open (nothing ends the call): like today's mapLimit, the other workers keep claiming ids, so every
    // id is requested; the search rejects with the first failure, and only that one status line is written.
    const open = setup(script);
    const c = await open.conn.resolveContainer({ ref: 'inbox', field: 'folder' });
    const e = await failure(open.conn.search({ container: c.local, includeSnippets: false }, { limit: 50, position: null }));
    await flush(200);
    expect(shape(e)).toEqual(shape(linkedStatusError('gmail', 500, '7')));
    expect(e.detail).toEqual({ reason: 'gmail_status', hint: 'Gmail is temporarily unavailable; retry later.' });
    expect(open.calls().length).toBe(1 + 8);
    expect(open.f.lines).toEqual([STATUS_LINE(500)]);
    // The call path ends the handles when the operation settles (runLinkedMailCall's finally): every later claim is
    // refused, never sent (declared difference D-DANGLE), with the handle's `ended` refusal line.
    // Real timing: the five workers' reads all in flight at once (the declaration's ceiling of 5 is the width); the second
    // read fails first.
    const held = new Map<string, () => void>();
    const ended = setup((path) => {
      if (path.startsWith('/gmail/v1/users/me/messages?')) return bearerResponse(200, { messages: ids.map((id) => ({ id })) });
      const id = path.split('/').pop()!.split('?')[0]!;
      return new Promise<LinkedHttpResponse>((resolve) => { held.set(id, () => resolve(id === 'bbbbb1' ? bearerResponse(500, {}) : bearerResponse(200, metadata(id)))); });
    });
    const c2 = await ended.conn.resolveContainer({ ref: 'inbox', field: 'folder' });
    const p2 = failure(ended.conn.search({ container: c2.local, includeSnippets: false }, { limit: 50, position: null }).finally(() => ended.f.end()));
    await flush();
    expect([...held.keys()]).toEqual(['bbbbb0', 'bbbbb1', 'bbbbb2', 'bbbbb3', 'bbbbb4']);
    expect(ended.issued.slice(1).map((x) => x.split('?')[0]!.split('/').pop())).toEqual(['bbbbb0', 'bbbbb1', 'bbbbb2', 'bbbbb3', 'bbbbb4']);
    held.get('bbbbb1')!();
    const e2 = await p2;
    for (const id of ['bbbbb0', 'bbbbb2', 'bbbbb3']) held.get(id)!();
    await flush(200);
    expect(shape(e2)).toEqual(shape(linkedStatusError('gmail', 500, null)));
    // All five reads were sent before the failure, as today's five workers' were; the three ids claimed after the call
    // ended (by the workers whose reads were answered later) are refused by the closed handles and never sent.
    expect(ended.calls().map((x) => x.split('?')[0]!.split('/').pop())).toEqual(['messages', 'bbbbb0', 'bbbbb1', 'bbbbb2', 'bbbbb3', 'bbbbb4']);
    expect(ended.issued.slice(1).map((x) => x.split('?')[0]!.split('/').pop())).toEqual(['bbbbb0', 'bbbbb1', 'bbbbb2', 'bbbbb3', 'bbbbb4', 'bbbbb5', 'bbbbb6', 'bbbbb7']);
    expect(ended.f.lines).toEqual([
      STATUS_LINE(500),
      '{"level":"warn","event":"upstream","cid":"cid-kit-0001","code":"session_closed","reason":"ended"}',
    ]);
  });

  it('the page request answered with a status or malformed JSON; a container not resolved in this call or a bad position → internal, no request', async () => {
    const st = setup([bearerResponse(429, {})]);
    const c = await st.conn.resolveContainer({ ref: 'inbox', field: 'folder' });
    expect(shape(await failure(st.conn.search({ container: c.local, includeSnippets: false }, { limit: 1, position: null })))).toEqual(shape(linkedStatusError('gmail', 429, null)));
    expect(st.f.lines).toEqual([STATUS_LINE(429)]);
    const bad = setup([bearerResponse(200, 'nope')]);
    await bad.conn.resolveContainer({ ref: 'inbox', field: 'folder' });
    expect(shape(await failure(bad.conn.search({ container: local('INBOX'), includeSnippets: false }, { limit: 1, position: null })))).toEqual({ code: 'upstream_unavailable', detail: { reason: 'gmail_malformed' } });
    const none = setup([]);
    expect((await failure(none.conn.search({ container: local('INBOX'), includeSnippets: false }, { limit: 1, position: null }))).code).toBe('internal');
    await none.conn.resolveContainer({ ref: 'inbox', field: 'folder' });
    for (const page of [{ limit: 0, position: null }, { limit: 51, position: null }, { limit: 1, position: { f: 'SENT', t: 'x' } }, { limit: 1, position: { f: 'INBOX', t: 'a b' } }, { limit: 1, position: { f: 'INBOX', uv: 1, u: 2 } }]) {
      expect((await failure(none.conn.search({ container: local('INBOX'), includeSnippets: false }, page as never))).code).toBe('internal');
    }
    expect(none.calls()).toEqual([]);
  });
});

describe('fetchMessage', () => {
  const rawBytes = enc.encode(LINKED_RAW);
  const minimalOf = (size: number | null, labelIds: unknown = ['INBOX'], over: Record<string, unknown> = {}) =>
    bearerResponse(200, <Json>{ id: ID1, labelIds, ...(size === null ? {} : { sizeEstimate: size }), ...over });

  it('golden gmail.get: minimal then raw (padded and unpadded base64url), the raw form with the summary', async () => {
    expect(rawBytes.byteLength).toBe(228);
    for (const pad of [true, false]) {
      const { conn, calls, f } = setup([minimalOf(228), bearerResponse(200, { raw: b64u(rawBytes, pad) })]);
      const got = parse.fetched(await conn.fetchMessage(local(ID1), { mode: 'get' }));
      expect(calls()).toEqual([`/gmail/v1/users/me/messages/${ID1}?format=minimal ${J} ${T}`, `/gmail/v1/users/me/messages/${ID1}?format=raw ${R} ${T}`]);
      expect(got).toEqual({ mode: 'linked', form: 'raw', bytes: rawBytes, providerSize: 228,
        summary: { containerName: 'INBOX', receivedAt: null, flags: { seen: true, flagged: false, answered: false, draft: false } } });
      expect(f.lines).toEqual([]);
    }
    // Padding: messages of 229 and 230 bytes need one and two '=' in Gmail's padded form; both forms decode alike.
    for (const extra of ['x', 'xy']) {
      const bytes = enc.encode(LINKED_RAW + extra);
      expect(b64u(bytes, true)).toMatch(extra === 'x' ? /[^=]==$/ : /[^=]=$/);
      for (const pad of [true, false]) {
        const { conn } = setup([minimalOf(bytes.byteLength), bearerResponse(200, { raw: b64u(bytes, pad) })]);
        expect(parse.fetched(await conn.fetchMessage(local(ID1), { mode: 'get' }))).toMatchObject({ form: 'raw', bytes });
        const a = setup([minimalOf(bytes.byteLength), bearerResponse(200, { raw: b64u(bytes, pad) })]);
        expect(parse.fetched(await a.conn.fetchMessage(local(ID1), { mode: 'attachment' }))).toEqual({ mode: 'attachment', bytes, sizeBytes: bytes.byteLength });
      }
    }
  });

  it('the summary: the first location label, else All Mail; flags; internalDate; no size → raw read', async () => {
    const { conn } = setup([minimalOf(null, ['STARRED', 'TRASH', 'SENT', 'UNREAD', 'DRAFT'], { internalDate: 1794400000000 }), bearerResponse(200, { raw: b64u(rawBytes, false) })]);
    expect(parse.fetched(await conn.fetchMessage(local(ID1), { mode: 'get' }))).toMatchObject({ form: 'raw', providerSize: null,
      summary: { containerName: 'SENT', receivedAt: '2026-11-11T12:26:40.000Z', flags: { seen: false, flagged: true, answered: false, draft: true } } });
    const none = setup([minimalOf(5, 'x'), bearerResponse(200, { raw: b64u(rawBytes, false) })]);
    expect(parse.fetched(await none.conn.fetchMessage(local(ID1), { mode: 'get' }))).toMatchObject({ summary: { containerName: 'All Mail' }, providerSize: 5 });
  });

  it('today\'s size rule: at most 4 MiB → raw; above → the full form on route message-raw, never raw', async () => {
    const at = setup([minimalOf(KIT_LIMITS.fullParseMaxBytes), bearerResponse(200, { raw: b64u(rawBytes, false) })]);
    expect((await at.conn.fetchMessage(local(ID1), { mode: 'get' })).mode).toBe('linked');
    expect(at.calls().at(1)).toBe(`/gmail/v1/users/me/messages/${ID1}?format=raw ${R} ${T}`);
    const big = KIT_LIMITS.fullParseMaxBytes + 1;
    const latin1 = new Uint8Array([0x43, 0x61, 0x66, 0xe9]);
    const fullBody = { payload: {
      mimeType: 'multipart/mixed',
      headers: [{ name: 'From', value: 'boss@corp.example' }, { name: 'Subject', value: 'Big' }, { name: 'X-Other', value: 'drop' }, { name: 'DATE', value: 'Tue' }, { value: 'v' }],
      parts: [
        { mimeType: 'text/plain', headers: [{ name: 'Content-Type', value: 'text/plain; charset="iso-8859-1"' }], body: { data: b64u(latin1, true) } },
        { mimeType: 'TEXT/HTML', headers: [], body: { data: b64u(enc.encode('<p>Hi</p>'), false) } },
        { mimeType: 'application/pdf', filename: 'report.pdf', headers: [{ name: 'Content-Disposition', value: 'INLINE; x' }], body: { attachmentId: 'ANGjdJ', size: big } },
        { mimeType: 'image/png', filename: '', headers: [], body: { attachmentId: 'Z', size: 'n' } },
      ],
    } };
    const { conn, calls, f } = setup([minimalOf(big), bearerResponse(200, fullBody as unknown as Json)]);
    const got = parse.fetched(await conn.fetchMessage(local(ID1), { mode: 'get' }));
    expect(calls()).toEqual([`/gmail/v1/users/me/messages/${ID1}?format=minimal ${J} ${T}`, `/gmail/v1/users/me/messages/${ID1}?format=full ${R} ${T}`]);
    expect(got).toEqual({ mode: 'linked', form: 'rebuilt', providerSize: big,
      summary: { containerName: 'INBOX', receivedAt: null, flags: { seen: true, flagged: false, answered: false, draft: false } },
      rebuilt: {
        headers: [{ name: 'From', value: 'boss@corp.example' }, { name: 'Subject', value: 'Big' }, { name: 'DATE', value: 'Tue' }],
        transportHeaders: true, structured: null,
        body: { kind: 'html', content: '<p>Hi</p>' },
        attachments: [{ filename: 'report.pdf', mimeType: 'application/pdf', sizeBytes: big, inline: true }, { filename: null, mimeType: 'image/png', sizeBytes: 0, inline: false }],
      } });
    expect(f.lines).toEqual([]);
    // Text only: decoded with its charset.
    const textOnly = { payload: { headers: [], parts: [fullBody.payload.parts[0]] } };
    const t = setup([minimalOf(big), bearerResponse(200, textOnly as unknown as Json)]);
    expect(parse.fetched(await t.conn.fetchMessage(local(ID1), { mode: 'get' }))).toMatchObject({
      rebuilt: { body: { kind: 'text', content: `Caf${String.fromCodePoint(0xe9)}` }, headers: [], attachments: [] },
    });
  });

  it('the raw read: a 413 (line) or an egress too_large → the full form; decoded over 4 MiB → the full form; bad base64 or JSON → gmail_malformed', async () => {
    const fullOk = bearerResponse(200, { payload: {} });
    const s413 = setup([minimalOf(10), bearerResponse(413, {}), fullOk]);
    expect(parse.fetched(await s413.conn.fetchMessage(local(ID1), { mode: 'get' }))).toMatchObject({ form: 'rebuilt', rebuilt: { body: null, headers: [] } });
    expect(s413.calls().map((c) => c.split('format=')[1])).toEqual([`minimal ${J} ${T}`, `raw ${R} ${T}`, `full ${R} ${T}`]);
    expect(s413.f.lines).toEqual([STATUS_LINE(413)]);
    const egress = new BridgeError('too_large', { reason: 'gmail_response' });
    const eg = setup([minimalOf(10), egress, fullOk]);
    expect((parse.fetched(await eg.conn.fetchMessage(local(ID1), { mode: 'get' })) as { form: string }).form).toBe('rebuilt');
    expect(eg.f.lines).toEqual([]);
    // An answer over the route's limit (the handle's own too_large) is the same.
    const over = setup([minimalOf(10), bearerResponse(200, new Uint8Array(R + 1)), fullOk]);
    expect((parse.fetched(await over.conn.fetchMessage(local(ID1), { mode: 'get' })) as { form: string }).form).toBe('rebuilt');
    const huge = new Uint8Array(KIT_LIMITS.fullParseMaxBytes + 1).fill(65);
    const dec = setup([minimalOf(10), bearerResponse(200, { raw: b64u(huge, false) }), fullOk]);
    expect((parse.fetched(await dec.conn.fetchMessage(local(ID1), { mode: 'get' })) as { form: string }).form).toBe('rebuilt');
    for (const body of [{ raw: 'a' }, { raw: '***' }, { raw: 12 }, {}, 'x', '[1]']) {
      const m = setup([minimalOf(10), bearerResponse(200, body as never)]);
      expect(shape(await failure(m.conn.fetchMessage(local(ID1), { mode: 'get' })))).toEqual({ code: 'upstream_unavailable', detail: { reason: 'gmail_malformed' } });
      expect(m.calls().length).toBe(2);
    }
  });

  it('the full read: a too_large propagates (413 with its line; the egress one as raised); a status; malformed JSON', async () => {
    const big = KIT_LIMITS.fullParseMaxBytes + 1;
    const s = setup([minimalOf(big), bearerResponse(413, {})]);
    expect(shape(await failure(s.conn.fetchMessage(local(ID1), { mode: 'get' })))).toEqual({ code: 'too_large', detail: {} });
    expect(s.f.lines).toEqual([STATUS_LINE(413)]);
    const egress = new BridgeError('too_large', { reason: 'gmail_response' });
    const e = setup([minimalOf(big), egress]);
    expect(await failure(e.conn.fetchMessage(local(ID1), { mode: 'get' }))).toBe(egress);
    const m = setup([minimalOf(big), bearerResponse(200, 'nope')]);
    expect(shape(await failure(m.conn.fetchMessage(local(ID1), { mode: 'get' })))).toEqual({ code: 'upstream_unavailable', detail: { reason: 'gmail_malformed' } });
  });

  it('the minimal read: every status class with and without Retry-After (line, then the vault error); malformed; oversized; core errors by identity', async () => {
    for (const status of [400, 401, 403, 404, 410, 413, 429, 500, 502, 503, 302, 304, 418]) {
      for (const ra of [null, '7', ' 12 ', '99999999', 'soon']) {
        const { conn, f, calls } = setup([bearerResponse(status, {}, ra === null ? {} : { 'retry-after': ra })]);
        const e = await failure(conn.fetchMessage(local(ID1), { mode: 'get' }));
        expect(shape(e), `${status} ${ra}`).toEqual(shape(linkedStatusError('gmail', status, ra)));
        expect(f.lines).toEqual([STATUS_LINE(status)]);
        expect(calls().length).toBe(1);
      }
    }
    const m = setup([bearerResponse(200, new Uint8Array([0x7b, 0xff, 0x7d]))]);
    expect(shape(await failure(m.conn.fetchMessage(local(ID1), { mode: 'get' })))).toEqual({ code: 'upstream_unavailable', detail: { reason: 'gmail_malformed' } });
    // Non-fatal UTF-8 (the vault's parse): a BOM and an invalid byte inside a string still parse.
    const bom = setup([bearerResponse(200, new Uint8Array([0xef, 0xbb, 0xbf, ...enc.encode('{"labelIds":["SENT"],"x":"'), 0xff, ...enc.encode('"}')])), bearerResponse(200, { raw: b64u(rawBytes, false) })]);
    expect(parse.fetched(await bom.conn.fetchMessage(local(ID1), { mode: 'get' }))).toMatchObject({ summary: { containerName: 'SENT' } });
    const over = setup([bearerResponse(200, new Uint8Array(J + 1))]);
    const oe = await failure(over.conn.fetchMessage(local(ID1), { mode: 'get' }));
    expect(shape(oe)).toEqual({ code: 'too_large', detail: {} });
    for (const core of [new BridgeError('upstream_unavailable', { reason: 'timeout' }), new BridgeError('disabled', { reason: 'relink_required' }), new BridgeError('upstream_unavailable', { reason: 'deadline' })]) {
      const c = setup([core]);
      expect(await failure(c.conn.fetchMessage(local(ID1), { mode: 'get' }))).toBe(core);
      expect(c.f.lines).toEqual([]);
    }
    // internalDate above 8.64e15 throws a RangeError in the minimal read, as today (the sanitizer turns it into internal).
    const range = setup([minimalOf(10, ['INBOX'], { internalDate: '9000000000000000' })]);
    await expect(range.conn.fetchMessage(local(ID1), { mode: 'get' })).rejects.toBeInstanceOf(RangeError);
    expect(range.calls().length).toBe(1);
  });

  it('attachment mode: minimal, the 4 MiB refusal with no raw read, the raw read; null raw → too_large{limit}; sizeBytes = the byte length', async () => {
    const { conn, calls } = setup([minimalOf(99999), bearerResponse(200, { raw: b64u(rawBytes, true) })]);
    expect(parse.fetched(await conn.fetchMessage(local(ID1), { mode: 'attachment' }))).toEqual({ mode: 'attachment', bytes: rawBytes, sizeBytes: 228 });
    expect(calls()).toEqual([`/gmail/v1/users/me/messages/${ID1}?format=minimal ${J} ${T}`, `/gmail/v1/users/me/messages/${ID1}?format=raw ${R} ${T}`]);
    const big = setup([minimalOf(KIT_LIMITS.fullParseMaxBytes + 1)]);
    expect(shape(await failure(big.conn.fetchMessage(local(ID1), { mode: 'attachment' })))).toEqual({ code: 'too_large', detail: { limit: 4_194_304 } });
    expect(big.calls().length).toBe(1);
    const n413 = setup([minimalOf(null), bearerResponse(413, {})]);
    expect(shape(await failure(n413.conn.fetchMessage(local(ID1), { mode: 'attachment' })))).toEqual({ code: 'too_large', detail: { limit: 4_194_304 } });
    expect(n413.f.lines).toEqual([STATUS_LINE(413)]);
    const huge = setup([minimalOf(null), bearerResponse(200, { raw: b64u(new Uint8Array(KIT_LIMITS.fullParseMaxBytes + 1), false) })]);
    expect(shape(await failure(huge.conn.fetchMessage(local(ID1), { mode: 'attachment' })))).toEqual({ code: 'too_large', detail: { limit: 4_194_304 } });
    const bad = setup([minimalOf(null), bearerResponse(200, { raw: '!' })]);
    expect(shape(await failure(bad.conn.fetchMessage(local(ID1), { mode: 'attachment' })))).toEqual({ code: 'upstream_unavailable', detail: { reason: 'gmail_malformed' } });
  });

  it('an unknown mode, an original without its field, or a malformed local → bare internal with no request (S2: original mode is served, below)', async () => {
    const { conn, calls } = setup([]);
    for (const [id, o] of [[ID1, { mode: 'original', field: 'id' }], ['ABCDEF12', { mode: 'original', field: 'replyToId' }], [ID1, { mode: 'x' }], ['ABCDEF12', { mode: 'get' }], ['abc', { mode: 'get' }], ['m1.x', { mode: 'attachment' }]] as const) {
      expect(shape(await failure(conn.fetchMessage(local(id), o as never)))).toEqual({ code: 'internal', detail: {} });
    }
    expect(calls()).toEqual([]);
  });
});

describe('instances, vocabulary, capabilities', () => {
  it('create twice shares no state: the memo and the label list are per instance', async () => {
    const f = fakeBearer(gmailMail, [bearerResponse(200, LABELS), bearerResponse(200, LABELS)], { account: GMAIL_ACCOUNT });
    const a = gmailMailConnector.create(f.handles);
    const b = gmailMailConnector.create(f.handles);
    expect(a).not.toBe(b);
    await a.resolveContainer({ ref: 'Clients/Acme', field: 'folder' });
    expect((await failure(b.search({ container: local('Label_7'), includeSnippets: false }, { limit: 1, position: null }))).code).toBe('internal');
    expect(shape(await failure(b.resolveContainer({ local: local('Label_7') })))).toEqual({ code: 'not_found', detail: {} });
    await b.resolveContainer({ ref: 'Clients/Acme', field: 'folder' });
    expect(f.calls.length).toBe(2);
    expect(Object.isFrozen(a)).toBe(true);
    expect(Object.keys(a)).toEqual(['listContainers', 'resolveContainer', 'search', 'fetchMessage', 'update', 'saveDraft', 'threadRef', 'describe']);
  });

  it('every error the connector raises is in the connector vocabulary and passes the checked connector intact for the Google declaration', async () => {
    const raised: BridgeError[] = [
      new BridgeError('upstream_unavailable', { reason: 'gmail_malformed' }), new BridgeError('not_found', { field: 'folder' }), new BridgeError('not_found'),
      new BridgeError('too_large', { limit: 4_194_304 }), new BridgeError('too_large', { reason: 'too_many_folders', limit: 1000 }),
      new BridgeError('unsupported', { reason: 'folder_role_missing' }), new BridgeError('internal'),
      ...[400, 401, 403, 404, 413, 429, 500].map((s) => linkedStatusError('gmail', s, '30')),
    ];
    for (const e of raised) {
      expect(MailConnectorErrorDto.safeParse({ code: e.code, detail: { ...e.detail } }).success, e.code).toBe(true);
      const lines: string[] = [];
      const { createLogger } = await import('../../../src/core/log');
      const checked = checkedMailConnector({
        connector: { listContainers: async () => { throw e; }, resolveContainer: async () => { throw e; }, search: async () => { throw e; }, fetchMessage: async () => { throw e; } },
        methods: MAIL_CONNECTOR_METHODS, decl: gmailMail, kind: 'read', baseCapabilities: gmailMail.baseCapabilities,
        log: createLogger((l) => lines.push(l)), correlationId: 'cid', tool: 'mail_search', coreError: () => undefined, writes: createWriteGate(),
      });
      // D6a: a field only resolveContainer may name (Gmail's errorFields lists it there and nowhere else) is thrown from it.
      const field = (e.detail as { readonly field?: unknown }).field;
      const got = await failure(field === undefined ? checked.conn.listContainers() : checked.conn.resolveContainer({ ref: 'x', field: 'folder' }));
      expect(shape(got)).toEqual(shape(e));
      expect(lines).toEqual([]);
    }
    // The real connector's own malformed error, through the checked connector.
    const f = fakeBearer(gmailMail, [bearerResponse(200, 'x')], { account: GMAIL_ACCOUNT });
    const checked = checkedMailConnector({
      connector: gmailMailConnector.create(f.handles), methods: MAIL_CONNECTOR_METHODS, decl: gmailMail, kind: 'read', baseCapabilities: gmailMail.baseCapabilities,
      log: f.log, correlationId: f.correlationId, tool: 'mail_list_folders', coreError: () => undefined, writes: createWriteGate(),
    });
    expect(shape(await failure(checked.conn.listContainers({ counts: true })))).toEqual({ code: 'upstream_unavailable', detail: { reason: 'gmail_malformed' } });
  });

  it('capabilities: a copy of the declaration\'s base list, no request; the definition holds the declaration by identity', async () => {
    const { f } = setup([]);
    const caps = await gmailMailConnector.capabilities(f.handles);
    expect(caps).toEqual(gmailMail.baseCapabilities);
    expect(caps).not.toBe(gmailMail.baseCapabilities);
    expect(f.calls).toEqual([]);
    expect(gmailMailConnector.decl).toBe(gmailMail);
    expect(Object.isFrozen(gmailMailConnector)).toBe(true);
    expect(typeof gmailMailImpl().create).toBe('function');
    const m: MailConnector = gmailMailConnector.create(f.handles);
    // S2: the write methods exist; saveSentCopy does not (the server keeps the sent copy).
    expect([typeof m.update, typeof m.saveDraft, typeof m.threadRef, typeof m.saveSentCopy]).toEqual(['function', 'function', 'function', 'undefined']);
  });
});

describe('source rules', () => {
  it('C0-C17: zero findings for the connector file (the helper module is connector-safe, so its import passes C1)', () => {
    const src = SRC_FILES.get(FILE);
    expect(src).toContain('export const gmailMailConnector = defineConnector(gmailMail, gmailMailImpl());');
    const safe = new Set(connectorSafeProtocols(SRC_FILES));
    expect(safe.has('src/protocols/mailrest/gmail')).toBe(true);
    expect(connectorRulesAll(FILE, src!, safe)).toEqual([]);
  });

  it('the check is not vacuous: module-scope state, a computed access or a banned name in the same file is flagged', () => {
    const src = SRC_FILES.get(FILE)!;
    const safe = new Set(connectorSafeProtocols(SRC_FILES));
    const rules = (s: string): string[] => connectorRulesAll(FILE, s, safe).map((v) => v.rule.split(' ')[0]!);
    expect(rules(src.replace('const LABELS_MAX = 1000;', 'const LABELS_MAX = 1000;\nconst SEEN: string[] = [];'))).toContain('C14');
    expect(rules(src.replace('counts.at(i) ?? null', 'counts[i] ?? null'))).toContain('C5');
    expect(rules(src.replace("import { decodeCharset, isFullParse } from '../../protocols/mime/parse';", "import { decodeCharset, isFullParse } from '../../protocols/mime/parse';\nimport { b64urlDecode } from '../../core/crypto';"))).toContain('C1');
    expect(rules(src.replace('const internal = ', 'const f2 = () => fetch;\nconst internal = '))).toContain('C2');
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// S2 writes: update (labels through modify, trash, archive), saveDraft (create only, the recorded thread), threadRef, the
// original of a reply, and the connector's layer of the write status mapping, row by row. A write call of a writable
// binding, over real handles.

const THREAD = '18c2f0a1b2c3d4ff';
const DRAFT_BYTES = enc.encode('From: owner@corp.example\r\nTo: friend@example.com\r\nSubject: Hi\r\nMessage-ID: <d1@corp.example>\r\n\r\nHello\r\n');
const composed = (mode: 'draft' | 'send') => ({
  mode, bytes: DRAFT_BYTES, messageIdHeader: '<d1@corp.example>', from: 'owner@corp.example', envelopeRecipients: ['friend@example.com'],
});
type WriteWorld = (method: string, path: string, body: string) => LinkedHttpResponse | Error | undefined;
function writeSetup(w: WriteWorld, o: { drafts?: readonly Uint8Array[]; threads?: readonly string[] } = {}) {
  const script: BearerAnswer = (path, ro) => {
    const method = ro.method ?? 'GET';
    const a = w(method, path, ro.body === undefined ? '' : new TextDecoder().decode(ro.body))
      ?? (path === '/gmail/v1/users/me/labels' ? bearerResponse(200, LABELS) : bearerResponse(404, {}));
    if (a instanceof Error) throw a;
    return a;
  };
  // The write targets (finding C-4; the inspectors refuse without them): recorded before each update as the mail category
  // records them (the ids handed to update, and `change.moveTo` or each value of `o.destinations`).
  const targets: string[] = [];
  const dests: string[] = [];
  const f = fakeBearer(gmailMail, script, {
    account: GMAIL_ACCOUNT, callKind: 'write', writable: true,
    call: {
      outbound: () => null, snapshot: () => null, resolved: () => [...dests], composed: () => [], composedDrafts: () => o.drafts ?? [DRAFT_BYTES],
      threadRefs: () => o.threads ?? [THREAD], targets: () => [...targets],
    },
  });
  const raw = gmailMailConnector.create(f.handles) as MailConnector;
  const conn: MailConnector = {
    ...raw,
    update: async (ids, change, uo) => {
      for (const id of ids) targets.push(id);
      if (change.moveTo !== undefined) dests.push(change.moveTo.local);
      for (const d of Object.values(uo?.destinations ?? {})) if (d !== null) dests.push(d.local);
      return raw.update!(ids, change, uo);
    },
  };
  const writes = (): string[] => f.calls.filter((c) => c.method !== undefined).map((c) => `${c.method} ${c.path} ${c.bodyType} ${new TextDecoder().decode(c.body)}`);
  return { f, conn, writes };
}
const MODIFY = (id: string): string => `/gmail/v1/users/me/messages/${id}/modify`;
const TRASH = (id: string): string => `/gmail/v1/users/me/messages/${id}/trash`;
const okMsg = (path: string): LinkedHttpResponse => bearerResponse(200, { id: path.split('/')[6]!, labelIds: [] });

describe('S2 update: one modify per id, then trash', () => {
  it('read state on two ids: one modify each; ids never change, so newLocal is the id itself', async () => {
    const { conn, writes } = writeSetup((m, p) => (m === 'POST' ? okMsg(p) : undefined));
    const out = await conn.update!([local(ID1), local(ID2)], { markRead: true });
    expect(out).toEqual({ results: [{ local: ID1, ok: true, newLocal: ID1, error: null }, { local: ID2, ok: true, newLocal: ID2, error: null }], firstFatal: null });
    expect(MAIL_CONNECTOR_METHODS.update.output.safeParse(out).success).toBe(true);
    expect(writes()).toEqual([`POST ${MODIFY(ID1)} json {"removeLabelIds":["UNREAD"]}`, `POST ${MODIFY(ID2)} json {"removeLabelIds":["UNREAD"]}`]);
  });

  it('unread, flag and a move to a user label in one modify: add the label and STARRED, remove INBOX', async () => {
    const { conn, writes, f } = writeSetup((m, p) => (m === 'POST' ? okMsg(p) : undefined));
    const dest = await conn.resolveContainer({ ref: 'Clients/Acme', field: 'moveTo' });
    await conn.update!([local(ID1)], { markRead: false, flagged: true, moveTo: { local: dest.local } });
    expect(writes()).toEqual([`POST ${MODIFY(ID1)} json {"addLabelIds":["Label_7","UNREAD","STARRED"],"removeLabelIds":["INBOX"]}`]);
    expect(f.calls[1]).toMatchObject({ maxBytes: J, timeoutMs: T, bodyType: 'json' });
  });

  it('archive is the virtual archive container (no request to resolve it): remove INBOX', async () => {
    const { conn, writes, f } = writeSetup((m, p) => (m === 'POST' ? okMsg(p) : undefined));
    const archive = await conn.resolveContainer({ role: 'archive' });
    expect(parse.container(archive)).toEqual({ local: '~archive', name: 'Archive', fullName: 'Archive', path: ['Archive'], kind: 'virtual', role: 'archive', roleHints: [], selectable: false, messages: null, unseen: null });
    expect(f.calls).toEqual([]);
    await conn.update!([local(ID1)], { moveTo: { local: archive.local } });
    expect(writes()).toEqual([`POST ${MODIFY(ID1)} json {"removeLabelIds":["INBOX"]}`]);
    // The archive container is not a search target.
    expect((await failure(conn.search({ container: archive.local, includeSnippets: false }, { limit: 1, position: null }))).code).toBe('internal');
  });

  it('a move to the Inbox adds INBOX; a move to All Mail removes it', async () => {
    const { conn, writes } = writeSetup((m, p) => (m === 'POST' ? okMsg(p) : undefined));
    const inbox = await conn.resolveContainer({ role: 'inbox' });
    await conn.update!([local(ID1)], { moveTo: { local: inbox.local } });
    const all = await conn.resolveContainer({ ref: 'All Mail', field: 'moveTo' });
    await conn.update!([local(ID1)], { moveTo: { local: all.local } });
    expect(writes()).toEqual([`POST ${MODIFY(ID1)} json {"addLabelIds":["INBOX"]}`, `POST ${MODIFY(ID1)} json {"removeLabelIds":["INBOX"]}`]);
  });

  it('trash: POST trash with no body (body kind empty); with a read change, the modify first', async () => {
    const { conn, writes, f } = writeSetup((m, p) => (m === 'POST' ? okMsg(p) : undefined));
    const trash = await conn.resolveContainer({ role: 'trash' });
    expect([trash.local, trash.role]).toEqual(['TRASH', 'trash']);
    await conn.update!([local(ID1)], { moveTo: { local: trash.local } });
    await conn.update!([local(ID2)], { markRead: true, moveTo: { local: trash.local } });
    expect(writes()).toEqual([`POST ${TRASH(ID1)} empty `, `POST ${MODIFY(ID2)} json {"removeLabelIds":["UNREAD"]}`, `POST ${TRASH(ID2)} empty `]);
    expect(f.calls[0]).toEqual({ path: TRASH(ID1), maxBytes: J, timeoutMs: T, method: 'POST', body: new Uint8Array(0), bodyType: 'empty' });
  });

  it('a move that Gmail did not carry out is reported for that message: an archived draft, mail still in Trash or Spam', async () => {
    const labels: Record<string, string[]> = { [ID1]: ['DRAFT'], [ID2]: [] };
    const a = writeSetup((m, p) => (m === 'POST' ? bearerResponse(200, { id: p.split('/')[6]!, labelIds: labels[p.split('/')[6]!]! }) : undefined));
    const archive = await a.conn.resolveContainer({ role: 'archive' });
    const out = await a.conn.update!([local(ID1), local(ID2)], { moveTo: { local: archive.local } });
    expect(out.results.map((r) => [r.local, r.ok, r.error])).toEqual([[ID1, false, 'unsupported'], [ID2, true, null]]);
    expect(out.firstFatal).toBe(null);
    for (const held of ['TRASH', 'SPAM']) {
      const b = writeSetup((m, p) => (m === 'POST' ? bearerResponse(200, { id: p.split('/')[6]!, labelIds: ['INBOX', held] }) : undefined));
      const inbox = await b.conn.resolveContainer({ role: 'inbox' });
      expect((await b.conn.update!([local(ID1)], { moveTo: { local: inbox.local } })).results, held).toMatchObject([{ ok: false, error: 'unsupported' }]);
      // A change with no move is not affected by where the message is.
      expect((await b.conn.update!([local(ID1)], { flagged: true })).results, held).toMatchObject([{ ok: true, error: null }]);
    }
  });

  it('Spam, Sent, Drafts and every other system label are never a destination: unsupported{move_unavailable}, no request', async () => {
    for (const label of ['SPAM', 'SENT', 'DRAFT', 'STARRED', 'UNREAD', 'IMPORTANT', 'CATEGORY_PROMOTIONS', 'CHAT']) {
      const { conn, f } = writeSetup(() => bearerResponse(200, {}));
      expect(shape(await failure(conn.update!([local(ID1)], { moveTo: { local: local(label) } }))), label).toEqual({ code: 'unsupported', detail: { reason: 'move_unavailable' } });
      expect(f.calls, label).toEqual([]);
    }
  });

  it('per id: not_found continues; a fatal error mid-batch stops further requests; a fatal first error is thrown by identity', async () => {
    const ID3 = '18c2f0a1b2c3d4e7';
    const a = writeSetup((m, p) => (m === 'POST' ? (p === MODIFY(ID2) ? bearerResponse(404, {}) : okMsg(p)) : undefined));
    const outA = await a.conn.update!([local(ID1), local(ID2), local(ID3)], { flagged: true });
    expect(outA.results.map((r) => [r.local, r.ok, r.error])).toEqual([[ID1, true, null], [ID2, false, 'not_found'], [ID3, true, null]]);
    const b = writeSetup((m, p) => (m === 'POST' ? (p === MODIFY(ID2) ? bearerResponse(403, {}) : okMsg(p)) : undefined));
    const outB = await b.conn.update!([local(ID1), local(ID2), local(ID3)], { flagged: true });
    expect(outB.results.map((r) => r.error)).toEqual([null, 'upstream_auth_failed', 'upstream_auth_failed']);
    expect(outB.firstFatal).toEqual({ code: 'upstream_auth_failed', detail: {} });
    expect(b.f.calls.map((c) => c.path)).toEqual([MODIFY(ID1), MODIFY(ID2)]);
    const own = new BridgeError('rate_limited', { reason: 'gmail_throttled', retryAfterSec: 30 });
    const c = writeSetup((m) => (m === 'POST' ? own : undefined));
    expect(await failure(c.conn.update!([local(ID1)], { flagged: true }))).toBe(own);
  });

  it('modify and trash are idempotent: a 5xx is upstream_unavailable{gmail_status}, never outcome_unknown', async () => {
    const { conn } = writeSetup((m) => (m === 'POST' ? bearerResponse(503, {}) : undefined));
    expect(shape(await failure(conn.update!([local(ID1)], { markRead: true })))).toEqual(shape(linkedStatusError('gmail', 503)));
    const t = writeSetup((m) => (m === 'POST' ? bearerResponse(500, {}) : undefined));
    expect(shape(await failure(t.conn.update!([local(ID1)], { moveTo: { local: local('TRASH') } })))).toEqual(shape(linkedStatusError('gmail', 500)));
  });

  it('a malformed id or an empty change is internal before any request', async () => {
    const { conn, f } = writeSetup(() => bearerResponse(200, {}));
    expect(shape(await failure(conn.update!([local(ID1), local('ABCDEF12')], { markRead: true })))).toEqual({ code: 'internal', detail: {} });
    expect(shape(await failure(conn.update!([local(ID1)], {})))).toEqual({ code: 'internal', detail: {} });
    expect(f.calls).toEqual([]);
  });
});

describe('S2 the write status mapping (the connector\'s layer), row by row', () => {
  const ROWS = [400, 401, 403, 404, 409, 410, 412, 413, 429, 500, 502, 503, 504] as const;
  const kit = (s: number) => shape(linkedStatusError('gmail', s, '7'));
  it.each(ROWS)('draft-create %i (a non-idempotent POST)', async (s) => {
    const { conn, f } = writeSetup((m) => (m === 'POST' ? bearerResponse(s, { error: { message: 'provider text' } }, { 'retry-after': '7' }) : undefined));
    const e = await failure(conn.saveDraft!(composed('draft') as never, { container: { local: local('DRAFT') } }));
    expect(shape(e)).toEqual(s === 409 || s === 412 ? { code: 'conflict', detail: {} } : s >= 500 ? { code: 'outcome_unknown', detail: {} } : kit(s));
    expect(f.lines).toEqual([STATUS_LINE(s)]);
  });
  it.each(ROWS)('message-modify %i (an idempotent POST)', async (s) => {
    const { conn, f } = writeSetup((m) => (m === 'POST' ? bearerResponse(s, {}, { 'retry-after': '7' }) : undefined));
    let got: unknown;
    try {
      got = { data: (await conn.update!([local(ID1)], { flagged: true })).results[0]!.error };
    } catch (e) {
      got = shape(e as BridgeError);
    }
    expect(got).toEqual(s === 404 || s === 410 ? { data: 'not_found' } : s === 409 || s === 412 ? { code: 'conflict', detail: {} } : kit(s));
    expect(f.lines).toEqual([STATUS_LINE(s)]);
  });
});

describe('S2 saveDraft: drafts.create with the draft composed in this call', () => {
  it('no thread: {"message":{"raw"}}; local = the created draft\'s message id', async () => {
    const { conn, writes } = writeSetup((m) => (m === 'POST' ? bearerResponse(200, { id: 'r-123', message: { id: ID2, threadId: THREAD } }) : undefined));
    const out = await conn.saveDraft!(composed('draft') as never, { container: { local: local('DRAFT') } });
    expect(out).toEqual({ local: ID2 });
    expect(MAIL_CONNECTOR_METHODS.saveDraft.output.safeParse(out).success).toBe(true);
    expect(writes()).toEqual([`POST /gmail/v1/users/me/drafts json {"message":{"raw":"${b64u(DRAFT_BYTES, false)}"}}`]);
  });
  it('a reply: the thread the category recorded (MailAppendOptions.threadRef) goes in message.threadId', async () => {
    const { conn, writes } = writeSetup((m) => (m === 'POST' ? bearerResponse(200, { id: 'r-1', message: { id: ID2 } }) : undefined));
    await conn.saveDraft!(composed('draft') as never, { container: { local: local('DRAFT') }, threadRef: THREAD } as never);
    expect(writes()).toEqual([`POST /gmail/v1/users/me/drafts json {"message":{"raw":"${b64u(DRAFT_BYTES, false)}","threadId":"${THREAD}"}}`]);
  });
  it('a thread not recorded in this call is refused by the inspector; a malformed one is internal; nothing sent', async () => {
    const foreign = writeSetup(() => bearerResponse(200, {}), { threads: [] });
    expect(shape(await failure(foreign.conn.saveDraft!(composed('draft') as never, { container: { local: local('DRAFT') }, threadRef: THREAD } as never))))
      .toEqual({ code: 'internal', detail: { reason: 'inspector_refused' } });
    expect(foreign.f.calls).toEqual([]);
    const bad = writeSetup(() => bearerResponse(200, {}));
    expect(shape(await failure(bad.conn.saveDraft!(composed('draft') as never, { container: { local: local('DRAFT') }, threadRef: 'THREAD' } as never))))
      .toEqual({ code: 'internal', detail: {} });
    expect(bad.f.calls).toEqual([]);
  });
  it('a send-mode message is never handed on; bytes not composed in this call are refused by the inspector', async () => {
    const s = writeSetup(() => bearerResponse(200, {}));
    expect(shape(await failure(s.conn.saveDraft!(composed('send') as never, { container: { local: local('DRAFT') } })))).toEqual({ code: 'internal', detail: {} });
    const other = writeSetup(() => bearerResponse(200, {}), { drafts: [enc.encode('Subject: x\r\n\r\n')] });
    expect(shape(await failure(other.conn.saveDraft!(composed('draft') as never, { container: { local: local('DRAFT') } }))))
      .toEqual({ code: 'internal', detail: { reason: 'inspector_refused' } });
    expect([...s.f.calls, ...other.f.calls]).toEqual([]);
  });
  it('an answer without a message id is local null; a network failure below the handle is outcome_unknown', async () => {
    const a = writeSetup((m) => (m === 'POST' ? bearerResponse(200, { id: 'r-1' }) : undefined));
    expect(await a.conn.saveDraft!(composed('draft') as never, { container: { local: local('DRAFT') } })).toEqual({ local: null });
    const b = writeSetup((m) => (m === 'POST' ? new TypeError('reset') : undefined));
    expect(shape(await failure(b.conn.saveDraft!(composed('draft') as never, { container: { local: local('DRAFT') } })))).toEqual({ code: 'outcome_unknown', detail: {} });
  });
});

describe('S2 threadRef: the original\'s threadId (format=minimal, route message-thread)', () => {
  it('one GET; the threadId, or null when the answer has none', async () => {
    const { conn, f } = setup([bearerResponse(200, { id: ID1, threadId: THREAD, labelIds: ['INBOX'] }), bearerResponse(200, { id: ID1 })]);
    expect(await conn.threadRef!(local(ID1))).toBe(THREAD);
    expect(await conn.threadRef!(local(ID1))).toBeNull();
    expect(f.calls).toEqual([
      { path: `/gmail/v1/users/me/messages/${ID1}?format=minimal`, maxBytes: J, timeoutMs: T },
      { path: `/gmail/v1/users/me/messages/${ID1}?format=minimal`, maxBytes: J, timeoutMs: T },
    ]);
    expect(MAIL_CONNECTOR_METHODS.threadRef.output.safeParse(THREAD).success).toBe(true);
  });
  it('gone → not_found{replyToId} (with the status line); a malformed answer → gmail_malformed; a bad id → internal, no request', async () => {
    const gone = setup([bearerResponse(404, {})]);
    expect(shape(await failure(gone.conn.threadRef!(local(ID1))))).toEqual({ code: 'not_found', detail: { field: 'replyToId' } });
    expect(gone.f.lines).toEqual([STATUS_LINE(404)]);
    const bad = setup([bearerResponse(200, 'x')]);
    expect(shape(await failure(bad.conn.threadRef!(local(ID1))))).toEqual({ code: 'upstream_unavailable', detail: { reason: 'gmail_malformed' } });
    const id = setup([]);
    expect(shape(await failure(id.conn.threadRef!(local('ABCDEF12'))))).toEqual({ code: 'internal', detail: {} });
    expect(id.f.calls).toEqual([]);
  });
});

describe('S2 fetchMessage(original): the raw form of a reply\'s or forward\'s original', () => {
  it('one GET format=raw; the decoded bytes; the error names the input field', async () => {
    const raw = enc.encode(LINKED_RAW);
    const { conn, f } = setup([bearerResponse(200, { id: ID1, raw: b64u(raw, true) })]);
    const out = await conn.fetchMessage(local(ID1), { mode: 'original', field: 'forwardId' });
    expect(out).toEqual({ mode: 'original', bytes: raw, sizeBytes: raw.length });
    expect(parse.fetched(out)).toEqual(out);
    expect(f.calls).toEqual([{ path: `/gmail/v1/users/me/messages/${ID1}?format=raw`, maxBytes: R, timeoutMs: T }]);
    for (const field of ['replyToId', 'forwardId'] as const) {
      const gone = setup([bearerResponse(404, {})]);
      expect(shape(await failure(gone.conn.fetchMessage(local(ID1), { mode: 'original', field })))).toEqual({ code: 'not_found', detail: { field } });
    }
    const huge = setup([bearerResponse(200, { raw: b64u(new Uint8Array(KIT_LIMITS.fullParseMaxBytes + 1), false) })]);
    expect(shape(await failure(huge.conn.fetchMessage(local(ID1), { mode: 'original', field: 'replyToId' })))).toEqual({ code: 'too_large', detail: { limit: 4_194_304 } });
  });
});
