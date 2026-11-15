// The mail read operations (src/categories/mail/ops/{folders,search,read}.ts) over a scripted checked connector: the
// connector calls each makes, in order and with their exact arguments; every error at the same point relative to those
// calls as the old src/mail/service.ts (at commit 20dd784, before it became a facade; `service` in the code is its frozen
// copy, the test oracle test/oracle/mail-service-head.ts); paging and the cursor; sizes and truncation; and that a read
// operation uses nothing of the call context (the old service's reads charged no quota and consulted no deadline outside
// the STATUS loop, now the connector's).
import { describe, expect, it } from 'vitest';
import { listMailFolders, FOLDERS_LISTED_MAX } from '../../../../src/categories/mail/ops/folders';
import { getMailAttachment, getMailMessage, messageLocalOf, type MailMessageRef } from '../../../../src/categories/mail/ops/read';
import { searchMail, type MailSearchArgs } from '../../../../src/categories/mail/ops/search';
import { ATTACHMENTS_LISTED_MAX, GET_ADDRESSES_MAX, LIST_ADDRESSES_MAX } from '../../../../src/categories/mail/present/icloud';
import { BridgeError } from '../../../../src/core/errors';
import { decodeCursor, decodeMessageId, encodeCursor, encodeMessageId, queryHash } from '../../../../src/core/ids';
import { LIMITS } from '../../../../src/core/limits';
import * as service from '../../../oracle/mail-service-head';
import { packMailboxLocal, packMessageLocal } from '../../../../src/protocols/imap/local-id';
import { parseMessage } from '../../../../src/protocols/mime/parse';
import { HTML_ONLY_HIDDEN, NESTED_MIXED, oversizedMessage, THREAD_ORIGINAL } from '../../../fixtures/mail/mime/messages';
import { manyAttachments, smallMessage } from '../../../fixtures/mail/service/originals';
import { bytes, caught, UV } from '../../mail/helpers';
import {
  container, envelopeOf, fakeConnector, fetchedAttachment, fetchedGet, recordingContext, type Reply,
} from './read-fakes';
import * as NL from '../../../fixtures/mail/mime/newsletters';
import { MIDDLE_MARKER } from '../../../../src/core/body-text';

const ok = (value: unknown): Reply => ({ value });
const fails = (e: unknown): Reply => ({ throws: e });
const err = (code: ConstructorParameters<typeof BridgeError>[0], detail?: ConstructorParameters<typeof BridgeError>[1]): BridgeError =>
  new BridgeError(code, detail);

const refOf = (uid: number, mailbox = 'INBOX', uv = UV): MailMessageRef => {
  const id = encodeMessageId(mailbox, uv, uid);
  return { id, ...decodeMessageId(id) };
};

const INBOX = container({ name: 'INBOX', role: 'inbox' });
const ARCHIVE = container({ name: 'Archive', role: 'archive' });

describe('constants are the old service\'s', () => {
  it('the folder, address and attachment caps equal the old service\'s exports', () => {
    expect(FOLDERS_LISTED_MAX).toBe(service.FOLDERS_LISTED_MAX);
    expect(LIST_ADDRESSES_MAX).toBe(service.LIST_ADDRESSES_MAX);
    expect(GET_ADDRESSES_MAX).toBe(service.GET_ADDRESSES_MAX);
    expect(ATTACHMENTS_LISTED_MAX).toBe(service.ATTACHMENTS_LISTED_MAX);
  });
});

// =====================================================================================================================
describe('listMailFolders', () => {
  const names = (n: number): ReturnType<typeof container>[] => Array.from({ length: n }, (_, i) => container({ name: `F${i}` }));

  it('lists without counts, then with counts (same view), and presents the counted listing', async () => {
    const plain = [INBOX, container({ name: 'Notes' })];
    const counted = [container({ name: 'INBOX', role: 'inbox', messages: 12, unseen: 3 }), container({ name: 'Notes', messages: 1, unseen: 0 })];
    const f = fakeConnector({ listContainers: [ok(plain), ok(counted)] });
    const { ctx, touched } = recordingContext();
    const out = await listMailFolders(ctx, f.connector);
    expect(f.calls).toStrictEqual([
      { method: 'listContainers', args: [{ counts: false }] },
      { method: 'listContainers', args: [{ counts: true }] },
    ]);
    expect(JSON.stringify(out)).toBe(JSON.stringify([
      { name: 'INBOX', role: 'inbox', messages: 12, unseen: 3 }, { name: 'Notes', role: null, messages: 1, unseen: 0 },
    ]));
    expect(touched).toEqual([]);
  });

  it('refuses more than 1,000 folders before any count is asked for; exactly 1,000 is listed', async () => {
    const over = fakeConnector({ listContainers: [ok(names(FOLDERS_LISTED_MAX + 1))] });
    const e = await caught(listMailFolders(recordingContext().ctx, over.connector));
    expect(e).toMatchObject({ code: 'too_large', detail: { reason: 'too_many_folders', limit: 1_000 } });
    expect(Object.keys(e.detail).sort()).toEqual(['limit', 'reason']);
    expect(over.calls).toStrictEqual([{ method: 'listContainers', args: [{ counts: false }] }]);

    const at = fakeConnector({ listContainers: [ok(names(FOLDERS_LISTED_MAX)), ok(names(FOLDERS_LISTED_MAX))] });
    expect(await listMailFolders(recordingContext().ctx, at.connector)).toHaveLength(FOLDERS_LISTED_MAX);
    expect(at.calls).toHaveLength(2);
  });

  it('null counts (no STATUS, a vanished folder, a \\Noselect folder) pass through as null', async () => {
    const f = fakeConnector({ listContainers: [ok([INBOX, container({ name: 'Shared', selectable: false })]), ok([INBOX, container({ name: 'Shared', selectable: false })])] });
    expect(await listMailFolders(recordingContext().ctx, f.connector)).toStrictEqual([
      { name: 'INBOX', role: 'inbox', messages: null, unseen: null }, { name: 'Shared', role: null, messages: null, unseen: null },
    ]);
  });

  it('a connector error from either listing propagates unchanged; the first stops everything', async () => {
    const first = fakeConnector({ listContainers: [fails(err('upstream_unavailable'))] });
    expect((await caught(listMailFolders(recordingContext().ctx, first.connector))).code).toBe('upstream_unavailable');
    expect(first.calls).toHaveLength(1);
    const second = fakeConnector({ listContainers: [ok([INBOX]), fails(err('busy'))] });
    expect((await caught(listMailFolders(recordingContext().ctx, second.connector))).code).toBe('busy');
    expect(second.calls).toHaveLength(2);
  });

  it('a role the old service\'s folders never carry (outbox, system) is refused as internal', async () => {
    const f = fakeConnector({ listContainers: [ok([INBOX]), ok([container({ name: 'Outbox', role: 'outbox' })])] });
    expect(await caught(listMailFolders(recordingContext().ctx, f.connector))).toMatchObject({ code: 'internal', detail: {} });
  });
});

// =====================================================================================================================
describe('searchMail', () => {
  const args = async (o: Partial<MailSearchArgs> & { cursor?: MailSearchArgs['cursor'] } = {}): Promise<MailSearchArgs> => {
    const terms = o.terms ?? { from: undefined, to: undefined, subject: undefined, text: undefined };
    const folder = o.folder ?? 'inbox';
    return {
      folder, terms, unreadOnly: false, flaggedOnly: false, limit: 20, includeSnippets: false,
      queryHash: await queryHash({ folder, ...terms }), cursor: null, ...o,
    };
  };
  const page = (uids: number[], next: unknown = null, o: { snippet?: boolean } = {}): unknown => ({
    items: uids.map((uid) => envelopeOf({ uid, raw: smallMessage(uid) }, o)), next,
  });

  it('resolves the folder, searches the resolved container with no position, and presents the page', async () => {
    const f = fakeConnector({ resolveContainer: [ok(INBOX)], search: [ok(page([5, 4]))] });
    const { ctx, touched } = recordingContext();
    const out = await searchMail(ctx, f.connector, await args());
    expect(f.calls).toStrictEqual([
      { method: 'resolveContainer', args: [{ ref: 'inbox', field: 'folder' }] },
      { method: 'search', args: [{ container: packMailboxLocal('INBOX'), includeSnippets: false }, { limit: 20, position: null }] },
    ]);
    expect(out.items.map((m) => m.id)).toEqual([encodeMessageId('INBOX', UV, 5), encodeMessageId('INBOX', UV, 4)]);
    expect(out.nextCursor).toBeNull();
    expect(touched).toEqual([]);
  });

  it('passes every criterion in the old service\'s order, a blank term included, UNSEEN and FLAGGED only when asked for', async () => {
    const f = fakeConnector({ resolveContainer: [ok(ARCHIVE)], search: [ok(page([]))] });
    const a = await args({
      folder: 'ARCHIVE', terms: { from: 'alice', to: 'owner@icloud.com', subject: '', text: 'friday' }, since: '2026-10-01', before: '2026-11-01',
      unreadOnly: true, flaggedOnly: true, limit: 7, includeSnippets: true,
    });
    expect(await searchMail(recordingContext().ctx, f.connector, a)).toStrictEqual({ items: [], nextCursor: null });
    expect(f.calls[0]).toStrictEqual({ method: 'resolveContainer', args: [{ ref: 'ARCHIVE', field: 'folder' }] });
    const [q, p] = f.calls[1]!.args as [Record<string, unknown>, unknown];
    expect(q).toStrictEqual({
      container: packMailboxLocal('Archive'), from: 'alice', to: 'owner@icloud.com', subject: '', text: 'friday',
      since: '2026-10-01', before: '2026-11-01', unreadOnly: true, flaggedOnly: true, includeSnippets: true,
    });
    expect(Object.keys(q)).toEqual(['container', 'from', 'to', 'subject', 'text', 'since', 'before', 'unreadOnly', 'flaggedOnly', 'includeSnippets']);
    expect(p).toStrictEqual({ limit: 7, position: null });

    const g = fakeConnector({ resolveContainer: [ok(INBOX)], search: [ok(page([]))] });
    await searchMail(recordingContext().ctx, g.connector, await args({ terms: { subject: 'x' } }));
    expect(g.calls[1]!.args[0]).toStrictEqual({ container: packMailboxLocal('INBOX'), subject: 'x', includeSnippets: false });
  });

  it('a cursor is checked by container local id (any INBOX spelling matches) and passed on as the position', async () => {
    const f = fakeConnector({ resolveContainer: [ok(INBOX)], search: [ok(page([3, 2], { f: 'INBOX', uv: UV, u: 2 }))] });
    const a = await args({ cursor: { f: 'inbox', uv: UV, u: 4 }, limit: 2 });
    const out = await searchMail(recordingContext().ctx, f.connector, a);
    expect(f.calls[1]!.args[1]).toStrictEqual({ limit: 2, position: { f: 'inbox', uv: UV, u: 4 } });
    expect(Object.keys((f.calls[1]!.args[1] as { position: object }).position)).toEqual(['f', 'uv', 'u']);
    // The next cursor: the old service's encodeCursor with the examined folder's name, its UIDVALIDITY and the last UID,
    // in that key order.
    expect(out.nextCursor).toBe(encodeCursor({ k: 'mail', q: a.queryHash, f: 'INBOX', uv: UV, u: 2 }));
    expect(decodeCursor(out.nextCursor!, 'mail', a.queryHash)).toStrictEqual({ k: 'mail', q: a.queryHash, f: 'INBOX', uv: UV, u: 2 });
  });

  it('a cursor from another folder → invalid_input{cursor} after the resolution and before any search', async () => {
    for (const f of ['Archive', 'INBOX/sub', 'INBOX ', `IN${String.fromCharCode(0xd800)}BOX`]) {
      const c = fakeConnector({ resolveContainer: [ok(INBOX)] });
      const e = await caught(searchMail(recordingContext().ctx, c.connector, await args({ cursor: { f, uv: UV, u: 9 } })));
      expect(e).toMatchObject({ code: 'invalid_input', detail: { field: 'cursor' } });
      expect(Object.keys(e.detail)).toEqual(['field']);
      expect(c.calls.map((x) => x.method)).toEqual(['resolveContainer']);
    }
  });

  it('resolution and search errors propagate unchanged at their point (not_found{folder}, stale_id, unsupported)', async () => {
    const r = fakeConnector({ resolveContainer: [fails(err('not_found', { field: 'folder' }))] });
    expect(await caught(searchMail(recordingContext().ctx, r.connector, await args({ folder: 'Receipts' })))).toMatchObject({ code: 'not_found', detail: { field: 'folder' } });
    expect(r.calls).toHaveLength(1);
    for (const e of [err('stale_id'), err('unsupported', { reason: 'search_criteria' }), err('not_found', { reason: 'mailbox' })]) {
      const s = fakeConnector({ resolveContainer: [ok(INBOX)], search: [fails(e)] });
      expect(await caught(searchMail(recordingContext().ctx, s.connector, await args()))).toBe(e);
      expect(s.calls).toHaveLength(2);
    }
  });

  it('three pages: each next position becomes the next cursor, the last page has none', async () => {
    const a1 = await args({ terms: { from: 'friend' }, folder: 'INBOX', limit: 2 });
    const f = fakeConnector({
      resolveContainer: [ok(INBOX), ok(INBOX), ok(INBOX)],
      search: [ok(page([5, 4], { f: 'INBOX', uv: UV, u: 4 })), ok(page([3, 2], { f: 'INBOX', uv: UV, u: 2 })), ok(page([1]))],
    });
    const p1 = await searchMail(recordingContext().ctx, f.connector, a1);
    const c1 = decodeCursor(p1.nextCursor!, 'mail', a1.queryHash);
    const p2 = await searchMail(recordingContext().ctx, f.connector, { ...a1, cursor: { f: String(c1.f), uv: Number(c1.uv), u: Number(c1.u) } });
    const c2 = decodeCursor(p2.nextCursor!, 'mail', a1.queryHash);
    const p3 = await searchMail(recordingContext().ctx, f.connector, { ...a1, limit: 5, cursor: { f: String(c2.f), uv: Number(c2.uv), u: Number(c2.u) } });
    expect([p1, p2, p3].map((p) => p.items.map((m) => decodeMessageId(m.id).uid))).toEqual([[5, 4], [3, 2], [1]]);
    expect(p3.nextCursor).toBeNull();
    expect(f.calls.filter((c) => c.method === 'search').map((c) => c.args[1])).toStrictEqual([
      { limit: 2, position: null }, { limit: 2, position: { f: 'INBOX', uv: UV, u: 4 } }, { limit: 5, position: { f: 'INBOX', uv: UV, u: 2 } },
    ]);
  });

  it('ids come from each envelope\'s local id, not from its container name', async () => {
    // The local names the mailbox as the server's examined name; containerName differs here only to tell them apart.
    const env = envelopeOf({ uid: 8, raw: smallMessage(8) }, { mailbox: 'Archive', containerName: 'Shown' });
    const f = fakeConnector({ resolveContainer: [ok(INBOX)], search: [ok({ items: [env], next: null })] });
    const [m] = (await searchMail(recordingContext().ctx, f.connector, await args())).items;
    expect(m!.id).toBe(`m1.${packMessageLocal('Archive', UV, 8)}`);
    expect(m!.folder).toBe('Shown');
  });

  it('snippets only when asked for, even if the connector returned snippet bytes', async () => {
    const f = fakeConnector({ resolveContainer: [ok(INBOX), ok(INBOX)], search: [ok(page([5], null, { snippet: true })), ok(page([5], null, { snippet: true }))] });
    const off = await searchMail(recordingContext().ctx, f.connector, await args({ includeSnippets: false }));
    expect(off.items[0]!.snippet).toBeNull();
    const on = await searchMail(recordingContext().ctx, f.connector, await args({ includeSnippets: true }));
    expect(on.items[0]!.snippet).toMatchObject({ kind: 'untrusted', text: 'Body of message 5.' });
  });

  it('a linked position or a linked envelope is not an IMAP answer: internal', async () => {
    const linked = fakeConnector({ resolveContainer: [ok(INBOX)], search: [ok({ items: [], next: { f: 'wk:inbox', t: 'tok' } })] });
    expect((await caught(searchMail(recordingContext().ctx, linked.connector, await args()))).code).toBe('internal');
    const decoded = { ...envelopeOf({ uid: 1, raw: smallMessage(1) }), headerBlock: undefined, addresses: { from: [], to: [], cc: [] }, subject: null, headersDecoded: true };
    const d = fakeConnector({ resolveContainer: [ok(INBOX)], search: [ok({ items: [decoded], next: null })] });
    expect((await caught(searchMail(recordingContext().ctx, d.connector, await args()))).code).toBe('internal');
  });
});

// =====================================================================================================================
describe('getMailMessage', () => {
  it('fetches in get mode by the id\'s local id (the id without m1.) and presents the parse', async () => {
    const msg = { uid: 5, raw: THREAD_ORIGINAL };
    const f = fakeConnector({ fetchMessage: [ok(fetchedGet(msg))] });
    const { ctx, touched } = recordingContext();
    const m = await getMailMessage(ctx, f.connector, refOf(5), 20_000);
    expect(f.calls).toStrictEqual([{ method: 'fetchMessage', args: [packMessageLocal('INBOX', UV, 5), { mode: 'get' }] }]);
    expect(m).toMatchObject({ id: refOf(5).id, folder: 'INBOX', sizeBytes: bytes(THREAD_ORIGINAL).byteLength, snippet: null, attachmentsComplete: true });
    expect(touched).toEqual([]);
  });

  it('the local id is the id\'s own payload, whatever spelling of the mailbox the id carries', () => {
    expect(messageLocalOf(refOf(5, 'inbox'))).toBe(refOf(5, 'inbox').id.slice(3));
    expect(messageLocalOf(refOf(5, 'Projects/2026', 7))).toBe(packMessageLocal('Projects/2026', 7, 5));
    expect(() => messageLocalOf({ ...refOf(5), id: 'mo1.abcdefgh' })).toThrow(BridgeError);
    expect(() => messageLocalOf({ ...refOf(5), id: 'm1.!!.1.1' })).toThrow(BridgeError);
  });

  it('the result id comes from the fetched envelope\'s local id, the folder from its container name', async () => {
    const f = fakeConnector({ fetchMessage: [ok(fetchedGet({ uid: 5, raw: THREAD_ORIGINAL }, { mailbox: 'INBOX', containerName: 'INBOX' }))] });
    const m = await getMailMessage(recordingContext().ctx, f.connector, refOf(5, 'inbox'), 20_000);
    expect(m.id).toBe(encodeMessageId('INBOX', UV, 5));   // the old service: encodeMessageId(sel.name, …), the examined name
    expect(m.folder).toBe('INBOX');
  });

  it('connector errors propagate unchanged and nothing is parsed (stale_id, not_found, mailbox gone)', async () => {
    for (const e of [err('stale_id'), err('not_found'), err('not_found', { reason: 'mailbox' }), err('upstream_unavailable')]) {
      const f = fakeConnector({ fetchMessage: [fails(e)] });
      expect(await caught(getMailMessage(recordingContext().ctx, f.connector, refOf(5), 20_000))).toBe(e);
    }
  });

  it('a fetch answered in another mode is internal', async () => {
    const f = fakeConnector({ fetchMessage: [ok(fetchedAttachment(THREAD_ORIGINAL))] });
    expect(await caught(getMailMessage(recordingContext().ctx, f.connector, refOf(5), 20_000))).toMatchObject({ code: 'internal', detail: {} });
  });

  it('sizeBytes is the size the body was chosen by; over 4 MiB the 2 MiB prefix is parsed partially', async () => {
    const raw = oversizedMessage();
    const fetched = fetchedGet({ uid: 5, raw });
    expect((fetched as { bytes: Uint8Array }).bytes.byteLength).toBe(LIMITS.partialFetchBytes);
    const f = fakeConnector({ fetchMessage: [ok(fetched)] });
    const m = await getMailMessage(recordingContext().ctx, f.connector, refOf(5), 20_000);
    expect(m.sizeBytes).toBe(raw.byteLength);
    expect(m.body.truncated).toBe(true);
    expect(m.attachmentsComplete).toBe(false);
    expect(m.attachments.every((a) => !a.readable)).toBe(true);
    // The listing's own RFC822.SIZE is not what the result reports: the fetched size is.
    const g = fakeConnector({ fetchMessage: [ok({ ...fetchedGet({ uid: 5, raw: THREAD_ORIGINAL }), sizeBytes: 4_000 })] });
    expect((await getMailMessage(recordingContext().ctx, g.connector, refOf(5), 20_000)).sizeBytes).toBe(4_000);
  });

  it('at most 100 attachments (then attachmentsComplete false), addresses capped at 50, maxChars honoured', async () => {
    const wide = manyAttachments(120);
    const many = `From: friend@example.org\r\nTo: ${Array.from({ length: 60 }, (_, i) => `t${i}@example.org`).join(', ')}\r\nSubject: wide\r\n\r\n${'word '.repeat(2_000)}\r\n`;
    const f = fakeConnector({ fetchMessage: [ok(fetchedGet({ uid: 10, raw: wide })), ok(fetchedGet({ uid: 11, raw: many }))] });
    const w = await getMailMessage(recordingContext().ctx, f.connector, refOf(10), 20_000);
    expect(w.attachments).toHaveLength(ATTACHMENTS_LISTED_MAX);
    expect(w.attachmentsComplete).toBe(false);
    expect(w.hasAttachments).toBe(true);
    const n = await getMailMessage(recordingContext().ctx, f.connector, refOf(11), 1_000);
    expect(n.to).toHaveLength(GET_ADDRESSES_MAX);
    expect(n.body.text.length).toBeLessThanOrEqual(1_000);
    expect(n.body.truncated).toBe(true);
  });

  it('the date falls back to the received time when the message has no usable Date header', async () => {
    const raw = 'From: friend@example.org\r\nTo: owner@icloud.com\r\nSubject: undated\r\n\r\nhi\r\n';
    const f = fakeConnector({ fetchMessage: [ok(fetchedGet({ uid: 3, raw, internalDate: ' 5-Nov-2026 01:02:03 -0700' }))] });
    expect((await getMailMessage(recordingContext().ctx, f.connector, refOf(3), 20_000)).date).toBe('2026-11-05T08:02:03.000Z');
  });
});

// =====================================================================================================================
describe('getMailAttachment', () => {
  const raw = bytes(NESTED_MIXED);
  const indexOf = async (type: string): Promise<number> =>
    (await parseMessage(raw, { sizeBytes: raw.byteLength, maxChars: 1_000 })).attachments.find((a) => a.mimeType === type)!.index;

  it('fetches in attachment mode and extracts the attachment', async () => {
    const f = fakeConnector({ fetchMessage: [ok(fetchedAttachment(raw))] });
    const { ctx, touched } = recordingContext();
    const csv = await getMailAttachment(ctx, f.connector, refOf(9), await indexOf('text/csv'), 50_000);
    expect(f.calls).toStrictEqual([{ method: 'fetchMessage', args: [packMessageLocal('INBOX', UV, 9), { mode: 'attachment' }] }]);
    expect(csv).toMatchObject({ index: await indexOf('text/csv'), mimeType: 'text/csv', text: { kind: 'untrusted' } });
    expect(csv.text.text.trim()).toBe('a,b\n1,2');
    expect(touched).toEqual([]);
  });

  it('the connector\'s too_large and not_found propagate; the extraction\'s own errors are the old service\'s', async () => {
    for (const e of [err('too_large', { limit: LIMITS.fullParseMaxBytes }), err('not_found'), err('stale_id')]) {
      const f = fakeConnector({ fetchMessage: [fails(e)] });
      expect(await caught(getMailAttachment(recordingContext().ctx, f.connector, refOf(9), 0, 50_000))).toBe(e);
    }
    const f = fakeConnector({ fetchMessage: [ok(fetchedAttachment(raw)), ok(fetchedAttachment(raw)), ok(fetchedAttachment(raw, 5_000_000))] });
    expect(await caught(getMailAttachment(recordingContext().ctx, f.connector, refOf(9), 99, 50_000))).toMatchObject({ code: 'not_found', detail: { field: 'index' } });
    expect(await caught(getMailAttachment(recordingContext().ctx, f.connector, refOf(9), await indexOf('application/pdf'), 50_000)))
      .toMatchObject({ code: 'unsupported', detail: { reason: 'binary_attachment' } });
    // A size over 4 MiB reaching the extraction is refused by extractAttachment itself, exactly as the connector refuses it.
    expect(await caught(getMailAttachment(recordingContext().ctx, f.connector, refOf(9), 0, 50_000))).toMatchObject({ code: 'too_large', detail: { limit: LIMITS.fullParseMaxBytes } });
  });

  it('a fetch answered in another mode is internal', async () => {
    const f = fakeConnector({ fetchMessage: [ok(fetchedGet({ uid: 9, raw: HTML_ONLY_HIDDEN }))] });
    expect((await caught(getMailAttachment(recordingContext().ctx, f.connector, refOf(9), 0, 50_000))).code).toBe('internal');
  });
});

// =====================================================================================================================
describe('getMailMessage: the unsubscribe field and the body rules through the operation', () => {
  const NEWSLETTERS: readonly [string, string][] = [
    ['N1', NL.N1_STUB_PLAIN], ['N2', NL.N2_FULL_PLAIN], ['N3', NL.N3_HTML_ONLY_TRACKING], ['N3b', NL.N3B_CLICK_HERE], ['N4', NL.N4_LONG_HTML],
    ['N5', NL.N5_LIST_HEADERS], ['faithful', NL.FAITHFUL_SHORTER_PLAIN], ['hidden', NL.HIDDEN_HEAVY_HTML], ['link-heavy', NL.LINK_HEAVY_HTML],
    ['whitespace', NL.WHITESPACE_ONLY_PLAIN], ['html short', NL.HTML_ONLY_SHORT], ['plain short', NL.PLAIN_ONLY_SHORT], ['impure', NL.IMPURE_MIXED],
    ['empty', NL.EMPTY_BODY], ['imitation plain', NL.MARKER_IMITATION_PLAIN], ['imitation html', NL.MARKER_IMITATION_HTML],
    ...NL.THRESHOLD_CASES.flatMap((c) => (['none', 'whitespace', 'invisible'] as const).map((pad): [string, string] => [
      `${c.name} ${pad}`, NL.thresholdMessage(c.plainVisible, c.htmlVisible, pad),
    ])),
  ];

  it('every newsletter fixture: N5 carries its field as the last key; every other result has no such key', async () => {
    let uid = 500;
    for (const [name, raw] of NEWSLETTERS) {
      const f = fakeConnector({ fetchMessage: [ok(fetchedGet({ uid, raw }))] });
      const m = await getMailMessage(recordingContext().ctx, f.connector, refOf(uid), 20_000);
      uid += 1;
      const keys = Object.keys(m);
      if (raw === NL.N5_LIST_HEADERS) {
        expect(m.unsubscribe, name).toEqual(NL.N5_EXPECTED_UNSUBSCRIBE);
        expect(keys.at(-1), name).toBe('unsubscribe');
        expect(keys.at(-2), name).toBe('attachmentsComplete');
        expect(m.body.text, name).toContain(`[${NL.N5_MAILTO_LINK}]`);
      } else {
        expect(keys, name).not.toContain('unsubscribe');
        expect(keys.at(-1), name).toBe('attachmentsComplete');
      }
    }
  });

  it('N4 at 20,000: start, one middle marker, the footer at the end, within the budget', async () => {
    const f = fakeConnector({ fetchMessage: [ok(fetchedGet({ uid: 7, raw: NL.N4_LONG_HTML }))] });
    const m = await getMailMessage(recordingContext().ctx, f.connector, refOf(7), 20_000);
    expect(m.body.truncated).toBe(true);
    expect(m.body.text.length).toBeLessThanOrEqual(20_000);
    expect(m.body.text.split(MIDDLE_MARKER)).toHaveLength(2);
    expect(m.body.text.trimEnd().endsWith(NL.N4_FOOTER_TEXT)).toBe(true);
    expect(m.body.middleCut).toBe(true);
  });

  it('over 4 MiB with List-Unsubscribe: the field from the headers of the 2 MiB prefix; the body keeps its start only', async () => {
    const raw = [
      'From: news@list.example.org', 'To: owner@icloud.com', 'Subject: huge', `List-Unsubscribe: ${NL.N5_LIST_UNSUBSCRIBE}`,
      'List-Unsubscribe-Post: List-Unsubscribe=One-Click', 'Content-Type: text/plain; charset=utf-8', '',
      `${'line of the huge body\r\n'.repeat(200_000)}THE END THAT WAS NEVER FETCHED`, '',
    ].join('\r\n');
    expect(raw.length).toBeGreaterThan(LIMITS.fullParseMaxBytes);
    const f = fakeConnector({ fetchMessage: [ok(fetchedGet({ uid: 8, raw }))] });
    const m = await getMailMessage(recordingContext().ctx, f.connector, refOf(8), 20_000);
    expect(m.unsubscribe).toEqual(NL.N5_EXPECTED_UNSUBSCRIBE);
    expect(Object.keys(m).at(-1)).toBe('unsubscribe');
    expect(m.body.truncated).toBe(true);
    expect(m.body.middleCut).toBeUndefined();
    expect(m.body.text).not.toContain(MIDDLE_MARKER.trim());
    expect(m.body.text.startsWith('line of the huge body')).toBe(true);
    expect(m.body.text).not.toContain('THE END');
  });
});
