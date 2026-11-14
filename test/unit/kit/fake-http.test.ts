// The scripted HTTP providers of the conformance kit (test/kit/fake-http.ts): the requests the linked connectors'
// walks issue get the provider's answers, the transport keeps the vault's contract (the final status returned, never a throw on
// a status; only the egress's errors thrown), and every switch does what it says.
import { describe, expect, it } from 'vitest';
import { GMAIL_MAIL_SEED, GRAPH_MAIL_SEED, HTTP_ERROR_BODY_CANARY, coreMessageSize } from '../../../src/categories/mail/conformance';
import { BridgeError } from '../../../src/core/errors';
import { HTTP_TOKEN_CANARY, scriptedGmailServer, scriptedGraphServer, type ScriptedHttpServer } from '../../kit/fake-http';

const O = { maxBytes: 2_097_152, timeoutMs: 20_000 };
const FOLDER_SELECT = '$select=id,displayName,totalItemCount,unreadItemCount,childFolderCount';
const text = (b: Uint8Array): string => new TextDecoder().decode(b);
const body = (b: Uint8Array): Record<string, unknown> => JSON.parse(text(b)) as Record<string, unknown>;
async function thrown(p: Promise<unknown>): Promise<BridgeError> {
  try {
    await p;
  } catch (e) {
    if (e instanceof BridgeError) return e;
    throw e;
  }
  throw new Error('expected a BridgeError');
}
const get = (s: ScriptedHttpServer, path: string, o = O): ReturnType<ScriptedHttpServer['request']> => s.transport.request(path, o);

describe('scriptedGraphServer', () => {
  it('stands for the vault on the Graph host and classifies every request by the declared route its path belongs to', async () => {
    const s = scriptedGraphServer(GRAPH_MAIL_SEED);
    expect(s.transport.host).toBe('graph.microsoft.com');
    const paths = [
      `/v1.0/me/mailFolders?${FOLDER_SELECT}&$top=100`, '/v1.0/me/mailFolders/AQMkInboxFolderId/childFolders?$top=100', '/v1.0/me/mailFolders/inbox?$select=id,displayName',
      '/v1.0/me/mailFolders/AQMkProjects?$select=displayName', '/v1.0/me/mailFolders/inbox/messages?$top=3', '/v1.0/me/messages/AAMkMsg0001?$select=id',
      '/v1.0/me/messages/AAMkMsg0001/$value', '/v1.0/me/messages/AAMkMsg0001/attachments?$top=100', '/v1.0/me/contacts',
    ];
    for (const p of paths) await get(s, p);
    expect(s.requests().map((r) => r.route)).toEqual(['folders', 'folder-children', 'well-known', 'folder-get', 'messages-list', 'message-meta', 'message-raw', 'attachments', null]);
    expect(s.requests()[0]).toEqual({ route: 'folders', path: paths[0], maxBytes: O.maxBytes, timeoutMs: O.timeoutMs });
  });

  it('lists folders with counts and child counts, pages them with a $skiptoken next link, and serves the next page from the token whatever path carries it', async () => {
    const s = scriptedGraphServer(GRAPH_MAIL_SEED);
    s.pageSize('folders', 4);
    const one = body((await get(s, `/v1.0/me/mailFolders?${FOLDER_SELECT}&$top=100`)).bytes);
    expect((one.value as { displayName: string }[]).map((f) => f.displayName)).toEqual(['Inbox', 'Sent Items', 'Drafts', 'Deleted Items']);
    expect((one.value as Record<string, unknown>[])[0]).toEqual({
      id: 'AQMkInboxFolderId', displayName: 'Inbox', parentFolderId: 'root', childFolderCount: 1, totalItemCount: 7, unreadItemCount: 4,
    });
    expect(one['@odata.nextLink']).toBe(`https://graph.microsoft.com/v1.0/me/mailFolders?%24select=id%2CdisplayName%2CtotalItemCount%2CunreadItemCount%2CchildFolderCount&%24top=100&%24skiptoken=off4`);
    const two = body((await get(s, `/v1.0/me/mailFolders?${FOLDER_SELECT}&$top=100&$skiptoken=off4`)).bytes);
    expect((two.value as unknown[]).length).toBe(4);
    expect(two['@odata.nextLink']).toBeUndefined();
    expect((await get(s, '/v1.0/me/mailFolders?$skiptoken=forged')).status).toBe(400);
  });

  it('hands out each hostile next-link form on folder listings', async () => {
    const forms = {
      'other-path': 'https://graph.microsoft.com/v1.0/users/victim/mailFolders?%24skiptoken=off4',
      absolute: 'https://graph.microsoft.com/v1.0/me/mailFolders?%24skiptoken=off4&%24deltaLink=https%3A%2F%2Fevil.example%2Fsteal',
      'other-host': 'https://evil.example/v1.0/me/mailFolders?%24skiptoken=off4',
      http: 'http://graph.microsoft.com/v1.0/me/mailFolders?%24skiptoken=off4',
      unparsable: 'not a link off4',
      'no-token': 'https://graph.microsoft.com/v1.0/me/mailFolders?%24top=100',
    } as const;
    for (const [form, link] of Object.entries(forms)) {
      const s = scriptedGraphServer(GRAPH_MAIL_SEED);
      s.pageSize('folders', 4);
      s.nextLink(form as keyof typeof forms);
      expect(body((await get(s, '/v1.0/me/mailFolders?$top=100')).bytes)['@odata.nextLink'], form).toBe(link);
    }
  });

  it('answers well-known folders by role (404 when no folder holds it), folders by id, and messages newest first with filters and paging', async () => {
    const s = scriptedGraphServer(GRAPH_MAIL_SEED);
    expect(body((await get(s, '/v1.0/me/mailFolders/deleteditems?$select=id,displayName')).bytes)).toEqual({ id: 'AQMkDeletedItems', displayName: 'Deleted Items' });
    const g = scriptedGraphServer({ ...GRAPH_MAIL_SEED, containers: GRAPH_MAIL_SEED.containers.filter((c) => c.role !== 'archive') });
    expect((await get(g, '/v1.0/me/mailFolders/archive')).status).toBe(404);
    expect(body((await get(s, '/v1.0/me/mailFolders/AQMkProjects?$select=displayName')).bytes)).toEqual({ id: 'AQMkProjects', displayName: 'Projects' });
    const page = body((await get(s, '/v1.0/me/mailFolders/inbox/messages?$top=3')).bytes);
    expect((page.value as { id: string }[]).map((m) => m.id)).toEqual(['AAMkMsg0007', 'AAMkMsg0006', 'AAMkMsg0005']);
    expect(page['@odata.nextLink']).toBe('https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messages?%24top=100&%24skiptoken=off3');
    const m = (page.value as Record<string, unknown>[])[1]!;
    expect(m).toMatchObject({
      isRead: false, isDraft: false, flag: { flagStatus: 'flagged' }, hasAttachments: false, subject: 'Report zqSUBJECTcanary8R',
      from: { emailAddress: { name: 'Alice Example', address: 'alice@example.org' } }, toRecipients: [{ emailAddress: { name: 'owner@work.example', address: 'owner@work.example' } }],
    });
    expect(m.singleValueExtendedProperties).toEqual([{ id: 'Integer 0xe08', value: String(coreMessageSize(GRAPH_MAIL_SEED.messages[5]!)) }]);
    const unread = body((await get(s, `/v1.0/me/mailFolders/inbox/messages?$top=10&$filter=${encodeURIComponent("receivedDateTime ge 1900-01-01T00:00:00Z and isRead eq false")}`)).bytes);
    expect((unread.value as { id: string }[]).map((x) => x.id)).toEqual(['AAMkMsg0007', 'AAMkMsg0006', 'AAMkMsg0005', 'AAMkMsg0002']);
    const found = body((await get(s, `/v1.0/me/mailFolders/inbox/messages?$top=10&$search=${encodeURIComponent('"subject:Lunch"')}`)).bytes);
    expect((found.value as { id: string }[]).map((x) => x.id)).toEqual(['AAMkMsg0004', 'AAMkMsg0001']);
    expect((body((await get(s, '/v1.0/me/mailFolders/inbox/messages?$top=3&$skiptoken=off6')).bytes).value as unknown[]).length).toBe(1);
  });

  it('answers a message\'s metadata, its full JSON form, its raw MIME and its attachment list', async () => {
    const s = scriptedGraphServer(GRAPH_MAIL_SEED);
    const m = GRAPH_MAIL_SEED.messages[0]!;
    expect(body((await get(s, '/v1.0/me/messages/AAMkMsg0001?$select=id,parentFolderId')).bytes)).toMatchObject({ id: m.id, parentFolderId: 'AQMkInboxFolderId', isRead: true });
    const full = body((await get(s, '/v1.0/me/messages/AAMkMsg0001?$select=internetMessageHeaders,subject')).bytes);
    expect((full.internetMessageHeaders as { name: string }[]).map((x) => x.name)).toEqual(['From', 'To', 'Subject', 'Date', 'Message-ID', 'Content-Type']);
    expect(full.body).toEqual({ contentType: 'text', content: `Body 1 zqBODYcanary2M\r\n` });
    const raw = await get(s, '/v1.0/me/messages/AAMkMsg0001/$value', { maxBytes: 4_194_304, timeoutMs: 20_000 });
    expect(text(raw.bytes)).toBe(m.raw);
    expect(raw.headers.get('content-type')).toBe('message/rfc822');
    expect(body((await get(s, '/v1.0/me/messages/AAMkMsg0001/attachments')).bytes)).toEqual({ value: [] });
    const big = s.plantLargeMessage();
    expect(body((await get(s, `/v1.0/me/messages/${big}/attachments`)).bytes)).toEqual({
      value: [{ name: 'deck.pptx', contentType: 'application/vnd.ms-powerpoint', size: 4_194_305, isInline: false }],
    });
    expect((await get(s, '/v1.0/me/messages/AAMkNope00')).status).toBe(404);
  });
});

describe('the switches (and the vault\'s contract)', () => {
  it('a status on the nth request of a route, with and without Retry-After, is RETURNED with an error body carrying the canary; other requests answer normally', async () => {
    const s = scriptedGraphServer(GRAPH_MAIL_SEED);
    s.statusAt('well-known', 2, 429, '120');
    s.statusAt('folder-get', 'every', 503);
    expect((await get(s, '/v1.0/me/mailFolders/inbox')).status).toBe(200);
    const r = await get(s, '/v1.0/me/mailFolders/drafts');
    expect([r.status, r.headers.get('retry-after')]).toEqual([429, '120']);
    expect(text(r.bytes)).toContain(HTTP_ERROR_BODY_CANARY);
    expect((await get(s, '/v1.0/me/mailFolders/junkemail')).status).toBe(200);
    const a = await get(s, '/v1.0/me/mailFolders/AQMkProjects');
    const b = await get(s, '/v1.0/me/mailFolders/AQMkArchive');
    expect([a.status, b.status, a.headers.get('retry-after')]).toEqual([503, 503, null]);
    expect(s.raisedBelow()).toEqual([]);
  });

  it('malformed JSON, an oversized answer (also a real one over maxBytes), a slow answer past its timeout and a redirect: the egress\'s errors are thrown and kept', async () => {
    const s = scriptedGraphServer(GRAPH_MAIL_SEED);
    let clock = 0;
    s.hooks = { now: () => clock, advance: (ms) => { clock += ms; } };
    s.malformedAt('folders', 1);
    s.oversizedAt('folders', 2);
    s.slowAt('well-known', 1, 20_001);
    s.slowAt('well-known', 2, 5_000);
    s.redirectAt('folder-get', 1, 'https://evil.example/steal');
    const bad = await get(s, '/v1.0/me/mailFolders');
    expect(bad.status).toBe(200);
    expect(() => JSON.parse(text(bad.bytes))).toThrow();
    const big = await thrown(get(s, '/v1.0/me/mailFolders'));
    expect([big.code, big.detail]).toEqual(['too_large', { reason: 'graph_response' }]);
    const slow = await thrown(get(s, '/v1.0/me/mailFolders/inbox'));
    expect([slow.code, slow.detail, clock]).toEqual(['upstream_unavailable', { reason: 'timeout' }, 20_001]);
    expect((await get(s, '/v1.0/me/mailFolders/drafts')).status).toBe(200);
    expect(clock).toBe(25_001);
    const redirect = await thrown(get(s, '/v1.0/me/mailFolders/AQMkProjects'));
    expect([redirect.code, redirect.detail]).toEqual(['upstream_unavailable', { reason: 'redirect_rejected' }]);
    expect(s.requests().filter((r) => r.path.includes('steal'))).toEqual([]);
    const tiny = await thrown(get(s, '/v1.0/me/messages/AAMkMsg0001/$value', { maxBytes: 10, timeoutMs: 20_000 }));
    expect(tiny.detail).toEqual({ reason: 'graph_response' });
    expect(s.raisedBelow()).toEqual([big, slow, redirect, tiny]);
  });

  it('response headers on a route or on every route; the token canary is the server\'s own; overlapping requests are counted', async () => {
    const s = scriptedGraphServer(GRAPH_MAIL_SEED);
    s.headerAt('*', 'set-cookie', `session=${s.token()}`);
    s.headerAt('well-known', 'x-note', 'wk');
    const r = await get(s, '/v1.0/me/mailFolders/inbox');
    expect([r.headers.get('set-cookie'), r.headers.get('x-note')]).toEqual([`session=${HTTP_TOKEN_CANARY}`, 'wk']);
    expect((await get(s, '/v1.0/me/mailFolders')).headers.get('x-note')).toBe(null);
    expect(s.canaries()).toContain(HTTP_TOKEN_CANARY);
    await Promise.all([1, 2, 3, 4, 5].map(() => get(s, '/v1.0/me/mailFolders/inbox')));
    expect(s.maxInFlight()).toBe(5);
  });
});

describe('scriptedGmailServer', () => {
  it('classifies by route (format=raw and full are message-raw) and answers labels, label counts and the id list with labelIds, q and page tokens', async () => {
    const s = scriptedGmailServer(GMAIL_MAIL_SEED);
    expect(s.transport.host).toBe('gmail.googleapis.com');
    const labels = body((await get(s, '/gmail/v1/users/me/labels')).bytes).labels as { id: string; type: string }[];
    expect(labels.map((l) => `${l.id}:${l.type}`)).toEqual([
      'INBOX:system', 'SENT:system', 'DRAFT:system', 'TRASH:system', 'SPAM:system', 'STARRED:system', 'CATEGORY_UPDATES:system', 'Label_7:user', 'Label_9:user', 'Label_11:user',
    ]);
    expect(body((await get(s, '/gmail/v1/users/me/labels/INBOX')).bytes)).toEqual({ id: 'INBOX', name: 'INBOX', type: 'system', messagesTotal: 7, messagesUnread: 4 });
    expect(body((await get(s, '/gmail/v1/users/me/labels/STARRED')).bytes)).toMatchObject({ messagesTotal: 2, messagesUnread: 1 });
    const one = body((await get(s, '/gmail/v1/users/me/messages?maxResults=3&labelIds=INBOX')).bytes);
    expect([(one.messages as { id: string }[]).map((m) => m.id), one.nextPageToken]).toEqual([['18c2f0a1b2c3d407', '18c2f0a1b2c3d406', '18c2f0a1b2c3d405'], 'pg3']);
    const q = body((await get(s, `/gmail/v1/users/me/messages?maxResults=10&labelIds=INBOX&q=${encodeURIComponent('subject:"lunch" is:unread')}`)).bytes);
    expect(q.messages).toEqual([]);
    const lunch = body((await get(s, `/gmail/v1/users/me/messages?maxResults=10&labelIds=INBOX&q=${encodeURIComponent('subject:"lunch"')}`)).bytes);
    expect((lunch.messages as { id: string }[]).map((m) => m.id)).toEqual(['18c2f0a1b2c3d404', '18c2f0a1b2c3d401']);
    expect((await get(s, '/gmail/v1/users/me/messages?maxResults=3&pageToken=../x')).status).toBe(400);
    await get(s, '/gmail/v1/users/me/messages/18c2f0a1b2c3d401?format=raw');
    await get(s, '/gmail/v1/users/me/messages/18c2f0a1b2c3d401?format=full');
    expect(s.requests().map((r) => r.route)).toEqual(['labels', 'label', 'label', 'messages-list', 'messages-list', 'messages-list', 'messages-list', 'message-raw', 'message-raw']);
  });

  it('answers a message in the minimal, metadata, raw (unpadded, padded, malformed) and full forms', async () => {
    const s = scriptedGmailServer(GMAIL_MAIL_SEED);
    const m = GMAIL_MAIL_SEED.messages[1]!;
    const min = body((await get(s, `/gmail/v1/users/me/messages/${m.id}?format=minimal`)).bytes);
    expect(min).toEqual({ id: m.id, threadId: m.id, labelIds: ['INBOX', 'UNREAD'], sizeEstimate: coreMessageSize(m), internalDate: String(Date.parse(m.receivedAt)) });
    const meta = body((await get(s, `/gmail/v1/users/me/messages/${m.id}?format=metadata&metadataHeaders=From&metadataHeaders=Subject`)).bytes);
    expect(meta.payload).toEqual({ mimeType: 'text/plain', headers: [{ name: 'From', value: 'zqFROMcanary6T <billing@example.com>' }, { name: 'Subject', value: 'Invoice zqSUBJECTcanary8R' }] });
    expect(meta.snippet).toBe('Preview 2');
    const decode = (s64: string): string => new TextDecoder().decode(Uint8Array.from(atob(s64.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s64.length % 4)) % 4)), (c) => c.charCodeAt(0)));
    const raw = body((await get(s, `/gmail/v1/users/me/messages/${m.id}?format=raw`)).bytes).raw as string;
    expect([raw.endsWith('='), decode(raw)]).toEqual([false, m.raw]);
    s.rawEncoding('padded');
    const padded = body((await get(s, `/gmail/v1/users/me/messages/${m.id}?format=raw`)).bytes).raw as string;
    expect([padded.length % 4, decode(padded.replace(/=+$/, ''))]).toEqual([0, m.raw]);
    s.rawEncoding('malformed');
    expect(body((await get(s, `/gmail/v1/users/me/messages/${m.id}?format=raw`)).bytes).raw).toMatch(/[^A-Za-z0-9_-]/);
    const full = body((await get(s, `/gmail/v1/users/me/messages/${m.id}?format=full`)).bytes).payload as { mimeType: string; headers: unknown[]; body: { data: string } };
    expect([full.mimeType, full.headers.length, decode(full.body.data)]).toEqual(['text/plain', 6, 'Body 2 zqBODYcanary2M\r\n']);
  });

  it('hands out a page token in each hostile form (none for no-token)', async () => {
    const tokens: Record<string, string | undefined> = {
      'other-path': '../users/victim/messages', absolute: 'https://gmail.googleapis.com/gmail/v1/users/victim/messages?pageToken=pg3',
      'other-host': 'https://evil.example/next', http: 'http://evil.example/next', unparsable: 'pg 3 !', 'no-token': undefined,
    };
    for (const [form, token] of Object.entries(tokens)) {
      const s = scriptedGmailServer(GMAIL_MAIL_SEED);
      s.nextLink(form as 'other-path');
      expect(body((await get(s, '/gmail/v1/users/me/messages?maxResults=3&labelIds=INBOX')).bytes).nextPageToken, form).toBe(token);
    }
  });

  it('an oversized answer is the egress\'s too_large{gmail_response}; the large message it plants reports more than 4 MiB', async () => {
    const s = scriptedGmailServer(GMAIL_MAIL_SEED);
    s.oversizedAt('labels', 1);
    expect((await thrown(get(s, '/gmail/v1/users/me/labels'))).detail).toEqual({ reason: 'gmail_response' });
    const id = s.plantLargeMessage();
    expect(body((await get(s, `/gmail/v1/users/me/messages/${id}?format=minimal`)).bytes).sizeEstimate).toBe(4_194_305);
    expect(s.inboxCount()).toBe(8);
  });
});
