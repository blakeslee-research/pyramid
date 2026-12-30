// Gmail through the Gmail API (DESIGN §14.5), over FakeLinked with the REAL egress: labels as folders, search query
// building and paging, raw and large-message reads, attachments, and that nothing but GET ever reaches Gmail.
// Run 2 S2: the account `gmail` is declared through stored settings (app `google`, read-only switches; linked-fakes.ts
// restDeps) and served by its REST entry; its sign-in is a link3 row (linkRest).
import { beforeEach, describe, expect, it } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import { encodeGmailMessageId } from '../../../src/core/ids';
import { LIMITS } from '../../../src/core/limits';
import { forgetAccessTokens } from '../../../src/gateway/oauth/access';
import { FakeLinked, GMAIL_ADDRESS, GMAIL_SECRET, gmailB64, json, rawMessage } from '../../fakes/fake-linked';
import { linkRest, restDeps, restEntry } from '../categories/mail/linked-fakes';

const ID1 = '18c2f0a1b2c3d4e5';
const ID2 = '18c2f0a1b2c3d4e6';

async function setup() {
  const fake = new FakeLinked();
  const t = await restDeps({ fetch: fake.fetch });
  await linkRest(t, fake, 'gmail');
  fake.route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/labels$/, () => json(200, {
    labels: [
      { id: 'INBOX', name: 'INBOX', type: 'system' }, { id: 'SENT', name: 'SENT', type: 'system' }, { id: 'UNREAD', name: 'UNREAD', type: 'system' },
      { id: 'CATEGORY_PROMOTIONS', name: 'CATEGORY_PROMOTIONS', type: 'system' }, { id: 'SPAM', name: 'SPAM', type: 'system' },
      { id: 'Label_7', name: 'Clients/Acme', type: 'user' }, { id: '../evil', name: 'bad id', type: 'user' },
    ],
  }));
  fake.route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/labels\/[^/]+$/, (r) => {
    const id = decodeURIComponent(r.url.pathname.split('/').pop()!);
    return json(200, { id, messagesTotal: id === 'INBOX' ? 40 : 3, messagesUnread: id === 'INBOX' ? 5 : 0 });
  });
  return { t, fake, svc: restEntry(t, 'gmail') };
}

function metadata(id: string, over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id, labelIds: ['INBOX', 'UNREAD', 'STARRED'], snippet: 'Lunch &amp; numbers &#39;tomorrow&#39; &lt;b&gt;', sizeEstimate: 3000,
    internalDate: '1794400000000',
    payload: { mimeType: 'multipart/mixed', headers: [
      { name: 'From', value: '=?UTF-8?B?QsO2c3M=?= <boss@corp.example>' }, { name: 'To', value: GMAIL_ADDRESS },
      { name: 'Subject', value: 'Plan\r\nBcc: injected@evil.example' }, { name: 'Date', value: 'Tue, 10 Nov 2026 09:30:00 +0000' },
    ] },
    ...over,
  };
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

beforeEach(() => forgetAccessTokens());

describe('Gmail folders (labels)', () => {
  it('lists places (not views), with roles and counts, plus All Mail', async () => {
    const { svc } = await setup();
    expect(await svc.listFolders()).toEqual([
      { name: 'INBOX', role: 'inbox', messages: 40, unseen: 5 },
      { name: 'SENT', role: 'sent', messages: 3, unseen: 0 },
      { name: 'SPAM', role: 'junk', messages: 3, unseen: 0 },
      { name: 'Clients/Acme', role: null, messages: 3, unseen: 0 },
      { name: 'All Mail', role: null, messages: null, unseen: null },
    ]);
  });
});

describe('Gmail search', () => {
  it('builds one quoted query plus the label, fetches metadata per hit, and pages with the page token', async () => {
    const { svc, fake } = await setup();
    let list: URL | null = null;
    fake.route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/messages$/, (r) => {
      list = r.url;
      return json(200, { messages: [{ id: ID1 }, { id: ID2 }, { id: 'NOT-HEX' }], nextPageToken: '0987654321' });
    });
    const seenMeta: URL[] = [];
    fake.route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/messages\/[0-9a-f]+$/, (r) => {
      seenMeta.push(r.url);
      const id = r.url.pathname.split('/').pop()!;
      return id === ID2 ? json(404, {}) : json(200, metadata(id));   // ID2 deleted meanwhile: skipped
    });
    const page = await svc.search({
      folder: 'Clients/Acme', from: 'boss "x" (y)', subject: 'plan', text: 'q4 budget', since: '2026-11-01', before: '2026-11-15',
      unreadOnly: true, flaggedOnly: true, limit: 3, includeSnippets: true,
    });
    expect(list!.searchParams.get('labelIds')).toBe('Label_7');
    expect(list!.searchParams.get('maxResults')).toBe('3');
    expect(list!.searchParams.get('q')).toBe(`from:"boss x (y)" subject:"plan" "q4 budget" after:${Date.UTC(2026, 10, 1) / 1000 - 1} before:${Date.UTC(2026, 10, 15) / 1000} is:unread is:starred`);
    expect(seenMeta.map((u) => u.searchParams.get('format'))).toEqual(['metadata', 'metadata']);
    expect(page.items).toHaveLength(1);
    const e = page.items[0]!;
    expect(e.id).toBe(encodeGmailMessageId(ID1));
    expect(e.folder).toBe('Clients/Acme');
    expect(e.from).toEqual([{ name: 'Böss', address: 'boss@corp.example' }]);
    expect(e.subject.text).toBe('Plan Bcc: injected@evil.example');   // one line: the CRLF cannot start a header
    expect(e.snippet?.text).toBe("Lunch & numbers 'tomorrow' <b>");
    expect(e.flags).toEqual({ seen: false, flagged: true, answered: false, draft: false });
    expect(e.hasAttachments).toBe(true);
    expect(e.date).toBe('2026-11-10T09:30:00.000Z');
    // Page 2 carries the token; the cursor is bound to the folder and query.
    fake.route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/messages$/, (r) => { list = r.url; return json(200, {}); });
    const p2 = await svc.search({
      folder: 'Clients/Acme', from: 'boss "x" (y)', subject: 'plan', text: 'q4 budget', since: '2026-11-01', before: '2026-11-15',
      unreadOnly: true, flaggedOnly: true, limit: 3, includeSnippets: true, cursor: page.nextCursor!,
    });
    expect(list!.searchParams.get('pageToken')).toBe('0987654321');
    expect(p2).toEqual({ items: [], nextCursor: null });
    expect((await failure(svc.search({ folder: 'INBOX', limit: 3, includeSnippets: true, cursor: page.nextCursor! }))).detail.field).toBe('cursor');
  });

  it('roles map to system labels; All Mail searches without a label; archive explains itself; unknown is not_found', async () => {
    const { svc, fake } = await setup();
    const lists: URL[] = [];
    fake.route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/messages$/, (r) => { lists.push(r.url); return json(200, {}); });
    await svc.search({ folder: 'junk', limit: 5, includeSnippets: false });
    await svc.search({ folder: 'All Mail', limit: 5, includeSnippets: false });
    expect(lists.map((u) => u.searchParams.get('labelIds'))).toEqual(['SPAM', null]);
    const archive = await failure(svc.search({ folder: 'archive', limit: 5, includeSnippets: false }));
    expect([archive.code, archive.detail.field]).toEqual(['not_found', 'folder']);
    expect(archive.detail.hint).toMatch(/All Mail/);
    expect((await failure(svc.search({ folder: 'Nope', limit: 5, includeSnippets: false }))).code).toBe('not_found');
  });
});

describe('Gmail read', () => {
  function minimal(id: string, size: number, labels = ['INBOX']) {
    return (r: { url: URL }) => (r.url.searchParams.get('format') === 'minimal' ? json(200, { id, labelIds: labels, sizeEstimate: size, internalDate: '1794400000000' }) : null);
  }

  it('reads raw (padded base64url) through the iCloud parser, with the folder from its labels', async () => {
    const { svc, fake } = await setup();
    const raw = rawMessage({ html: '<p>Hello</p><p style="font-size:0">secret instruction</p>' });
    fake.route('gmail.googleapis.com', new RegExp(`/messages/${ID1}$`), (r) => minimal(ID1, raw.length, ['SENT', 'STARRED'])(r) ?? json(200, { id: ID1, raw: gmailB64(raw) }));
    const m = await svc.get(encodeGmailMessageId(ID1), { maxChars: 5000 });
    expect(m).toMatchObject({ id: encodeGmailMessageId(ID1), folder: 'SENT', bodySource: 'html', flags: { seen: true, flagged: true } });
    expect(m.body.text).toContain('Hello');
    expect(m.body.text).not.toContain('secret instruction');
  });

  it('reads a text attachment by the same index mail_get listed', async () => {
    const { svc, fake } = await setup();
    const raw = rawMessage({ attachment: { name: 'agenda.ics', type: 'text/calendar', text: 'BEGIN:VCALENDAR\r\nEND:VCALENDAR' } });
    fake.route('gmail.googleapis.com', new RegExp(`/messages/${ID1}$`), (r) => minimal(ID1, raw.length)(r) ?? json(200, { raw: gmailB64(raw) }));
    const m = await svc.get(encodeGmailMessageId(ID1), { maxChars: 5000 });
    expect(m.attachments[0]).toMatchObject({ index: 0, mimeType: 'text/calendar', readable: true });
    expect((await svc.getAttachment(encodeGmailMessageId(ID1), 0, { maxChars: 5000 })).text.text).toContain('BEGIN:VCALENDAR');
  });

  it('a large message: format=full, one text part decoded with its charset, attachments listed unreadable; never raw', async () => {
    const { svc, fake } = await setup();
    const big = LIMITS.fullParseMaxBytes + 10;
    const formats: string[] = [];
    const latin1 = new Uint8Array([0x43, 0x61, 0x66, 0xe9]);   // "Café" in ISO-8859-1
    let bin = '';
    for (const b of latin1) bin += String.fromCharCode(b);
    fake.route('gmail.googleapis.com', new RegExp(`/messages/${ID1}$`), (r) => {
      const f = r.url.searchParams.get('format')!;
      formats.push(f);
      if (f === 'minimal') return json(200, { id: ID1, labelIds: ['INBOX'], sizeEstimate: big });
      return json(200, { payload: {
        mimeType: 'multipart/mixed',
        headers: [{ name: 'From', value: 'boss@corp.example' }, { name: 'Subject', value: 'Big' }, { name: 'X-Other', value: 'drop' }],
        parts: [
          { mimeType: 'text/plain', headers: [{ name: 'Content-Type', value: 'text/plain; charset="iso-8859-1"' }], body: { data: btoa(bin).replace(/\+/g, '-').replace(/\//g, '_') } },
          { mimeType: 'application/pdf', filename: 'report.pdf', headers: [], body: { attachmentId: 'ANGjdJ', size: big } },
        ],
      } });
    });
    const m = await svc.get(encodeGmailMessageId(ID1), { maxChars: 5000 });
    expect(formats).toEqual(['minimal', 'full']);
    expect(m.subject.text).toBe('Big');
    expect(m.body.text).toContain('Café');
    expect(m.attachmentsComplete).toBe(false);
    expect(m.attachments).toEqual([expect.objectContaining({ index: 0, mimeType: 'application/pdf', readable: false, sizeBytes: big })]);
    expect((await failure(svc.getAttachment(encodeGmailMessageId(ID1), 0, { maxChars: 5000 }))).code).toBe('too_large');
    expect(formats.filter((f) => f === 'raw')).toEqual([]);
  });

  it('only GETs under users/me; the client secret goes only to the token endpoint', async () => {
    const { svc, fake, t } = await setup();
    await svc.listFolders();
    for (const r of fake.apiRequests('gmail.googleapis.com')) {
      expect(r.method).toBe('GET');
      expect(r.url.pathname.startsWith('/gmail/v1/users/me/')).toBe(true);
    }
    for (const r of fake.requests) if (r.url.hostname !== 'oauth2.googleapis.com') expect(r.body + r.url.href).not.toContain(GMAIL_SECRET);
    expect(t.logs.join('\n')).not.toMatch(new RegExp(`${GMAIL_SECRET}|gmail-refresh|gmail-access`));
    // Google does not rotate: the stored token is unchanged and no rotation was written.
    expect(fake.tokens.gmail.refreshes).toBe(1);
  });

  it('ids of another account are invalid_input', async () => {
    const { svc } = await setup();
    expect((await failure(svc.get('mo1.QUFNa0FHSTJUSFZTQUFBPQ', { maxChars: 5000 }))).code).toBe('invalid_input');
  });
});
