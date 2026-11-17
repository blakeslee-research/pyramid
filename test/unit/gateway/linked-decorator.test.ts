// The observe-mode decorator (src/gateway/checked-egress.ts) writes nothing for linked mail requests made through the new
// path. In production the tool layer (src/gateway/tools.ts; the service registry's createServices before D6b) hands every entry a view of `deps` whose egress is the
// decorator around the real egress; the linked facades pass those deps to openVault and runLinkedMailCall, so every
// Graph and Gmail request still passes the decorator, AFTER the enforcing handle has checked it against the same
// declaration. Over the fake providers, with the real egress and the entries built by the tool layer itself (requestEntries):
//  - every request of each linked tool reaches the decorator and produces no observation line, including a folder page
//    rebuilt from a paging link (the decorator sees the rebuilt target, not the link) and ids with an encoded slash;
//  - a request the checker refuses never reaches the decorator at all: the decorator receives nothing (no API request,
//    no token request), writes nothing, and the call fails internal{route_refused} with the handle's one refusal line;
//  - the decorator in this wiring is live (the checks above are not vacuous): a request no declared route accepts,
//    handed to the very decorator the tool layer built, is observed (route_unmatched).
// What reaches the decorator is recorded by a spy around checkedEgress (vi.mock), which delegates to the real one and
// wraps only the returned decorator's linkedFetch to note each request before handing it on unchanged.
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Egress, LinkedHttpRequest } from '../../../src/core/egress';
import { encodeGmailMessageId, encodeM365MessageId } from '../../../src/core/ids';
import type { ReadMailService } from '../../../src/core/services';
import { checkedEgress, OBSERVATION_CODES } from '../../../src/gateway/checked-egress';
import { forgetLinkedAccessTokens } from '../../../src/linked/access';
import { requestEntries } from '../../../src/gateway/tools';
import { FakeLinked, gmailB64, json, LINKED_ENV, linkDirect, rawMessage } from '../../fakes/fake-linked';
import { createTestDeps, type TestDeps } from '../../fakes/test-deps';

/** Every request each decorator the tool layer built received, in order ('<target> <path>'). */
const reached: string[] = [];
const decorators: Egress[] = [];

vi.mock('../../../src/gateway/checked-egress', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../../src/gateway/checked-egress')>();
  return {
    ...real,
    checkedEgress: vi.fn((egress: Egress, opts: Parameters<typeof real.checkedEgress>[1]) => {
      const outer = real.checkedEgress(egress, opts);
      const inner = outer.linkedFetch;
      const spied: Egress = {
        ...outer,
        linkedFetch: (req: LinkedHttpRequest) => {
          reached.push(`${req.target} ${req.path}`);
          return inner(req);
        },
      };
      decorators.push(spied);
      return spied;
    }),
  };
});

beforeEach(() => {
  forgetLinkedAccessTokens();
  reached.length = 0;
  decorators.length = 0;
  vi.mocked(checkedEgress).mockClear();
});

const GRAPH_MSG = 'AAMk/abc+=';          // an id with a slash: sent as AAMk%2Fabc%2B%3D
const GRAPH_INBOX = 'AQMk/Inbox';        // a folder id with a slash: sent as AQMk%2FInbox
const GMAIL_MSG = '18c2f0a1b2c3d4e5';
const SIZE = [{ id: 'Integer 0xe08', value: '2048' }];

interface Bed { t: TestDeps; fake: FakeLinked; svc: ReadMailService }

/** The production services over the fake provider, the account linked; `svc` is the account's service. */
async function bed(p: 'm365' | 'gmail'): Promise<Bed> {
  const fake = new FakeLinked();
  const t = createTestDeps({ env: { ...LINKED_ENV }, fetch: fake.fetch });
  await linkDirect(t.env, t.state, fake, p);
  if (p === 'm365') graphWorld(fake);
  else gmailWorld(fake);
  const services = requestEntries({ deps: t.deps, scope: t.scope, nonce: 'linked-decorator' }, { sctx: t.sctx });
  const svc = p === 'm365' ? services.m365 : services.gmail;
  expect(svc).not.toBeNull();
  return { t, fake, svc: svc! };
}

/** The Graph mailbox: a root listing with a paging link (in a form the new code does not follow verbatim, so its next
 *  request is the rebuilt page), a folder with a slash in its id and a child, the well-known folders (the inbox's id has a
 *  slash), messages in the inbox and in that folder, and one message (id with a slash) with a text attachment. */
function graphWorld(fake: FakeLinked): void {
  const raw = rawMessage({ attachment: { name: 'notes.csv', type: 'text/csv', text: 'a,b\n1,2' } });
  const wk: Record<string, [string, string]> = {
    inbox: [GRAPH_INBOX, 'Inbox'], sentitems: ['AQMkSent', 'Sent Items'], drafts: ['AQMkDrafts', 'Drafts'],
    deleteditems: ['AQMkDeleted', 'Deleted Items'], junkemail: ['AQMkJunk', 'Junk Email'], archive: ['AQMkArchive', 'Archive'],
  };
  fake
    .route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders$/, (r) => (r.url.searchParams.get('$skiptoken') === 'PAGE2'
      ? json(200, { value: [{ id: 'AQMk/Projects', displayName: 'Projects', totalItemCount: 7, unreadItemCount: 1, childFolderCount: 1 }] })
      : json(200, {
        value: [
          { id: GRAPH_INBOX, displayName: 'Inbox', totalItemCount: 12, unreadItemCount: 3, childFolderCount: 0 },
          { id: 'AQMkSent', displayName: 'Sent Items', totalItemCount: 4, unreadItemCount: 0, childFolderCount: 0 },
        ],
        '@odata.nextLink': 'https://graph.microsoft.com/v1.0/me/mailFolders?%24skiptoken=PAGE2',
      })))
    .route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders\/AQMk%2FProjects\/childFolders$/, () => json(200, {
      value: [{ id: 'AQMkClients', displayName: 'Clients', totalItemCount: 2, unreadItemCount: 2, childFolderCount: 0 }],
    }))
    .route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders\/(inbox|sentitems|drafts|deleteditems|junkemail|archive)$/, (r) => {
      const [id, displayName] = wk[r.url.pathname.split('/').pop()!]!;
      return json(200, { id, displayName });
    })
    .route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders\/(?:inbox|AQMk%2FProjects)\/messages$/, () => json(200, {
      value: [{
        id: GRAPH_MSG, receivedDateTime: '2026-11-10T09:30:00Z', subject: 'Quarterly numbers', from: { emailAddress: { name: 'Boss', address: 'boss@work.example' } },
        toRecipients: [], ccRecipients: [], bodyPreview: 'Please review', isRead: false, isDraft: false, flag: { flagStatus: 'notFlagged' },
        hasAttachments: true, singleValueExtendedProperties: SIZE,
      }],
    }))
    .route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders\/AQMk%2FInbox$/, () => json(200, { displayName: 'Inbox' }))
    .route('graph.microsoft.com', /^\/v1\.0\/me\/messages\/AAMk%2Fabc%2B%3D$/, () => json(200, {
      id: GRAPH_MSG, parentFolderId: GRAPH_INBOX, receivedDateTime: '2026-11-10T09:30:00Z', isRead: true, isDraft: false, flag: { flagStatus: 'notFlagged' },
      singleValueExtendedProperties: [{ id: 'Integer 0xe08', value: String(raw.length) }],
    }))
    .route('graph.microsoft.com', /^\/v1\.0\/me\/messages\/AAMk%2Fabc%2B%3D\/\$value$/, () => new Response(raw));
}

/** The Gmail mailbox: labels with counts, a search hit with its metadata, and one message with a text attachment. */
function gmailWorld(fake: FakeLinked): void {
  const raw = rawMessage({ attachment: { name: 'notes.csv', type: 'text/csv', text: 'a,b\n1,2' } });
  fake
    .route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/labels$/, () => json(200, {
      labels: [{ id: 'INBOX', name: 'INBOX', type: 'system' }, { id: 'SENT', name: 'SENT', type: 'system' }, { id: 'Label_7', name: 'Clients/Acme', type: 'user' }],
    }))
    .route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/labels\/[^/]+$/, (r) => json(200, { id: r.url.pathname.split('/').pop(), messagesTotal: 3, messagesUnread: 1 }))
    .route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/messages$/, () => json(200, { messages: [{ id: GMAIL_MSG }], nextPageToken: '0987654321' }))
    .route('gmail.googleapis.com', new RegExp(`^/gmail/v1/users/me/messages/${GMAIL_MSG}$`), (r) => {
      const format = r.url.searchParams.get('format');
      if (format === 'minimal') return json(200, { id: GMAIL_MSG, labelIds: ['INBOX'], sizeEstimate: raw.length, internalDate: '1794400000000' });
      if (format === 'raw') return json(200, { id: GMAIL_MSG, raw: gmailB64(raw) });
      return json(200, {
        id: GMAIL_MSG, labelIds: ['INBOX', 'UNREAD'], snippet: 'Lunch', sizeEstimate: raw.length, internalDate: '1794400000000',
        payload: { mimeType: 'multipart/mixed', headers: [{ name: 'From', value: 'Boss <boss@corp.example>' }, { name: 'Subject', value: 'Plan' }] },
      });
    });
}

/** The observation lines the decorator wrote (any of its closed codes). */
function observations(t: TestDeps): Record<string, string | number>[] {
  return t.records().filter((r) => r.event === 'upstream' && (OBSERVATION_CODES as readonly unknown[]).includes(r.reason));
}

/** Every request that reached the decorator also reached the real egress, in the same order (pass-through). */
function expectPassedThrough(t: TestDeps): void {
  expect(t.egressCalls.map((c) => c.detail)).toEqual(reached);
}

describe('the decorator stays silent for every linked tool through the new path', () => {
  it('Graph: listing (with a rebuilt page and an encoded slash), search, get and attachment: every request reaches the decorator, no line', async () => {
    const calls: [string, (s: ReadMailService) => Promise<unknown>][] = [
      ['list', (s) => s.listFolders()],
      ['search', (s) => s.search({ folder: 'Projects', limit: 5, includeSnippets: true })],
      ['get', (s) => s.get(encodeM365MessageId(GRAPH_MSG), { maxChars: 5000 })],
      ['attachment', (s) => s.getAttachment(encodeM365MessageId(GRAPH_MSG), 0, { maxChars: 5000 })],
    ];
    for (const [name, call] of calls) {
      forgetLinkedAccessTokens();
      reached.length = 0;
      const b = await bed('m365');
      await call(b.svc);
      expect(vi.mocked(checkedEgress), name).toHaveBeenCalled();
      expect(reached.filter((x) => x.startsWith('graph ')).length, name).toBeGreaterThan(0);
      expect(observations(b.t), name).toEqual([]);
      expectPassedThrough(b.t);
      if (name === 'list' || name === 'search') {
        const graph = reached.filter((x) => x.startsWith('graph ')).map((x) => x.slice('graph '.length));
        // The rebuilt next page on the listing's own base (not the link as served), and the child listing of the folder
        // whose id holds a slash.
        expect(graph).toContain('/v1.0/me/mailFolders?$select=id,displayName,totalItemCount,unreadItemCount,childFolderCount&$top=100&$skiptoken=PAGE2');
        expect(graph.some((x) => x.includes('%24skiptoken'))).toBe(false);
        expect(graph.some((x) => x.startsWith('/v1.0/me/mailFolders/AQMk%2FProjects/childFolders?'))).toBe(true);
      }
      if (name === 'get' || name === 'attachment') {
        expect(reached.some((x) => x.startsWith('graph /v1.0/me/messages/AAMk%2Fabc%2B%3D'))).toBe(true);
        expect(reached.some((x) => x.startsWith('graph /v1.0/me/mailFolders/AQMk%2FInbox'))).toBe(true);
      }
      if (name === 'search') expect(reached.some((x) => x.startsWith('graph /v1.0/me/mailFolders/AQMk%2FProjects/messages?'))).toBe(true);
    }
  });

  it('Gmail: listing, search, get and attachment: every request reaches the decorator, no line', async () => {
    const calls: [string, (s: ReadMailService) => Promise<unknown>][] = [
      ['list', (s) => s.listFolders()],
      ['search', (s) => s.search({ folder: 'Clients/Acme', limit: 5, includeSnippets: true })],
      ['get', (s) => s.get(encodeGmailMessageId(GMAIL_MSG), { maxChars: 5000 })],
      ['attachment', (s) => s.getAttachment(encodeGmailMessageId(GMAIL_MSG), 0, { maxChars: 5000 })],
    ];
    for (const [name, call] of calls) {
      forgetLinkedAccessTokens();
      reached.length = 0;
      const b = await bed('gmail');
      await call(b.svc);
      expect(reached.filter((x) => x.startsWith('gmail ')).length, name).toBeGreaterThan(0);
      expect(observations(b.t), name).toEqual([]);
      expectPassedThrough(b.t);
    }
  });
});

describe('a request the checker refuses never reaches the decorator', () => {
  it('Graph: a message id holding a percent sign (sent as %25): refused before the vault; nothing reaches the decorator, no line but the handle\'s', async () => {
    const b = await bed('m365');
    const e = await b.svc.get(encodeM365MessageId('AAMk%41abcd'), { maxChars: 5000 }).then(() => null, (x: unknown) => x);
    expect(e).toMatchObject({ code: 'internal', detail: { reason: 'route_refused' } });
    expect(reached).toEqual([]);
    expect(b.t.egressCalls).toEqual([]);
    expect(b.fake.requests).toEqual([]);
    expect(observations(b.t)).toEqual([]);
    expect(b.t.records().filter((r) => r.event === 'upstream')).toEqual([
      { level: 'warn', event: 'upstream', cid: b.t.sctx.correlationId, route: 'message-meta', code: 'route_refused', reason: 'path_double_encoding' },
    ]);
  });

  it('Graph: a folder whose id holds a backslash, met while listing: the requests before it pass silently, the refused one never arrives', async () => {
    const b = await bed('m365');
    b.fake.route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders$/, () => json(200, {
      value: [{ id: 'AQMk\\back', displayName: 'Odd', totalItemCount: 1, unreadItemCount: 0, childFolderCount: 1 }],
    }));
    const e = await b.svc.listFolders().then(() => null, (x: unknown) => x);
    expect(e).toMatchObject({ code: 'internal', detail: { reason: 'route_refused' } });
    expect(reached.some((x) => x.includes('%5C') || x.includes('\\'))).toBe(false);
    expect(reached.filter((x) => x.startsWith('graph ')).length).toBeGreaterThan(0);
    expect(observations(b.t)).toEqual([]);
    expectPassedThrough(b.t);
  });
});

describe('the decorator the tool layer built is live (the silence above is not vacuous)', () => {
  it('a Graph request no declared route accepts, handed to that very decorator, is observed', async () => {
    const b = await bed('m365');
    await b.svc.listFolders();
    expect(observations(b.t)).toEqual([]);
    const decorator = decorators.at(-1)!;
    await Promise.resolve(decorator.linkedFetch({ target: 'graph', path: '/v1.0/me/contacts', bearer: 'x', timeoutMs: 20_000, maxResponseBytes: 2_097_152 }))
      .catch(() => null);
    expect(observations(b.t).map((r) => [r.reason, r.connector])).toEqual([['route_unmatched', 'graph-mail']]);
  });
});
