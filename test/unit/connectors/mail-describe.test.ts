// The mail connectors' `describe` (MailConnector.describe, the read the owner's mail filter asks before a by-id access),
// over real handles: the requests each sends and nothing else, that an envelope is built exactly as its search builds it,
// how a message that is not there and every other failure come back, and Gmail's one change to a search envelope (every
// label of a message in `containers`, the searched container first). The behaviour every connector with describe shares
// is in the mail conformance suite (mail.core.describe, mail.describe.missing, mail.http.describe).
import { describe, expect, it } from 'vitest';
import { ICLOUD_MAIL_SEED } from '../../../src/categories/mail/conformance';
import { MAIL_DTO_CAPS, MailDescribeDto, MailSearchPageDto, type MailEnvelopeDto } from '../../../src/categories/mail/dto';
import { createImapMail, imapConnector } from '../../../src/connectors/imap/index';
import { gmailMailImpl } from '../../../src/connectors/gmail-mail/index';
import { gmailMail } from '../../../src/connectors/gmail-mail/manifest';
import { createGraphMail } from '../../../src/connectors/graph-mail/index';
import { graphMail } from '../../../src/connectors/graph-mail/manifest';
import { BridgeError } from '../../../src/core/errors';
import type { Json, LocalId } from '../../../src/gateway/contract';
import { KIT_LIMITS, linkedStatusError } from '../../../src/gateway/kit';
import { packMailboxLocal, packMessageLocal } from '../../../src/protocols/imap/local-id';
import { bearerResponse, fakeBearer, type BearerScript, type FakeBearer } from '../../kit/fake-bearer';
import { providerSeed } from '../../fakes/fake-providers';
import { fakeHandles } from '../../kit/fake-handles';

const L = (s: string): LocalId => s as LocalId;
const items = (d: unknown) => MailDescribeDto.parse(d).items;
const envelopes = (d: unknown): MailEnvelopeDto[] => {
  const out: MailEnvelopeDto[] = [];
  for (const x of items(d)) if (x.found) out.push(x.envelope);
  return out;
};
async function failure(p: Promise<unknown>): Promise<{ code: string; detail: Record<string, unknown> }> {
  try {
    await p;
  } catch (e) {
    if (e instanceof BridgeError) return { code: e.code, detail: { ...e.detail } };
    throw e;
  }
  throw new Error('expected a BridgeError');
}
const GET = { snippets: false, mode: 'get' } as const;
const errorOf = (status: number, retryAfter?: string) => {
  const e = linkedStatusError('m365', status, retryAfter ?? null);
  return { code: e.code, detail: { ...e.detail } };
};

// ---------------------------------------------------------------------------------------------------------------------
// The DTO

describe('MailDescribeDto', () => {
  const envelope = {
    local: 'AAMkMsg0001', containers: ['id:AQMkInbox1'], containerName: '', receivedAt: null,
    flags: { seen: true, flagged: false, answered: false, draft: false }, sizeBytes: null, hasAttachments: null, snippet: null,
    addresses: { from: [], to: [], cc: [] }, subject: null, headersDecoded: true,
  };
  const found = { local: 'AAMkMsg0001', found: true, envelope };
  const gone = { local: 'AAMkMsg0002', found: false, error: 'not_found' };

  it('holds found and not-found items', () => {
    expect(items({ items: [found, gone, { ...gone, reason: 'mailbox' }, { ...gone, error: 'stale_id' }] })).toHaveLength(4);
  });

  it('refuses a found item without an envelope, a not-found item with one, another error or reason, and an extra key', () => {
    for (const bad of [
      { local: 'x', found: true }, { ...gone, envelope }, { ...gone, error: 'internal' }, { ...gone, reason: 'folder' },
      { ...found, error: 'not_found' }, { ...gone, extra: 1 }, { local: 'x' },
    ]) expect(MailDescribeDto.safeParse({ items: [bad] }).success, JSON.stringify(bad)).toBe(false);
    expect(MailDescribeDto.safeParse({ items: [gone], extra: 1 }).success).toBe(false);
  });

  it('holds at most as many items as one update takes ids', () => {
    const many = (n: number) => ({ items: Array.from({ length: n }, () => gone) });
    expect(MailDescribeDto.safeParse(many(MAIL_DTO_CAPS.updateResults)).success).toBe(true);
    expect(MailDescribeDto.safeParse(many(MAIL_DTO_CAPS.updateResults + 1)).success).toBe(false);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// IMAP

const SETTINGS = { imapHost: 'imap.example.com', smtpHost: 'smtp.example.com' };
const uvOf = (name: string): number => ICLOUD_MAIL_SEED.mailboxes.find((b) => b.name === name)!.uidValidity;
const msg = (mailbox: string, uid: number, uv = uvOf(mailbox)): LocalId => L(packMessageLocal(mailbox, uv, uid)!);
const open = () => {
  const f = fakeHandles(imapConnector, { mode: 'read', seed: ICLOUD_MAIL_SEED, settings: SETTINGS });
  const conn = createImapMail(f.handles);
  const sent = () => f.world.commands().filter((c) => !['AUTHENTICATE', 'LOGOUT', 'CAPABILITY'].includes(c.verb));
  return { f, conn, sent };
};

describe('IMAP describe', () => {
  it('sends the search\'s own listing FETCH and builds the same envelopes, with and without snippets', async () => {
    for (const snippets of [false, true]) {
      const a = open();
      const b = open();
      try {
        const page = MailSearchPageDto.parse(await a.conn.search({ container: L(packMailboxLocal('INBOX')!), includeSnippets: snippets }, { limit: 3, position: null }));
        const out = await b.conn.describe!(page.items.map((x) => x.local), { snippets, mode: 'get' });
        expect(envelopes(out)).toEqual(page.items);
        const fetchOf = (c: ReturnType<typeof open>) => c.sent().filter((x) => x.verb === 'UID FETCH').map((x) => x.args);
        expect(fetchOf(b)).toEqual(fetchOf(a));
        expect(b.sent().map((x) => x.verb)).toEqual(['EXAMINE', 'UID FETCH']);
      } finally {
        await a.f.end();
        await b.f.end();
      }
    }
  });

  it('no id: no command; a repeated id: one UID in one FETCH and an item for each', async () => {
    const a = open();
    try {
      expect(await a.conn.describe!([], GET)).toEqual({ items: [] });
      expect(a.sent()).toEqual([]);
      const out = items(await a.conn.describe!([msg('INBOX', 2), msg('INBOX', 2)], GET));
      expect(out.map((x) => [x.local, x.found])).toEqual([[msg('INBOX', 2), true], [msg('INBOX', 2), true]]);
      expect(a.sent().map((x) => x.verb)).toEqual(['EXAMINE', 'UID FETCH']);
    } finally {
      await a.f.end();
    }
  });

  it('a malformed id or a missing snippets flag is internal before any command', async () => {
    const a = open();
    try {
      expect(await failure(a.conn.describe!([msg('INBOX', 1), L('%%%')], GET))).toEqual({ code: 'internal', detail: {} });
      expect(await failure(a.conn.describe!([msg('INBOX', 1)], { mode: 'get' } as never))).toEqual({ code: 'internal', detail: {} });
      expect(a.sent()).toEqual([]);
    } finally {
      await a.f.end();
    }
  });

  it('a refused command is thrown, never an item', async () => {
    const a = open();
    try {
      a.f.world.failCommand('UID FETCH', 'bad');
      expect((await failure(a.conn.describe!([msg('INBOX', 1)], GET))).code).toBe('upstream_unavailable');
    } finally {
      await a.f.end();
    }
  });
});

describe('S5a: a message listed from a view (a mailbox flagged \\All)', () => {
  it('its envelope, searched or described, names the view and not the folder that holds it: only the view\'s mark tells the filter', async () => {
    const f = fakeHandles(imapConnector, { mode: 'read', seed: providerSeed(), settings: SETTINGS });
    try {
      const conn = createImapMail(f.handles, { wideNames: true });
      const all = packMailboxLocal('All Mail') as LocalId;
      expect((await conn.listContainers()).filter((c) => c.searchFolder === true).map((c) => c.fullName)).toEqual(['All Mail']);
      const page = MailSearchPageDto.parse(await conn.search({ container: all, includeSnippets: false }, { limit: 10, position: null }));
      expect(page.items.map((e) => e.containers)).toEqual([[all], [all], [all]]);
      const described = envelopes(await conn.describe!([L(packMessageLocal('All Mail', 18, 3)!)], GET));
      expect(described).toEqual([page.items[0]]);
    } finally {
      await f.end();
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// Graph

const SIZE_EXPAND = "$expand=singleValueExtendedProperties(%24filter%3Did%20eq%20'Integer%200x0E08')";
const DESCRIBE_SELECT = '$select=id,receivedDateTime,from,toRecipients,ccRecipients,subject,bodyPreview,isRead,isDraft,flag,hasAttachments,parentFolderId';
const target = (id: string): string => `/v1.0/me/messages/${encodeURIComponent(id)}?${DESCRIBE_SELECT}&${SIZE_EXPAND}`;
const graphMessage = (over: Record<string, Json> = {}): Record<string, Json> => ({
  id: 'AAMkMsg0001', receivedDateTime: '2026-11-10T09:30:00Z', subject: 'Quarterly numbers', parentFolderId: 'AQMkInboxFolderId1',
  from: { emailAddress: { name: 'Boss', address: 'Boss@Work.Example' } }, toRecipients: [{ emailAddress: { name: null, address: 'owner@work.example' } }],
  ccRecipients: [], bodyPreview: 'Please review.', isRead: false, isDraft: false, flag: { flagStatus: 'flagged' }, hasAttachments: false,
  singleValueExtendedProperties: [{ id: 'Integer 0xe08', value: '2048' }], ...over,
});
function graph(script: BearerScript): { f: FakeBearer; conn: ReturnType<typeof createGraphMail> } {
  const f = fakeBearer(graphMail, script);
  return { f, conn: createGraphMail(f.handles) };
}

describe('Graph describe', () => {
  it('one GET per id on the message-meta route, the list\'s fields and the parent folder; the envelope in the list\'s form', async () => {
    const g = graph(() => bearerResponse(200, graphMessage()));
    const [e] = envelopes(await g.conn.describe!([L('AAMkMsg0001')], { snippets: true, mode: 'update' }));
    expect(g.f.calls).toEqual([{ path: target('AAMkMsg0001'), maxBytes: 2_097_152, timeoutMs: 20_000 }]);
    expect(e).toEqual({
      local: 'AAMkMsg0001', containers: ['id:AQMkInboxFolderId1'], containerName: '', receivedAt: '2026-11-10T09:30:00.000Z',
      flags: { seen: false, flagged: true, answered: false, draft: false }, sizeBytes: 2048, hasAttachments: false,
      snippet: { kind: 'text', text: 'Please review.' },
      addresses: { from: [{ name: 'Boss', address: 'Boss@Work.Example' }], to: [{ name: null, address: 'owner@work.example' }], cc: [] },
      subject: 'Quarterly numbers', headersDecoded: true,
    });
    expect(envelopes(await g.conn.describe!([L('AAMkMsg0001')], GET))[0]!.snippet).toBeNull();
    expect(g.f.lines).toEqual([]);
  });

  it('a parent folder id outside the Graph alphabet takes the index form, as in a listing', async () => {
    const g = graph(() => bearerResponse(200, graphMessage({ parentFolderId: 'has space' })));
    const [e] = envelopes(await g.conn.describe!([L('AAMkMsg0001')], GET));
    expect(e!.containers[0]!.startsWith('ix:')).toBe(true);
  });

  it('404 and 410 are not_found items with no line; any other status is thrown after its line', async () => {
    for (const status of [404, 410]) {
      const g = graph(() => bearerResponse(status, {}));
      expect(await g.conn.describe!([L('AAMkMsg0001')], GET)).toEqual({ items: [{ local: 'AAMkMsg0001', found: false, error: 'not_found' }] });
      expect(g.f.lines).toEqual([]);
    }
    for (const status of [400, 401, 403, 429, 500]) {
      const g = graph(() => bearerResponse(status, {}, status === 429 ? { 'retry-after': '9' } : {}));
      expect(await failure(g.conn.describe!([L('AAMkMsg0001')], GET))).toEqual(errorOf(status, status === 429 ? '9' : undefined));
      expect(g.f.lines).toHaveLength(1);
    }
  });

  it('a body that is not an object with an id and a parent folder is graph_malformed', async () => {
    for (const body of ['not json', '[]', graphMessage({ id: 7 }), graphMessage({ parentFolderId: null })]) {
      const g = graph(() => bearerResponse(200, body));
      expect(await failure(g.conn.describe!([L('AAMkMsg0001')], GET))).toEqual({ code: 'upstream_unavailable', detail: { reason: 'graph_malformed' } });
    }
  });

  it('at most KIT_LIMITS.linkedConcurrency requests at once, one per id, the items in the order asked; a malformed id sends none', async () => {
    let now = 0;
    let most = 0;
    const g = graph(async (path) => {
      now++;
      most = Math.max(most, now);
      await new Promise((r) => setTimeout(r, 5));
      now--;
      return bearerResponse(200, graphMessage({ id: decodeURIComponent(path.slice('/v1.0/me/messages/'.length, path.indexOf('?'))) }));
    });
    const ids = Array.from({ length: 12 }, (_, i) => L(`AAMkMsg${1000 + i}`));
    expect(envelopes(await g.conn.describe!(ids, GET)).map((e) => e.local)).toEqual(ids);
    expect(g.f.calls).toHaveLength(12);
    expect(most).toBe(KIT_LIMITS.linkedConcurrency);
    const bad = graph(() => bearerResponse(200, graphMessage()));
    expect((await failure(bad.conn.describe!([L('AAMkMsg0001'), L('has space')], GET))).code).toBe('internal');
    expect(bad.f.calls).toEqual([]);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// Gmail

const ID1 = '18c2f0a1b2c3d4e5';
const META = 'format=metadata&metadataHeaders=From&metadataHeaders=To&metadataHeaders=Cc&metadataHeaders=Subject&metadataHeaders=Date&metadataHeaders=Message-ID&metadataHeaders=Content-Type';
const metadata = (labelIds: Json): Json => ({
  id: ID1, labelIds, snippet: 'Numbers attached.', sizeEstimate: 3000, internalDate: '1794400000000',
  payload: { mimeType: 'text/plain', headers: [{ name: 'From', value: 'Boss <boss@corp.example>' }, { name: 'Subject', value: 'Board deck' }] },
});
function gmail(script: BearerScript) {
  const f = fakeBearer(gmailMail, script);
  return { f, conn: gmailMailImpl().create(f.handles) };
}

describe('Gmail describe', () => {
  it('reads exactly what a search reads of a hit, and gives its envelope with every label for containers', async () => {
    const labels = ['INBOX', 'UNREAD', 'Label_7', 'CATEGORY_UPDATES'];
    const d = gmail(() => bearerResponse(200, metadata(labels)));
    const [e] = envelopes(await d.conn.describe!([L(ID1)], { snippets: true, mode: 'thread' }));
    expect(d.f.calls).toEqual([{ path: `/gmail/v1/users/me/messages/${ID1}?${META}`, maxBytes: 2_097_152, timeoutMs: 20_000 }]);
    expect(e!.containers).toEqual(labels);
    expect(e!.containerName).toBe('INBOX');

    const s = gmail((path) => (path.includes('/messages?') ? bearerResponse(200, { messages: [{ id: ID1 }] }) : bearerResponse(200, metadata(labels))));
    const searched = await s.conn.resolveContainer({ role: 'inbox' });
    const [shown] = MailSearchPageDto.parse(await s.conn.search({ container: searched.local, includeSnippets: true }, { limit: 5, position: null })).items;
    expect(shown).toEqual(e);
    expect(s.f.calls[1]!.path).toBe(d.f.calls[0]!.path);
  });

  it('a search lists every label, the searched container first: a label, then All Mail', async () => {
    const s = gmail((path) => {
      if (path.includes('/messages?')) return bearerResponse(200, { messages: [{ id: ID1 }] });
      return bearerResponse(200, metadata(['INBOX', 'UNREAD', 'STARRED']));
    });
    const search = async (ref: string) => {
      const c = await s.conn.resolveContainer({ ref, field: 'folder' });
      return MailSearchPageDto.parse(await s.conn.search({ container: c.local, includeSnippets: false }, { limit: 5, position: null })).items[0]!;
    };
    // A label the hit's metadata does not list (moved since the id list): still first, then what it carries.
    expect((await search('trash')).containers).toEqual(['TRASH', 'INBOX', 'UNREAD', 'STARRED']);
    expect((await search('inbox')).containers).toEqual(['INBOX', 'UNREAD', 'STARRED']);
    expect((await search('All Mail')).containers).toEqual(['*', 'INBOX', 'UNREAD', 'STARRED']);
  });

  it('at most the schema\'s containers, invalid label ids left out, All Mail alone for a message with no label', async () => {
    const many = Array.from({ length: 70 }, (_, i) => `Label_${i}`);
    const cases: readonly (readonly [labels: Json, containers: readonly string[]])[] = [
      [many, many.slice(0, MAIL_DTO_CAPS.envelopeContainers)],
      [['INBOX', '../evil', '', 'INBOX', 7], ['INBOX']],
      [[], ['*']],
      [null, ['*']],
    ];
    for (const [labels, want] of cases) {
      const d = gmail(() => bearerResponse(200, metadata(labels)));
      expect(envelopes(await d.conn.describe!([L(ID1)], GET))[0]!.containers, JSON.stringify(labels).slice(0, 40)).toEqual(want);
    }
  });

  it('404 and 410 are not_found items with no line; another status and a malformed answer are thrown', async () => {
    for (const status of [404, 410]) {
      const d = gmail(() => bearerResponse(status, {}));
      expect(await d.conn.describe!([L(ID1)], GET)).toEqual({ items: [{ local: ID1, found: false, error: 'not_found' }] });
      expect(d.f.lines).toEqual([]);
    }
    const down = gmail(() => bearerResponse(500, {}));
    expect((await failure(down.conn.describe!([L(ID1)], GET))).detail.reason).toBe('gmail_status');
    expect(down.f.lines).toHaveLength(1);
    const junk = gmail(() => bearerResponse(200, 'not json'));
    expect(await failure(junk.conn.describe!([L(ID1)], GET))).toEqual({ code: 'upstream_unavailable', detail: { reason: 'gmail_malformed' } });
    const bad = gmail(() => bearerResponse(200, metadata([])));
    expect((await failure(bad.conn.describe!([L(ID1), L('NOT-HEX')], GET))).code).toBe('internal');
    expect(bad.f.calls).toEqual([]);
  });
});
