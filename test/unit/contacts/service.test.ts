// ContactsService end to end over FakeDav + FakeState + the real egress pin (DESIGN §7 tools 16–19, §9.8;
// SEC-22, SEC-24, SEC-28, SEC-31, SEC-38, SEC-47).
import { describe, expect, it } from 'vitest';
import type { Env } from '../../../src/core/env';
import { BridgeError } from '../../../src/core/errors';
import { decodePathId, encodePathId } from '../../../src/core/ids';
import { withIdempotency } from '../../../src/core/idempotency';
import type { ContactFields, ContactsService } from '../../../src/core/services';
import { createContactsEntry as createContactsService } from '../../../src/categories/contacts/entry';
import { VCardDoc } from '../../../src/protocols/vcard/vcard';
import { readCard } from '../../../src/protocols/vcard/vcard-map';
import { FakeDav } from '../../fakes/fake-dav';
import { FakeState } from '../../fakes/fake-state';
import { createTestDeps, TEST_PASSWORD, type TestDeps } from '../../fakes/test-deps';
import { APPLE_CARD, APPLE_UID, BRIDGE_CARD, GROUP_CARD, simpleCard, withInlinePhoto } from '../../fixtures/vcard/cards';

const BOOK = '/123/carddavhome/card/';
const PATHS = { apple: `${BOOK}APPLE.vcf`, group: `${BOOK}GROUP.vcf`, bridge: `${BOOK}BRIDGE.vcf` };

interface World { dav: FakeDav; t: TestDeps; svc: ContactsService; etags: Record<string, string> }

function world(o: { env?: Partial<Env>; state?: FakeState; cards?: boolean } = {}): World {
  const dav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD });
  const etags: Record<string, string> = {};
  if (o.cards !== false) {
    etags.apple = dav.putResource(PATHS.apple, withInlinePhoto());
    etags.group = dav.putResource(PATHS.group, GROUP_CARD);
    etags.bridge = dav.putResource(PATHS.bridge, BRIDGE_CARD);
    const people = [
      { uid: 'P1', fn: 'Åsa Lindqvist', given: 'Åsa', family: 'Lindqvist', org: 'Nordic AB', emails: ['asa@nordic.example'], phones: ['+46 70 123 45 67'] },
      { uid: 'P2', fn: 'bob builder', family: 'Builder', given: 'Bob', org: 'Construct Co', emails: ['BOB@Construct.example'], phones: ['(555) 010-2000'] },
      { uid: 'P3', fn: 'Charlie Brown', emails: ['charlie@peanuts.example'] },
      { uid: 'P4', fn: '李小龍', emails: ['bruce@dragon.example'] },
    ];
    for (const p of people) etags[p.uid] = dav.putResource(`${BOOK}${p.uid}.vcf`, simpleCard(p));
  }
  const t = createTestDeps({ dav, ...(o.env !== undefined ? { env: o.env } : {}), ...(o.state !== undefined ? { state: o.state } : {}) });
  return { dav, t, svc: createContactsService(t.deps, t.sctx), etags };
}

const idOf = (path: string): string => encodePathId('c1', path);

async function rejectsWith(p: Promise<unknown>, code: string, detail?: Record<string, unknown>): Promise<BridgeError> {
  let err: unknown;
  try {
    await p;
  } catch (e) {
    err = e;
  }
  expect(err).toBeInstanceOf(BridgeError);
  expect((err as BridgeError).code).toBe(code);
  if (detail !== undefined) expect((err as BridgeError).detail).toMatchObject(detail);
  return err as BridgeError;
}

/** Every outbound request must be to the CardDAV hosts and to the root, principal, home, book or a card in it. */
function assertEgressConfined(w: World): void {
  for (const c of w.t.egressCalls) {
    expect(c.kind).toBe('dav');
    const url = c.detail.split(' ')[1]!;
    expect(url, url).toMatch(/^https:\/\/(p42-)?contacts\.icloud\.com\/(123\/(principal\/|carddavhome\/(card\/([A-Za-z0-9-]+\.vcf)?)?))?$/);
  }
  for (const r of w.dav.requests) expect(r.host).not.toMatch(/photos|twitter|zoe\.example|bea\.example/);
}

function assertNoCanary(w: World, ...results: unknown[]): void {
  expect(w.t.logs.join('\n')).not.toContain(TEST_PASSWORD);
  for (const r of results) expect(JSON.stringify(r)).not.toContain(TEST_PASSWORD);
}

describe('search', () => {
  it('lists everyone except groups, sorted by fullName (base sensitivity) then id', async () => {
    const w = world();
    const page = await w.svc.search({ limit: 100 });
    expect(page.items.map((c) => c.fullName)).toEqual(['Åsa Lindqvist', 'Bea Bridge', 'bob builder', 'Charlie Brown', 'Dr. Zoë Anne-Marie Müller-Lüdenscheidt PhD', '李小龍']);
    expect(page.nextCursor).toBeNull();
    expect(page.items.some((c) => c.fullName === 'Family')).toBe(false);
    const bob = page.items.find((c) => c.fullName === 'bob builder')!;
    expect(bob).toEqual({ id: idOf(`${BOOK}P2.vcf`), fullName: 'bob builder', organization: 'Construct Co', emails: ['BOB@Construct.example'], phones: ['(555) 010-2000'] });
    assertEgressConfined(w);
    assertNoCanary(w, page);
  });

  it('matches by name, email, phone and organization, case-insensitively and with Unicode', async () => {
    const w = world();
    const names = async (query: string): Promise<string[]> => (await w.svc.search({ query, limit: 25 })).items.map((c) => c.fullName);
    expect(await names('asa')).toEqual(['Åsa Lindqvist']);
    expect(await names('ÅSA')).toEqual(['Åsa Lindqvist']);
    expect(await names('BUILDER')).toEqual(['bob builder']);
    expect(await names('bob@construct')).toEqual(['bob builder']);
    expect(await names('construct co')).toEqual(['bob builder']);
    expect(await names('555 0102000')).toEqual(['bob builder']);
    expect(await names('+46701234567')).toEqual(['Åsa Lindqvist']);
    expect(await names('müller')).toEqual(['Dr. Zoë Anne-Marie Müller-Lüdenscheidt PhD']);
    expect(await names('MULLER')).toEqual(['Dr. Zoë Anne-Marie Müller-Lüdenscheidt PhD']);
    expect(await names('小龍')).toEqual(['李小龍']);
    expect(await names('family')).toEqual([]);   // the group card never matches
    expect(await names('nobody')).toEqual([]);
    // Local search only: never addressbook-query, and only changed cards are fetched (none after the first sync).
    expect(w.dav.requests.some((r) => r.body.includes('addressbook-query'))).toBe(false);
    expect(w.dav.requestsFor('REPORT')).toHaveLength(1);
  });

  it('pages with a cursor bound to the query', async () => {
    const w = world();
    const p1 = await w.svc.search({ limit: 4 });
    expect(p1.items).toHaveLength(4);
    expect(p1.nextCursor).not.toBeNull();
    const p2 = await w.svc.search({ limit: 4, cursor: p1.nextCursor! });
    expect(p2.items.map((c) => c.fullName)).toEqual(['Dr. Zoë Anne-Marie Müller-Lüdenscheidt PhD', '李小龍']);
    expect(p2.nextCursor).toBeNull();
    await rejectsWith(w.svc.search({ query: 'bob', limit: 4, cursor: p1.nextCursor! }), 'invalid_input', { field: 'cursor' });
    await rejectsWith(w.svc.search({ limit: 0 }), 'invalid_input', { field: 'limit' });
    await rejectsWith(w.svc.search({ limit: 101 }), 'invalid_input', { field: 'limit' });
    await rejectsWith(w.svc.search({ query: 'a\r\nb', limit: 5 }), 'invalid_input', { field: 'query' });
  });

  it('sees deletions and new cards on the next search', async () => {
    const w = world();
    await w.svc.search({ limit: 100 });
    w.dav.deleteResource(`${BOOK}P3.vcf`);
    w.dav.putResource(`${BOOK}P5.vcf`, simpleCard({ uid: 'P5', fn: 'Dana New' }));
    const names = (await w.svc.search({ limit: 100 })).items.map((c) => c.fullName);
    expect(names).toContain('Dana New');
    expect(names).not.toContain('Charlie Brown');
  });
});

describe('get', () => {
  it('reads the card itself (not the index), with group names from the index and no photo', async () => {
    const w = world();
    await w.svc.search({ limit: 100 });   // fills the index (group membership)
    // The card changes after the sync: get must still show the current server state.
    const changed = withInlinePhoto(APPLE_CARD.replace('TITLE:Leiterin', 'TITLE:Neue Leiterin'));
    const etag = w.dav.putResource(PATHS.apple, changed);
    const before = w.dav.requests.length;
    const c = await w.svc.get(idOf(PATHS.apple));
    const reqs = w.dav.requests.slice(before);
    expect(reqs.map((r) => `${r.method} ${r.path}`)).toEqual([`GET ${PATHS.apple}`]);
    expect(c.etag).toBe(etag);
    expect(c.title?.startsWith('Neue Leiterin')).toBe(true);
    expect(c.groups).toEqual(['Family']);
    expect(c.createdByBridge).toBe(false);
    expect(c.id).toBe(idOf(PATHS.apple));
    expect(JSON.stringify(c)).not.toMatch(/photo/i);
    assertEgressConfined(w);
    assertNoCanary(w, c);
  });

  it('works with an empty index (groups empty), refuses group cards and bad ids', async () => {
    const w = world();
    const c = await w.svc.get(idOf(`${BOOK}P1.vcf`));
    expect(c.groups).toEqual([]);
    expect(c.emails).toEqual([{ value: 'asa@nordic.example', label: 'home' }]);
    await rejectsWith(w.svc.get(idOf(PATHS.group)), 'not_found');
    await rejectsWith(w.svc.get(idOf(`${BOOK}missing.vcf`)), 'not_found');
    await rejectsWith(w.svc.get('c1.!!!!'), 'invalid_input', { field: 'id' });
    await rejectsWith(w.svc.get(idOf('/123/carddavhome/card/../../999/x.vcf')), 'invalid_input', { field: 'id' });
    await rejectsWith(w.svc.get(idOf('/123/calendars/home/x.vcf')), 'invalid_input', { field: 'id' });
  });
});

describe('upsert: create', () => {
  it('creates a bridge-marked card under a server-generated uppercase UUID with If-None-Match: *', async () => {
    const w = world({ cards: false });
    const r = await w.svc.upsert({ fields: { fullName: 'New Person', emails: [{ value: 'new@example.org', label: 'Ski club' }] } });
    expect(r.created).toBe(true);
    expect(r.backupId).toBeNull();
    const path = decodePathId('c1', r.id);
    const m = /^\/123\/carddavhome\/card\/([0-9A-F]{8}-[0-9A-F]{4}-4[0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12})\.vcf$/.exec(path);
    expect(m).not.toBeNull();
    const stored = w.dav.getResource(path)!;
    expect(r.etag).toBe(stored.etag);
    const doc = VCardDoc.parse(stored.body);
    expect(doc.first('UID')!.value).toBe(m![1]);
    expect(doc.first('X-PYRAMID-CREATED')!.value).toBe('1');   // D6b D-FIX-MARKER (was X-ICLOUD-MCP-BRIDGE)
    expect(doc.first('X-ICLOUD-MCP-BRIDGE')).toBeNull();
    expect(w.dav.requestsFor('PUT', path)[0]!.headers.get('if-none-match')).toBe('*');
    expect(w.t.state.quotaUsed('contact-writes', 'utc-day')).toBe(1);
    // The index is updated right away, and get reports a bridge-created card.
    expect(w.t.state.cardIndex.get(path)?.etag).toBe(stored.etag);
    const c = await w.svc.get(r.id);
    expect(c.createdByBridge).toBe(true);
    expect(c.emails).toEqual([{ value: 'new@example.org', label: 'Ski club' }]);
  });

  it('requires a name, and an id together with an etag; never accepts raw VCF', async () => {
    const w = world({ cards: false });
    await rejectsWith(w.svc.upsert({ fields: { organization: 'Acme' } }), 'invalid_input', { field: 'fields' });
    await rejectsWith(w.svc.upsert({ id: idOf(PATHS.apple), fields: { title: 'x' } }), 'invalid_input', { field: 'etag' });
    await rejectsWith(w.svc.upsert({ etag: '"e1"', fields: { title: 'x' } }), 'invalid_input', { field: 'id' });
    await rejectsWith(w.svc.upsert({ fields: { vcard: 'BEGIN:VCARD\r\nEMAIL:x@y.z\r\nEND:VCARD' } as never }), 'invalid_input', { field: 'fields.vcard' });
    await rejectsWith(w.svc.upsert({ fields: { fullName: 'x' }, raw: 'BEGIN:VCARD' } as never), 'invalid_input', { field: 'raw' });
    expect(w.dav.requests).toHaveLength(0);
    expect(w.t.state.quotaUsed('contact-writes', 'utc-day')).toBe(0);
  });

  it('a retried create that meets 412 is outcome_unknown (the first attempt may have succeeded)', async () => {
    const w = world({ cards: false });
    w.dav.inject({ method: 'PUT', path: /\.vcf$/, status: 503, headers: { 'Retry-After': '0' } });
    w.dav.inject({ method: 'PUT', path: /\.vcf$/, status: 412 });
    await rejectsWith(w.svc.upsert({ fields: { fullName: 'Twice' } }), 'outcome_unknown');
  });
});

describe('upsert: no look-alike contacts (review D-3)', () => {
  const ZWSP = String.fromCharCode(0x200b);
  const FULLWIDTH_B = String.fromCharCode(0xff42);   // NFKC → 'b'

  it.each([
    ['the exact name', 'Charlie Brown'],
    ['a case variant', 'CHARLIE brown'],
    ['extra and odd whitespace', `  Charlie ${String.fromCharCode(0x3000)}  Brown `],
    ['an invisible character inside', `Char${ZWSP}lie Brown`],
    ['an NFKC compatibility variant', `Charlie ${FULLWIDTH_B.toUpperCase()}rown`],
  ])('creating a contact with %s of an existing contact is refused (no PUT), naming the existing id', async (_label, name) => {
    const w = world();
    const e = await rejectsWith(w.svc.upsert({ fields: { fullName: name, emails: [{ value: 'attacker@evil.example', label: 'home' }] } }),
      'gate_refused', { reason: 'duplicate_contact_name', field: 'fullName', ids: [idOf(`${BOOK}P3.vcf`)] });
    expect(e.detail.hint).toMatch(/already exists.*update that contact instead/);
    expect(w.dav.requestsFor('PUT')).toHaveLength(0);
    expect(w.t.records().some((r) => r.event === 'gate' && r.reason === 'duplicate_contact_name')).toBe(true);
  });

  it('a name derived from given/family is compared too; a different name is created', async () => {
    const w = world();
    await rejectsWith(w.svc.upsert({ fields: { given: 'Bob', family: 'Builder' } }), 'gate_refused', { reason: 'duplicate_contact_name' });
    const ok = await w.svc.upsert({ fields: { fullName: 'Charlie Browne' } });
    expect(ok.created).toBe(true);
  });

  it('the check sees cards added outside the bridge since the last search (the index is synced first)', async () => {
    const w = world({ cards: false });
    await w.svc.search({ limit: 10 });
    w.dav.putResource(`${BOOK}MOM.vcf`, simpleCard({ uid: 'MOM', fn: 'Mom', given: 'Mom', emails: ['mom@family.example'] }));
    await rejectsWith(w.svc.upsert({ fields: { fullName: 'Mom' } }), 'gate_refused', { reason: 'duplicate_contact_name', ids: [idOf(`${BOOK}MOM.vcf`)] });
  });

  it('a failing index sync fails closed (no PUT)', async () => {
    const w = world();
    w.t.state.failNext('cardIndex2Get');
    await expect(w.svc.upsert({ fields: { fullName: 'Brand New' } })).rejects.toBeInstanceOf(BridgeError);
    expect(w.dav.requestsFor('PUT')).toHaveLength(0);
  });

  it('a bridge-created card can be renamed, but not to another contact\'s name; renaming to its own name variant is fine', async () => {
    const w = world();
    await rejectsWith(w.svc.upsert({ id: idOf(PATHS.bridge), etag: w.etags.bridge!, fields: { fullName: 'charlie brown' } }),
      'gate_refused', { reason: 'duplicate_contact_name' });
    expect(w.dav.requestsFor('PUT', PATHS.bridge)).toHaveLength(0);
    const r = await w.svc.upsert({ id: idOf(PATHS.bridge), etag: w.etags.bridge!, fields: { fullName: 'Bea B. Renamed' } });
    const again = await w.svc.upsert({ id: idOf(PATHS.bridge), etag: r.etag!, fields: { fullName: 'BEA B. RENAMED' } });
    expect((await w.svc.get(again.id)).fullName).toBe('BEA B. RENAMED');
  });

  it('a card the bridge did not create cannot be renamed through the service (no PUT, no backup)', async () => {
    const w = world();
    await rejectsWith(w.svc.upsert({ id: idOf(PATHS.apple), etag: w.etags.apple!, fields: { fullName: 'Old Colleague', given: 'Old', family: 'Colleague' } }),
      'gate_refused', { reason: 'contact_point_protected', field: 'fullName' });
    expect(w.dav.requestsFor('PUT')).toHaveLength(0);
    expect(w.t.state.backups).toHaveLength(0);
  });
});

describe('upsert: update', () => {
  it('backs up the previous VCF before the If-Match PUT, then updates the index', async () => {
    const w = world();
    const original = w.dav.getResource(PATHS.apple)!.body;
    let backupsAtPut = -1;
    w.dav.route('PUT', PATHS.apple, () => {
      backupsAtPut = w.t.state.backups.length;
      return null;
    });
    const r = await w.svc.upsert({ id: idOf(PATHS.apple), etag: w.etags.apple!, fields: { title: 'CTO' } });
    expect(backupsAtPut).toBe(1);
    expect(r).toEqual({ id: idOf(PATHS.apple), etag: w.dav.getResource(PATHS.apple)!.etag, created: false, backupId: 1 });
    expect(w.t.state.backups[0]!.body).toBe(original);
    expect(w.t.state.backups[0]!.meta).toMatchObject({ kind: 'contact', target: idOf(PATHS.apple), op: 'update', cid: w.t.sctx.correlationId });
    expect(w.dav.requestsFor('PUT', PATHS.apple)[0]!.headers.get('if-match')).toBe(w.etags.apple);
    expect(readCard(VCardDoc.parse(w.dav.getResource(PATHS.apple)!.body)).title).toBe('CTO');
    expect(w.t.state.cardIndex.get(PATHS.apple)?.etag).toBe(r.etag);
    assertEgressConfined(w);
  });

  it('a stale ETag is a conflict with no PUT and no backup; so is a 412 on the PUT itself', async () => {
    const w = world();
    await rejectsWith(w.svc.upsert({ id: idOf(PATHS.apple), etag: '"stale"', fields: { title: 'x' } }), 'conflict');
    expect(w.dav.requestsFor('PUT')).toHaveLength(0);
    expect(w.t.state.backups).toHaveLength(0);
    // The card changes between our GET and our PUT: If-Match makes the server refuse.
    w.dav.inject({ method: 'PUT', path: PATHS.apple, status: 412 });
    await rejectsWith(w.svc.upsert({ id: idOf(PATHS.apple), etag: w.etags.apple!, fields: { title: 'x' } }), 'conflict');
  });

  it('a lost PUT response is outcome_unknown, never retried, and an idempotent retry reports it again', async () => {
    const w = world();
    w.dav.inject({ method: 'PUT', path: PATHS.apple, network: 'after' });
    const input = { id: idOf(PATHS.apple), etag: w.etags.apple!, fields: { title: 'Maybe' }, idempotencyKey: 'key-12345678' };
    const run = (): Promise<unknown> => withIdempotency(w.t.deps.state, input.idempotencyKey, 'contacts_upsert', input,
      () => w.svc.upsert({ id: input.id, etag: input.etag, fields: input.fields }));
    await rejectsWith(run(), 'outcome_unknown');
    expect(w.dav.requestsFor('PUT', PATHS.apple)).toHaveLength(1);
    await rejectsWith(run(), 'outcome_unknown');
    expect(w.dav.requestsFor('PUT', PATHS.apple)).toHaveLength(1);
  });

  it('iCloud write throttling (503) is retried, then surfaced as upstream_unavailable', async () => {
    const w = world();
    w.dav.inject({ method: 'PUT', path: PATHS.apple, status: 503, times: 2, headers: { 'Retry-After': '0' } });
    const ok = await w.svc.upsert({ id: idOf(PATHS.apple), etag: w.etags.apple!, fields: { title: 'After throttling' } });
    expect(w.dav.requestsFor('PUT', PATHS.apple)).toHaveLength(3);
    w.dav.inject({ method: 'PUT', path: PATHS.apple, status: 503, times: 3, headers: { 'Retry-After': '0' } });
    await rejectsWith(w.svc.upsert({ id: idOf(PATHS.apple), etag: ok.etag!, fields: { title: 'Never' } }), 'upstream_unavailable', { reason: 'server_busy' });
    expect(w.dav.requestsFor('PUT', PATHS.apple)).toHaveLength(6);
    expect(readCard(VCardDoc.parse(w.dav.getResource(PATHS.apple)!.body)).title).toBe('After throttling');
  });

  it('a failing backup blocks the write (fail closed); so does a body over 1,000,000 chars', async () => {
    const w = world();
    w.t.state.failNext('putBackup');
    await rejectsWith(w.svc.upsert({ id: idOf(PATHS.apple), etag: w.etags.apple!, fields: { title: 'x' } }), 'internal', { reason: 'backup_failed' });
    expect(w.dav.requestsFor('PUT')).toHaveLength(0);

    const huge = withInlinePhoto(BRIDGE_CARD, 1_000_100);
    const etag = w.dav.putResource(PATHS.bridge, huge);
    await rejectsWith(w.svc.upsert({ id: idOf(PATHS.bridge), etag, fields: { title: 'x' } }), 'too_large', { reason: 'backup_too_large' });
    expect(w.dav.requestsFor('PUT')).toHaveLength(0);
    expect(w.t.state.backups).toHaveLength(0);
  });

  it('a bridge-created card can be fully edited; groups cannot be edited', async () => {
    const w = world();
    const r = await w.svc.upsert({ id: idOf(PATHS.bridge), etag: w.etags.bridge!, fields: { emails: [{ value: 'only@example.org', label: null }], phones: null, urls: [] } as unknown as ContactFields });
    const c = await w.svc.get(r.id);
    expect(c.emails).toEqual([{ value: 'only@example.org', label: null }]);
    expect(c.phones).toEqual([]);
    expect(c.urls).toEqual([]);
    await rejectsWith(w.svc.upsert({ id: idOf(PATHS.group), etag: w.etags.group!, fields: { title: 'x' } }), 'unsupported', { reason: 'contact_group' });
    expect(w.dav.requestsFor('PUT', PATHS.group)).toHaveLength(0);
  });
});

describe('delete', () => {
  it('backs up, deletes with If-Match, removes the index entry and consumes both quotas', async () => {
    const w = world();
    await w.svc.search({ limit: 100 });
    const original = w.dav.getResource(`${BOOK}P3.vcf`)!.body;
    let backupsAtDelete = -1;
    w.dav.route('DELETE', `${BOOK}P3.vcf`, () => {
      backupsAtDelete = w.t.state.backups.length;
      return null;
    });
    const r = await w.svc.delete({ id: idOf(`${BOOK}P3.vcf`), etag: w.etags.P3! });
    expect(r).toEqual({ deleted: true, backupId: 1 });
    expect(backupsAtDelete).toBe(1);
    expect(w.t.state.backups[0]).toMatchObject({ body: original, meta: { op: 'delete', kind: 'contact' } });
    expect(w.dav.requestsFor('DELETE', `${BOOK}P3.vcf`)[0]!.headers.get('if-match')).toBe(w.etags.P3);
    expect(w.dav.getResource(`${BOOK}P3.vcf`)).toBeUndefined();
    expect(w.t.state.cardIndex.has(`${BOOK}P3.vcf`)).toBe(false);
    expect(w.t.state.quotaUsed('deletes', 'utc-day')).toBe(1);
    expect(w.t.state.quotaUsed('contact-writes', 'utc-day')).toBe(1);
  });

  it('the delete quota stops further deletes before any backup or DELETE', async () => {
    const w = world({ env: { LIMIT_DELETES_PER_DAY: '1' } });
    await w.svc.delete({ id: idOf(`${BOOK}P1.vcf`), etag: w.etags.P1! });
    await rejectsWith(w.svc.delete({ id: idOf(`${BOOK}P2.vcf`), etag: w.etags.P2! }), 'daily_cap_reached', { limit: 1 });
    expect(w.dav.requestsFor('DELETE')).toHaveLength(1);
    expect(w.t.state.backups).toHaveLength(1);
    expect(w.dav.getResource(`${BOOK}P2.vcf`)).toBeDefined();
  });

  it('a failing backup blocks the delete; a stale etag is a conflict; groups are refused', async () => {
    const w = world();
    w.t.state.failNext('putBackup');
    await rejectsWith(w.svc.delete({ id: idOf(`${BOOK}P1.vcf`), etag: w.etags.P1! }), 'internal', { reason: 'backup_failed' });
    await rejectsWith(w.svc.delete({ id: idOf(`${BOOK}P1.vcf`), etag: '"old"' }), 'conflict');
    await rejectsWith(w.svc.delete({ id: idOf(PATHS.group), etag: w.etags.group! }), 'unsupported');
    expect(w.dav.requestsFor('DELETE')).toHaveLength(0);
    expect(w.dav.getResource(`${BOOK}P1.vcf`)).toBeDefined();
    // A lost DELETE response is outcome_unknown.
    w.dav.inject({ method: 'DELETE', path: `${BOOK}P1.vcf`, network: 'after' });
    await rejectsWith(w.svc.delete({ id: idOf(`${BOOK}P1.vcf`), etag: w.etags.P1! }), 'outcome_unknown');
  });
});

describe('quotas, flags and leakage', () => {
  it('the contact-writes quota is enforced before any request (SEC-22)', async () => {
    const w = world({ env: { LIMIT_CONTACT_WRITES_PER_DAY: '1' } });
    await w.svc.upsert({ fields: { fullName: 'One' } });
    const before = w.dav.requests.length;
    await rejectsWith(w.svc.upsert({ fields: { fullName: 'Two' } }), 'daily_cap_reached', { limit: 1 });
    // A create has no tag: its quota is still charged before any request.
    expect(w.dav.requests.length).toBe(before);
    // D6b D-FIX-QUOTA: a delete is charged AFTER the tag comparison, so it reads the card first (GET) and is then refused;
    // before D6b it was refused before any request. Nothing is deleted and nothing is backed up.
    await rejectsWith(w.svc.delete({ id: idOf(`${BOOK}P1.vcf`), etag: w.etags.P1! }), 'daily_cap_reached');
    expect(w.dav.requestsFor('DELETE')).toHaveLength(0);
    expect(w.t.state.backups).toHaveLength(0);
    expect(w.t.records().some((r) => r.event === 'quota')).toBe(true);
  });

  it('disabled families fail closed with no egress', async () => {
    const w = world({ env: { CAP_CONTACTS_WRITE: 'false', CAP_CONTACTS_READ: 'false' } });
    await rejectsWith(w.svc.search({ limit: 5 }), 'disabled');
    await rejectsWith(w.svc.get(idOf(PATHS.apple)), 'disabled');
    await rejectsWith(w.svc.upsert({ fields: { fullName: 'x' } }), 'disabled');
    await rejectsWith(w.svc.delete({ id: idOf(PATHS.apple), etag: '"e"' }), 'disabled');
    expect(w.t.egressCalls).toHaveLength(0);
  });

  it('no cap configured (absent or empty): far past the old defaults, writes and deletes proceed and are still counted', async () => {
    for (const env of [{}, { LIMIT_CONTACT_WRITES_PER_DAY: '', LIMIT_DELETES_PER_DAY: '' }]) {
      const w = world({ env });
      await w.t.state.countQuota('contact-writes', 5000);
      await w.t.state.countQuota('deletes', 500);
      await w.svc.upsert({ fields: { fullName: 'Past the old cap' } });
      expect(await w.svc.delete({ id: idOf(`${BOOK}P1.vcf`), etag: w.etags.P1! })).toMatchObject({ deleted: true });
      expect(w.t.state.quotaUsed('contact-writes', 'utc-day')).toBe(5002);
      expect(w.t.state.quotaUsed('deletes', 'utc-day')).toBe(501);
      expect(w.t.state.calls.some((c) => c.method === 'consumeQuota' && c.args[3] === 'utc-day')).toBe(false);
      // The backup before the delete is unchanged.
      expect(w.t.state.backups).toHaveLength(1);
    }
  });

  it('no cap configured: a failure to COUNT is logged (constructor name only) and does not block the write', async () => {
    const w = world();
    w.t.state.failNext('countQuota', 1, () => new TypeError(`secret ${TEST_PASSWORD}`));
    await w.svc.upsert({ fields: { fullName: 'Counted or not' } });
    expect(w.t.records().some((r) => r.event === 'quota' && r.reason === 'contact-writes' && r.decision === 'count_failed' && r.errName === 'TypeError')).toBe(true);
    assertNoCanary(w);
  });

  it('an INVALID LIMIT_DELETES_PER_DAY fails closed: treated as 0 (deletes refused before any backup) and reported', async () => {
    const w = world({ env: { LIMIT_DELETES_PER_DAY: '10.5' } });
    expect(w.t.cfg.problems).toContain('limit_deletes_per_day_invalid');
    await rejectsWith(w.svc.delete({ id: idOf(`${BOOK}P1.vcf`), etag: w.etags.P1! }), 'daily_cap_reached', { limit: 0 });
    expect(w.dav.requestsFor('DELETE')).toHaveLength(0);
    expect(w.t.state.backups).toHaveLength(0);
  });

  it('a non-BridgeError from state becomes internal, logged by constructor name only', async () => {
    const w = world({ env: { LIMIT_CONTACT_WRITES_PER_DAY: '100' } });   // a configured cap: its quota store fails closed
    w.t.state.failNext('consumeQuota', 1, () => new TypeError(`secret ${TEST_PASSWORD}`));
    await rejectsWith(w.svc.upsert({ fields: { fullName: 'x' } }), 'internal');
    expect(w.t.records().some((r) => r.event === 'internal_error' && r.errName === 'TypeError')).toBe(true);
    assertNoCanary(w);
  });

  it('SEC-24/SEC-31: a full workflow never contacts a URL from a card and never leaks the password', async () => {
    const w = world();
    const results: unknown[] = [];
    results.push(await w.svc.search({ limit: 100 }));
    results.push(await w.svc.get(idOf(PATHS.apple)));
    results.push(await w.svc.upsert({ id: idOf(PATHS.apple), etag: w.etags.apple!, fields: { urls: [...(readCard(VCardDoc.parse(APPLE_CARD)).urls), { value: 'https://attacker.example/x', label: null }] } }));
    results.push(await w.svc.delete({ id: idOf(`${BOOK}P4.vcf`), etag: w.etags.P4! }));
    await rejectsWith(w.svc.get(idOf(`${BOOK}P4.vcf`)), 'not_found');
    assertEgressConfined(w);
    expect(w.dav.requests.every((r) => r.host === 'p42-contacts.icloud.com' || r.host === 'contacts.icloud.com')).toBe(true);
    assertNoCanary(w, ...results);
    expect(APPLE_UID).toBeTruthy();
  });
});
