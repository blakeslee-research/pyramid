// The DO-backed contact summary index (DESIGN §9.8 "Index"): ETag-diffed sync, deletions, overflow splitting,
// PHOTO stripping, summaries and local search matching.
import { describe, expect, it } from 'vitest';
import { secretFingerprint } from '../../../src/core/secrets';
import {
  groupNamesFor, matchesQuery, normalizeSearch, parseSummary, prepareQuery, summarize, syncIndex, type PersonSummary,
} from '../../../src/categories/contacts/index';
import { runContactsCall } from '../../../src/gateway/contacts-call';
import { DavClient } from '../../../src/dav/client';
import { davCircuitPort, LEGACY_ACCOUNT } from '../../../src/gateway/account-state';
import { FakeDav } from '../../fakes/fake-dav';
import { FakeState } from '../../fakes/fake-state';
import { createTestDeps, TEST_PASSWORD, type TestDeps } from '../../fakes/test-deps';
import { APPLE_CARD, APPLE_UID, GROUP_CARD, simpleCard, withInlinePhoto } from '../../fixtures/vcard/cards';

const BOOK = '/123/carddavhome/card/';

// The sync runs through the contacts call entry (the real iCloud CardDAV connector behind the checked connector and the
// connector handles), as the service's search does.
function setup(dav: FakeDav, state?: FakeState): { t: TestDeps; sync: () => ReturnType<typeof syncIndex> } {
  const t = createTestDeps({ dav, ...(state !== undefined ? { state } : {}) });
  const client = new DavClient({ egress: t.egress, service: 'carddav', circuit: davCircuitPort(t.deps.state, LEGACY_ACCOUNT, () => secretFingerprint(t.env, 'APPLE_APP_PASSWORD')), log: t.log, sctx: t.sctx });
  return {
    t,
    sync: () => runContactsCall(t.deps, t.sctx, { tool: 'contacts_search', kind: 'read', dav: client },
      (ctx, conn) => syncIndex({ conn, ctx, trace: { log: t.log, cid: t.sctx.correlationId } })),
  };
}

function seed(dav: FakeDav, n: number): string[] {
  const paths: string[] = [];
  for (let i = 0; i < n; i++) {
    const p = `${BOOK}P${String(i).padStart(3, '0')}.vcf`;
    dav.putResource(p, simpleCard({ uid: `UID-${i}`, fn: `Person ${i}`, emails: [`p${i}@example.org`] }));
    paths.push(p);
  }
  return paths;
}

const hrefsIn = (body: string): string[] => [...body.matchAll(/<d:href>([^<]*)<\/d:href>/g)].map((m) => m[1]!);

describe('syncIndex', () => {
  it('first sync fetches everything in batches of 20; a second sync with no changes fetches nothing', async () => {
    const dav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD });
    const paths = seed(dav, 45);
    const { t, sync } = setup(dav);
    const r1 = await sync();
    expect(r1.fetched).toBe(45);
    expect(r1.entries.map((e) => e.href).sort()).toEqual(paths);
    expect(dav.requestsFor('REPORT', BOOK)).toHaveLength(3);
    expect(t.state.cardIndex.size).toBe(45);
    expect(t.state.cardIndexCollection).toBe(BOOK);

    const before = dav.requests.length;
    const r2 = await sync();
    expect(r2.fetched).toBe(0);
    expect(r2.entries).toHaveLength(45);
    // Exactly one request: the ETag listing (the home is cached).
    expect(dav.requests.slice(before).map((r) => `${r.method} ${r.path} ${r.depth}`)).toEqual([`PROPFIND ${BOOK} 1`]);
  });

  it('fetches only changed cards, adds new ones and drops deleted ones', async () => {
    const dav = FakeDav.icloud();
    const paths = seed(dav, 30);
    const { t, sync } = setup(dav);
    await sync();
    dav.putResource(paths[3]!, simpleCard({ uid: 'UID-3', fn: 'Renamed Person' }));
    dav.putResource(`${BOOK}NEW.vcf`, simpleCard({ uid: 'NEW', fn: 'Newcomer' }));
    dav.deleteResource(paths[7]!);
    dav.deleteResource(paths[8]!);
    const before = dav.requests.length;
    const r = await sync();
    const reports = dav.requests.slice(before).filter((x) => x.method === 'REPORT');
    expect(reports).toHaveLength(1);
    expect(hrefsIn(reports[0]!.body).sort()).toEqual([paths[3]!, `${BOOK}NEW.vcf`].sort());
    expect(r.fetched).toBe(2);
    expect(r.removed).toBe(2);
    expect(t.state.cardIndex.has(paths[7]!)).toBe(false);
    expect(t.state.cardIndex.size).toBe(29);
    expect((parseSummary(t.state.cardIndex.get(paths[3]!)!.summaryJson) as PersonSummary).fn).toBe('Renamed Person');
  });

  it('a card listed without an ETag is refetched every time but never stored without one', async () => {
    const dav = FakeDav.icloud();
    seed(dav, 2);
    dav.route('PROPFIND', BOOK, (req) => (req.depth === '1'
      ? new Response(`<d:multistatus xmlns:d="DAV:"><d:response><d:href>${BOOK}P000.vcf</d:href><d:propstat><d:prop><d:getcontenttype>text/vcard</d:getcontenttype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>`, { status: 207 })
      : null));
    const { t, sync } = setup(dav);
    await sync();
    await sync();
    // The multiget answer carries the ETag, so the card is indexed; but with no listing ETag it is fetched each time.
    expect(dav.requestsFor('REPORT', BOOK)).toHaveLength(2);
    expect([...t.state.cardIndex.keys()]).toEqual([`${BOOK}P000.vcf`]);
  });

  it('splits an overflowing batch and keeps the progress of completed batches', async () => {
    const dav = FakeDav.icloud();
    seed(dav, 20);
    dav.route('REPORT', BOOK, (req) => (hrefsIn(req.body).length > 4 ? new Response(null, { status: 413 }) : null));
    const { t, sync } = setup(dav);
    const r = await sync();
    expect(r.fetched).toBe(20);
    expect(t.state.cardIndex.size).toBe(20);
    expect(dav.requestsFor('REPORT', BOOK).map((x) => hrefsIn(x.body).length)).toEqual([20, 10, 5, 3, 2, 5, 3, 2, 10, 5, 3, 2, 5, 3, 2]);
  });

  it('strips PHOTO lines before parsing, so a 200 KB photo never reaches the summary', async () => {
    const dav = FakeDav.icloud();
    dav.putResource(`${BOOK}Z.vcf`, withInlinePhoto());
    const { t, sync } = setup(dav);
    await sync();
    const e = t.state.cardIndex.get(`${BOOK}Z.vcf`)!;
    expect(e.summaryJson.length).toBeLessThan(2_000);
    expect(e.summaryJson).not.toMatch(/photo/i);
  });

  it('throws when the listing fails and leaves the index untouched', async () => {
    const dav = FakeDav.icloud();
    seed(dav, 3);
    const { t, sync } = setup(dav);
    await sync();
    dav.inject({ method: 'PROPFIND', path: BOOK, status: 500, times: 4, headers: { 'Retry-After': '0' } });
    await expect(sync()).rejects.toMatchObject({ code: 'upstream_unavailable' });
    expect(t.state.cardIndex.size).toBe(3);
  });

  it('discards entries stored for another collection', async () => {
    const dav = FakeDav.icloud();
    seed(dav, 1);
    const state = new FakeState();
    await state.cardIndexApply('/999/old/card/', [{ href: '/999/old/card/x.vcf', etag: '"o"', summaryJson: '{}' }], []);
    const { sync } = setup(dav, state);
    const r = await sync();
    expect(r.entries.map((e) => e.href)).toEqual([`${BOOK}P000.vcf`]);
    expect(state.cardIndex.has('/999/old/card/x.vcf')).toBe(false);
  });
});

describe('summaries and matching', () => {
  it('summarizes a person with a normalized search key ≤ 2048 chars', () => {
    const s = parseSummary(summarize(APPLE_CARD)) as PersonSummary;
    expect(s.uid).toBe(APPLE_UID);
    expect(s.fn).toBe('Dr. Zoë Anne-Marie Müller-Lüdenscheidt PhD');
    expect(s.org).toBe('Acme, Inc.');
    expect(s.emails).toEqual(['zoe@example.com', 'Zoe.Mueller@Acme.example', 'zoe.private@example.net']);
    expect(s.phones).toEqual(['+49 (170) 555-0101', '030 555 0102', '+1-555-0103']);
    expect(s.search).toContain('muller-ludenscheidt');
    const many = simpleCard({ uid: 'M', fn: 'Many', emails: Array.from({ length: 300 }, (_, i) => `address-number-${i}@example.org`) });
    const m = parseSummary(summarize(many)) as PersonSummary;
    expect(m.search.length).toBeLessThanOrEqual(2048);
    expect(m.emails).toHaveLength(20);
  });

  it('summarizes groups with members and bounds them to 65,536 chars', () => {
    expect(parseSummary(summarize(GROUP_CARD))).toEqual({ v: 1, uid: '9F1C2E8A-0000-4000-8000-000000000001', fn: 'Family', group: true, members: [APPLE_UID, '11111111-2222-3333-4444-555555555555'] });
    const lines = ['BEGIN:VCARD', 'VERSION:3.0', 'FN:Huge', 'X-ADDRESSBOOKSERVER-KIND:group'];
    for (let i = 0; i < 3000; i++) lines.push(`X-ADDRESSBOOKSERVER-MEMBER:urn:uuid:${String(i).padStart(8, '0')}-0000-4000-8000-000000000000`);
    lines.push('END:VCARD', '');
    expect(summarize(lines.join('\r\n')).length).toBeLessThanOrEqual(65_536);
    const entries = [{ href: `${BOOK}g.vcf`, etag: '"g"', summaryJson: summarize(GROUP_CARD) }, { href: `${BOOK}p.vcf`, etag: '"p"', summaryJson: summarize(APPLE_CARD) }];
    expect(groupNamesFor(entries, APPLE_UID)).toEqual(['Family']);
    expect(groupNamesFor(entries, 'nobody')).toEqual([]);
    expect(groupNamesFor(entries, null)).toEqual([]);
  });

  it('matches name, email, organization case- and accent-insensitively, and phones by digits', () => {
    const s = parseSummary(summarize(APPLE_CARD)) as PersonSummary;
    const m = (q: string): boolean => matchesQuery(s, prepareQuery(q));
    for (const q of ['zoë', 'ZOE', 'MÜLLER', 'muller', 'lüdenscheidt', 'acme, inc', 'zoe.mueller@acme', 'PRIVATE@EXAMPLE', '(170) 555', '555-0101', '+49170', '5550103', 'anne-marie']) {
      expect(m(q), q).toBe(true);
    }
    for (const q of ['bob', 'research', '999', 'zoe@example.org', 'phd zoë']) expect(m(q), q).toBe(false);
    expect(normalizeSearch('ÅNGSTRÖM Çé')).toBe('angstrom ce');
    expect(normalizeSearch('ＡＢＣ')).toBe('abc');   // NFKD folds full-width forms
  });
});

describe('summaries stay linear on hostile cards (review D-7)', () => {
  it.each([
    ['a 300,000-space EMAIL value', (ws: string) => [`EMAIL;type=INTERNET:x${ws}y@evil.example`]],
    ['whitespace runs around line breaks in every contact point', (ws: string) => [
      `EMAIL:a${ws}\\n${ws}b@x`, `TEL:+1${ws}\\n${ws}2`, `URL:https://x${ws}\\n${ws}`, `ADR:;;s${ws}\\n${ws}t;c${ws};;;`,
      `item1.TEL:1${ws}`, `item1.X-ABLabel:${ws}\\n${ws}`,
    ]],
  ])('%s: summarized well under a second', (_label, lines) => {
    const ws = ' '.repeat(300_000);
    const card = ['BEGIN:VCARD', 'VERSION:3.0', 'N:Card;Hostile;;;', 'FN:Hostile Card', ...lines(ws), 'UID:HOSTILE-WS', 'END:VCARD', ''].join('\r\n');
    const t0 = Date.now();
    const s = summarize(card);
    expect(Date.now() - t0).toBeLessThan(1_000);
    expect(JSON.parse(s)).toMatchObject({ v: 1, fn: 'Hostile Card' });
    expect(s.length).toBeLessThanOrEqual(65_536);
  }, 30_000);

  it('a phone-like query with a long whitespace run is prepared quickly', () => {
    const t0 = Date.now();
    prepareQuery(`+1${' '.repeat(199)}`);
    normalizeSearch(`${' '.repeat(300_000)}x`);
    expect(Date.now() - t0).toBeLessThan(200);
  });
});
