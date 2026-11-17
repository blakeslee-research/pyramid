// CardDAV requests (DESIGN §9.4 "Address book") through the contacts call entry: listing, adaptive multiget, create, href
// validation. The old CardDav class is gone (src/contacts/carddav.ts, kept as test/oracle/contacts-carddav-head.ts): its pure
// pieces moved to src/protocols/dav/carddav.ts, its requests to the carddav connector, and its multiget orchestration to
// src/categories/contacts/index.ts. These tests drive the REAL iCloud contacts connector over FakeDav, behind the checked
// connector and the handles. The overwrite and delete requests (strong If-Match, the backup mark, redirects) are the
// connector's and the handles' rules, proved by the conformance kit (src/categories/contacts/conformance.ts) and the call
// tests (test/unit/gateway/contacts-call.test.ts), and end to end by service.test.ts.
import { describe, expect, it } from 'vitest';
import { requireBindingPolicy } from '../../../src/config/binding-policy';
import { secretFingerprint } from '../../../src/core/secrets';
import { BridgeError } from '../../../src/core/errors';
import { syncIndex } from '../../../src/categories/contacts/index';
import { LISTING_BODY, multigetBody } from '../../../src/protocols/dav/carddav';
import { DavClient } from '../../../src/dav/client';
import { davCircuitPort, LEGACY_ACCOUNT } from '../../../src/gateway/account-state';
import { runContactsCall, type ContactsOperation } from '../../../src/gateway/contacts-call';
import { FakeDav } from '../../fakes/fake-dav';
import { createTestDeps, TEST_PASSWORD, type TestDeps } from '../../fakes/test-deps';
import { LISTING_KEPT, LISTING_XML } from '../../fixtures/dav/contacts/listing';
import { simpleCard } from '../../fixtures/vcard/cards';

const BOOK = '/123/carddavhome/card/';

function setup(dav: FakeDav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD })): {
  dav: FakeDav; t: TestDeps; read: <T>(fn: ContactsOperation<T>) => Promise<T>; write: <T>(fn: ContactsOperation<T>) => Promise<T>;
  sync: () => ReturnType<typeof syncIndex>;
} {
  const t = createTestDeps({ dav });
  const client = new DavClient({ egress: t.egress, service: 'carddav', circuit: davCircuitPort(t.deps.state, LEGACY_ACCOUNT, () => secretFingerprint(t.env, 'APPLE_APP_PASSWORD')), log: t.log, sctx: t.sctx });
  const read = <T>(fn: ContactsOperation<T>): Promise<T> => runContactsCall(t.deps, t.sctx, { tool: 'contacts_get', kind: 'read', dav: client }, fn);
  const write = <T>(fn: ContactsOperation<T>): Promise<T> =>
    runContactsCall(t.deps, t.sctx, { tool: 'contacts_upsert', kind: 'write', policy: requireBindingPolicy(t.deps, 'contacts'), dav: client }, fn);
  const sync = (): ReturnType<typeof syncIndex> => runContactsCall(t.deps, t.sctx, { tool: 'contacts_search', kind: 'read', dav: client },
    (ctx, conn) => syncIndex({ conn, ctx, trace: { log: t.log, cid: t.sctx.correlationId } }));
  return { dav, t, read, write, sync };
}

describe('listing', () => {
  it('sends the §9.4 body and keeps only valid .vcf resources directly in the address book', async () => {
    const { dav, t, read } = setup();
    dav.fixture('PROPFIND', BOOK, LISTING_XML, { depth: '1' });
    const listing = await read((_ctx, conn) => conn.listCards());
    expect(listing.book).toBe(BOOK);
    expect(listing.cards).toEqual(LISTING_KEPT);
    const req = dav.requestsFor('PROPFIND', BOOK)[0]!;
    expect(req.depth).toBe('1');
    expect(req.body).toBe(LISTING_BODY);
    expect(LISTING_BODY).toBe('<d:propfind xmlns:d="DAV:"><d:prop><d:getetag/><d:getcontenttype/></d:prop></d:propfind>');
    expect(req.host).toBe('p42-contacts.icloud.com');
    // The foreign, nested and out-of-book hrefs were skipped (and the traversal href by the multistatus parser).
    expect(t.records().some((r) => r.reason === 'card_href_skipped' && r.count === 3)).toBe(true);
    expect(t.records().some((r) => r.reason === 'href_skipped')).toBe(true);
    // Nothing was requested from the foreign host.
    expect(dav.requests.every((r) => r.host.endsWith('contacts.icloud.com'))).toBe(true);
  });

  it('a missing address book is not_found{addressbook_missing}', async () => {
    const dav = FakeDav.icloud();
    dav.nodes.delete(dav.addressBookPath);
    const { read } = setup(dav);
    await expect(read((_ctx, conn) => conn.listCards())).rejects.toMatchObject({ code: 'not_found', detail: { reason: 'addressbook_missing' } });
    await expect(read((_ctx, conn) => conn.book())).rejects.toMatchObject({ code: 'not_found', detail: { reason: 'addressbook_missing' } });
  });
});

describe('multiget', () => {
  it('uses the §9.4 body and batches of 20 with at most 2 in flight (the category orchestrates, the connector sends one REPORT)', async () => {
    const { dav, sync } = setup();
    const paths: string[] = [];
    for (let i = 0; i < 45; i++) {
      const p = `${BOOK}C${String(i).padStart(2, '0')}.vcf`;
      dav.putResource(p, simpleCard({ uid: `U${i}`, fn: `Person ${i}` }));
      paths.push(p);
    }
    let inFlight = 0;
    let maxInFlight = 0;
    dav.route('REPORT', BOOK, async () => {
      inFlight++;
      maxInFlight = Math.max(maxInFlight, inFlight);
      await new Promise((r) => setTimeout(r, 5));
      inFlight--;
      return null;
    });
    const r = await sync();
    const reports = dav.requestsFor('REPORT', BOOK);
    expect(reports).toHaveLength(3);
    expect(reports.map((x) => (x.body.match(/<d:href>/g) ?? []).length).sort((a, b) => b - a)).toEqual([20, 20, 5]);
    expect(reports[0]!.depth).toBe('1');
    expect(reports[0]!.body.startsWith('<card:addressbook-multiget xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav"><d:prop><d:getetag/><card:address-data/></d:prop><d:href>/123/carddavhome/card/C00.vcf</d:href>')).toBe(true);
    expect(maxInFlight).toBe(2);
    expect(r.entries.map((e) => e.href).sort()).toEqual(paths);
    expect(r.entries[0]!.etag).toMatch(/^"e\d+"$/);
    // Never addressbook-query.
    expect(dav.requests.some((x) => x.body.includes('addressbook-query'))).toBe(false);
  });

  it('splits a batch that overflows the response cap in half recursively and skips a single oversized card', async () => {
    const { dav, t, sync } = setup();
    const paths: string[] = [];
    for (let i = 0; i < 20; i++) {
      const p = `${BOOK}S${String(i).padStart(2, '0')}.vcf`;
      dav.putResource(p, simpleCard({ uid: `S${i}`, fn: `S ${i}` }));
      paths.push(p);
    }
    // More than 5 hrefs per REPORT, or the poisoned card, "overflows" (413 → too_large).
    dav.route('REPORT', BOOK, (req) => {
      const n = (req.body.match(/<d:href>/g) ?? []).length;
      if (n > 5 || req.body.includes('S07.vcf')) return new Response(null, { status: 413 });
      return null;
    });
    const r = await sync();
    expect(r.entries.map((e) => e.href).sort()).toEqual(paths.filter((p) => !p.endsWith('S07.vcf')));
    expect(t.records().some((x) => x.reason === 'card_too_large')).toBe(true);
    const sizes = dav.requestsFor('REPORT', BOOK).map((x) => (x.body.match(/<d:href>/g) ?? []).length);
    expect(sizes).toContain(20);
    expect(sizes).toContain(10);
    expect(sizes).toContain(5);
  });

  it('reports cards answered with 404 as missing and ignores hrefs it did not ask for', async () => {
    const { dav, read } = setup();
    dav.putResource(`${BOOK}A.vcf`, simpleCard({ uid: 'A', fn: 'A' }));
    dav.route('REPORT', BOOK, (req, d) => {
      void req; void d;
      return new Response(`<d:multistatus xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">
        <d:response><d:href>https://p42-contacts.icloud.com${BOOK}A.vcf</d:href><d:propstat><d:prop><d:getetag>"x1"</d:getetag>
          <card:address-data>BEGIN:VCARD&#13;
END:VCARD&#13;
</card:address-data></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
        <d:response><d:href>${BOOK}Gone.vcf</d:href><d:status>HTTP/1.1 404 Not Found</d:status></d:response>
        <d:response><d:href>${BOOK}Unasked.vcf</d:href><d:propstat><d:prop><d:getetag>"x2"</d:getetag><card:address-data>BEGIN:VCARD</card:address-data></d:prop>
          <d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>`, { status: 207 });
    });
    const batch = await read(async (_ctx, conn) => conn.multiget(await conn.book(), [`${BOOK}A.vcf`, `${BOOK}Gone.vcf`]));
    expect(batch).toEqual({ cards: [{ path: `${BOOK}A.vcf`, etag: '"x1"', data: 'BEGIN:VCARD\r\nEND:VCARD\r\n' }], missing: [`${BOOK}Gone.vcf`] });
  });
});

describe('writes', () => {
  it('creates with If-None-Match: * and text/vcard, answering the path it wrote', async () => {
    const { dav, write } = setup();
    const path = `${BOOK}NEW.vcf`;
    const created = await write(async (_ctx, conn) => conn.createCard!(await conn.book(), 'NEW', 'BEGIN:VCARD\r\nEND:VCARD\r\n'));
    expect(created.local).toBe(path);
    expect(created.etag).toMatch(/^"e\d+"$/);
    const put = dav.requestsFor('PUT', path)[0]!;
    expect(put.headers.get('if-none-match')).toBe('*');
    expect(put.headers.get('if-match')).toBeNull();
    expect(put.headers.get('content-type')).toBe('text/vcard; charset=utf-8');
  });

  it('looks the ETag up with a Depth-0 PROPFIND when the PUT response has none', async () => {
    const { dav, write } = setup(FakeDav.icloud({ omitPutEtag: true }));
    const created = await write(async (_ctx, conn) => conn.createCard!(await conn.book(), 'N2', 'BEGIN:VCARD\r\nEND:VCARD\r\n'));
    expect(created.etag).toBe(dav.getResource(`${BOOK}N2.vcf`)!.etag);
    const pf = dav.requestsFor('PROPFIND', `${BOOK}N2.vcf`)[0]!;
    expect(pf.depth).toBe('0');
    expect(pf.body).toContain('<d:getetag/>');
  });

  it('refuses paths outside the address book before any request', async () => {
    const { dav, read } = setup();
    await read((_ctx, conn) => conn.book());
    const before = dav.requests.length;
    for (const p of ['/123/carddavhome/card/../x.vcf', '/123/carddavhome/other/x.vcf', '/123/carddavhome/card/sub/x.vcf', '/123/carddavhome/card/x.ics', '/999/carddavhome/card/x.vcf']) {
      await expect(read(async (_ctx, conn) => { await conn.book(); await conn.snapshot(p); }), p).rejects.toBeInstanceOf(BridgeError);
      await expect(read(async (_ctx, conn) => { await conn.book(); await conn.snapshot(p); }), p).rejects.toMatchObject({ code: 'invalid_input', detail: { field: 'id' } });
    }
    expect(dav.requests.length).toBe(before);
    expect(multigetBody(['/a&b.vcf'])).toContain('<d:href>/a&amp;b.vcf</d:href>');
  });
});
