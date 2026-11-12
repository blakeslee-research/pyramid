// CardDAV requests (DESIGN §9.4 "Address book"): listing, adaptive multiget, conditional writes, href validation.
import { describe, expect, it } from 'vitest';
import { secretFingerprint } from '../../../src/core/secrets';
import { BridgeError } from '../../../src/core/errors';
import { CardDav, LISTING_BODY, multigetBody, type MultigetBatch } from '../../../src/contacts/carddav';
import { DavClient } from '../../../src/dav/client';
import { davCircuitPort, LEGACY_ACCOUNT } from '../../../src/gateway/account-state';
import { discoverHome } from '../../../src/dav/discovery';
import { FakeDav } from '../../fakes/fake-dav';
import { createTestDeps, TEST_PASSWORD, type TestDeps } from '../../fakes/test-deps';
import { LISTING_KEPT, LISTING_XML } from '../../fixtures/dav/contacts/listing';
import { simpleCard } from '../../fixtures/vcard/cards';

const BOOK = '/123/carddavhome/card/';

function setup(dav: FakeDav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD })): { dav: FakeDav; t: TestDeps; cd: CardDav } {
  const t = createTestDeps({ dav });
  const client = new DavClient({ egress: t.egress, service: 'carddav', circuit: davCircuitPort(t.deps.state, LEGACY_ACCOUNT, () => secretFingerprint(t.env, 'APPLE_APP_PASSWORD')), log: t.log, sctx: t.sctx });
  const cd = new CardDav(client, () => discoverHome(client, 'carddav', t.deps.state), t.log);
  return { dav, t, cd };
}

describe('listing', () => {
  it('sends the §9.4 body and keeps only valid .vcf resources directly in the address book', async () => {
    const { dav, t, cd } = setup();
    dav.fixture('PROPFIND', BOOK, LISTING_XML, { depth: '1' });
    expect(await cd.list()).toEqual(LISTING_KEPT);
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
    const { cd } = setup(dav);
    await expect(cd.list()).rejects.toMatchObject({ code: 'not_found', detail: { reason: 'addressbook_missing' } });
  });
});

describe('multiget', () => {
  it('uses the §9.4 body and batches of 20 with at most 2 in flight', async () => {
    const { dav, cd } = setup();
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
    const batches: MultigetBatch[] = [];
    await cd.multiget(paths, async (b) => { batches.push(b); });
    const reports = dav.requestsFor('REPORT', BOOK);
    expect(reports).toHaveLength(3);
    expect(reports.map((r) => (r.body.match(/<d:href>/g) ?? []).length)).toEqual([20, 20, 5]);
    expect(reports[0]!.depth).toBe('1');
    expect(reports[0]!.body.startsWith('<card:addressbook-multiget xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav"><d:prop><d:getetag/><card:address-data/></d:prop><d:href>/123/carddavhome/card/C00.vcf</d:href>')).toBe(true);
    expect(maxInFlight).toBe(2);
    expect(batches.flatMap((b) => b.cards.map((c) => c.path)).sort()).toEqual(paths);
    expect(batches.flatMap((b) => b.cards)[0]!.etag).toMatch(/^"e\d+"$/);
    // Never addressbook-query.
    expect(dav.requests.some((r) => r.body.includes('addressbook-query'))).toBe(false);
  });

  it('splits a batch that overflows the response cap in half recursively and skips a single oversized card', async () => {
    const { dav, t, cd } = setup();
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
    const batches: MultigetBatch[] = [];
    await cd.multiget(paths, async (b) => { batches.push(b); });
    const got = batches.flatMap((b) => b.cards.map((c) => c.path));
    expect(got.sort()).toEqual(paths.filter((p) => !p.endsWith('S07.vcf')));
    expect(batches.flatMap((b) => b.skipped)).toEqual([`${BOOK}S07.vcf`]);
    expect(t.records().some((r) => r.reason === 'card_too_large')).toBe(true);
    const sizes = dav.requestsFor('REPORT', BOOK).map((r) => (r.body.match(/<d:href>/g) ?? []).length);
    expect(sizes).toContain(20);
    expect(sizes).toContain(10);
    expect(sizes).toContain(5);
  });

  it('reports cards answered with 404 as missing and ignores hrefs it did not ask for', async () => {
    const { dav, cd } = setup();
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
    const batches: MultigetBatch[] = [];
    await cd.multiget([`${BOOK}A.vcf`, `${BOOK}Gone.vcf`], async (b) => { batches.push(b); });
    expect(batches).toEqual([{ cards: [{ path: `${BOOK}A.vcf`, etag: '"x1"', data: 'BEGIN:VCARD\r\nEND:VCARD\r\n' }], missing: [`${BOOK}Gone.vcf`], skipped: [] }]);
  });
});

describe('writes', () => {
  it('creates with If-None-Match: *, updates and deletes with If-Match, using text/vcard', async () => {
    const { dav, cd } = setup();
    const home = await cd.home();
    const path = `${BOOK}NEW.vcf`;
    const { etag } = await cd.create(home, path, 'BEGIN:VCARD\r\nEND:VCARD\r\n');
    expect(etag).toMatch(/^"e\d+"$/);
    const put = dav.requestsFor('PUT', path)[0]!;
    expect(put.headers.get('if-none-match')).toBe('*');
    expect(put.headers.get('if-match')).toBeNull();
    expect(put.headers.get('content-type')).toBe('text/vcard; charset=utf-8');
    const u = await cd.update(home, path, 'BEGIN:VCARD\r\nFN:x\r\nEND:VCARD\r\n', etag!);
    expect(dav.requestsFor('PUT', path)[1]!.headers.get('if-match')).toBe(etag);
    await expect(cd.update(home, path, 'x', etag!)).rejects.toMatchObject({ code: 'conflict' });
    await expect(cd.remove(home, path, etag!)).rejects.toMatchObject({ code: 'conflict' });
    await cd.remove(home, path, u.etag!);
    expect(dav.requestsFor('DELETE', path)[1]!.headers.get('if-match')).toBe(u.etag);
    expect(dav.getResource(path)).toBeUndefined();
  });

  it('looks the ETag up with a Depth-0 PROPFIND when the PUT response has none', async () => {
    const { dav, cd } = setup(FakeDav.icloud({ omitPutEtag: true }));
    const home = await cd.home();
    const { etag } = await cd.create(home, `${BOOK}N2.vcf`, 'BEGIN:VCARD\r\nEND:VCARD\r\n');
    expect(etag).toBe(dav.getResource(`${BOOK}N2.vcf`)!.etag);
    const pf = dav.requestsFor('PROPFIND', `${BOOK}N2.vcf`)[0]!;
    expect(pf.depth).toBe('0');
    expect(pf.body).toContain('<d:getetag/>');
  });

  it('refuses paths outside the address book before any request', async () => {
    const { dav, cd } = setup();
    const home = await cd.home();
    const before = dav.requests.length;
    for (const p of ['/123/carddavhome/card/../x.vcf', '/123/carddavhome/other/x.vcf', '/123/carddavhome/card/sub/x.vcf', '/123/carddavhome/card/x.ics', '/999/carddavhome/card/x.vcf']) {
      await expect(cd.get(home, p), p).rejects.toBeInstanceOf(BridgeError);
      await expect(cd.get(home, p), p).rejects.toMatchObject({ code: 'invalid_input', detail: { field: 'id' } });
    }
    expect(dav.requests.length).toBe(before);
    expect(multigetBody(['/a&b.vcf'])).toContain('<d:href>/a&amp;b.vcf</d:href>');
  });
});
