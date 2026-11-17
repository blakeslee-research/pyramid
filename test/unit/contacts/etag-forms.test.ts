// D4c-0a: weak and strong entity tags through the real ContactsService, the contact index, FakeDav and the egress pin.
// Contacts already sent the GET's tag in If-Match; the fix makes the comparison RFC 9110 weak comparison
// (`sameEtagVersion`), shows every tag in strong form, and sends the strong form on the wire.
import { describe, expect, it } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import { decodePathId, encodePathId } from '../../../src/core/ids';
import type { ContactsService } from '../../../src/core/services';
import { createContactsEntry as createContactsService } from '../../../src/categories/contacts/entry';
import { FakeDav, type FakeEtagStyle } from '../../fakes/fake-dav';
import { createTestDeps, TEST_PASSWORD, type TestDeps } from '../../fakes/test-deps';
import { BRIDGE_CARD, simpleCard } from '../../fixtures/vcard/cards';

const BOOK = '/123/carddavhome/card/';
const BRIDGE = `${BOOK}BRIDGE.vcf`;
const STRONG_RE = /^"[^"]*"$/;
const STYLES: FakeEtagStyle[] = ['strong', 'weak-get', 'weak-all', 'weak-only'];
const WORKING: FakeEtagStyle[] = ['strong', 'weak-get', 'weak-all'];

interface World { dav: FakeDav; t: TestDeps; svc: ContactsService; etags: Record<string, string> }

function world(style: FakeEtagStyle = 'strong'): World {
  const dav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD, etagStyle: style });
  const etags: Record<string, string> = {};
  etags.bridge = dav.putResource(BRIDGE, BRIDGE_CARD);
  for (const p of [{ uid: 'P1', fn: 'Ada Lovelace' }, { uid: 'P2', fn: 'Grace Hopper' }, { uid: 'P3', fn: 'Alan Turing' }]) {
    etags[p.uid] = dav.putResource(`${BOOK}${p.uid}.vcf`, simpleCard({ ...p, emails: [`${p.uid.toLowerCase()}@example.org`] }));
  }
  const t = createTestDeps({ dav });
  return { dav, t, svc: createContactsService(t.deps, t.sctx), etags };
}

const idOf = (path: string): string => encodePathId('c1', path);

async function rejectsWith(p: Promise<unknown>, code: string): Promise<void> {
  let err: unknown = null;
  try {
    await p;
  } catch (e) {
    err = e;
  }
  expect(err, 'expected a rejection').toBeInstanceOf(BridgeError);
  expect((err as BridgeError).code).toBe(code);
}

/** Records, for every PUT/DELETE of `path`, the If-Match sent and the tag the server held at that moment. */
function watchWrites(w: World, path: string): { method: string; ifMatch: string | null; held: string | null }[] {
  const seen: { method: string; ifMatch: string | null; held: string | null }[] = [];
  for (const m of ['PUT', 'DELETE']) {
    w.dav.route(m, path, (r, d) => {
      seen.push({ method: m, ifMatch: r.headers.get('if-match'), held: d.getResource(path)?.etag ?? null });
      return null;
    });
  }
  return seen;
}

const multigetHrefs = (w: World, from = 0): string[] => w.dav.requests.slice(from)
  .filter((r) => r.method === 'REPORT' && r.body.includes('addressbook-multiget'))
  .flatMap((r) => [...r.body.matchAll(/<d:href>([^<]*)<\/d:href>/g)].map((m) => m[1]!));

// ------------------------------------------------------------------------------------------------------------------

describe('chains: create → get → update → update → get → delete, each call using the etag the previous one returned', () => {
  it.each(WORKING)('style %s', async (style) => {
    const w = world(style);
    const returned: (string | null)[] = [];
    const c = await w.svc.upsert({ fields: { fullName: 'Chain Person' } });
    const path = decodePathId('c1', c.id);
    const seen = watchWrites(w, path);
    returned.push(c.etag);
    expect(c.etag).toBe(w.dav.getResource(path)!.etag);
    expect(w.t.state.cardIndex.get(path)?.etag).toBe(c.etag);
    const g = await w.svc.get(c.id);
    returned.push(g.etag);
    const u1 = await w.svc.upsert({ id: c.id, etag: g.etag!, fields: { note: 'one' } });
    returned.push(u1.etag);
    const u2 = await w.svc.upsert({ id: c.id, etag: u1.etag!, fields: { note: 'two' } });
    returned.push(u2.etag);
    const g2 = await w.svc.get(c.id);
    returned.push(g2.etag);
    expect(g2.note?.text).toBe('two');
    const d = await w.svc.delete({ id: c.id, etag: g2.etag! });
    expect(d.deleted).toBe(true);
    for (const e of returned) {
      expect(e).toMatch(STRONG_RE);
      expect(e).not.toContain('W/');
    }
    expect(g.etag).toBe(c.etag);
    expect(g2.etag).toBe(u2.etag);
    expect(seen.map((x) => x.method)).toEqual(['PUT', 'PUT', 'DELETE']);
    for (const x of seen) {
      expect(x.ifMatch).toBe(x.held);
      expect(x.ifMatch).toMatch(STRONG_RE);
    }
    expect(w.dav.getResource(path)).toBeUndefined();
    expect(w.t.state.backups.map((b) => b.meta.op)).toEqual(['update', 'update', 'delete']);
    expect(w.t.state.cardIndex.has(path)).toBe(false);
  });
});

describe('client-held tags', () => {
  it.each(WORKING)('style %s: the weak form of the current tag is accepted for update and delete; the wire is strong', async (style) => {
    const w = world(style);
    const u = await w.svc.upsert({ id: idOf(BRIDGE), etag: `W/${w.etags.bridge!}`, fields: { note: 'weak ok' } });
    expect(w.dav.requestsFor('PUT', BRIDGE).at(-1)!.headers.get('if-match')).toBe(w.etags.bridge);
    expect(u.etag).toMatch(STRONG_RE);
    await w.svc.delete({ id: idOf(BRIDGE), etag: `W/${u.etag!}` });
    expect(w.dav.requestsFor('DELETE', BRIDGE).at(-1)!.headers.get('if-match')).toBe(u.etag);
    expect(w.dav.getResource(BRIDGE)).toBeUndefined();
  });

  it('weak-get: contacts_get shows the strong tag, and update with it succeeds', async () => {
    const w = world('weak-get');
    const g = await w.svc.get(idOf(BRIDGE));
    expect(g.etag).toBe(w.etags.bridge);
    await w.svc.upsert({ id: idOf(BRIDGE), etag: g.etag!, fields: { note: 'x' } });
    expect(w.dav.requestsFor('PUT', BRIDGE)[0]!.headers.get('if-match')).toBe(w.etags.bridge);
  });

  it.each(STYLES)('style %s: a changed card is refused with conflict in both forms of the old tag; no PUT, no DELETE, no backup', async (style) => {
    const w = world(style);
    const newTag = w.dav.putResource(BRIDGE, BRIDGE_CARD.replace('END:VCARD', 'NOTE:changed elsewhere\r\nEND:VCARD'));
    for (const etag of [w.etags.bridge!, `W/${w.etags.bridge!}`]) {
      await rejectsWith(w.svc.upsert({ id: idOf(BRIDGE), etag, fields: { note: 'mine' } }), 'conflict');
      await rejectsWith(w.svc.delete({ id: idOf(BRIDGE), etag }), 'conflict');
    }
    for (const etag of ['"other"', 'W/"other"', w.etags.bridge!.slice(1, -1)]) {
      await rejectsWith(w.svc.upsert({ id: idOf(BRIDGE), etag, fields: { note: 'mine' } }), 'conflict');
    }
    // D6b D-FIX-QUOTA: the wildcard is refused as invalid_input{etag} before any request or quota (it was a conflict).
    const quotaCalls = (): number => w.t.state.calls.filter((c) => c.method === 'countQuota' || c.method === 'consumeQuota').length;
    const before = quotaCalls();
    await rejectsWith(w.svc.upsert({ id: idOf(BRIDGE), etag: '*', fields: { note: 'mine' } }), 'invalid_input');
    expect(quotaCalls()).toBe(before);
    expect(w.dav.requestsFor('PUT')).toHaveLength(0);
    expect(w.dav.requestsFor('DELETE')).toHaveLength(0);
    expect(w.t.state.backups).toHaveLength(0);
    expect(w.dav.getResource(BRIDGE)!.etag).toBe(newTag);
  });

  it.each(['strong', 'weak'] as const)('weak-only (no strong validator), %s client form: conflict from the 412; card unchanged', async (form) => {
    const w = world('weak-only');
    const etag = form === 'weak' ? `W/${w.etags.bridge!}` : w.etags.bridge!;
    await rejectsWith(w.svc.upsert({ id: idOf(BRIDGE), etag, fields: { note: 'x' } }), 'conflict');
    await rejectsWith(w.svc.delete({ id: idOf(BRIDGE), etag }), 'conflict');
    expect(w.dav.requestsFor('PUT').map((r) => r.headers.get('if-match'))).toEqual([w.etags.bridge]);
    expect(w.dav.requestsFor('DELETE').map((r) => r.headers.get('if-match'))).toEqual([w.etags.bridge]);
    expect(w.dav.getResource(BRIDGE)!.body).toBe(BRIDGE_CARD);
    expect(w.t.records().some((r) => r.event === 'upstream' && r.status === 412)).toBe(true);
  });

  // D-CON-NOETAG (D4c-contacts plan §6): a read without an ETag is refused right after the read, before the backup, with
  // upstream_unavailable{etag_missing}. (Before D4c-contacts the client's tag was used: '*' → internal from the DAV client, a
  // client tag sent in strong form. Unreachable live: iCloud always sends an ETag.)
  it('a GET with no ETag and a client * → upstream_unavailable{etag_missing} before the backup, and no PUT or DELETE reaches the server', async () => {
    const w = world();
    w.dav.route('GET', BRIDGE, (_r, d) => new Response(d.getResource(BRIDGE)!.body, { status: 200, headers: { 'Content-Type': 'text/vcard' } }));
    // D6b D-FIX-QUOTA: a wildcard client tag is refused as invalid_input{etag} before any request (it reached this read before);
    // the read without an ETag is still etag_missing for any other client tag.
    await rejectsWith(w.svc.upsert({ id: idOf(BRIDGE), etag: '*', fields: { note: 'overwrite' } }), 'invalid_input');
    await rejectsWith(w.svc.delete({ id: idOf(BRIDGE), etag: ' * ' }), 'invalid_input');
    await rejectsWith(w.svc.upsert({ id: idOf(BRIDGE), etag: '"c-old"', fields: { note: 'overwrite' } }), 'upstream_unavailable');
    await rejectsWith(w.svc.delete({ id: idOf(BRIDGE), etag: '"c-old"' }), 'upstream_unavailable');
    expect(w.dav.requestsFor('PUT')).toHaveLength(0);
    expect(w.dav.requestsFor('DELETE')).toHaveLength(0);
    expect(w.t.state.backups).toHaveLength(0);
    expect(w.dav.getResource(BRIDGE)!.body).toBe(BRIDGE_CARD);
  });

  it('a GET with no ETag refuses even a client tag (D-CON-NOETAG): etag_missing, no PUT, no backup', async () => {
    const w = world();
    w.dav.route('GET', BRIDGE, (_r, d) => new Response(d.getResource(BRIDGE)!.body, { status: 200, headers: { 'Content-Type': 'text/vcard' } }));
    await rejectsWith(w.svc.upsert({ id: idOf(BRIDGE), etag: `W/${w.etags.bridge!}`, fields: { note: 'x' } }), 'upstream_unavailable');
    expect(w.dav.requestsFor('PUT', BRIDGE)).toHaveLength(0);
    expect(w.t.state.backups).toHaveLength(0);
  });
});

describe('the contact index', () => {
  it.each(['weak-all', 'weak-only'] as FakeEtagStyle[])('style %s: the index stores the strong form after a create and from a listing', async (style) => {
    const w = world(style);
    await w.svc.search({ limit: 100 });
    for (const [k, p] of [['bridge', BRIDGE], ['P1', `${BOOK}P1.vcf`]] as const) expect(w.t.state.cardIndex.get(p)?.etag).toBe(w.etags[k]);
    const c = await w.svc.upsert({ fields: { fullName: 'Indexed Person' } });
    const path = decodePathId('c1', c.id);
    expect(c.etag).toMatch(STRONG_RE);
    expect(w.t.state.cardIndex.get(path)?.etag).toBe(w.dav.getResource(path)!.etag);
  });

  it('weak-all: after an update the index holds the strong form', async () => {
    const w = world('weak-all');
    const u = await w.svc.upsert({ id: idOf(BRIDGE), etag: w.etags.bridge!, fields: { note: 'x' } });
    expect(u.etag).toBe(w.dav.getResource(BRIDGE)!.etag);
    expect(w.t.state.cardIndex.get(BRIDGE)?.etag).toBe(u.etag);
  });

  it.each(['strong', 'weak-all'] as FakeEtagStyle[])('listing %s: an index row holding the weak form of the listed tag is not re-fetched', async (style) => {
    const w = world(style);
    await w.svc.search({ limit: 100 });
    const p1 = `${BOOK}P1.vcf`;
    const row = w.t.state.cardIndex.get(p1)!;
    await w.t.state.cardIndexApply(BOOK, [{ ...row, etag: `W/${w.etags.P1!}` }], []);
    const before = w.dav.requests.length;
    const page = await w.svc.search({ query: 'Ada', limit: 10 });
    expect(page.items.map((i) => i.fullName)).toEqual(['Ada Lovelace']);
    expect(multigetHrefs(w, before)).toEqual([]);
  });

  it.each([
    ['a stale strong tag', '"eOld"'], ['a stale weak tag', 'W/"eOld"'], ['a malformed (bare) tag', 'e2'], ['a malformed weak tag', 'W/e2'],
  ])('an index row holding %s is re-fetched (as before)', async (_n, stored) => {
    const w = world();
    await w.svc.search({ limit: 100 });
    const p1 = `${BOOK}P1.vcf`;
    const row = w.t.state.cardIndex.get(p1)!;
    await w.t.state.cardIndexApply(BOOK, [{ ...row, etag: stored }], []);
    const before = w.dav.requests.length;
    await w.svc.search({ query: 'Ada', limit: 10 });
    expect(multigetHrefs(w, before)).toEqual([p1]);
    expect(w.t.state.cardIndex.get(p1)?.etag).toBe(w.etags.P1);
  });

  it('a card that really changed is re-fetched even when only W/ differs in the stored row', async () => {
    const w = world('weak-all');
    await w.svc.search({ limit: 100 });
    const p1 = `${BOOK}P1.vcf`;
    const row = w.t.state.cardIndex.get(p1)!;
    await w.t.state.cardIndexApply(BOOK, [{ ...row, etag: `W/${w.etags.P1!}` }], []);
    const newTag = w.dav.putResource(p1, simpleCard({ uid: 'P1', fn: 'Ada King', emails: ['p1@example.org'] }));
    const before = w.dav.requests.length;
    const page = await w.svc.search({ query: 'King', limit: 10 });
    expect(multigetHrefs(w, before)).toEqual([p1]);
    expect(page.items.map((i) => i.fullName)).toEqual(['Ada King']);
    expect(w.t.state.cardIndex.get(p1)?.etag).toBe(newTag);
  });
});
