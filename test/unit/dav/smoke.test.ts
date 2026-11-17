// DAV plumbing smoke tests (S): discovery + PROPFIND through FakeDav and the real egress pin; href traversal
// rejection; DOCTYPE rejection. The full src/dav suites are written by a later worker.
import { describe, expect, it } from 'vitest';
import { secretFingerprint } from '../../../src/core/secrets';
import { BridgeError } from '../../../src/core/errors';
import { DavClient } from '../../../src/protocols/dav/client';
import { davCircuitPort, LEGACY_ACCOUNT } from '../../../src/gateway/account-state';
import { discoverHome as discoverFrozen, type DavHome } from '../../oracle/dav-discovery-head'; // D6c: the discovery module is deleted; its frozen copy serves this smoke test
import { isValidHref, pathFromHref, resolveResourcePath } from '../../../src/protocols/dav/href';
import { hasResourceType, parseMultistatus, propOk } from '../../../src/protocols/dav/multistatus';
import { el, NS, parseXml, renderXml } from '../../../src/protocols/dav/xml';
import { FakeDav } from '../../fakes/fake-dav';
import { createTestDeps, TEST_PASSWORD, type TestDeps } from '../../fakes/test-deps';

function client(t: TestDeps, service: 'caldav' | 'carddav'): DavClient {
  return new DavClient({ egress: t.egress, service, circuit: davCircuitPort(t.deps.state, LEGACY_ACCOUNT, () => secretFingerprint(t.env, 'APPLE_APP_PASSWORD')), log: t.log, sctx: t.sctx });
}

/** The frozen discovery is typed against the frozen client class (private members make the two distinct types); it only calls the public methods the live client has too. */
const discoverHome = (c: DavClient, service: 'caldav' | 'carddav', state: Parameters<typeof discoverFrozen>[2]): Promise<DavHome> =>
  discoverFrozen(c as unknown as Parameters<typeof discoverFrozen>[0], service, state);

const LIST_BODY = renderXml(
  el(NS.DAV, 'propfind', [el(NS.DAV, 'prop', [el(NS.DAV, 'resourcetype'), el(NS.DAV, 'displayname'), el(NS.ICAL, 'calendar-order')])]),
  { d: NS.DAV, ic: NS.ICAL },
);

async function rejects(p: Promise<unknown> | (() => unknown), code: string, reason?: string): Promise<void> {
  let err: unknown;
  try {
    await (typeof p === 'function' ? p() : p);
  } catch (e) {
    err = e;
  }
  expect(err).toBeInstanceOf(BridgeError);
  expect((err as BridgeError).code).toBe(code);
  if (reason !== undefined) expect((err as BridgeError).detail.reason).toBe(reason);
}

describe('discovery and PROPFIND through FakeDav', () => {
  it('discovers the CalDAV home, caches it, and lists calendars', async () => {
    const dav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD });
    dav.addCalendar('/123/calendars/home/', { displayname: 'Home', order: 1 });
    dav.addCalendar('/123/calendars/family/', { displayname: 'Family & Friends', order: 2, sharing: { sharedOwner: true } });
    const t = createTestDeps({ dav });
    const c = client(t, 'caldav');

    const home = await discoverHome(c, 'caldav', t.deps.state);
    expect(home).toEqual({ origin: 'https://p42-caldav.icloud.com', principalPath: '/123/principal/', homePath: '/123/calendars/', collectionPath: null });
    // Root PROPFIND on caldav.icloud.com, then the principal on the same host; Basic auth attached by egress.
    expect(dav.requests.map((r) => `${r.method} ${r.host}${r.path} ${r.depth}`)).toEqual([
      'PROPFIND caldav.icloud.com/ 0',
      'PROPFIND caldav.icloud.com/123/principal/ 0',
    ]);
    expect(dav.requests[0]!.body).toBe('<d:propfind xmlns:d="DAV:"><d:prop><d:current-user-principal/></d:prop></d:propfind>');
    expect(dav.requests[0]!.headers.get('authorization')).toMatch(/^Basic /);
    expect(t.state.callCount('checkCircuitFor')).toBe(1);
    expect(t.state.callCount('noteAuthFor')).toBe(1);

    // Cached for 24 h: a second discovery makes no request.
    expect(await discoverHome(c, 'caldav', t.deps.state)).toEqual(home);
    expect(dav.requests).toHaveLength(2);

    const rs = await c.propfind(home.origin + home.homePath, 1, LIST_BODY);
    expect(dav.requests.at(-1)!.host).toBe('p42-caldav.icloud.com');
    const cals = rs.filter((r) => hasResourceType(r, `{${NS.CALDAV}}calendar`));
    expect(cals.map((r) => r.href)).toEqual(['/123/calendars/family/', '/123/calendars/home/']);
    expect(propOk(cals[0]!, `{${NS.DAV}}displayname`)?.text).toBe('Family & Friends');
    expect(hasResourceType(cals[0]!, `{${NS.CS}}shared-owner`)).toBe(true);
    expect(propOk(cals[1]!, `{${NS.ICAL}}calendar-order`)?.text).toBe('1');
    // The home itself has no calendar-order: a 404 propstat counts as absent.
    expect(propOk(rs[0]!, `{${NS.ICAL}}calendar-order`)).toBeNull();
    expect(t.logs.join('\n')).not.toContain(TEST_PASSWORD);
  });

  it('discovers the CardDAV address book collection', async () => {
    const dav = FakeDav.icloud();
    const t = createTestDeps({ dav });
    const home = await discoverHome(client(t, 'carddav'), 'carddav', t.deps.state);
    expect(home).toEqual({
      origin: 'https://p42-contacts.icloud.com', principalPath: '/123/principal/', homePath: '/123/carddavhome/',
      collectionPath: '/123/carddavhome/card/',
    });
  });

  it('retries a 503 on a read, and maps 412 on a write to conflict', async () => {
    const dav = FakeDav.icloud();
    dav.addCalendar('/123/calendars/home/', { displayname: 'Home' });
    dav.inject({ method: 'PROPFIND', path: '/123/calendars/home/', status: 503, headers: { 'Retry-After': '0' } });
    const t = createTestDeps({ dav });
    const c = client(t, 'caldav');
    const rs = await c.propfind('https://p42-caldav.icloud.com/123/calendars/home/', 0, LIST_BODY);
    expect(rs).toHaveLength(1);
    expect(dav.requestsFor('PROPFIND', '/123/calendars/home/')).toHaveLength(2);

    const url = 'https://p42-caldav.icloud.com/123/calendars/home/A.ics';
    const { etag } = await c.put(url, 'BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n', 'text/calendar; charset=utf-8', { ifNoneMatch: '*' });
    expect(etag).toMatch(/^"e\d+"$/);
    await rejects(c.put(url, 'x', 'text/calendar; charset=utf-8', { ifMatch: '"stale"' }), 'conflict');
    await rejects(c.get('https://p42-caldav.icloud.com/123/calendars/home/missing.ics'), 'not_found');
  });

  it('follows a validated redirect, maps 401 to upstream_auth_failed, and reports a lost write as outcome_unknown', async () => {
    const dav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD });
    dav.addCalendar('/123/calendars/home/', { displayname: 'Home' });
    dav.redirect({ host: 'caldav.icloud.com', path: '/123/calendars/home/', to: 'https://p42-caldav.icloud.com/123/calendars/home/' });
    const t = createTestDeps({ dav });
    const c = client(t, 'caldav');
    expect(await c.propfind('https://caldav.icloud.com/123/calendars/home/', 0, LIST_BODY)).toHaveLength(1);

    const url = 'https://p42-caldav.icloud.com/123/calendars/home/B.ics';
    dav.inject({ method: 'PUT', path: '/123/calendars/home/B.ics', network: 'after' });
    await rejects(c.put(url, 'BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n', 'text/calendar; charset=utf-8', { ifNoneMatch: '*' }), 'outcome_unknown');
    expect(dav.getResource('/123/calendars/home/B.ics')).toBeDefined();

    // multiget and sync-collection
    const multiget = renderXml(el(NS.CALDAV, 'calendar-multiget', [
      el(NS.DAV, 'prop', [el(NS.DAV, 'getetag'), el(NS.CALDAV, 'calendar-data')]),
      el(NS.DAV, 'href', ['/123/calendars/home/B.ics']), el(NS.DAV, 'href', ['/123/calendars/home/none.ics']),
    ]), { d: NS.DAV, c: NS.CALDAV });
    const mg = await c.report('https://p42-caldav.icloud.com/123/calendars/home/', 1, multiget);
    expect(propOk(mg[0]!, `{${NS.CALDAV}}calendar-data`)?.text).toBe('BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n');
    expect(mg[1]!.status).toBe(404);
    const token = dav.syncToken('/123/calendars/home/');
    dav.putResource('/123/calendars/home/C.ics', 'BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n');
    dav.deleteResource('/123/calendars/home/B.ics');
    const sync = renderXml(el(NS.DAV, 'sync-collection', [el(NS.DAV, 'sync-token', [token]), el(NS.DAV, 'sync-level', ['1']),
      el(NS.DAV, 'prop', [el(NS.DAV, 'getetag')])]), { d: NS.DAV });
    const changes = await c.report('https://p42-caldav.icloud.com/123/calendars/home/', 1, sync);
    expect(changes.map((r) => `${r.href} ${r.status ?? 'props'}`)).toEqual(['/123/calendars/home/B.ics 404', '/123/calendars/home/C.ics props']);

    // Wrong password → 401 → noteAuthFor('icloud', 'failed') → upstream_auth_failed; the third failure opens the circuit.
    dav.authFailure = true;
    for (let i = 0; i < 3; i++) await rejects(client(t, 'caldav').get(url), 'upstream_auth_failed');
    expect(t.state.circuit.open).toBe(true);
    const before = dav.requests.length;
    await rejects(client(t, 'caldav').get(url), 'circuit_open');
    expect(dav.requests).toHaveLength(before);
  });

  it('refuses a URL for the other service before any network I/O', async () => {
    const t = createTestDeps({ dav: FakeDav.icloud() });
    await rejects(client(t, 'caldav').propfind('https://p42-contacts.icloud.com/123/carddavhome/', 0, LIST_BODY), 'internal');
    expect(t.egressCalls).toHaveLength(0);
  });
});

describe('href validation', () => {
  const home: DavHome = { origin: 'https://p42-caldav.icloud.com', principalPath: '/123/principal/', homePath: '/123/calendars/', collectionPath: null };

  it('accepts a resource path under the home and returns the absolute URL without decoding', () => {
    expect(resolveResourcePath(home, '/123/calendars/home/a%20b.ics', 'event')).toBe('https://p42-caldav.icloud.com/123/calendars/home/a%20b.ics');
    expect(resolveResourcePath(home, '/123/calendars/home/', 'calendar')).toBe('https://p42-caldav.icloud.com/123/calendars/home/');
  });

  it('rejects traversal, encoded separators and paths outside the home', () => {
    for (const p of [
      '/123/calendars/../../999/calendars/home/x.ics', '/123/calendars/home/%2e%2e/x.ics', '/123/calendars/home%2Fx.ics',
      '/123/calendars/./home/x.ics', '/123/calendars//x.ics', '/123/calendars/home/x.ics?a=1', '/123/calendars/home/%zz.ics',
      '/999/calendars/home/x.ics', 'https://evil.example/123/calendars/home/x.ics', '/123/calendars/home/x\\y.ics',
    ]) {
      expect(() => resolveResourcePath(home, p, 'event'), p).toThrowError(BridgeError);
    }
    expect(() => resolveResourcePath(home, '/123/calendars/home/x.vcf', 'event')).toThrowError(BridgeError);
    expect(() => resolveResourcePath(home, '/123/calendars/', 'calendar')).toThrowError(BridgeError);
  });

  it('skips invalid hrefs in a multistatus and keeps the valid ones verbatim', () => {
    const t = createTestDeps();
    const body = '<d:multistatus xmlns:d="DAV:">'
      + '<d:response><d:href>/123/calendars/../secret/</d:href><d:status>HTTP/1.1 200 OK</d:status></d:response>'
      + '<d:response><d:href> /123/calendars/a%40b/ </d:href><d:propstat><d:prop><d:displayname>A</d:displayname></d:prop>'
      + '<d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>';
    const rs = parseMultistatus(body, t.log);
    expect(rs.map((r) => r.href)).toEqual(['/123/calendars/a%40b/']);
    expect(t.records().some((r) => r.event === 'upstream' && r.reason === 'href_skipped')).toBe(true);
    expect(isValidHref('https://p42-caldav.icloud.com:443/123/calendars/')).toBe(true);
    expect(pathFromHref(home, 'https://p42-caldav.icloud.com:443/123/calendars/x/')).toBe('/123/calendars/x/');
    expect(() => pathFromHref(home, 'https://p43-caldav.icloud.com/123/calendars/x/')).toThrowError(BridgeError);
  });
});

describe('XML safety', () => {
  it('rejects a DOCTYPE (billion laughs / XXE) before parsing', async () => {
    const laughs = '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]><d:multistatus xmlns:d="DAV:">&lol2;</d:multistatus>';
    await rejects(() => parseXml(laughs), 'upstream_unavailable', 'xml_rejected');
    await rejects(() => parseXml('<!ENTITY x SYSTEM "file:///etc/passwd"><a/>'), 'upstream_unavailable', 'xml_rejected');

    // Through the client: a server answering with a DOCTYPE fails closed.
    const dav = FakeDav.icloud();
    dav.fixture('PROPFIND', '/123/calendars/', laughs);
    const t = createTestDeps({ dav });
    await rejects(client(t, 'caldav').propfind('https://p42-caldav.icloud.com/123/calendars/', 1, LIST_BODY), 'upstream_unavailable', 'xml_rejected');
  });

  it('decodes only predefined and numeric entities, and resolves namespaces', () => {
    const n = parseXml('<x:a xmlns:x="DAV:" q="&quot;1&quot;"><x:b>&lt;&#65;&#x42;&amp;&apos;</x:b><c xmlns="urn:z">t</c></x:a>');
    expect(n.name).toBe('{DAV:}a');
    expect(n.attrs.q).toBe('"1"');
    expect(n.children[0]).toMatchObject({ name: '{DAV:}b', text: "<AB&'" });
    expect(n.children[1]!.name).toBe('{urn:z}c');
    expect(() => parseXml('<a>&nbsp;</a>')).toThrowError(BridgeError);
    expect(renderXml(el(NS.DAV, 'href', ['a&<"\'>']), { d: NS.DAV })).toBe('<d:href xmlns:d="DAV:">a&amp;&lt;&quot;&apos;&gt;</d:href>');
  });
});
