// DavClient (DESIGN §6.11 status mapping, §9.5 retries, SEC-15, SEC-23): URL/service checks before any I/O, the circuit
// breaker, status mapping, 503/Retry-After behaviour, ambiguous writes, deadlines — all through the REAL egress pin.
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { DavHttpRequest, Egress } from '../../../src/core/egress';
import type { PasswordOwner } from '../../../src/core/provider-endpoints';
import { secretFingerprint } from '../../../src/core/secrets';
import { BridgeError } from '../../../src/core/errors';
import { LIMITS } from '../../../src/core/limits';
import { DavClient } from '../../../src/protocols/dav/client';
import { davCircuitPort, LEGACY_ACCOUNT } from '../../../src/gateway/account-state';
import { el, NS, renderXml } from '../../../src/protocols/dav/xml';
import { FakeDav } from '../../fakes/fake-dav';
import { createTestDeps, TEST_PASSWORD, type TestDeps } from '../../fakes/test-deps';

afterEach(() => {
  vi.restoreAllMocks();
});

const BODY = renderXml(el(NS.DAV, 'propfind', [el(NS.DAV, 'prop', [el(NS.DAV, 'getetag')])]), { d: NS.DAV });
const CAL = '/123/calendars/home/';
const URL_CAL = `https://p42-caldav.icloud.com${CAL}`;
const EV = `${CAL}A.ics`;
const URL_EV = `https://p42-caldav.icloud.com${EV}`;
const ICS = 'BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n';
const TYPE = 'text/calendar; charset=utf-8';

function setup(o: { budgetMs?: number; auth?: boolean } = {}): { dav: FakeDav; t: TestDeps; c: DavClient } {
  const dav = FakeDav.icloud(o.auth === false ? {} : { user: 'owner@example.com', password: TEST_PASSWORD });
  dav.addCalendar(CAL, { displayname: 'Home' });
  const t = createTestDeps({ dav, ...(o.budgetMs !== undefined ? { budgetMs: o.budgetMs } : {}) });
  return { dav, t, c: client(t, 'caldav') };
}

function client(t: TestDeps, service: 'caldav' | 'carddav'): DavClient {
  return new DavClient({ egress: t.egress, service, circuit: davCircuitPort(t.deps.state, LEGACY_ACCOUNT, () => secretFingerprint(t.env, 'APPLE_APP_PASSWORD')), log: t.log, sctx: t.sctx });
}

async function failure(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    if (e instanceof BridgeError) return e.detail.reason === undefined ? e.code : `${e.code}:${e.detail.reason}`;
    return `non-bridge:${String(e)}`;
  }
  return 'ok';
}

function noLeak(t: TestDeps): void {
  const all = t.logs.join('\n');
  expect(all).not.toContain(TEST_PASSWORD);
  expect(all).not.toMatch(/icloud\.com|\/123\//);
}

describe('construction and URL checks (before any I/O)', () => {
  it('refuses an unknown service', () => {
    const t = createTestDeps();
    expect(() => client(t, 'imap' as 'caldav')).toThrow(BridgeError);
  });

  it.each([
    ['the other service', 'https://p42-contacts.icloud.com/123/carddavhome/card/'],
    ['a foreign host', 'https://evil.tld/123/calendars/home/'],
    ['a suffix trick', 'https://caldav.icloud.com.evil.tld/123/'],
    ['an explicit non-default port', 'https://p42-caldav.icloud.com:8443/123/calendars/home/'],
    ['http', 'http://p42-caldav.icloud.com/123/calendars/home/'],
    ['userinfo', 'https://u:p@p42-caldav.icloud.com/123/calendars/home/'],
    ['traversal', 'https://p42-caldav.icloud.com/123/calendars/../../x/'],
    ['encoded traversal', 'https://p42-caldav.icloud.com/123/calendars/%2e%2e/x/'],
    ['a query', 'https://p42-caldav.icloud.com/123/calendars/home/?x=1'],
    ['a relative path', '/123/calendars/home/'],
    ['a protocol-relative URL', '//p42-caldav.icloud.com/123/'],
    ['a non-string', 42 as unknown as string],
  ])('refuses %s with internal, no state and no egress', async (_l, url) => {
    const { t, c } = setup();
    expect(await failure(c.propfind(url, 0, BODY))).toBe('internal');
    expect(await failure(c.get(url))).toBe('internal');
    expect(await failure(c.put(url, ICS, TYPE, { ifNoneMatch: '*' }))).toBe('internal');
    expect(await failure(c.delete(url, '"e1"'))).toBe('internal');
    expect(t.egressCalls).toHaveLength(0);
    expect(t.state.calls).toHaveLength(0);
  });

  it('accepts an explicit :443 and an uppercase host', async () => {
    const { dav, c } = setup();
    expect(await c.propfind('https://P42-CALDAV.icloud.com:443/123/calendars/home/', 0, BODY)).toHaveLength(1);
    expect(dav.requests[0]!.host).toBe('p42-caldav.icloud.com');
  });

  it('refuses invalid depth, conditions and etags before any I/O', async () => {
    const { t, c } = setup();
    expect(await failure(c.propfind(URL_CAL, 2 as 0, BODY))).toBe('internal');
    expect(await failure(c.put(URL_EV, ICS, TYPE, { ifNoneMatch: 'x' as '*' }))).toBe('internal');
    expect(await failure(c.put(URL_EV, ICS, TYPE, { ifMatch: '' }))).toBe('internal');
    expect(await failure(c.put(URL_EV, ICS, TYPE, {} as { ifMatch: string }))).toBe('internal');
    expect(await failure(c.delete(URL_EV, ''))).toBe('internal');
    expect(t.egressCalls).toHaveLength(0);
  });
});

describe('caller headers (SEC-23)', () => {
  it('sends only Depth/Content-Type/If-Match/If-None-Match plus the egress Authorization and User-Agent', async () => {
    const { dav, c } = setup();
    await c.propfind(URL_CAL, 1, BODY);
    await c.put(URL_EV, ICS, TYPE, { ifNoneMatch: '*' });
    const etag = dav.getResource(EV)!.etag;
    await c.put(URL_EV, ICS, TYPE, { ifMatch: etag });
    await c.delete(URL_EV, dav.getResource(EV)!.etag);
    const seen = dav.requests.map((r) => { const n: string[] = []; r.headers.forEach((_v, k) => n.push(k)); return `${r.method} ${n.sort().join(',')}`; });
    expect(seen).toEqual([
      'PROPFIND authorization,content-type,depth,user-agent',
      'PUT authorization,content-type,if-none-match,user-agent',
      'PUT authorization,content-type,if-match,user-agent',
      'DELETE authorization,if-match,user-agent',
    ]);
    expect(dav.requests[0]!.headers.get('content-type')).toBe('application/xml; charset=utf-8');
    expect(dav.requests[0]!.headers.get('depth')).toBe('1');
  });

  it.each([
    ['a CRLF-injected content type', { type: 'text/calendar\r\nAuthorization: Basic eA==', etag: '"e"' }],
    ['a CRLF-injected etag', { type: TYPE, etag: '"e"\r\nX-Evil: 1' }],
    ['a NUL etag', { type: TYPE, etag: '"e\u0000"' }],
    ['a non-Latin-1 etag (model-supplied)', { type: TYPE, etag: '"€"' }],
  ])('refuses %s as internal with no request (never outcome_unknown)', async (_l, v) => {
    const { dav, c } = setup();
    expect(await failure(c.put(URL_EV, ICS, v.type, { ifMatch: v.etag }))).toBe('internal');
    if (v.type === TYPE) expect(await failure(c.delete(URL_EV, v.etag))).toBe('internal');
    expect(dav.requestsFor('PUT')).toHaveLength(0);
    expect(dav.requestsFor('DELETE')).toHaveLength(0);
  });
});

describe('circuit breaker (SEC-15)', () => {
  it('checks the circuit once per client, before the first request, with the credential fingerprint', async () => {
    const { t, c } = setup();
    await c.propfind(URL_CAL, 0, BODY);
    await c.propfind(URL_CAL, 0, BODY);
    expect(t.state.callCount('checkCircuitFor')).toBe(1);
    const fp = await secretFingerprint(t.env, 'APPLE_APP_PASSWORD');
    expect(t.state.calls.find((x) => x.method === 'checkCircuitFor')!.args).toEqual(['icloud', fp]);
    expect(t.state.calls[0]!.method).toBe('checkCircuitFor');
  });

  it('an open circuit → circuit_open with no network I/O', async () => {
    const { dav, t, c } = setup();
    t.state.circuit = { open: true, consecutiveFailures: 3, openedAt: 1 };
    t.state.circuitFingerprint = await secretFingerprint(t.env, 'APPLE_APP_PASSWORD');
    expect(await failure(c.propfind(URL_CAL, 0, BODY))).toBe('circuit_open');
    expect(await failure(c.put(URL_EV, ICS, TYPE, { ifNoneMatch: '*' }))).toBe('circuit_open');
    expect(dav.requests).toHaveLength(0);
  });

  it('a changed credential closes an open circuit (checkCircuitFor with a new fingerprint)', async () => {
    const { dav, t, c } = setup();
    t.state.circuit = { open: true, consecutiveFailures: 3, openedAt: 1 };
    t.state.circuitFingerprint = 'old-fingerprint0';
    expect(await c.propfind(URL_CAL, 0, BODY)).toHaveLength(1);
    expect(dav.requests).toHaveLength(1);
  });

  it('a failing checkCircuitFor fails closed as internal and is retried on the next call', async () => {
    const { dav, t, c } = setup();
    t.state.failNext('checkCircuitFor', 1);
    expect(await failure(c.propfind(URL_CAL, 0, BODY))).toBe('internal');
    expect(dav.requests).toHaveLength(0);
    expect(await c.propfind(URL_CAL, 0, BODY)).toHaveLength(1);
    expect(t.state.callCount('checkCircuitFor')).toBe(2);
  });

  it('notes auth ok once on the first 2xx; a 401 notes a failure and is never retried', async () => {
    const { dav, t, c } = setup();
    await c.propfind(URL_CAL, 0, BODY);
    await c.propfind(URL_CAL, 0, BODY);
    expect(t.state.calls.filter((x) => x.method === 'noteAuthFor').map((x) => x.args.slice(0, 2))).toEqual([['icloud', 'ok']]);
    dav.authFailure = true;
    const before = dav.requests.length;
    expect(await failure(c.get(URL_EV))).toBe('upstream_auth_failed');
    expect(dav.requests.length - before).toBe(1);
    expect(t.state.calls.filter((x) => x.method === 'noteAuthFor').map((x) => x.args.slice(0, 2))).toEqual([['icloud', 'ok'], ['icloud', 'failed']]);
  });

  it('only a 401 records a breaker failure: 403, 404, 412 and 503 (until retries run out) never do, on any method', async () => {
    vi.spyOn(Math, 'random').mockReturnValue(0);
    const failed = (t: TestDeps): unknown[][] => t.state.calls.filter((x) => x.method === 'noteAuthFor' && x.args[1] === 'failed').map((x) => x.args);
    const run = (c: DavClient, method: 'GET' | 'PUT' | 'DELETE' | 'PROPFIND'): Promise<unknown> => method === 'GET' ? c.get(URL_EV)
      : method === 'PUT' ? c.put(URL_EV, ICS, TYPE, { ifMatch: '"x"' }) : method === 'DELETE' ? c.delete(URL_EV, '"x"') : c.propfind(URL_CAL, 0, BODY);
    for (const status of [403, 404, 412, 503]) {
      for (const method of ['GET', 'PUT', 'DELETE', 'PROPFIND'] as const) {
        const { dav, t, c } = setup();
        dav.putResource(EV, ICS);
        dav.inject({ method, status, times: Infinity, headers: { 'Retry-After': '0' } });
        expect(await failure(run(c, method)), `${status} ${method}`).not.toBe('ok');
        expect(dav.requestsFor(method).length, `${status} ${method}`).toBeGreaterThanOrEqual(1);
        expect(failed(t), `${status} ${method}`).toEqual([]);
        expect(t.state.circuit.open, `${status} ${method}`).toBe(false);
        expect(t.state.circuit.consecutiveFailures, `${status} ${method}`).toBe(0);
      }
    }
    // ...while a 401 records exactly one failure, on the same paths.
    for (const method of ['GET', 'PUT', 'DELETE', 'PROPFIND'] as const) {
      const { dav, t, c } = setup();
      dav.authFailure = true;
      expect(await failure(run(c, method)), `401 ${method}`).toBe('upstream_auth_failed');
      expect(failed(t), `401 ${method}`).toHaveLength(1);
    }
  });

  it('three 401s open the circuit; the next client makes no request', async () => {
    const { dav, t } = setup();
    dav.authFailure = true;
    for (let i = 0; i < 3; i++) expect(await failure(client(t, 'caldav').get(URL_EV))).toBe('upstream_auth_failed');
    expect(t.state.circuit.open).toBe(true);
    const n = dav.requests.length;
    expect(await failure(client(t, 'caldav').get(URL_EV))).toBe('circuit_open');
    expect(dav.requests).toHaveLength(n);
    noLeak(t);
  });

  it('a noteAuthFor failure never changes the outcome', async () => {
    const { t, c } = setup();
    t.state.failNext('noteAuthFor', 1);
    expect(await c.propfind(URL_CAL, 0, BODY)).toHaveLength(1);
  });
});

describe('status mapping', () => {
  it.each([
    [404, 'GET', 'not_found'], [404, 'PUT', 'not_found'], [412, 'PUT', 'conflict'], [412, 'DELETE', 'conflict'], [413, 'PUT', 'too_large'],
    [413, 'REPORT', 'too_large'], [403, 'GET', 'not_found'], [403, 'PROPFIND', 'not_found'], [403, 'REPORT', 'not_found'],
    [403, 'PUT', 'readonly_calendar'], [403, 'DELETE', 'readonly_calendar'], [400, 'GET', 'upstream_unavailable:unexpected_status'],
    [405, 'PUT', 'upstream_unavailable:unexpected_status'], [409, 'PUT', 'upstream_unavailable:unexpected_status'],
    [303, 'GET', 'upstream_unavailable:unexpected_status'], [418, 'DELETE', 'upstream_unavailable:unexpected_status'],
    [500, 'PUT', 'upstream_unavailable:unexpected_status'], [502, 'DELETE', 'upstream_unavailable:unexpected_status'],
  ] as const)('%i on %s → %s, with exactly one request', async (status, method, want) => {
    const { dav, c } = setup();
    dav.putResource(EV, ICS);
    dav.inject({ method, status, times: Infinity, body: `upstream says ${TEST_PASSWORD}` });
    const p = method === 'GET' ? c.get(URL_EV) : method === 'PUT' ? c.put(URL_EV, ICS, TYPE, { ifMatch: '"x"' })
      : method === 'DELETE' ? c.delete(URL_EV, '"x"') : method === 'PROPFIND' ? c.propfind(URL_CAL, 0, BODY) : c.report(URL_CAL, 1, BODY);
    expect(await failure(p)).toBe(want);
    expect(dav.requestsFor(method)).toHaveLength(1);
  });

  it('returns bodies and ETags on success', async () => {
    const { dav, c } = setup();
    const etag = dav.putResource(EV, ICS);
    expect(await c.get(URL_EV)).toEqual({ body: ICS, etag });
    const put = await c.put(URL_EV, `${ICS}x`, TYPE, { ifMatch: etag });
    expect(put.etag).toBe(dav.getResource(EV)!.etag);
    dav.omitPutEtag = true;
    expect((await c.put(URL_EV, ICS, TYPE, { ifMatch: put.etag! })).etag).toBeNull();
    await c.delete(URL_EV, dav.getResource(EV)!.etag);
    expect(dav.getResource(EV)).toBeUndefined();
  });

  it('a multistatus with a DOCTYPE fails closed (xml_rejected) and is not retried', async () => {
    const { dav, c } = setup();
    dav.fixture('PROPFIND', CAL, '<!DOCTYPE x [<!ENTITY a "b">]><d:multistatus xmlns:d="DAV:">&a;</d:multistatus>');
    expect(await failure(c.propfind(URL_CAL, 0, BODY))).toBe('upstream_unavailable:xml_rejected');
    expect(dav.requestsFor('PROPFIND')).toHaveLength(1);
  });

  it('skips hrefs outside the path rules in a 207 and logs only a count', async () => {
    const { dav, t, c } = setup();
    dav.fixture('REPORT', CAL, '<d:multistatus xmlns:d="DAV:"><d:response><d:href>/123/calendars/home/../../../etc/x.ics</d:href><d:status>HTTP/1.1 200 OK</d:status></d:response>'
      + '<d:response><d:href>https://evil.tld/x.ics</d:href><d:status>HTTP/1.1 200 OK</d:status></d:response></d:multistatus>');
    const rs = await c.report(URL_CAL, 1, BODY);
    expect(rs.map((r) => r.href)).toEqual(['https://evil.tld/x.ics']); // syntactically valid; callers apply pathFromHref (href_foreign)
    expect(t.records().some((r) => r.reason === 'href_skipped' && r.count === 1)).toBe(true);
  });

  it('a response over the 8 MiB cap → too_large', async () => {
    const { dav, c } = setup();
    dav.fixture('REPORT', CAL, 'x'.repeat(LIMITS.davMaxResponseBytes + 1));
    expect(await failure(c.report(URL_CAL, 1, BODY))).toBe('too_large:dav_response');
  });

  it('a redirect to a foreign host is refused by egress and not retried', async () => {
    const { dav, c } = setup();
    dav.redirect({ path: CAL, to: 'https://evil.tld/123/calendars/home/' });
    expect(await failure(c.propfind(URL_CAL, 0, BODY))).toBe('upstream_unavailable:redirect_rejected');
    expect(dav.requests.every((r) => r.host.endsWith('.icloud.com'))).toBe(true);
    expect(dav.requestsFor('PROPFIND')).toHaveLength(1);
  });

  it('propfindDetailed reports the final URL after a validated redirect', async () => {
    const { dav, c } = setup();
    dav.redirect({ host: 'caldav.icloud.com', path: CAL, to: URL_CAL, status: 308 });
    const r = await c.propfindDetailed(`https://caldav.icloud.com${CAL}`, 0, BODY);
    expect(r.finalUrl).toBe(URL_CAL);
    expect(r.responses).toHaveLength(1);
  });

  const CARD = '/123/carddavhome/card/';
  const URL_CARD = `https://p42-contacts.icloud.com${CARD}`;

  it('a CalDAV request redirected to the Contacts host is rejected as redirect_rejected, not retried, and not treated as CalDAV', async () => {
    const { dav, t, c } = setup();
    dav.redirect({ host: 'p42-caldav.icloud.com', path: CAL, to: URL_CARD });
    expect(await failure(c.propfind(URL_CAL, 0, BODY))).toBe('upstream_unavailable:redirect_rejected');
    expect(dav.requestsFor('PROPFIND').map((r) => r.host)).toEqual(['p42-caldav.icloud.com', 'p42-contacts.icloud.com']);
    expect(t.state.calls.filter((x) => x.method === 'noteAuthFor')).toHaveLength(0);   // a foreign-service 207 is not auth evidence
    noLeak(t);
  });

  it('a CardDAV request redirected to the Calendar host is rejected the same way', async () => {
    const dav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD });
    dav.addCalendar(CAL, { displayname: 'Home' });
    const t = createTestDeps({ dav });
    const c = client(t, 'carddav');
    dav.redirect({ host: 'p42-contacts.icloud.com', path: CARD, to: URL_CAL, status: 307 });
    expect(await failure(c.propfind(URL_CARD, 0, BODY))).toBe('upstream_unavailable:redirect_rejected');
    expect(dav.requestsFor('PROPFIND')).toHaveLength(2);
    expect(t.state.calls.filter((x) => x.method === 'noteAuthFor')).toHaveLength(0);
  });

  it('applies to every operation: propfindDetailed, report, reportDetailed, get, put and delete', async () => {
    const { dav, c } = setup();
    for (const m of ['PROPFIND', 'REPORT', 'GET', 'PUT', 'DELETE']) {
      dav.redirect({ host: 'p42-caldav.icloud.com', path: m === 'GET' || m === 'PUT' || m === 'DELETE' ? EV : CAL, to: URL_CARD, status: 308 });
    }
    const want = 'upstream_unavailable:redirect_rejected';
    expect(await failure(c.propfindDetailed(URL_CAL, 0, BODY))).toBe(want);
    expect(await failure(c.report(URL_CAL, 1, BODY))).toBe(want);
    expect(await failure(c.reportDetailed(URL_CAL, 1, BODY))).toBe(want);
    expect(await failure(c.get(URL_EV))).toBe(want);
    expect(await failure(c.put(URL_EV, ICS, TYPE, { ifNoneMatch: '*' }))).toBe(want);
    expect(await failure(c.delete(URL_EV, '"x"'))).toBe(want);
  });

  it('rejects a redirect to the other service even when the final response is an error status', async () => {
    const { dav, c } = setup();
    dav.redirect({ host: 'p42-caldav.icloud.com', path: CAL, to: URL_CARD });
    dav.inject({ method: 'PROPFIND', host: 'p42-contacts.icloud.com', status: 404, times: Infinity });
    expect(await failure(c.propfind(URL_CAL, 0, BODY))).toBe('upstream_unavailable:redirect_rejected');
  });

  it('still follows a redirect between shards of its own service', async () => {
    const { dav, c } = setup();
    dav.redirect({ host: 'p42-caldav.icloud.com', path: CAL, to: `https://p43-caldav.icloud.com${CAL}`, status: 301 });
    const r = await c.propfindDetailed(URL_CAL, 0, BODY);
    expect(r.finalUrl).toBe(`https://p43-caldav.icloud.com${CAL}`);
    expect(r.responses).toHaveLength(1);
  });

  it('a final URL that is not this service\'s host is rejected even if egress admitted it (defence in depth)', async () => {
    const { t } = setup();
    for (const finalUrl of ['https://p42-contacts.icloud.com/123/', 'https://evil.tld/123/', 'https://caldav.icloud.com.evil.tld/123/', 'not a url', '']) {
      const egress = { openTcp: t.egress.openTcp, linkedFetch: t.egress.linkedFetch, davFetch: async () => ({ status: 207, headers: new Headers(), body: '<d:multistatus xmlns:d="DAV:"/>', finalUrl }) };
      const c = new DavClient({ egress, service: 'caldav', circuit: davCircuitPort(t.deps.state, LEGACY_ACCOUNT, () => secretFingerprint(t.env, 'APPLE_APP_PASSWORD')), log: t.log, sctx: t.sctx });
      expect(await failure(c.propfind(URL_CAL, 0, BODY)), finalUrl).toBe('upstream_unavailable:redirect_rejected');
    }
  });
});

describe('retries (§9.5)', () => {
  it.each([503, 429, 500, 502, 504])('reads retry %i up to 4 attempts in total, then upstream_unavailable', async (status) => {
    vi.spyOn(Math, 'random').mockReturnValue(0);
    const { dav, t, c } = setup();
    dav.inject({ method: 'PROPFIND', status, times: Infinity, headers: { 'Retry-After': '0' } });
    const want = status === 429 || status === 503 ? 'upstream_unavailable:server_busy' : 'upstream_unavailable:server_error';
    expect(await failure(c.propfind(URL_CAL, 0, BODY))).toBe(want);
    expect(dav.requestsFor('PROPFIND')).toHaveLength(4);
    noLeak(t);
  });

  it('a read succeeds after transient failures (503, network error, 502)', async () => {
    vi.spyOn(Math, 'random').mockReturnValue(0);
    const { dav, c } = setup();
    dav.inject({ method: 'PROPFIND', status: 503, headers: { 'Retry-After': '0' } });
    dav.inject({ method: 'PROPFIND', network: 'before' });
    dav.inject({ method: 'PROPFIND', status: 502 });
    expect(await c.propfind(URL_CAL, 0, BODY)).toHaveLength(1);
    expect(dav.requestsFor('PROPFIND')).toHaveLength(4);
  });

  it('writes retry only 503/429, up to 3 attempts', async () => {
    vi.spyOn(Math, 'random').mockReturnValue(0);
    const { dav, c } = setup();
    dav.inject({ method: 'PUT', status: 503, times: Infinity, headers: { 'Retry-After': '0' } });
    expect(await failure(c.put(URL_EV, ICS, TYPE, { ifNoneMatch: '*' }))).toBe('upstream_unavailable:server_busy');
    expect(dav.requestsFor('PUT')).toHaveLength(3);
    expect(dav.getResource(EV)).toBeUndefined();
  });

  it.each(['before', 'after'] as const)('a network error on a write (%s apply) → outcome_unknown, never retried', async (when) => {
    const { dav, c } = setup();
    dav.inject({ method: 'PUT', network: when });
    expect(await failure(c.put(URL_EV, ICS, TYPE, { ifNoneMatch: '*' }))).toBe('outcome_unknown');
    expect(dav.requestsFor('PUT')).toHaveLength(1);
    dav.putResource(EV, ICS);
    dav.inject({ method: 'DELETE', network: when });
    expect(await failure(c.delete(URL_EV, dav.getResource(EV)!.etag))).toBe('outcome_unknown');
    expect(dav.requestsFor('DELETE')).toHaveLength(1);
  });

  it('a create whose first attempt was applied but answered 503 → the retry\'s 412 is outcome_unknown, not conflict', async () => {
    const { dav, c } = setup();
    let first = true;
    dav.route('PUT', EV, (r, d) => {
      if (!first) return null;
      first = false;
      d.putResource(EV, r.body);
      return new Response(null, { status: 503, headers: { 'Retry-After': '0' } });
    });
    expect(await failure(c.put(URL_EV, ICS, TYPE, { ifNoneMatch: '*' }))).toBe('outcome_unknown');
    expect(dav.requestsFor('PUT')).toHaveLength(2);
  });

  it('an update 412 on a retried attempt is still conflict (If-Match is not ambiguous)', async () => {
    const { dav, c } = setup();
    const etag = dav.putResource(EV, ICS);
    dav.inject({ method: 'PUT', status: 503, headers: { 'Retry-After': '0' } });
    dav.putResource(EV, 'changed');
    expect(await failure(c.put(URL_EV, ICS, TYPE, { ifMatch: etag }))).toBe('conflict');
  });

  it('honours Retry-After, capped at 5 s, and never waits past the deadline', async () => {
    const { dav, c } = setup({ budgetMs: 3_000 });
    dav.inject({ method: 'PROPFIND', status: 503, times: Infinity, headers: { 'Retry-After': '3600' } });
    const t0 = Date.now();
    expect(await failure(c.propfind(URL_CAL, 0, BODY))).toBe('upstream_unavailable:server_busy');
    expect(Date.now() - t0).toBeLessThan(1_000);
    expect(dav.requestsFor('PROPFIND')).toHaveLength(1);
  });

  it('honours a short Retry-After (seconds) and an HTTP-date', async () => {
    const { dav, c } = setup();
    dav.inject({ method: 'PROPFIND', status: 503, headers: { 'Retry-After': '1' } });
    const t0 = Date.now();
    await c.propfind(URL_CAL, 0, BODY);
    expect(Date.now() - t0).toBeGreaterThanOrEqual(900);
    dav.inject({ method: 'PROPFIND', status: 429, headers: { 'Retry-After': new Date(Date.now() - 10_000).toUTCString() } });
    const t1 = Date.now();
    await c.propfind(URL_CAL, 0, BODY);
    expect(Date.now() - t1).toBeLessThan(500);
  });

  it('an expired deadline or aborted signal fails before any I/O', async () => {
    const { dav, t } = setup();
    const expired = new DavClient({ egress: t.egress, service: 'caldav', circuit: davCircuitPort(t.deps.state, LEGACY_ACCOUNT, () => secretFingerprint(t.env, 'APPLE_APP_PASSWORD')), log: t.log,
      sctx: { ...t.sctx, deadlineAt: Date.now() - 1 } });
    expect(await failure(expired.propfind(URL_CAL, 0, BODY))).toBe('upstream_unavailable:deadline');
    const ac = new AbortController();
    ac.abort();
    const aborted = new DavClient({ egress: t.egress, service: 'caldav', circuit: davCircuitPort(t.deps.state, LEGACY_ACCOUNT, () => secretFingerprint(t.env, 'APPLE_APP_PASSWORD')), log: t.log,
      sctx: { ...t.sctx, signal: ac.signal } });
    expect(await failure(aborted.get(URL_EV))).toBe('upstream_unavailable:deadline');
    expect(dav.requests).toHaveLength(0);
  });

  it('caps each request timeout at the remaining budget', async () => {
    const { t } = setup({ budgetMs: 5_000 });
    const seen: number[] = [];
    const egress = { ...t.egress, davFetch: async (r: Parameters<typeof t.egress.davFetch>[0]) => { seen.push(r.timeoutMs); return t.egress.davFetch(r); } };
    const c = new DavClient({ egress, service: 'caldav', circuit: davCircuitPort(t.deps.state, LEGACY_ACCOUNT, () => secretFingerprint(t.env, 'APPLE_APP_PASSWORD')), log: t.log, sctx: t.sctx });
    await c.propfind(URL_CAL, 0, BODY);
    expect(seen[0]).toBeLessThanOrEqual(5_000);
    expect(seen[0]).toBeGreaterThan(4_000);
    expect(LIMITS.davRequestMs).toBe(20_000);
  });

  it('logs upstream warnings with only allowlisted fields (no URL, host, body or credential)', async () => {
    vi.spyOn(Math, 'random').mockReturnValue(0);
    const { dav, t, c } = setup();
    dav.inject({ method: 'PROPFIND', status: 503, headers: { 'Retry-After': '0' }, body: `secret ${TEST_PASSWORD} owner@example.com` });
    await c.propfind(URL_CAL, 0, BODY);
    const warn = t.records().filter((r) => r.event === 'upstream');
    expect(warn.length).toBeGreaterThan(0);
    for (const r of warn) expect(Object.keys(r).every((k) => ['level', 'event', 'cid', 'upstream', 'status', 'attempt', 'reason'].includes(k))).toBe(true);
    noLeak(t);
    expect(t.logs.join('')).not.toContain('owner@example.com');
  });
});

describe('sync-collection REPORT (report pinned; reportDetailed additive)', () => {
  const syncBody = (token: string | null): string => renderXml(el(NS.DAV, 'sync-collection', [
    el(NS.DAV, 'sync-token', token === null ? [] : [token]), el(NS.DAV, 'sync-level', ['1']), el(NS.DAV, 'prop', [el(NS.DAV, 'getetag')]),
  ]), { d: NS.DAV });

  it('report: a 403 valid-sync-token is a plain not_found (no reason) and the multistatus sync-token is not exposed', async () => {
    const { dav, c } = setup();
    dav.putResource(EV, ICS);
    expect(await failure(c.report(URL_CAL, 1, syncBody('https://fake.icloud.test/sync/999')))).toBe('not_found');
    const rs = await c.report(URL_CAL, 1, syncBody(null));
    expect(Array.isArray(rs)).toBe(true);
    expect(rs.map((r) => r.href)).toEqual([EV]);
    // Any other 403 on a read is not_found too.
    dav.inject({ method: 'REPORT', status: 403, body: 'forbidden' });
    expect(await failure(c.report(URL_CAL, 1, syncBody(null)))).toBe('not_found');
  });

  it('reportDetailed returns the responses, the final URL and the sync-token; an incremental sync uses it', async () => {
    const { dav, c } = setup();
    dav.putResource(EV, ICS);
    const first = await c.reportDetailed(URL_CAL, 1, syncBody(null));
    expect(first.finalUrl).toBe(URL_CAL);
    expect(first.responses.map((r) => r.href)).toEqual([EV]);
    expect(first.syncToken).toBe(dav.syncToken(CAL));
    dav.putResource(`${CAL}B.ics`, ICS);
    dav.deleteResource(EV);
    const next = await c.reportDetailed(URL_CAL, 1, syncBody(first.syncToken));
    expect(next.responses.map((r) => `${r.href} ${r.status ?? 'props'}`)).toEqual([`${CAL}A.ics 404`, `${CAL}B.ics props`]);
    expect(next.syncToken).toBe(dav.syncToken(CAL));
    expect(next.syncToken).not.toBe(first.syncToken);
  });

  it('reportDetailed: a 403 valid-sync-token precondition → not_found{sync_token_invalid}, not retried', async () => {
    const { dav, c } = setup();
    expect(await failure(c.reportDetailed(URL_CAL, 1, syncBody('https://fake.icloud.test/sync/999')))).toBe('not_found:sync_token_invalid');
    expect(dav.requestsFor('REPORT')).toHaveLength(1);
  });

  it.each([
    ['a plain-text body', 'forbidden'],
    ['an empty body', ''],
    ['another DAV precondition', '<d:error xmlns:d="DAV:"><d:need-privileges/></d:error>'],
    ['a look-alike namespace', '<d:error xmlns:d="DAV:x"><d:valid-sync-token/></d:error>'],
    ['the element outside an error root', '<d:multistatus xmlns:d="DAV:"><d:valid-sync-token/></d:multistatus>'],
    ['a hostile DOCTYPE body', '<!DOCTYPE x [<!ENTITY a "b">]><d:error xmlns:d="DAV:"><d:valid-sync-token/>&a;</d:error>'],
    ['malformed XML', '<d:error xmlns:d="DAV:"><d:valid-sync-token>'],
  ])('reportDetailed: any other 403 (%s) stays a plain not_found', async (_l, body) => {
    const { dav, c } = setup();
    dav.inject({ method: 'REPORT', status: 403, body });
    expect(await failure(c.reportDetailed(URL_CAL, 1, syncBody(null)))).toBe('not_found');
  });

  it('reportDetailed: syncToken is null for a non-sync REPORT, an empty token or one with a control character', async () => {
    const { dav, c } = setup();
    const q = renderXml(el(NS.CALDAV, 'calendar-query', [el(NS.DAV, 'prop', [el(NS.DAV, 'getetag')])]), { d: NS.DAV, c: NS.CALDAV });
    expect((await c.reportDetailed(URL_CAL, 1, q)).syncToken).toBeNull();
    dav.fixture('REPORT', CAL, '<d:multistatus xmlns:d="DAV:"><d:sync-token>  </d:sync-token></d:multistatus>');
    expect((await c.reportDetailed(URL_CAL, 1, q)).syncToken).toBeNull();
    const { dav: dav2, c: c2 } = setup();
    dav2.fixture('REPORT', CAL, '<d:multistatus xmlns:d="DAV:"><d:sync-token>a&#9;b</d:sync-token></d:multistatus>');
    expect((await c2.reportDetailed(URL_CAL, 1, q)).syncToken).toBeNull();
  });

  it('reportDetailed: a 403 on a write path is unaffected (PUT/DELETE 403 is still readonly_calendar)', async () => {
    const { dav, c } = setup();
    dav.inject({ method: 'PUT', status: 403, body: '<d:error xmlns:d="DAV:"><d:valid-sync-token/></d:error>' });
    expect(await failure(c.put(URL_EV, ICS, TYPE, { ifNoneMatch: '*' }))).toBe('readonly_calendar');
  });
});

describe('carddav client', () => {
  it('works against the contacts host and refuses the calendar host', async () => {
    const dav = FakeDav.icloud();
    const t = createTestDeps({ dav });
    const c = client(t, 'carddav');
    expect(c.service).toBe('carddav');
    expect(await c.propfind(`https://p42-contacts.icloud.com${dav.addressBookPath}`, 0, BODY)).toHaveLength(1);
    expect(await failure(c.propfind(URL_CAL, 0, BODY))).toBe('internal');
  });
});

describe('S5a: a client with a login', () => {
  const login: PasswordOwner = {
    account: 'work',
    endpoints: {
      kind: 'standard', user: 'me', smtpUser: null, mail: null, contacts: null,
      calendar: { root: 'https://dav.example.net/', hosts: ['p1.example.net'] },
    },
  };
  /** An egress that records what it is asked and answers `finalUrl` (default: the request's own URL). */
  function bed(finalUrl?: string): { c: DavClient; sent: DavHttpRequest[]; t: TestDeps } {
    const t = createTestDeps();
    const sent: DavHttpRequest[] = [];
    const egress = {
      davFetch: async (req: DavHttpRequest) => {
        sent.push(req);
        return { status: 200, headers: new Headers(), body: '', finalUrl: finalUrl ?? req.url };
      },
    } as unknown as Egress;
    const circuit = { check: async () => 'fp', note: async () => undefined };
    return { c: new DavClient({ egress, service: 'caldav', circuit, log: t.log, sctx: t.sctx, login }), sent, t };
  }

  it('sends to the login\'s own hosts only, and hands the login with every request', async () => {
    const b = bed();
    await b.c.get('https://dav.example.net/owner/work/a.ics');
    await b.c.get('https://p1.example.net/owner/work/a.ics');
    expect(b.sent.map((r) => r.login)).toEqual([login, login]);
    for (const url of ['https://p42-caldav.icloud.com/1/a.ics', 'https://other.example.net/a.ics', 'https://dav.example.net.other.example/a.ics']) {
      expect(await failure(b.c.get(url))).toBe('internal');
    }
    expect(b.sent).toHaveLength(2);
  });

  it('a response served by another host is redirect_rejected', async () => {
    const b = bed('https://elsewhere.example.com/x.ics');
    expect(await failure(b.c.get('https://dav.example.net/x.ics'))).toBe('upstream_unavailable:redirect_rejected');
  });

  it('without a login the request has no login property (iCloud\'s requests keep their shape)', async () => {
    const t = createTestDeps();
    const sent: DavHttpRequest[] = [];
    const egress = { davFetch: async (req: DavHttpRequest) => { sent.push(req); return { status: 200, headers: new Headers(), body: '', finalUrl: req.url }; } } as unknown as Egress;
    const circuit = { check: async () => 'fp', note: async () => undefined };
    await new DavClient({ egress, service: 'caldav', circuit, log: t.log, sctx: t.sctx }).get(URL_EV);
    expect(Object.hasOwn(sent[0]!, 'login')).toBe(false);
  });
});
