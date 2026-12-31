// The observe-mode checked-egress decorator (src/gateway/checked-egress.ts; GATEWAY-P4c plan §4, §6 D4c-0, §7 W4).
//  - Pass-through identity: the wrapped egress receives the SAME argument objects (and itself as `this`), synchronously;
//    the caller gets the SAME promise / result object back, or the SAME thrown or rejected error, for matched, unmatched,
//    malformed and hostile requests.
//  - It never throws when the registry, the compiler, the checker or the logger throws.
//  - Exactly the expected closed-code lines and fields per observation; a canary placed in the url, query, headers and
//    body never reaches a line.
//  - Per-isolate caps (OBSERVE_CAP lines, then one observe_capped line, then silence); compile-once; excluded token and
//    identity-read calls produce no observation and are never checked.
//  - The checker's CPU per request, measured on the largest real path.
import { describe, expect, it } from 'vitest';
import type { DavHttpRequest, DavHttpResponse, Egress, LinkedHttpRequest, LinkedHttpResponse } from '../../../src/core/egress';
import type { Logger } from '../../../src/core/log';
import type { ConnectorManifestDecl } from '../../../src/gateway/contract';
import {
  type CheckerSource, checkedEgress, EXCLUDED_IDENTITY_READS, EXCLUDED_LINKED_TARGETS, finalUrlHost, OBSERVATION_CODES, OBSERVE_CAP, observedChecker,
} from '../../../src/gateway/checked-egress';
import { compilePattern, execPattern } from '../../../src/gateway/hosts';
import { GMAIL_PROFILE_PATH, GRAPH_ME_PATH } from '../../../src/gateway/oauth/identity';
import { CONNECTOR_DECLS } from '../../../src/gateway/registry';
import { bindSettings, checkHost, checkRequest, compileManifest } from '../../../src/gateway/routes';
import { captureLogger } from '../../fakes/test-deps';
import { harness } from './canary-connector';

const PUBLIC = 'bridge.test';
const DAV_MAX = 8_388_608;
const HOST = 'p42-caldav.icloud.com';
const EVENT = `https://${HOST}/123/calendars/home/PLAIN-2.ics`;
const XML = 'application/xml; charset=utf-8';

const davReq = (o: Partial<DavHttpRequest> = {}): DavHttpRequest => ({
  service: 'caldav', method: 'GET', url: EVENT, headers: {}, timeoutMs: 20_000, maxResponseBytes: DAV_MAX, ...o,
});
const linkedReq = (o: Partial<LinkedHttpRequest> = {}): LinkedHttpRequest => ({
  target: 'gmail', path: '/gmail/v1/users/me/labels', bearer: 'access-token-123', timeoutMs: 20_000, maxResponseBytes: 2_097_152, ...o,
});
const davRes = (finalUrl = EVENT): DavHttpResponse => ({ status: 200, headers: new Headers(), body: '', finalUrl });

interface Call { method: 'davFetch' | 'linkedFetch' | 'openTcp'; self: unknown; args: unknown[] }

/** A stand-in egress that records every call (its `this` and argument list) and answers with `answer`. */
/** By default a DAV call is answered from its own URL (no redirect). */
const echo = (m: Call['method'], args: unknown[]): unknown => {
  if (m !== 'davFetch') return Promise.resolve({ status: 200, headers: new Headers(), bytes: new Uint8Array() });
  let url = EVENT;
  try { url = String((args[0] as DavHttpRequest).url); } catch { /* hostile request: keep the default */ }
  return Promise.resolve(davRes(url));
};

function stub(answer: (method: Call['method'], args: unknown[]) => unknown = echo): { egress: Egress; calls: Call[] } {
  const calls: Call[] = [];
  const egress: Egress = {
    openTcp(...args: unknown[]) { calls.push({ method: 'openTcp', self: this, args }); return answer('openTcp', args) as ReturnType<Egress['openTcp']>; },
    davFetch(...args: unknown[]) { calls.push({ method: 'davFetch', self: this, args }); return answer('davFetch', args) as Promise<DavHttpResponse>; },
    linkedFetch(...args: unknown[]) { calls.push({ method: 'linkedFetch', self: this, args }); return answer('linkedFetch', args) as Promise<LinkedHttpResponse>; },
  } as Egress;
  return { egress, calls };
}

function setup(o: { answer?: Parameters<typeof stub>[0]; source?: CheckerSource; log?: Logger } = {}): {
  e: Egress; inner: Egress; calls: Call[]; lines: () => Record<string, string | number>[]; raw: string[];
} {
  const s = stub(o.answer);
  const cap = captureLogger();
  // A fresh source per decorator unless one is shared: built checkers and line counts are held per source (production
  // has exactly one, so there they are per isolate).
  const e = checkedEgress(s.egress, { log: o.log ?? cap.log, publicHostname: PUBLIC, source: o.source ?? realSource() });
  return { e, inner: s.egress, calls: s.calls, lines: cap.records, raw: cap.lines };
}

/** Lets the response-side branch (a `.then` on the returned promise) run. */
const settle = async (): Promise<void> => { for (let i = 0; i < 5; i++) await Promise.resolve(); };

const line = (f: Record<string, string | number>): Record<string, string | number> => ({ level: 'warn', event: 'upstream', ...f });
const cal = { connector: 'icloud-calendar', upstream: 'caldav' } as const;

/** The real source with one function replaced. */
const realSource = (over: Partial<CheckerSource> = {}): CheckerSource => ({ decls: CONNECTOR_DECLS, compileManifest, bindSettings, checkRequest, checkHost, ...over });


// ---------------------------------------------------------------------------------------------------------------------

describe('pass-through identity', () => {
  const cases: readonly [string, () => unknown][] = [
    ['a matched DAV GET', () => davReq()],
    ['an unmatched DAV path', () => davReq({ url: `https://${HOST}/123/calendars/home/sub/x.ics` })],
    ['a foreign host', () => davReq({ url: 'https://evil.example/123/calendars/home/x.ics' })],
    ['a url that is not a URL', () => davReq({ url: 'not a url at all' })],
    ['a non-string url', () => davReq({ url: 42 as unknown as string })],
    ['an unknown service', () => davReq({ service: 'webdav' as DavHttpRequest['service'] })],
    ['headers with a getter that throws', () => davReq({ headers: Object.defineProperty({}, 'Depth', { enumerable: true, get: () => { throw new Error('getter'); } }) as Record<string, string> })],
    ['a body that throws on read', () => Object.defineProperty({ ...davReq({ method: 'PUT' }) }, 'body', { enumerable: true, get: () => { throw new Error('body'); } })],
    ['a frozen request', () => Object.freeze(davReq({ headers: Object.freeze({ Depth: '0', 'Content-Type': XML }), method: 'PROPFIND', body: '<x/>', url: `https://${HOST}/123/calendars/` }))],
    ['a proxy whose every read throws', () => new Proxy({}, { get: () => { throw new Error('proxy'); }, ownKeys: () => { throw new Error('keys'); } })],
    ['null', () => null],
    ['undefined', () => undefined],
  ];

  for (const [name, make] of cases) {
    it(`davFetch, ${name}: same argument objects, same this, same returned promise; never throws on its own account`, async () => {
      const result = Promise.resolve(davRes());
      const { e, inner, calls } = setup({ answer: () => result });
      const req = make();
      const extra = { second: true };
      const out = (e.davFetch as (...a: unknown[]) => unknown)(req, extra);
      expect(out).toBe(result);
      expect(calls).toHaveLength(1);
      expect(calls[0]!.self).toBe(inner);
      expect(calls[0]!.args).toHaveLength(2);
      expect(calls[0]!.args[0]).toBe(req);
      expect(calls[0]!.args[1]).toBe(extra);
      await settle();
    });
  }

  it('the same synchronous throw and the same rejection come back, for matched and unmatched requests', async () => {
    const boom = new Error('egress-sync');
    const { e } = setup({ answer: () => { throw boom; } });
    for (const req of [davReq(), davReq({ url: 'https://evil.example/' })]) {
      let caught: unknown = null;
      try { void e.davFetch(req); } catch (x) { caught = x; }
      expect(caught).toBe(boom);
    }
    const rejection = new Error('egress-async');
    const r = setup({ answer: () => Promise.reject(rejection) });
    await expect(r.e.davFetch(davReq())).rejects.toBe(rejection);
    await expect(r.e.linkedFetch(linkedReq())).rejects.toBe(rejection);
    const thrown = setup({ answer: () => { throw rejection; } });
    expect(() => thrown.e.linkedFetch(linkedReq({ path: '/gmail/v1/users/me/drafts' }))).toThrow(rejection);
  });

  it('linkedFetch and openTcp: same objects in, same object out; openTcp is never checked', async () => {
    const result = Promise.resolve({ status: 200, headers: new Headers(), bytes: new Uint8Array() });
    const { e, calls, lines } = setup({ answer: () => result });
    const req = linkedReq();
    expect(e.linkedFetch(req)).toBe(result);
    expect(calls[0]!.args[0]).toBe(req);
    expect(e.openTcp('imap', 1000)).toBe(result);
    expect(calls[1]!.args).toEqual(['imap', 1000]);
    expect(e.openTcp('smtp' as 'imap', -1)).toBe(result);
    await settle();
    expect(lines()).toEqual([]);
  });

  it('the wrapped call happens synchronously, before the decorator returns (no await can reorder today\'s calls)', () => {
    const order: string[] = [];
    const { e } = setup({ answer: (m, a) => { order.push(`inner ${m} ${(a[0] as DavHttpRequest).method}`); return Promise.resolve(davRes()); } });
    void e.davFetch(davReq({ method: 'GET' }));
    order.push('after first');
    void e.davFetch(davReq({ method: 'PROPFIND', url: `https://${HOST}/123/calendars/`, headers: { Depth: '1', 'Content-Type': XML }, body: '<x/>' }));
    order.push('after second');
    expect(order).toEqual(['inner davFetch GET', 'after first', 'inner davFetch PROPFIND', 'after second']);
  });

  it('a request is never altered: what the wrapped egress sees deep-equals what the caller passed, header case included', () => {
    const { e, calls } = setup();
    const req = davReq({ method: 'PUT', headers: { 'Content-Type': 'text/calendar; charset=utf-8', 'If-None-Match': '*' }, body: 'BEGIN:VCALENDAR' });
    const before = JSON.stringify(req);
    void e.davFetch(req);
    expect(JSON.stringify(calls[0]!.args[0])).toBe(before);
    expect(Object.keys(req.headers!)).toEqual(['Content-Type', 'If-None-Match']);
  });
});

// ---------------------------------------------------------------------------------------------------------------------

describe('the decorator never throws on its own account', () => {
  const boom = (): never => { throw new Error('injected'); };
  const variants: readonly [string, () => { source?: CheckerSource; log?: Logger }][] = [
    ['the compiler throws', () => ({ source: realSource({ compileManifest: boom }) })],
    ['binding throws', () => ({ source: realSource({ bindSettings: boom }) })],
    ['the route check throws', () => ({ source: realSource({ checkRequest: boom }) })],
    ['the host check throws', () => ({ source: realSource({ checkHost: boom }) })],
    ['the registry throws on read', () => ({ source: realSource({ decls: new Proxy({}, { get: boom, getOwnPropertyDescriptor: boom, has: boom }) }) })],
    ['the registry holds garbage', () => ({ source: realSource({ decls: { 'icloud-calendar': { egress: { http: 7 } }, 'gmail-mail': null } }) })],
    ['the logger throws', () => ({ log: { info: boom, warn: boom, error: boom } })],
  ];
  for (const [name, make] of variants) {
    it(`${name}: every call proceeds with the same objects and result`, async () => {
      const result = Promise.resolve(davRes('https://evil.example/x'));
      const { e, calls } = setup({ answer: () => result, ...make() });
      const reqs = [davReq(), davReq({ url: 'https://evil.example/x' }), davReq({ method: 'MKCOL' as 'GET' })];
      for (const r of reqs) expect(e.davFetch(r)).toBe(result);
      const lr = linkedReq({ path: '/gmail/v1/users/me/drafts' });
      expect(e.linkedFetch(lr)).toBe(result);
      expect(calls.map((c) => c.args[0])).toEqual([...reqs, lr]);
      await settle();
    });
  }

  it('a checker failure is one closed checker_error line (with the connector), and the call proceeds', async () => {
    const { e, lines } = setup({ source: realSource({ checkRequest: () => { throw new Error('x'); } }) });
    void e.davFetch(davReq());
    await settle();
    expect(lines()).toEqual([line({ reason: 'checker_error', connector: 'icloud-calendar' })]);
  });
});

// ---------------------------------------------------------------------------------------------------------------------

describe('observation lines: closed codes and fields only', () => {
  const observe = async (req: unknown, o: Parameters<typeof setup>[0] = {}, via: 'davFetch' | 'linkedFetch' = 'davFetch'): Promise<Record<string, string | number>[]> => {
    const { e, lines } = setup(o);
    void (e[via] as (r: unknown) => unknown)(req);
    await settle();
    return lines();
  };

  it('today\'s shapes produce no line (GET, PROPFIND, REPORT, conditional PUTs, DELETE, Graph, Gmail)', async () => {
    const reqs: unknown[] = [
      davReq(),
      davReq({ method: 'PROPFIND', url: 'https://caldav.icloud.com/', headers: { Depth: '0', 'Content-Type': XML }, body: '<x/>' }),
      davReq({ method: 'REPORT', url: `https://${HOST}/123/calendars/home/`, headers: { Depth: '1', 'Content-Type': XML }, body: '<x/>' }),
      davReq({ method: 'PUT', headers: { 'Content-Type': 'text/calendar; charset=utf-8', 'If-None-Match': '*' }, body: 'BEGIN:VCALENDAR' }),
      davReq({ method: 'PUT', headers: { 'Content-Type': 'text/calendar; charset=utf-8', 'If-Match': '"e3"' }, body: 'BEGIN:VCALENDAR' }),
      davReq({ method: 'DELETE', headers: { 'If-Match': '"e3"' } }),
      davReq({ service: 'carddav', method: 'GET', url: 'https://p42-contacts.icloud.com/123/carddavhome/card/Abs%40olute.vcf' }),
    ];
    for (const r of reqs) expect(await observe(r), JSON.stringify(r)).toEqual([]);
    expect(await observe(linkedReq({ target: 'graph', path: '/v1.0/me/messages/AAMkAGI2THVSAAA%3D/$value', maxResponseBytes: 4_194_304 }), {}, 'linkedFetch')).toEqual([]);
    expect(await observe(linkedReq({ path: '/gmail/v1/users/me/messages/18c2f0a1b2c3d4e5?format=raw', maxResponseBytes: 6_291_456 }), {}, 'linkedFetch')).toEqual([]);
    expect(await observe(linkedReq({ path: '/gmail/v1/users/me/messages/18c2f0a1b2c3d4e5?format=minimal' }), {}, 'linkedFetch')).toEqual([]);
  });

  it('route_unmatched: the one candidate route is named with its rule', async () => {
    expect(await observe(davReq({ url: `https://${HOST}/123/calendars/home/sub/x.ics` }))).toEqual([
      line({ ...cal, reason: 'route_unmatched', method: 'GET', route: 'event-get', code: 'path_unmatched' }),
    ]);
  });

  it('route_unmatched: several candidates and a path none matches → the rule, no route', async () => {
    expect(await observe(davReq({ method: 'PROPFIND', url: `https://${HOST}/123/other/`, headers: { Depth: '0' }, body: '<x/>' }))).toEqual([
      line({ ...cal, reason: 'route_unmatched', method: 'PROPFIND', code: 'path_unmatched' }),
    ]);
    expect(await observe(davReq({ method: 'PROPFIND', url: `https://${HOST}/123/../calendars/`, headers: { Depth: '0' }, body: '<x/>' }))).toEqual([
      line({ ...cal, reason: 'route_unmatched', method: 'PROPFIND', code: 'path_dot_segment' }),
    ]);
  });

  it('route_unmatched: the route that got furthest is named (a PUT without its precondition header)', async () => {
    expect(await observe(davReq({ method: 'PUT', headers: { 'Content-Type': 'text/calendar' }, body: 'x' }))).toEqual([
      line({ ...cal, reason: 'route_unmatched', method: 'PUT', route: 'event-create', code: 'conditional_header' }),
    ]);
  });

  it('route_unmatched: a method the endpoint never uses (method_mismatch); an unknown method string is not logged', async () => {
    expect(await observe(davReq({ method: 'POST' as 'GET' }))).toEqual([line({ ...cal, reason: 'route_unmatched', method: 'POST', code: 'method_mismatch' })]);
    expect(await observe(davReq({ method: 'MKCOL' as 'GET' }))).toEqual([line({ ...cal, reason: 'route_unmatched', code: 'method_mismatch' })]);
  });

  it('route_unmatched: two header names differing only in case (headers_malformed)', async () => {
    expect(await observe(davReq({ method: 'PROPFIND', url: `https://${HOST}/123/calendars/`, headers: { Depth: '0', depth: '1' }, body: '<x/>' }))).toEqual([
      line({ ...cal, reason: 'route_unmatched', method: 'PROPFIND', code: 'headers_malformed' }),
    ]);
  });

  it('host_unmatched: a foreign host, a look-alike host, a port, and a url that is not https', async () => {
    // The response comes from a declared host here, so only the request side is observed.
    const ok = { answer: () => Promise.resolve(davRes()) };
    expect(await observe(davReq({ url: 'https://evil.example/123/calendars/home/PLAIN-2.ics' }), ok)).toEqual([
      line({ ...cal, reason: 'host_unmatched', method: 'GET', code: 'host_not_declared' }),
    ]);
    expect(await observe(davReq({ url: `https://${HOST}.evil.example/123/calendars/home/PLAIN-2.ics` }), ok)).toEqual([
      line({ ...cal, reason: 'host_unmatched', method: 'GET', code: 'host_not_declared' }),
    ]);
    expect(await observe(davReq({ url: 'https://p42-contacts.icloud.com/123/calendars/home/PLAIN-2.ics' }), ok)).toEqual([
      line({ ...cal, reason: 'host_unmatched', method: 'GET', code: 'host_not_declared' }),
    ]);
    expect(await observe(davReq({ url: `https://${HOST}:443/123/calendars/home/PLAIN-2.ics` }), ok)).toEqual([
      line({ ...cal, reason: 'host_unmatched', method: 'GET', code: 'host_malformed' }),
    ]);
    // A foreign request host whose response also comes from there: both sides are observed.
    expect(await observe(davReq({ url: 'https://evil.example/123/calendars/home/PLAIN-2.ics' }))).toEqual([
      line({ ...cal, reason: 'host_unmatched', method: 'GET', code: 'host_not_declared' }),
      line({ ...cal, reason: 'final_host_unmatched', method: 'GET', code: 'host_not_declared' }),
    ]);
    expect(await observe(davReq({ url: 'not a url at all' }), ok)).toEqual([
      line({ ...cal, reason: 'host_unmatched', method: 'GET', code: 'host_malformed' }),
      line({ ...cal, reason: 'route_unmatched', method: 'GET', route: 'event-get', code: 'path_not_string' }),
    ]);
  });

  it('final_host_unmatched: the response\'s final URL (after redirects) on an undeclared host; read after the call, never the body', async () => {
    let bodyRead = false;
    const res = { status: 200, headers: new Headers(), finalUrl: 'https://p42-contacts.icloud.com/123/calendars/home/PLAIN-2.ics', get body(): string { bodyRead = true; return ''; } };
    expect(await observe(davReq(), { answer: () => Promise.resolve(res) })).toEqual([
      line({ ...cal, reason: 'final_host_unmatched', method: 'GET', code: 'host_not_declared' }),
    ]);
    expect(bodyRead).toBe(false);
    expect(await observe(davReq(), { answer: () => Promise.resolve(davRes('https://p7-caldav.icloud.com/123/calendars/home/PLAIN-2.ics')) })).toEqual([]);
    expect(await observe(davReq(), { answer: () => Promise.resolve(davRes('nonsense')) })).toEqual([
      line({ ...cal, reason: 'final_host_unmatched', method: 'GET', code: 'host_malformed' }),
    ]);
  });

  it('final URL: an explicit default port is accepted as the enforcing handle accepts it; another port, http or userinfo is not', async () => {
    const at = (u: string) => observe(davReq(), { answer: () => Promise.resolve(davRes(u)) });
    expect(await at(`https://${HOST}:443/123/calendars/home/PLAIN-2.ics`)).toEqual([]);
    for (const u of [`https://${HOST}:8443/x`, `http://${HOST}/x`, `https://u:p@${HOST}/x`, `https://u@${HOST}/x`]) {
      expect(await at(u), u).toEqual([line({ ...cal, reason: 'final_host_unmatched', method: 'GET', code: 'host_malformed' })]);
    }
    expect(finalUrlHost(`https://${HOST}:443/x`)).toBe(HOST);
    expect(finalUrlHost(`https://${HOST}/x`)).toBe(HOST);
    expect(finalUrlHost(42)).toBeNull();
  });

  it('final URL: the decorator predicts the enforcing handle over the same URLs (the rule is restated; this ties the two)', async () => {
    const urls = [
      `https://${HOST}/x`, `https://${HOST}:443/x`, `https://${HOST}:0443/x`, `https://${HOST}:8443/x`, `http://${HOST}/x`,
      `https://u:p@${HOST}/x`, `https://u@${HOST}/x`, `https://:p@${HOST}/x`, 'https://evil.example/x', `https://${HOST.toUpperCase()}/x`,
      'https://caldav.icloud.com./x', 'https://p42-contacts.icloud.com/x', 'nonsense', '', `https://${HOST}`, `wss://${HOST}/x`,
      `https://${HOST}:443@evil.example/x`, `https://[::1]/x`, 'https://127.0.0.1/x',
    ];
    for (const u of urls) {
      const t = harness({ decl: CONNECTOR_DECLS['icloud-calendar'], imap: null });
      t.egress.davResponder = () => ({ status: 207, headers: new Headers(), body: '', finalUrl: u });
      let handleAccepts = true;
      try {
        await t.h.http({ route: 'principal', method: 'PROPFIND', path: '/', headers: { depth: '0', 'content-type': XML }, body: '<x/>' });
      } catch (err) {
        expect((err as { detail?: { reason?: string } }).detail?.reason, u).toBe('redirect_rejected');
        handleAccepts = false;
      }
      const observed = await observe(davReq({ url: `https://${HOST}/123/calendars/home/PLAIN-2.ics` }), { answer: () => Promise.resolve(davRes(u)) });
      expect(observed.length === 0, u).toBe(handleAccepts);
    }
  });

  it('limit_differs: the call passes a response limit no accepting route declares', async () => {
    expect(await observe(davReq({ maxResponseBytes: 1000 }))).toEqual([line({ ...cal, reason: 'limit_differs', method: 'GET', route: 'event-get' })]);
    // Gmail raw at the JSON cap: `message` declares 2 MiB, so the read is still predicted as that route → no line.
    expect(await observe(linkedReq({ path: '/gmail/v1/users/me/messages/18c2f0a1b2c3d4e5?format=raw', maxResponseBytes: 2_097_152 }), {}, 'linkedFetch')).toEqual([]);
    expect(await observe(linkedReq({ path: '/gmail/v1/users/me/messages/18c2f0a1b2c3d4e5?format=metadata', maxResponseBytes: 1_000_000 }), {}, 'linkedFetch')).toEqual([
      line({ connector: 'gmail-mail', upstream: 'gmail', reason: 'limit_differs', method: 'GET', route: 'message' }),
    ]);
  });

  it('url_differs: the string the checker would send is not byte-identical (injected checker)', async () => {
    const rewrite: CheckerSource['checkRequest'] = (c, ep, req, f) => {
      const r = checkRequest(c, ep, req, f);
      return r.ok ? { ...r, url: `${r.url}x`, target: `${r.target}x` } : r;
    };
    expect(await observe(davReq(), { source: realSource({ checkRequest: rewrite }) })).toEqual([line({ ...cal, reason: 'url_differs', method: 'GET', route: 'event-get' })]);
    expect(await observe(linkedReq(), { source: realSource({ checkRequest: rewrite }) }, 'linkedFetch')).toEqual([
      line({ connector: 'gmail-mail', upstream: 'gmail', reason: 'url_differs', method: 'GET', route: 'labels' }),
    ]);
  });

  it('write_ambiguous: a write that two routes accept (injected checker); a read that two accept is fine', async () => {
    const acceptAll: CheckerSource['checkRequest'] = (c, ep, req, f) => {
      const real = checkRequest(c, ep, { ...(req as object), route: (req as { method: string }).method === 'PUT' ? 'event-create' : 'event-get' }, f);
      return real.ok ? { ...real, route: (req as { route: string }).route } : real;
    };
    expect(await observe(davReq({ method: 'PUT', headers: { 'Content-Type': 'text/calendar', 'If-None-Match': '*' }, body: 'x' }), { source: realSource({ checkRequest: acceptAll }) })).toEqual([
      line({ ...cal, reason: 'write_ambiguous', method: 'PUT', route: 'event-create', count: 2 }),
    ]);
    // Gmail `message` and `message-raw` both accept format=minimal: a read, so no line.
    expect(await observe(linkedReq({ path: '/gmail/v1/users/me/messages/18c2f0a1b2c3d4e5?format=minimal' }), {}, 'linkedFetch')).toEqual([]);
  });

  it('connector_unknown: a DAV service or linked target outside the closed tables', async () => {
    expect(await observe(davReq({ service: 'webdav' as 'caldav' }))).toEqual([line({ reason: 'connector_unknown', method: 'GET' })]);
    expect(await observe(davReq({ service: '__proto__' as 'caldav', method: 'x' as 'GET' }))).toEqual([line({ reason: 'connector_unknown' })]);
    expect(await observe(linkedReq({ target: 'constructor' as 'graph' }), {}, 'linkedFetch')).toEqual([line({ reason: 'connector_unknown', method: 'GET' })]);
  });

  it('checker_unavailable: a declaration that does not compile is one line (on first use), then silence', async () => {
    const source = realSource({ decls: { ...CONNECTOR_DECLS, 'icloud-calendar': { ...CONNECTOR_DECLS['icloud-calendar'], id: 'BAD ID' } } });
    const { e, lines } = setup({ source });
    for (let i = 0; i < 5; i++) void e.davFetch(davReq({ url: 'https://evil.example/' }));
    const second = checkedEgress(stub().egress, { log: captureLogger().log, publicHostname: PUBLIC, source });
    void second.davFetch(davReq());
    await settle();
    expect(lines()).toEqual([line({ ...cal, reason: 'checker_unavailable', code: 'connector_id_invalid' })]);
  });

  it('every line carries only the closed fields, and only closed values', async () => {
    const { e, lines } = setup();
    void e.davFetch(davReq({ url: `https://${HOST}/123/calendars/home/sub/x.ics` }));
    void e.davFetch(davReq({ url: 'https://evil.example/' }));
    void e.davFetch(davReq({ maxResponseBytes: 5 }));
    void e.linkedFetch(linkedReq({ path: '/gmail/v1/users/me/drafts' }));
    await settle();
    expect(lines().length).toBeGreaterThanOrEqual(4);
    for (const l of lines()) {
      expect(Object.keys(l).every((k) => ['level', 'event', 'reason', 'connector', 'upstream', 'method', 'route', 'code', 'count'].includes(k)), JSON.stringify(l)).toBe(true);
      expect(OBSERVATION_CODES).toContain(l.reason);
      if (l.route !== undefined) expect(routeNames()).toContain(l.route);
    }
  });
});

const routeNames = (): string[] => (Object.values(CONNECTOR_DECLS) as readonly ConnectorManifestDecl[]).flatMap((d) => (d.egress.http ?? []).flatMap((e) => e.routes.map((r) => r.name)));

// ---------------------------------------------------------------------------------------------------------------------

describe('no value from a request ever reaches a line', () => {
  it('a canary in the url path, query, host, header values and body never appears (every observation kind)', async () => {
    const C = 'zqcanary7';
    const { e, raw } = setup({ answer: () => Promise.resolve(davRes(`https://${C}.example/${C}`)) });
    void e.davFetch(davReq({ url: `https://${HOST}/123/calendars/${C}/sub/${C}.ics?${C}=${C}` }));
    void e.davFetch(davReq({ url: `https://${C}.evil.example/123/calendars/home/${C}.ics` }));
    void e.davFetch(davReq({ method: 'PUT', url: `https://${HOST}/123/calendars/home/${C}.ics`, headers: { 'Content-Type': C, 'If-Match': `"${C}"`, [`X-${C}`]: C }, body: C }));
    void e.davFetch(davReq({ method: 'PUT', url: `https://${HOST}/123/calendars/home/${C}.ics`, headers: { 'If-None-Match': C }, body: C.repeat(1_000_000) }));
    void e.davFetch(davReq({ method: C as 'GET', url: `https://${HOST}/${C}` }));
    void e.davFetch(davReq({ service: C as 'caldav' }));
    void e.davFetch(davReq({ url: `https://${HOST}/123/calendars/home/${C}.ics`, maxResponseBytes: 3 }));
    void e.linkedFetch(linkedReq({ target: 'graph', path: `/v1.0/me/messages/${C}?${C}=${C}`, bearer: C }));
    void e.linkedFetch(linkedReq({ target: C as 'graph', path: `/${C}` }));
    await settle();
    expect(raw.length).toBeGreaterThanOrEqual(8);
    for (const l of raw) expect(l.toLowerCase(), l).not.toContain(C);
  });
});

// ---------------------------------------------------------------------------------------------------------------------

describe('bounded: per-isolate caps and compile-once', () => {
  it(`at most ${OBSERVE_CAP} lines per (connector, code), then one observe_capped line, then silence; counted per isolate across decorators`, async () => {
    const all: Record<string, string | number>[] = [];
    const source = realSource();   // one source = one isolate's state
    for (let k = 0; k < 4; k++) {
      const { e, lines } = setup({ source });
      for (let i = 0; i < 6; i++) void e.davFetch(davReq({ url: `https://${HOST}/123/calendars/home/sub/x${i}.ics` }));
      await settle();
      all.push(...lines());
    }
    expect(all).toHaveLength(OBSERVE_CAP + 1);
    expect(all.slice(0, OBSERVE_CAP).every((l) => l.reason === 'route_unmatched' && l.code === all[0]!.code)).toBe(true);
    // The capped line names the observation (`code`) and the capped rule code (`decision`).
    expect(all[OBSERVE_CAP]).toEqual(line({ ...cal, reason: 'observe_capped', code: 'route_unmatched', decision: String(all[0]!.code) }));
    // Another code and another connector have their own budgets.
    const { e, lines } = setup({ source });
    void e.davFetch(davReq({ url: 'https://evil.example/123/calendars/home/x.ics' }));
    void e.davFetch(davReq({ service: 'carddav', url: 'https://p42-contacts.icloud.com/123/carddavhome/card/sub/x.vcf' }));
    void e.davFetch(davReq({ url: `https://${HOST}/123/calendars/home/sub/again.ics` }));
    await settle();
    expect(lines().map((l) => `${l.connector} ${l.reason}`)).toEqual(['icloud-calendar host_unmatched', 'icloud-contacts route_unmatched', 'icloud-calendar final_host_unmatched']);
  });

  it('A-1: the cap is per (connector, observation, rule code): a frequent rule cannot hide a rarer one', async () => {
    const { e, lines } = setup();
    for (let i = 0; i < OBSERVE_CAP + 5; i++) void e.davFetch(davReq({ url: `https://${HOST}/123/calendars/home/%2525x${i}.ics` }));
    void e.davFetch(davReq({ url: `https://${HOST}/123/calendars/home/sub/rare.ics` }));
    await settle();
    const got = lines();
    expect(got).toHaveLength(OBSERVE_CAP + 2);
    expect(got.slice(0, OBSERVE_CAP).every((l) => l.reason === 'route_unmatched' && l.code === 'path_double_encoding')).toBe(true);
    expect(got[OBSERVE_CAP]).toEqual(line({ ...cal, reason: 'observe_capped', code: 'route_unmatched', decision: 'path_double_encoding' }));
    // The rarer rule of the same connector and observation still gets its own line.
    expect(got[OBSERVE_CAP + 1]).toMatchObject({ ...cal, reason: 'route_unmatched' });
    expect(got[OBSERVE_CAP + 1]!.code).not.toBe('path_double_encoding');
  });

  it('A-1: the cap key stays closed: rule codes outside the closed lists all count as internal_error', async () => {
    let i = 0;
    const wild: CheckerSource['checkRequest'] = () => ({ ok: false, reason: 'route_refused', rule: `zq${i++}` as never, route: null });
    const { e, lines } = setup({ source: realSource({ checkRequest: wild }) });
    for (let k = 0; k < 50; k++) void e.davFetch(davReq({ url: `https://${HOST}/x${k}` }));
    await settle();
    expect(lines()).toHaveLength(OBSERVE_CAP + 1);
    expect(lines().slice(0, OBSERVE_CAP).every((l) => l.code === 'internal_error')).toBe(true);
    expect(lines()[OBSERVE_CAP]).toEqual(line({ ...cal, reason: 'observe_capped', code: 'route_unmatched', decision: 'internal_error' }));
  });

  it('with no source given (production), decorators share the real source: the cap counts across them, per isolate', async () => {
    const cap = captureLogger();
    for (let k = 0; k < 3; k++) {
      const e = checkedEgress(stub().egress, { log: cap.log, publicHostname: PUBLIC });
      for (let i = 0; i < 5; i++) void e.linkedFetch(linkedReq({ maxResponseBytes: 5 }));
    }
    await settle();
    expect(cap.records().map((l) => l.reason)).toEqual([...Array<string>(OBSERVE_CAP).fill('limit_differs'), 'observe_capped']);
  });

  it('each declaration is compiled and bound at most once per isolate, lazily, whatever the number of decorators and calls', async () => {
    let compiles = 0;
    let binds = 0;
    const source = realSource({
      compileManifest: (d, p) => { compiles++; return compileManifest(d, p); },
      bindSettings: (c, s) => { binds++; return bindSettings(c, s); },
    });
    const { e: e0 } = setup({ source });
    expect(compiles).toBe(0);   // lazily: nothing at construction
    void e0.openTcp('imap', 1);
    expect(compiles).toBe(0);
    for (let k = 0; k < 5; k++) {
      const { e } = setup({ source });
      for (let i = 0; i < 3; i++) {
        void e.davFetch(davReq());
        void e.davFetch(davReq({ service: 'carddav', url: 'https://contacts.icloud.com/', method: 'PROPFIND', headers: { Depth: '0' }, body: '<x/>' }));
        void e.linkedFetch(linkedReq());
      }
    }
    await settle();
    expect(compiles).toBe(3);
    expect(binds).toBe(3);
  });

  it('observedChecker returns the real compiled and bound checker for the four HTTP connectors (the replay corpus uses it)', () => {
    for (const id of ['icloud-calendar', 'icloud-contacts', 'graph-mail', 'gmail-mail']) {
      const c = observedChecker(id, PUBLIC);
      expect(c, id).not.toBeNull();
      expect(c!.checker.id).toBe(id);
      expect(observedChecker(id, PUBLIC)).toBe(c);   // built once
    }
    expect(observedChecker('nope', PUBLIC)).toBeNull();
  });
});

// ---------------------------------------------------------------------------------------------------------------------

describe('excluded: core OAuth traffic is never checked', () => {
  it('token-endpoint calls and the identity reads produce no observation and never reach the checker', async () => {
    let checks = 0;
    const source = realSource({
      checkRequest: (...a) => { checks++; return checkRequest(...a); },
      checkHost: (...a) => { checks++; return checkHost(...a); },
    });
    const { e, calls, lines } = setup({ source });
    const app = { id: 'ms', provider: 'microsoft' as const, clientId: 'c', authority: 'common' };
    const reqs: LinkedHttpRequest[] = [
      { target: 'ms-token', path: '/common/oauth2/v2.0/token', form: { grant_type: 'refresh_token', refresh_token: 'r' }, app, timeoutMs: 1, maxResponseBytes: 65_536 },
      { target: 'google-token', path: '/token', form: { grant_type: 'refresh_token', refresh_token: 'r' }, app: { ...app, id: 'google', provider: 'google', authority: 'google' }, timeoutMs: 1, maxResponseBytes: 65_536 },
      { target: 'google-revoke', path: '/revoke', form: { token: 'r' }, app: { ...app, id: 'google', provider: 'google', authority: 'google' }, timeoutMs: 1, maxResponseBytes: 16_384 },
      { target: 'graph', path: EXCLUDED_IDENTITY_READS.graph, bearer: 'tok-0123456789', timeoutMs: 1, maxResponseBytes: 65_536 },
      { target: 'gmail', path: EXCLUDED_IDENTITY_READS.gmail, bearer: 'tok-0123456789', timeoutMs: 1, maxResponseBytes: 65_536 },
    ];
    for (const r of reqs) void e.linkedFetch(r);
    await settle();
    expect(calls.map((c) => c.args[0])).toEqual(reqs);
    expect(lines()).toEqual([]);
    expect(checks).toBe(0);
    // Exact match only: a neighbour of an identity read is checked (and refused).
    void e.linkedFetch(linkedReq({ target: 'graph', path: '/v1.0/me?$select=mail' }));
    await settle();
    expect(lines()).toEqual([line({ connector: 'graph-mail', upstream: 'graph', reason: 'route_unmatched', method: 'GET', code: 'path_unmatched' })]);
  });

  it('the identity-read exclusions are the exact paths identity.ts identityOf sends; the token targets are the S2 names', () => {
    expect(EXCLUDED_IDENTITY_READS).toEqual({ graph: GRAPH_ME_PATH, gmail: GMAIL_PROFILE_PATH });
    expect(EXCLUDED_LINKED_TARGETS).toEqual(['ms-token', 'google-token', 'google-revoke']);
    expect(Object.isFrozen(EXCLUDED_LINKED_TARGETS)).toBe(true);
  });
});

describe('excluded: bearer writes (S2) pass through untouched and are never observed', () => {
  it('a connector\'s POST and PATCH write routes and the core\'s send recipes: same objects through, no line, no check', async () => {
    let checks = 0;
    const source = realSource({
      checkRequest: (...a) => { checks++; return checkRequest(...a); },
      checkHost: (...a) => { checks++; return checkHost(...a); },
    });
    const result = Promise.resolve({ status: 201, headers: new Headers(), bytes: new TextEncoder().encode('{}') });
    const { e, calls, lines } = setup({ source, answer: () => result });
    const body = new TextEncoder().encode('{}');
    const ab = { write: true, send: true };
    const reqs: LinkedHttpRequest[] = [
      linkedReq({ target: 'graph', method: 'POST', path: '/v1.0/me/messages', body: new TextEncoder().encode('QUJD'), bodyType: 'mime-base64', abilities: ab }),
      linkedReq({ target: 'graph', method: 'PATCH', path: '/v1.0/me/messages/AAMk', body, bodyType: 'json', abilities: ab }),
      linkedReq({ target: 'graph', method: 'POST', path: '/v1.0/me/messages/AAMk/send', body: new Uint8Array(0), bodyType: 'empty', abilities: ab }),
      linkedReq({ target: 'gmail', method: 'POST', path: '/gmail/v1/users/me/messages/send', body, bodyType: 'json', abilities: ab }),
      linkedReq({ target: 'gmail', method: 'POST', path: '/gmail/v1/users/me/drafts', body, bodyType: 'json', abilities: ab }),
      // Even a write no rule would accept: the egress pins it, the decorator stays silent.
      linkedReq({ target: 'graph', method: 'POST', path: '/v1.0/me/sendMail', body, bodyType: 'json', abilities: ab }),
    ];
    for (const r of reqs) expect(e.linkedFetch(r)).toBe(result);
    await settle();
    expect(calls.map((c) => c.args[0])).toEqual(reqs);
    for (let i = 0; i < reqs.length; i++) expect(calls[i]!.args[0]).toBe(reqs[i]);
    expect(lines()).toEqual([]);
    expect(checks).toBe(0);
  });

  it('a GET (method absent or GET) is still observed as before', async () => {
    const { e, lines } = setup();
    void e.linkedFetch(linkedReq({ target: 'graph', method: 'GET', path: '/v1.0/me/nowhere' }));
    void e.linkedFetch(linkedReq({ target: 'graph', path: '/v1.0/me/nowhere' }));
    await settle();
    expect(lines()).toEqual([
      line({ connector: 'graph-mail', upstream: 'graph', reason: 'route_unmatched', method: 'GET', code: 'path_unmatched' }),
      line({ connector: 'graph-mail', upstream: 'graph', reason: 'route_unmatched', method: 'GET', code: 'path_unmatched' }),
    ]);
  });
});

// ---------------------------------------------------------------------------------------------------------------------

describe('CPU per request', () => {
  it('the largest real path (a 2048-character event href, PUT: two candidate routes) costs a bounded number of VM steps and well under a millisecond', async () => {
    const prefix = '/123456789/calendars/home/';
    const path = `${prefix}${'A'.repeat(2048 - prefix.length - 4)}.ics`;
    expect(path.length).toBe(2048);
    // The observed connector for CalDAV is iCloud's (DAV_CONNECTORS), which since S5a declares its own routes.
    const routes = CONNECTOR_DECLS['icloud-calendar'].egress.http[0].routes;
    let steps = 0;
    for (const r of routes.filter((x) => x.method === 'PUT')) {
      const p = compilePattern(r.path, 'path');
      expect(p.ok).toBe(true);
      if (p.ok) {
        const run = execPattern(p.pattern, path);
        expect(run.captures).not.toBeNull();
        steps += run.steps;
      }
    }
    // Linear: a few VM steps per character per candidate route.
    expect(steps).toBeLessThan(20 * path.length);
    const { e, lines } = setup();
    const req = davReq({ method: 'PUT', url: `https://${HOST}${path}`, headers: { 'Content-Type': 'text/calendar; charset=utf-8', 'If-Match': '"e1"' }, body: 'x'.repeat(4096) });
    const N = 200;
    const t0 = performance.now();
    for (let i = 0; i < N; i++) void e.davFetch(req);
    const perCall = (performance.now() - t0) / N;
    await settle();
    expect(lines()).toEqual([]);
    expect(perCall).toBeLessThan(5);
  });
});

describe('S5a: CPU on the wide routes of the generic CalDAV declaration (enforced for accounts at other providers)', () => {
  it('the longest 8-segment event path costs a bounded number of VM steps on each PUT route, matching or not', () => {
    const stem = `/${Array(7).fill('A'.repeat(250)).join('/')}/${'A'.repeat(240)}`;
    for (const path of [`${stem}.ics`, `${stem}.txt`]) {
      for (const r of CONNECTOR_DECLS.caldav.egress.http[0].routes.filter((x) => x.method === 'PUT')) {
        const p = compilePattern(r.path, 'path');
        expect(p.ok).toBe(true);
        if (!p.ok) continue;
        const run = execPattern(p.pattern, path);
        expect(run.captures !== null, r.name).toBe(path.endsWith('.ics'));
        expect(run.steps, r.name).toBeLessThan(16 * path.length);
      }
    }
  });
});

describe('S5a: a request signed in as another account is not observed', () => {
  const owner = (account: string) => ({
    account, endpoints: { kind: 'standard' as const, user: 'me', smtpUser: null, mail: null, contacts: null, calendar: { root: 'https://dav.example.net/', hosts: [] } },
  });

  it('passes through untouched with no line, although no iCloud route would accept it', async () => {
    const s = setup();
    const req = davReq({ url: 'https://dav.example.net/owner/work/a.ics', login: owner('work') });
    await s.e.davFetch(req);
    await settle();
    expect(s.calls[0]!.args[0]).toBe(req);
    expect(s.lines()).toEqual([]);
  });

  it('iCloud\'s own login (the password stored on the panel) is still observed', async () => {
    const s = setup();
    await s.e.davFetch(davReq({ url: 'https://p42-caldav.icloud.com/not/a/declared/path', login: owner('icloud') }));
    await settle();
    expect(s.lines().length).toBeGreaterThan(0);
  });
});
