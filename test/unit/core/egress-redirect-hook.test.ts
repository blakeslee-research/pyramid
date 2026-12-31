// The DAV egress's optional redirect hook (src/core/egress.ts `DavHttpRequest.onRedirect`; GATEWAY-CONTRACTS
// C§23.5): the connector handles pass it on WRITE routes so that each redirect hop of a write is re-checked before it is
// followed. Absent, nothing changes:
//  A. Over a corpus of redirect fixtures (every status the egress follows or returns, absolute, relative, partition,
//     cross-service, foreign and malformed targets, legacy path spellings, chains, loops, every method), the requests
//     sent and the outcomes WITHOUT the field have the digest pinned from the egress BEFORE the field existed; a request
//     whose field is present but undefined, or a hook that always answers true, gives exactly the same.
//  B. With the hook: it is called with each validated target (fragment removed) before that target is fetched, never for
//     a refused or missing Location, a status the egress does not follow, or past the hop limit; anything but `true` (a
//     false, a non-boolean, a throw, a non-function) ends the request with upstream_unavailable{redirect_rejected} and
//     nothing is sent to that target.
import { describe, expect, it } from 'vitest';
import { parseConfig } from '../../../src/core/config';
import { createEgress, type DavHttpRequest, type Egress } from '../../../src/core/egress';
import { BridgeError } from '../../../src/core/errors';
import { ICLOUD_SERVERS, type PasswordOwner } from '../../../src/core/provider-endpoints';
import { accountPasswordRefOf, sealAccountPassword } from '../../../src/core/secrets';
import { linkedEnvFor } from '../../fakes/fake-linked';
import { FakeState } from '../../fakes/fake-state';
import { noNetworkConnect, testEnv } from '../../fakes/test-deps';

/** One scripted answer. `nullBody` (section B only) answers without a body, as a 204 or 304 must; the pinned corpus of
 *  section A never sets it (its 204 and 304 answers carry the default body, so the fetch fails with the runtime's error,
 *  identically before and after the field existed). */
interface Hop {
  readonly status: number; readonly location?: string | null; readonly body?: string; readonly headers?: Record<string, string>;
  readonly nullBody?: boolean;
}
interface Fixture { readonly name: string; readonly req: DavHttpRequest; readonly hops: readonly Hop[] }

/** A fetch that answers hop n with `hops[n]` (the last entry repeats) and records every call it receives. */
function scripted(hops: readonly Hop[]): { calls: string[]; fetch: typeof fetch } {
  const calls: string[] = [];
  const f = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    const h = new Headers(init?.headers);
    const names: string[] = [];
    h.forEach((v, k) => names.push(`${k}=${k === 'authorization' ? (v.startsWith('Basic ') ? 'Basic <credential>' : 'other') : v}`));
    calls.push(JSON.stringify({ url, method: init?.method, headers: names.sort(), body: init?.body ?? null, redirect: init?.redirect, signal: init?.signal instanceof AbortSignal }));
    const hop = hops[Math.min(calls.length - 1, hops.length - 1)]!;
    const headers: Record<string, string> = { ...(hop.headers ?? {}) };
    if (hop.location !== undefined && hop.location !== null) headers.Location = hop.location;
    const body = hop.nullBody === true ? null : hop.body ?? (hop.status === 207 ? '<d:multistatus xmlns:d="DAV:"/>' : 'moved');
    return new Response(body, { status: hop.status, headers });
  }) as typeof fetch;
  return { calls, fetch: f };
}

function egress(fetchImpl: typeof fetch): Egress {
  const e = testEnv();
  return createEgress(e, parseConfig(e), { fetch: fetchImpl, connect: noNetworkConnect });
}

const START = 'https://p42-caldav.icloud.com/123/calendars/home/x.ics';
const req = (method: DavHttpRequest['method'], extra: Partial<DavHttpRequest> = {}): DavHttpRequest => ({
  service: 'caldav', method, url: START, headers: method === 'PUT' ? { 'Content-Type': 'text/calendar; charset=utf-8', 'If-Match': '"e1"' }
    : method === 'DELETE' ? { 'If-Match': '"e1"' } : method === 'GET' ? {} : { Depth: '0', 'Content-Type': 'application/xml; charset=utf-8' },
  ...(method === 'PUT' ? { body: 'BEGIN:VCALENDAR' } : method === 'PROPFIND' || method === 'REPORT' ? { body: '<x/>' } : {}),
  timeoutMs: 5_000, maxResponseBytes: 8_388_608, ...extra,
});

const TARGETS: readonly (string | null)[] = [
  'https://p42-caldav.icloud.com/123/calendars/home/x.ics', 'https://p43-caldav.icloud.com/123/calendars/home/x.ics',
  'https://p43-caldav.icloud.com:443/123/calendars/home/x.ics', 'https://P43-CALDAV.icloud.com/123/calendars/home/x.ics',
  'https://caldav.icloud.com/123/calendars/home/x.ics', 'https://p43-caldav.icloud.com/123/calendars/home/y.ics',
  'https://p43-caldav.icloud.com/456/calendars/work/x.ics', 'https://p7-contacts.icloud.com/123/carddavhome/card/x.vcf',
  '/123/calendars/home/z.ics', '../work/x.ics', 'x2.ics', '?q=1', '#frag', 'https://p43-caldav.icloud.com/123/calendars/home/x.ics#frag',
  'https://p43-caldav.icloud.com/123/calendars/home/x.ics?a=b', '/123/calendars/home/caf%E9.ics', '/123/calendars/home/%7Euser.ics',
  '/123/calendars/home/abc%2540google.com.ics', '/123/calendars/home/a b.ics', '/123/calendars/home/%C3%A9.ics', '/123/calendars/./home/x.ics',
  '/123/calendars/home/../x.ics', '/123/calendars/home/%2e%2e/x.ics', 'https://evil.tld/123/', '//evil.tld/x', '\\\\evil.tld/x',
  'https://caldav.icloud.com.evil.tld/', 'https://p42-caldav.icloud.com./x/', 'http://caldav.icloud.com/x/', 'https://u:p@caldav.icloud.com/x/',
  'https://caldav.icloud.com:8443/x/', 'https://17.0.0.1/', 'data:text/plain,x', 'javascript:alert(1)', 'https://[zz/', '', null,
];

function fixtures(): Fixture[] {
  const out: Fixture[] = [];
  for (const status of [301, 302, 307, 308]) {
    for (const t of TARGETS) out.push({ name: `${status} ${JSON.stringify(t)}`, req: req('PUT'), hops: [{ status, location: t }, { status: 207 }] });
  }
  for (const method of ['PROPFIND', 'REPORT', 'GET', 'PUT', 'DELETE'] as const) {
    for (const t of [TARGETS[1]!, TARGETS[5]!, TARGETS[7]!, TARGETS[23]!, null]) {
      out.push({ name: `${method} 307 ${JSON.stringify(t)}`, req: req(method), hops: [{ status: 307, location: t }, { status: method === 'DELETE' ? 204 : 207 }] });
    }
  }
  for (const final of [200, 201, 204, 207, 404, 412, 503]) {
    out.push({ name: `final ${final}`, req: req('PUT'), hops: [{ status: 308, location: TARGETS[1] }, { status: final, headers: { ETag: '"e9"' } }] });
  }
  out.push({ name: 'three hops', req: req('PUT'), hops: [{ status: 301, location: '/a/' }, { status: 302, location: '/b/' }, { status: 307, location: '/c/' }, { status: 207 }] });
  out.push({ name: 'four hops', req: req('PUT'), hops: [{ status: 301, location: '/a/' }, { status: 302, location: '/b/' }, { status: 307, location: '/c/' }, { status: 308, location: '/d/' }, { status: 207 }] });
  out.push({ name: 'loop', req: req('DELETE'), hops: [{ status: 302, location: START }] });
  for (const status of [300, 303, 304, 305, 306]) out.push({ name: `not followed ${status}`, req: req('PUT'), hops: [{ status, location: TARGETS[23] }] });
  out.push({ name: 'no redirect', req: req('GET'), hops: [{ status: 200, body: 'BEGIN:VCALENDAR', headers: { ETag: 'W/"e1"' } }] });
  return out;
}

/** One fixture's requests and outcome, as one line. */
async function run(f: Fixture, extra: Partial<DavHttpRequest> = {}): Promise<string> {
  const s = scripted(f.hops);
  let outcome: unknown;
  try {
    const res = await egress(s.fetch).davFetch({ ...f.req, ...extra });
    const headers: string[] = [];
    res.headers.forEach((v, k) => headers.push(`${k}=${v}`));
    outcome = { status: res.status, finalUrl: res.finalUrl, body: res.body, headers: headers.sort() };
  } catch (e) {
    outcome = e instanceof BridgeError ? { code: e.code, detail: e.detail } : { thrown: String(e) };
  }
  return `${f.name}\t${JSON.stringify(s.calls)}\t${JSON.stringify(outcome)}`;
}

async function digest(lines: readonly string[]): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(lines.join('\n')));
  return Array.from(new Uint8Array(buf), (x) => x.toString(16).padStart(2, '0')).join('');
}

/** Pinned from the egress BEFORE the field existed (src/core/egress.ts at git HEAD, blob sha256 79fc2725…bae9490c). */
const PINNED = { fixtures: 189, digest: '4680b6a2cf9c7640a27df8e602bddb8ec92b7b1d97b44d3216cc334f76fbc20a' };

// =====================================================================================================================
describe('A. without the hook the egress is the one it was', () => {
  it('the corpus digest without the field is the one pinned before the field existed', async () => {
    const lines: string[] = [];
    for (const f of fixtures()) lines.push(await run(f));
    expect({ fixtures: lines.length, digest: await digest(lines) }).toEqual(PINNED);
  });
});

describe('A. a field that is present but undefined, or a hook that always answers true, changes nothing', () => {
  it('the same requests and outcomes as without the field, fixture by fixture', async () => {
    const plain: string[] = [];
    const undef: string[] = [];
    const yes: string[] = [];
    for (const f of fixtures()) {
      plain.push(await run(f));
      undef.push(await run(f, { onRedirect: undefined }));
      yes.push(await run(f, { onRedirect: () => true }));
    }
    expect(undef).toEqual(plain);
    expect(yes).toEqual(plain);
  });
});

// =====================================================================================================================
describe('B. with the hook', () => {
  /** The fixture's requests (URLs only), outcome, and every target the hook was shown. */
  async function hooked(hops: readonly Hop[], answer: (next: string, n: number) => unknown, method: DavHttpRequest['method'] = 'PUT') {
    const s = scripted(hops);
    const shown: string[] = [];
    const receivers: unknown[] = [];
    const onRedirect = function (this: unknown, next: string): boolean {
      receivers.push(this);
      shown.push(next);
      return answer(next, shown.length) as boolean;
    };
    let outcome: unknown;
    try {
      const res = await egress(s.fetch).davFetch(req(method, { onRedirect }));
      outcome = { status: res.status, finalUrl: res.finalUrl };
    } catch (e) {
      outcome = e instanceof BridgeError ? { code: e.code, reason: e.detail.reason } : { thrown: String(e) };
    }
    const urls = s.calls.map((c) => (JSON.parse(c) as { url: string }).url);
    return { urls, outcome, shown, receivers };
  }
  const REJECTED = { code: 'upstream_unavailable', reason: 'redirect_rejected' };
  const P43 = 'https://p43-caldav.icloud.com/123/calendars/home/x.ics';

  it('is called with each validated target (normalized, fragment removed) before that target is fetched, without a receiver', async () => {
    const r = await hooked([
      { status: 301, location: 'https://P43-CALDAV.icloud.com:443/123/calendars/home/x.ics#frag' }, { status: 302, location: '/123/calendars/home/x.ics' },
      { status: 307, location: '../home/x.ics' }, { status: 201 },
    ], () => true);
    expect(r.shown).toEqual([P43, P43, P43]);
    expect(r.urls).toEqual([START, P43, P43, P43]);
    expect(r.outcome).toEqual({ status: 201, finalUrl: P43 });
    expect(r.receivers).toEqual([undefined, undefined, undefined]);
  });

  it('false ends the request with redirect_rejected and nothing is sent to that target (first hop, later hop)', async () => {
    const first = await hooked([{ status: 307, location: P43 }, { status: 201 }], () => false);
    expect(first).toMatchObject({ urls: [START], outcome: REJECTED, shown: [P43] });
    const later = await hooked([{ status: 307, location: P43 }, { status: 308, location: '/123/calendars/home/y.ics' }, { status: 201 }], (_n, k) => k === 1);
    expect(later).toMatchObject({ urls: [START, P43], outcome: REJECTED, shown: [P43, 'https://p43-caldav.icloud.com/123/calendars/home/y.ics'] });
  });

  const ANSWERS: readonly (readonly [string, () => unknown])[] = [
    ['a throw', (): unknown => { throw new Error('hook failed'); }], ['a truthy non-boolean', (): unknown => 1], ['a string', (): unknown => 'true'],
    ['an object', (): unknown => ({})], ['undefined', (): unknown => undefined], ['a promise of true', (): unknown => Promise.resolve(true)],
  ];
  it.each(ANSWERS)('%s counts as a refusal', async (_label, answer) => {
    expect(await hooked([{ status: 302, location: P43 }, { status: 201 }], answer)).toMatchObject({ urls: [START], outcome: REJECTED });
  });

  it.each([['null', null], ['a string', 'yes'], ['an object', { call: () => true }], ['a number', 0]])('a hook that is not a function (%s) refuses every redirect, and is harmless without one', async (_l, v) => {
    const s = scripted([{ status: 301, location: P43 }, { status: 201 }]);
    expect(await egress(s.fetch).davFetch(req('PUT', { onRedirect: v as never })).catch((e: BridgeError) => ({ code: e.code, reason: e.detail.reason }))).toEqual(REJECTED);
    expect(s.calls).toHaveLength(1);
    const plain = scripted([{ status: 201 }]);
    expect((await egress(plain.fetch).davFetch(req('PUT', { onRedirect: v as never }))).status).toBe(201);
  });

  it('is never called for a Location the pin refuses, a missing Location, a status the egress does not follow, or no redirect', async () => {
    for (const loc of ['https://evil.tld/x', '//evil.tld/x', 'http://p43-caldav.icloud.com/x', 'https://u:p@p43-caldav.icloud.com/x', null]) {
      const r = await hooked([{ status: 301, location: loc }, { status: 201 }], () => true);
      expect(r, String(loc)).toMatchObject({ urls: [START], outcome: REJECTED, shown: [] });
    }
    for (const status of [300, 303, 304, 305, 306]) {
      const r = await hooked([{ status, location: P43, nullBody: status === 304 }], () => true);
      expect(r, String(status)).toMatchObject({ urls: [START], outcome: { status, finalUrl: START }, shown: [] });
    }
    expect(await hooked([{ status: 200 }], () => true, 'GET')).toMatchObject({ urls: [START], outcome: { status: 200 }, shown: [] });
  });

  it('the hop limit comes first: three hops are shown and followed, the fourth redirect is too_many_redirects without a call', async () => {
    const r = await hooked([
      { status: 301, location: '/a/' }, { status: 302, location: '/b/' }, { status: 307, location: '/c/' }, { status: 308, location: '/d/' }, { status: 201 },
    ], () => true);
    expect(r.shown).toEqual(['https://p42-caldav.icloud.com/a/', 'https://p42-caldav.icloud.com/b/', 'https://p42-caldav.icloud.com/c/']);
    expect(r.urls).toHaveLength(4);
    expect(r.outcome).toEqual({ code: 'upstream_unavailable', reason: 'too_many_redirects' });
  });

  it('a hook that admits the partition and refuses another path, for every method that can carry one', async () => {
    for (const method of ['PROPFIND', 'REPORT', 'GET', 'PUT', 'DELETE'] as const) {
      const ok = await hooked([{ status: 307, location: P43 }, { status: 204, nullBody: true }], (n) => n === P43, method);
      expect(ok, method).toMatchObject({ urls: [START, P43], outcome: { status: 204, finalUrl: P43 } });
      const other = await hooked([{ status: 307, location: '/123/calendars/home/other.ics' }, { status: 204, nullBody: true }], (n) => n === P43, method);
      expect(other, method).toMatchObject({ urls: [START], outcome: REJECTED });
    }
  });

  it('the credential and the request are untouched on a followed hop (same method, headers and body as without the hook)', async () => {
    const f: Fixture = { name: 'x', req: req('PUT'), hops: [{ status: 307, location: P43 }, { status: 201 }] };
    const withHook = await run(f, { onRedirect: (n: string) => n === P43 });
    expect(withHook).toBe(await run(f));
  });
});

describe('S5a: redirects of a request with a login (R5)', () => {
  const REJECTED = { code: 'upstream_unavailable', reason: 'redirect_rejected' };
  const P43 = 'https://p43-caldav.icloud.com/123/calendars/home/x.ics';
  const LOGIN: PasswordOwner = {
    account: 'fastmail',
    endpoints: {
      kind: 'standard', user: 'alice@example.org', smtpUser: null, mail: null,
      calendar: { root: 'https://dav.example.net/', hosts: ['dav2.example.net'] }, contacts: { root: 'https://cards.example.net/', hosts: [] },
    },
  };
  const FROM = 'https://dav.example.net/cal/x.ics';

  async function go(hops: readonly Hop[], login: PasswordOwner, extra: Partial<DavHttpRequest> = {}): Promise<{ urls: string[]; auth: string[]; outcome: unknown }> {
    const state = new FakeState();
    const env = testEnv({ ...linkedEnvFor(state) });
    await state.secretPut(await accountPasswordRefOf(login), await sealAccountPassword(env, 'fake-provider-pw', login));
    const urls: string[] = [];
    const auth: string[] = [];
    const f = (async (input: RequestInfo | URL, init?: RequestInit) => {
      urls.push(String(input));
      auth.push(new Headers(init?.headers).get('authorization') ?? '');
      const hop = hops[Math.min(urls.length - 1, hops.length - 1)]!;
      return new Response(hop.nullBody === true ? null : 'x', { status: hop.status, headers: hop.location ? { Location: hop.location } : {} });
    }) as typeof fetch;
    const e = createEgress(env, parseConfig(env), { fetch: f, connect: noNetworkConnect });
    const outcome = await e.davFetch(req('PROPFIND', { url: FROM, login, ...extra })).then((r) => ({ status: r.status, finalUrl: r.finalUrl }),
      (x: BridgeError) => ({ code: x.code, reason: x.detail.reason }));
    return { urls, auth, outcome };
  }

  it('follows a redirect to the account\'s listed hosts, with the same account\'s password', async () => {
    const r = await go([{ status: 301, location: 'https://dav2.example.net/home/' }, { status: 302, location: '/other/' }, { status: 207 }], LOGIN);
    expect(r.urls).toEqual([FROM, 'https://dav2.example.net/home/', 'https://dav2.example.net/other/']);
    expect(r.auth).toEqual(Array(3).fill(`Basic ${btoa('alice@example.org:fake-provider-pw')}`));
    expect(r.outcome).toEqual({ status: 207, finalUrl: 'https://dav2.example.net/other/' });
  });

  it('refuses every other host, iCloud\'s and the account\'s own contacts server included, and sends nothing there', async () => {
    for (const to of ['https://evil.example/', '//evil.example/x', 'https://caldav.icloud.com/', 'https://cards.example.net/', 'http://dav.example.net/',
      'https://dav.example.net:8443/', 'https://u:p@dav.example.net/', 'https://dav.example.net.evil.example/', 'https://127.0.0.1/']) {
      const r = await go([{ status: 307, location: to }, { status: 207 }], LOGIN);
      expect(r, to).toMatchObject({ urls: [FROM], outcome: REJECTED });
    }
  });

  it('a listed host is still shown to the write hook, which may refuse it', async () => {
    const shown: string[] = [];
    const r = await go([{ status: 307, location: 'https://dav2.example.net/cal/x.ics' }, { status: 201 }], LOGIN,
      { method: 'GET', body: undefined, onRedirect: (n) => { shown.push(n); return false; } });
    expect(shown).toEqual(['https://dav2.example.net/cal/x.ics']);
    expect(r).toMatchObject({ urls: [FROM], outcome: REJECTED });
  });

  it('an Apple Account\'s request may follow Apple\'s partitions of the same service only', async () => {
    const apple: PasswordOwner = { account: 'second', endpoints: { ...LOGIN.endpoints, kind: 'icloud', calendar: ICLOUD_SERVERS.calendar, contacts: null } };
    const ok = await go([{ status: 301, location: P43 }, { status: 207 }], apple, { url: 'https://caldav.icloud.com/' });
    expect(ok.urls).toEqual(['https://caldav.icloud.com/', P43]);
    const other = await go([{ status: 301, location: 'https://p7-contacts.icloud.com/x/' }, { status: 207 }], apple, { url: 'https://caldav.icloud.com/' });
    expect(other).toMatchObject({ urls: ['https://caldav.icloud.com/'], outcome: REJECTED });
  });
});
