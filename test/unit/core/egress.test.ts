// Egress pin (DESIGN §6.5, SEC-23): the only outbound path. Attacks the host/port/scheme pin, the caller-header
// allowlist, redirect re-validation, credential placement, response caps and timeouts. Only the final I/O call is faked.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { parseConfig } from '../../../src/core/config';
import {
  createEgress, DAV_HOST_RE, DAV_REQUEST_HEADERS, TCP_TARGETS, type ConnectFn, type DavHttpRequest, type Egress,
} from '../../../src/core/egress';
import type { Env } from '../../../src/core/env';
import { BridgeError, type ErrorCode } from '../../../src/core/errors';
import type { ByteTransport } from '../../../src/core/transport';
import { ICLOUD_PANEL_LOGIN, type PasswordOwner, type ProviderEndpoints } from '../../../src/core/provider-endpoints';
import { accountPasswordRefOf, sealAccountPassword } from '../../../src/core/secrets';
import { linkedEnvFor } from '../../fakes/fake-linked';
import { FakeState } from '../../fakes/fake-state';
import { ScriptedConnector } from '../../fakes/scripted-transport';
import { noNetworkConnect, noNetworkFetch, TEST_PASSWORD, testEnv } from '../../fakes/test-deps';

declare global {
  interface ImportMeta {
    glob(pattern: string, options: { query: '?raw'; import: 'default'; eager: true }): Record<string, string>;
  }
}

async function caught(fn: () => unknown): Promise<unknown> {
  try {
    await fn();
  } catch (e) {
    return e;
  }
  return undefined;
}

function expectBridge(e: unknown, code: ErrorCode, reason?: string): void {
  expect(e, `expected BridgeError(${code}) but got ${String(e)}`).toBeInstanceOf(BridgeError);
  expect((e as BridgeError).code).toBe(code);
  if (reason !== undefined) expect((e as BridgeError).detail.reason).toBe(reason);
  // Errors never carry the credential, upstream text or hostnames.
  const dump = `${(e as Error).message} ${JSON.stringify(e)} ${JSON.stringify((e as BridgeError).detail)}`;
  expect(dump).not.toContain(TEST_PASSWORD);
  expect(dump).not.toMatch(/icloud|evil|http/i);
}

interface Call { url: string; method: string; headers: Headers; body: unknown; signal: AbortSignal | null }

function recorder(respond: (url: string, n: number, init: RequestInit) => Response | Promise<Response>): { calls: Call[]; fetch: typeof fetch } {
  const calls: Call[] = [];
  const f = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    calls.push({ url, method: init?.method ?? 'GET', headers: new Headers(init?.headers), body: init?.body, signal: init?.signal ?? null });
    return respond(url, calls.length - 1, init ?? {});
  }) as typeof fetch;
  return { calls, fetch: f };
}

const ok207 = (): Response => new Response('<d:multistatus xmlns:d="DAV:"/>', { status: 207 });

function egress(fetchImpl: typeof fetch, env: Partial<Env> = {}, connect: ConnectFn = noNetworkConnect): Egress {
  const e = testEnv(env);
  return createEgress(e, parseConfig(e), { fetch: fetchImpl, connect });
}

function req(url: string, extra: Partial<DavHttpRequest> = {}): DavHttpRequest {
  return { service: 'caldav', method: 'PROPFIND', url, headers: { Depth: '0' }, body: '<x/>', timeoutMs: 5_000, maxResponseBytes: 1024, ...extra };
}

const EXPECTED_AUTH = `Basic ${btoa(`owner@example.com:${TEST_PASSWORD}`)}`;

afterEach(() => {
  vi.restoreAllMocks();
});

describe('pinned constants', () => {
  it('TCP targets are hard-coded and frozen', () => {
    expect(TCP_TARGETS).toEqual({
      imap: { hostname: 'imap.mail.me.com', port: 993, secureTransport: 'on' },
      smtp: { hostname: 'smtp.mail.me.com', port: 587, secureTransport: 'starttls' },
    });
    expect(Object.isFrozen(TCP_TARGETS)).toBe(true);
    expect(Object.isFrozen(TCP_TARGETS.imap)).toBe(true);
    expect(Object.isFrozen(TCP_TARGETS.smtp)).toBe(true);
    expect(() => { (TCP_TARGETS.imap as { hostname: string }).hostname = 'evil.tld'; }).toThrow();
    expect(TCP_TARGETS.imap.hostname).toBe('imap.mail.me.com');
  });

  it('DAV header allowlist is exactly the five names and frozen', () => {
    expect([...DAV_REQUEST_HEADERS]).toEqual(['depth', 'if-match', 'if-none-match', 'content-type', 'prefer']);
    expect(Object.isFrozen(DAV_REQUEST_HEADERS)).toBe(true);
  });

  it('DAV_HOST_RE admits only the iCloud CalDAV/CardDAV hosts', () => {
    for (const h of ['caldav.icloud.com', 'contacts.icloud.com', 'p1-caldav.icloud.com', 'p42-contacts.icloud.com', 'p999-caldav.icloud.com']) {
      expect(DAV_HOST_RE.test(h), h).toBe(true);
    }
    for (const h of [
      'caldav.icloud.com.evil.tld', 'evilcaldav.icloud.com', 'p1-caldav.icloud.com.', 'p1000-caldav.icloud.com', 'px-caldav.icloud.com',
      'p-caldav.icloud.com', 'CALDAV.ICLOUD.COM', 'caldav.icloud.co', 'imap.mail.me.com', 'icloud.com', 'xcaldav.icloud.com',
      'caldav.icloud.comx', 'caldav-icloud.com', 'caldav.icloud.com\n', ' caldav.icloud.com', 'caldav\u3002icloud.com',
    ]) {
      expect(DAV_HOST_RE.test(h), JSON.stringify(h)).toBe(false);
    }
  });
});

describe('davFetch: the host pin', () => {
  it('attaches Basic credentials and the fixed User-Agent only after validation, for a pinned URL', async () => {
    const r = recorder(() => ok207());
    const res = await egress(r.fetch).davFetch(req('https://p42-caldav.icloud.com/123/calendars/'));
    expect(res.status).toBe(207);
    expect(res.finalUrl).toBe('https://p42-caldav.icloud.com/123/calendars/');
    expect(r.calls).toHaveLength(1);
    const c = r.calls[0]!;
    expect(c.method).toBe('PROPFIND');
    expect(c.headers.get('authorization')).toBe(EXPECTED_AUTH);
    expect(c.headers.get('user-agent')).toBe('icloud-mcp-bridge/1');
    expect(c.headers.get('depth')).toBe('0');
    // Nothing else is sent.
    const names: string[] = [];
    c.headers.forEach((_v, k) => names.push(k));
    expect(names.sort()).toEqual(['authorization', 'depth', 'user-agent']);
  });

  it('accepts equivalent spellings that the URL parser maps onto a pinned host (and fetches the canonical form)', async () => {
    const r = recorder(() => ok207());
    const e = egress(r.fetch);
    for (const [input, canonical] of [
      ['https://P42-CALDAV.ICLOUD.COM/a/', 'https://p42-caldav.icloud.com/a/'],
      ['https://caldav.icloud.com:443/a/', 'https://caldav.icloud.com/a/'],
      ['https://contacts.icloud.com/a/#frag', 'https://contacts.icloud.com/a/'],
      ['https://%63aldav.icloud.com/a/', 'https://caldav.icloud.com/a/'],
      ['https:///caldav.icloud.com/a/', 'https://caldav.icloud.com/a/'],
      ['https://caldav\u3002icloud\u3002com/a/', 'https://caldav.icloud.com/a/'],
    ] as const) {
      const res = await e.davFetch(req(input));
      expect(res.finalUrl, input).toBe(canonical);
      expect(r.calls.at(-1)!.url, input).toBe(canonical);
    }
  });

  const HOSTILE_URLS: readonly string[] = [
    // suffix / prefix / look-alike tricks
    'https://caldav.icloud.com.evil.tld/', 'https://evilcaldav.icloud.com/', 'https://p1-caldav.icloud.com./',
    'https://caldav.icloud.com./', 'https://p1234-caldav.icloud.com/', 'https://px-caldav.icloud.com/',
    'https://contacts.icloud.com.evil.tld/', 'https://icloud.com/', 'https://caldav.icloud.co/', 'https://caldav.icloud.com.cn/',
    'https://imap.mail.me.com/', 'https://caldav.icloud.com%2eevil.tld/', 'https://caldav.icloud.com\u3002evil.tld/',
    // IDN / punycode look-alikes (Cyrillic а, fullwidth letters)
    'https://cаldav.icloud.com/', 'https://xn--cldav-8ve.icloud.com/', 'https://ｃaldav.icloud.com.evil.tld/',
    // ports
    'https://caldav.icloud.com:8443/', 'https://caldav.icloud.com:80/', 'https://caldav.icloud.com:444/', 'https://caldav.icloud.com:1/',
    // schemes
    'http://caldav.icloud.com/', 'ftp://caldav.icloud.com/', 'wss://caldav.icloud.com/', 'ws://caldav.icloud.com/',
    'file:///etc/passwd', 'data:text/plain,hi', 'javascript:alert(1)', 'blob:https://caldav.icloud.com/x',
    // userinfo and authority confusion
    'https://user@caldav.icloud.com/', 'https://user:pw@caldav.icloud.com/', 'https://:pw@caldav.icloud.com/',
    'https://caldav.icloud.com@evil.tld/', 'https://caldav.icloud.com:443@evil.tld/', 'https://evil.tld\\@caldav.icloud.com/',
    'https://evil.tld#@caldav.icloud.com/', 'https://evil.tld?@caldav.icloud.com/', 'https:\\\\evil.tld\\caldav.icloud.com',
    // IP literals
    'https://127.0.0.1/', 'https://17.42.0.1/', 'https://[::1]/', 'https://[::ffff:7f00:1]/', 'https://2130706433/',
    'https://0x7f000001/', 'https://0177.0.0.1/',
    // whitespace and controls (the URL parser would silently strip some of these)
    'https://cal\tdav.icloud.com/', 'https://caldav.icloud.com\n.evil.tld/', ' https://caldav.icloud.com/',
    'https://caldav.icloud.com /', 'https://caldav.icloud.com/\r\nHost: evil.tld', 'https://caldav.icloud.com/\u0000',
    'https://caldav.icloud.com/\u007f',
    // relative / malformed
    '//caldav.icloud.com/', '/123/calendars/', 'caldav.icloud.com/', '', 'https://',
    `https://caldav.icloud.com/${'a'.repeat(8200)}`,
  ];

  it.each(HOSTILE_URLS.map((u) => [JSON.stringify(u).slice(0, 80), u]))('rejects %s before any I/O and without a credential', async (_label, url) => {
    const r = recorder(() => ok207());
    const e = await caught(() => egress(r.fetch).davFetch(req(url)));
    expectBridge(e, 'internal');
    expect(r.calls).toHaveLength(0);
  });

  it('rejects a non-string URL', async () => {
    const r = recorder(() => ok207());
    expectBridge(await caught(() => egress(r.fetch).davFetch(req(42 as unknown as string))), 'internal');
    expectBridge(await caught(() => egress(r.fetch).davFetch(req({ toString: () => 'https://caldav.icloud.com/' } as unknown as string))), 'internal');
    expect(r.calls).toHaveLength(0);
  });

  it('validates the request before checking for credentials (a foreign URL is internal even with no password)', async () => {
    const r = recorder(() => ok207());
    expectBridge(await caught(() => egress(r.fetch, { APPLE_APP_PASSWORD: undefined }).davFetch(req('https://evil.tld/'))), 'internal');
    expectBridge(await caught(() => egress(r.fetch, { APPLE_APP_PASSWORD: undefined }).davFetch(req('https://caldav.icloud.com/'))), 'disabled');
    expectBridge(await caught(() => egress(r.fetch, { APPLE_APP_PASSWORD: '' }).davFetch(req('https://caldav.icloud.com/'))), 'disabled');
    expectBridge(await caught(() => egress(r.fetch, { DAV_USERNAME: undefined }).davFetch(req('https://caldav.icloud.com/'))), 'disabled');
    expect(r.calls).toHaveLength(0);
  });

  it('rejects unknown methods, services, and invalid limits', async () => {
    const r = recorder(() => ok207());
    const e = egress(r.fetch);
    const url = 'https://caldav.icloud.com/';
    for (const bad of [
      req(url, { method: 'POST' as DavHttpRequest['method'] }), req(url, { method: 'MKCOL' as DavHttpRequest['method'] }),
      req(url, { method: 'propfind' as DavHttpRequest['method'] }), req(url, { service: 'imap' as DavHttpRequest['service'] }),
      req(url, { service: '__proto__' as DavHttpRequest['service'] }), req(url, { timeoutMs: 0 }), req(url, { timeoutMs: -1 }),
      req(url, { timeoutMs: Number.NaN }), req(url, { timeoutMs: Infinity }), req(url, { maxResponseBytes: 0 }),
      req(url, { maxResponseBytes: Number.NaN }), req(url, { body: new Uint8Array(1) as unknown as string }),
    ]) {
      expectBridge(await caught(() => e.davFetch(bad)), 'internal');
    }
    expect(r.calls).toHaveLength(0);
  });
});

describe('davFetch: caller headers', () => {
  const url = 'https://caldav.icloud.com/123/';

  it.each([
    'Authorization', 'authorization', 'AUTHORIZATION', 'Host', 'Cookie', 'User-Agent', 'X-Forwarded-For', 'Content-Length',
    'Transfer-Encoding', 'Proxy-Authorization', 'Depth ', ' depth', 'depth\r\nx', 'If-Modified-Since', 'Destination', 'Overwrite',
    'X-HTTP-Method-Override', 'Connection', '__proto__', 'constructor', 'toString',
  ])('refuses a caller header named %j', async (name) => {
    const r = recorder(() => ok207());
    const headers = JSON.parse(JSON.stringify({ [name]: 'x' })) as Record<string, string>;
    expectBridge(await caught(() => egress(r.fetch).davFetch(req(url, { headers }))), 'internal');
    expect(r.calls).toHaveLength(0);
  });

  it.each([
    ['CR', 'a\rb'], ['LF', 'a\nb'], ['CRLF injection', '0\r\nAuthorization: Basic eA=='], ['NUL', 'a\u0000b'],
    ['non-Latin-1', '"€"'], ['lone surrogate', '"\ud800"'], ['non-string', 7 as unknown as string],
    ['a C0 control', 'a\u0001b'], ['DEL', 'a\u007fb'], ['vertical tab', 'a\u000bb'],
  ])('refuses a header value with %s as internal (never a network-looking failure)', async (_label, value) => {
    const r = recorder(() => ok207());
    for (const name of ['If-Match', 'Content-Type', 'Depth']) {
      expectBridge(await caught(() => egress(r.fetch).davFetch(req(url, { headers: { [name]: value } }))), 'internal');
    }
    expect(r.calls).toHaveLength(0);
  });

  it('passes the five allowed headers case-insensitively, and the credential cannot be overridden', async () => {
    const r = recorder(() => ok207());
    await egress(r.fetch).davFetch(req(url, {
      method: 'PUT',
      headers: { DEPTH: '1', 'If-Match': '"e1"', 'if-none-match': '*', 'Content-Type': 'text/calendar; charset=utf-8', Prefer: 'return=minimal' },
    }));
    const h = r.calls[0]!.headers;
    expect(h.get('depth')).toBe('1');
    expect(h.get('if-match')).toBe('"e1"');
    expect(h.get('if-none-match')).toBe('*');
    expect(h.get('content-type')).toBe('text/calendar; charset=utf-8');
    expect(h.get('prefer')).toBe('return=minimal');
    expect(h.get('authorization')).toBe(EXPECTED_AUTH);
  });
});

describe('davFetch: redirects', () => {
  const start = 'https://caldav.icloud.com/123/calendars/';

  function redirecting(locations: (string | null)[], status = 301): ReturnType<typeof recorder> {
    return recorder((_u, n) => {
      if (n < locations.length) {
        const loc = locations[n];
        const headers: Record<string, string> = loc === null || loc === undefined ? {} : { Location: loc };
        return new Response('moved', { status, headers });
      }
      return ok207();
    });
  }

  it.each([301, 302, 307, 308])('follows a %i to a re-validated pinned URL with the same method, body and credential', async (status) => {
    const r = redirecting(['https://p42-caldav.icloud.com:443/123/calendars/'], status);
    const res = await egress(r.fetch).davFetch(req(start, { method: 'REPORT', body: '<report/>' }));
    expect(res.status).toBe(207);
    expect(res.finalUrl).toBe('https://p42-caldav.icloud.com/123/calendars/');
    expect(r.calls.map((c) => [c.url, c.method, c.body])).toEqual([
      [start, 'REPORT', '<report/>'],
      ['https://p42-caldav.icloud.com/123/calendars/', 'REPORT', '<report/>'],
    ]);
    for (const c of r.calls) expect(c.headers.get('authorization')).toBe(EXPECTED_AUTH);
  });

  it('resolves a relative Location against the current URL', async () => {
    const r = redirecting(['/456/x/', '../y/']);
    const res = await egress(r.fetch).davFetch(req(start));
    expect(r.calls.map((c) => c.url)).toEqual([start, 'https://caldav.icloud.com/456/x/', 'https://caldav.icloud.com/456/y/']);
    expect(res.finalUrl).toBe('https://caldav.icloud.com/456/y/');
  });

  it.each([
    ['a foreign host', 'https://evil.tld/123/'],
    ['a protocol-relative foreign host', '//evil.tld/x'],
    ['a backslash authority', '\\\\evil.tld/x'],
    ['a suffix trick', 'https://caldav.icloud.com.evil.tld/'],
    ['a trailing-dot host', 'https://p42-caldav.icloud.com./x/'],
    ['http', 'http://caldav.icloud.com/x/'],
    ['userinfo', 'https://u:p@caldav.icloud.com/x/'],
    ['a non-default port', 'https://caldav.icloud.com:8443/x/'],
    ['an IP literal', 'https://17.0.0.1/'],
    ['a data: URL', 'data:text/plain,x'],
    ['a javascript: URL', 'javascript:alert(1)'],
    ['an unparseable URL', 'https://[zz/'],
    ['no Location header', null],
  ])('refuses a redirect to %s without sending anything there', async (_label, loc) => {
    const r = redirecting([loc]);
    expectBridge(await caught(() => egress(r.fetch).davFetch(req(start))), 'upstream_unavailable', 'redirect_rejected');
    expect(r.calls).toHaveLength(1);
    expect(r.calls[0]!.url).toBe(start);
  });

  it('follows a cross-service redirect between the two pinned DAV hosts (same credential, both pinned)', async () => {
    const r = redirecting(['https://p7-contacts.icloud.com/x/']);
    const res = await egress(r.fetch).davFetch(req(start));
    expect(res.finalUrl).toBe('https://p7-contacts.icloud.com/x/');
  });

  it('follows at most 3 redirects (4 requests), then upstream_unavailable', async () => {
    const three = redirecting(['/a/', '/b/', '/c/']);
    expect((await egress(three.fetch).davFetch(req(start))).finalUrl).toBe('https://caldav.icloud.com/c/');
    expect(three.calls).toHaveLength(4);

    const four = redirecting(['/a/', '/b/', '/c/', '/d/']);
    expectBridge(await caught(() => egress(four.fetch).davFetch(req(start))), 'upstream_unavailable', 'too_many_redirects');
    expect(four.calls).toHaveLength(4);
  });

  it('terminates a redirect loop', async () => {
    const r = recorder(() => new Response(null, { status: 302, headers: { Location: start } }));
    expectBridge(await caught(() => egress(r.fetch).davFetch(req(start))), 'upstream_unavailable', 'too_many_redirects');
    expect(r.calls).toHaveLength(4);
  });

  it.each([300, 303, 304, 305, 306])('does not follow a %i (returned as-is)', async (status) => {
    const r = recorder(() => new Response(null, { status, headers: { Location: 'https://evil.tld/' } }));
    const res = await egress(r.fetch).davFetch(req(start));
    expect(res.status).toBe(status);
    expect(r.calls).toHaveLength(1);
  });

  it('uses manual redirect mode for every request', async () => {
    const seen: (RequestInit['redirect'] | undefined)[] = [];
    const f = (async (_i: RequestInfo | URL, init?: RequestInit) => { seen.push(init?.redirect); return ok207(); }) as typeof fetch;
    await egress(f).davFetch(req(start));
    expect(seen).toEqual(['manual']);
  });
});

describe('davFetch: response caps, timeouts and failures', () => {
  const url = 'https://caldav.icloud.com/x/';

  function streamOf(chunks: Uint8Array[]): ReadableStream<Uint8Array> {
    let i = 0;
    return new ReadableStream<Uint8Array>({
      pull(c) {
        const next = chunks[i++];
        if (next === undefined) c.close();
        else c.enqueue(next);
      },
    });
  }

  it('refuses a declared Content-Length over the cap without reading the body', async () => {
    let pulled = 0;
    const body = new ReadableStream<Uint8Array>({ pull(c) { pulled++; c.enqueue(new Uint8Array(10)); } });
    const r = recorder(() => new Response(body, { status: 200, headers: { 'Content-Length': '2048' } }));
    expectBridge(await caught(() => egress(r.fetch).davFetch(req(url, { maxResponseBytes: 1024 }))), 'too_large', 'dav_response');
    expect(pulled).toBeLessThanOrEqual(1);
  });

  it('aborts a streamed body past the cap even when Content-Length lies or is absent', async () => {
    const big = (): ReadableStream<Uint8Array> => streamOf(Array.from({ length: 50 }, () => new Uint8Array(100).fill(65)));
    for (const headers of [{}, { 'Content-Length': '10' }, { 'Content-Length': 'abc' }] as Record<string, string>[]) {
      const r = recorder(() => new Response(big(), { status: 207, headers }));
      expectBridge(await caught(() => egress(r.fetch).davFetch(req(url, { maxResponseBytes: 1024 }))), 'too_large', 'dav_response');
    }
  });

  it('accepts a body of exactly the cap and decodes UTF-8 split across chunks', async () => {
    const euro = new TextEncoder().encode('€'); // 3 bytes
    const chunks = [new Uint8Array([65, euro[0]!]), new Uint8Array([euro[1]!]), new Uint8Array([euro[2]!, 66])];
    const r = recorder(() => new Response(streamOf(chunks), { status: 200 }));
    const res = await egress(r.fetch).davFetch(req(url, { maxResponseBytes: 5 }));
    expect(res.body).toBe('A€B');
  });

  it('treats a redirect body as discarded (it never counts toward the cap)', async () => {
    const r = recorder((_u, n) => (n === 0
      ? new Response('x'.repeat(5000), { status: 301, headers: { Location: '/y/' } })
      : new Response('ok', { status: 200 })));
    expect((await egress(r.fetch).davFetch(req(url, { maxResponseBytes: 10 }))).body).toBe('ok');
  });

  it('maps a thrown fetch to upstream_unavailable{network}, never leaking its message', async () => {
    const f = (async () => { throw new TypeError(`connect to caldav.icloud.com failed with ${TEST_PASSWORD}`); }) as typeof fetch;
    expectBridge(await caught(() => egress(f).davFetch(req(url))), 'upstream_unavailable', 'network');
  });

  it('aborts a hanging request at timeoutMs', async () => {
    const f = ((_i: RequestInfo | URL, init?: RequestInit) => new Promise<Response>((_res, rej) => {
      init?.signal?.addEventListener('abort', () => rej(new DOMException('aborted', 'AbortError')));
    })) as typeof fetch;
    const t0 = Date.now();
    expectBridge(await caught(() => egress(f).davFetch(req(url, { timeoutMs: 60 }))), 'upstream_unavailable', 'timeout');
    expect(Date.now() - t0).toBeLessThan(2_000);
  });

  it('aborts a body that stalls mid-stream at timeoutMs (the deadline covers the body too)', async () => {
    const f = ((_i: RequestInfo | URL, init?: RequestInit) => {
      const body = new ReadableStream<Uint8Array>({
        start(c) {
          c.enqueue(new Uint8Array([60]));
          init?.signal?.addEventListener('abort', () => c.error(new DOMException('aborted', 'AbortError')));
        },
      });
      return Promise.resolve(new Response(body, { status: 207 }));
    }) as typeof fetch;
    expectBridge(await caught(() => egress(f).davFetch(req(url, { timeoutMs: 60 }))), 'upstream_unavailable', 'timeout');
  });

  it('passes the same abort signal to every hop of a redirect chain', async () => {
    const r = recorder((_u, n) => (n === 0 ? new Response(null, { status: 307, headers: { Location: '/z/' } }) : ok207()));
    await egress(r.fetch).davFetch(req(url));
    expect(r.calls[0]!.signal).not.toBeNull();
    expect(r.calls[1]!.signal).toBe(r.calls[0]!.signal);
  });

  it('never calls the real network when an impl is injected, and production construction needs no impl', () => {
    const e = testEnv();
    expect(typeof createEgress(e, parseConfig(e)).davFetch).toBe('function');
    expect(typeof createEgress(e, parseConfig(e), { fetch: noNetworkFetch }).openTcp).toBe('function');
  });
});

describe('openTcp', () => {
  function transport(opened: Promise<void>): ByteTransport & { closedCount: number } {
    const t = {
      readable: new ReadableStream<Uint8Array>(), writable: new WritableStream<Uint8Array>(),
      opened, closed: new Promise<void>(() => undefined), closedCount: 0,
      close: async () => { t.closedCount++; },
    };
    opened.catch(() => undefined);
    return t;
  }

  it.each(['imap', 'smtp'] as const)('connects %s only to its hard-coded target', async (svc) => {
    const conn = new ScriptedConnector([[]]);
    const t = await egress(noNetworkFetch, {}, conn.connect).openTcp(svc, 1_000);
    expect(t).toBe(conn.transports[0]);
    expect(conn.calls).toEqual([{ hostname: TCP_TARGETS[svc].hostname, port: TCP_TARGETS[svc].port, secureTransport: TCP_TARGETS[svc].secureTransport }]);
  });

  it('no env var can redirect a TCP target', async () => {
    const conn = new ScriptedConnector([[]]);
    const hostile = { IMAP_HOST: 'evil.tld', IMAP_PORT: '25', SMTP_HOST: 'evil.tld', PUBLIC_HOSTNAME: 'evil.tld' } as Partial<Env>;
    await egress(noNetworkFetch, hostile, conn.connect).openTcp('imap', 1_000);
    expect(conn.calls[0]).toMatchObject({ hostname: 'imap.mail.me.com', port: 993 });
  });

  it.each(['pop3', 'IMAP', '__proto__', 'constructor', 'toString', ''])('refuses service %j without connecting', async (svc) => {
    const conn = new ScriptedConnector([]);
    expectBridge(await caught(() => egress(noNetworkFetch, {}, conn.connect).openTcp(svc as 'imap', 1_000)), 'internal');
    expect(conn.calls).toHaveLength(0);
  });

  it.each([0, -5, Number.NaN, Infinity])('refuses timeout %s', async (ms) => {
    const conn = new ScriptedConnector([]);
    expectBridge(await caught(() => egress(noNetworkFetch, {}, conn.connect).openTcp('imap', ms)), 'internal');
    expect(conn.calls).toHaveLength(0);
  });

  it('retries a failure before `opened` up to 3 attempts in total, closing each failed transport', async () => {
    vi.spyOn(Math, 'random').mockReturnValue(0);
    const made: ReturnType<typeof transport>[] = [];
    const connect: ConnectFn = () => {
      const t = transport(made.length < 2 ? Promise.reject(new Error(`refused ${TEST_PASSWORD}`)) : Promise.resolve());
      made.push(t);
      return t;
    };
    const t = await egress(noNetworkFetch, {}, connect).openTcp('smtp', 5_000);
    expect(t).toBe(made[2]);
    expect(made.map((m) => m.closedCount)).toEqual([1, 1, 0]);
  });

  it('gives up after 3 attempts with upstream_unavailable{connect_failed}', async () => {
    vi.spyOn(Math, 'random').mockReturnValue(0);
    let n = 0;
    const connect: ConnectFn = () => { n++; throw new Error(`socket error ${TEST_PASSWORD}`); };
    expectBridge(await caught(() => egress(noNetworkFetch, {}, connect).openTcp('imap', 5_000)), 'upstream_unavailable', 'connect_failed');
    expect(n).toBe(3);
  });

  it('times out a connection whose `opened` never settles and closes it', async () => {
    const made: ReturnType<typeof transport>[] = [];
    const connect: ConnectFn = () => { const t = transport(new Promise<void>(() => undefined)); made.push(t); return t; };
    const t0 = Date.now();
    expectBridge(await caught(() => egress(noNetworkFetch, {}, connect).openTcp('imap', 80)), 'upstream_unavailable', 'connect_timeout');
    expect(Date.now() - t0).toBeLessThan(2_000);
    expect(made.length).toBeGreaterThanOrEqual(1);
    for (const m of made) expect(m.closedCount).toBe(1);
  });
});

// =====================================================================================================================
// S5a: a login object decides host AND password (rules R1 to R5 and R12)

const PROVIDER_PW = 'fake-provider-pw-do-not-log-1';
const provider = (over: Partial<ProviderEndpoints> = {}, account = 'fastmail'): PasswordOwner => ({
  account,
  endpoints: {
    kind: 'standard', user: 'alice@example.org', smtpUser: null,
    mail: { imapHost: 'mail.example.org', smtpHost: 'smtp.example.org', smtpPort: 465 },
    calendar: { root: 'https://dav.example.net/', hosts: ['dav2.example.net'] },
    contacts: { root: 'https://cards.example.net/book/', hosts: [] }, ...over,
  },
});

/** An egress whose secrets broker reaches `state`, which holds `password` sealed for `sealedFor`. */
async function loginEgress(fetchImpl: typeof fetch, o: { sealedFor?: PasswordOwner; password?: string; env?: Partial<Env>; connect?: ConnectFn } = {}):
Promise<{ e: Egress; state: FakeState }> {
  const state = new FakeState();
  const env = testEnv({ ...linkedEnvFor(state), ...o.env });
  if (o.sealedFor !== undefined) {
    await state.secretPut(await accountPasswordRefOf(o.sealedFor), await sealAccountPassword(env, o.password ?? PROVIDER_PW, o.sealedFor));
  }
  state.calls.length = 0;
  return { e: createEgress(env, parseConfig(env), { fetch: fetchImpl, connect: o.connect ?? noNetworkConnect }), state };
}
const basicOf = (user: string, pw: string): string => `Basic ${btoa(`${user}:${pw}`)}`;

describe('openTcp with a login (R1, R2, R4)', () => {
  it('opens exactly the account\'s own servers, on 993 and 465 with TLS from the start or 587 for STARTTLS', async () => {
    const c = new ScriptedConnector([[], [], []]);
    const { e } = await loginEgress(noNetworkFetch, { connect: c.connect });
    await e.openTcp('imap', 1_000, provider());
    await e.openTcp('smtp', 1_000, provider());
    await e.openTcp('smtp', 1_000, provider({ mail: { imapHost: 'mail.example.org', smtpHost: 'smtp.example.org', smtpPort: 587 } }));
    expect(c.calls).toEqual([
      { hostname: 'mail.example.org', port: 993, secureTransport: 'on' },
      { hostname: 'smtp.example.org', port: 465, secureTransport: 'on' },
      { hostname: 'smtp.example.org', port: 587, secureTransport: 'starttls' },
    ]);
  });

  it('an Apple Account, the panel\'s iCloud login and no login at all: iCloud\'s pinned servers, whatever the object says', async () => {
    const c = new ScriptedConnector([[], [], [], [], [], []]);
    const { e } = await loginEgress(noNetworkFetch, { connect: c.connect });
    const second = provider({ kind: 'icloud', mail: { imapHost: 'mail.example.org', smtpHost: 'smtp.example.org', smtpPort: 465 } }, 'second');
    for (const login of [undefined, ICLOUD_PANEL_LOGIN, second]) {
      if (login === undefined) {
        await e.openTcp('imap', 1_000);
        await e.openTcp('smtp', 1_000);
      } else {
        await e.openTcp('imap', 1_000, login);
        await e.openTcp('smtp', 1_000, login);
      }
    }
    expect(c.calls).toEqual([0, 1, 2].flatMap(() => [{ ...TCP_TARGETS.imap }, { ...TCP_TARGETS.smtp }]));
  });

  it('refuses, before any socket, a host that may not be a provider, another port, and an object that is no login', async () => {
    const c = new ScriptedConnector([]);
    const { e } = await loginEgress(noNetworkFetch, { connect: c.connect });
    const mail = (imapHost: string, smtpPort: number = 465): PasswordOwner =>
      provider({ mail: { imapHost, smtpHost: imapHost, smtpPort: smtpPort as 465 } });
    // bridge.test is this deployment's own host name.
    for (const h of ['127.0.0.1', '0x7f.1', 'localhost', 'a.local', 'x.internal', 'bridge.test', 'a.bridge.test', 'x.workers.dev', 'mail.example.org:25', 'u@mail.example.org',
      'imap.mail.me.com', 'p42-caldav.icloud.com', 'graph.microsoft.com', 'gmail.googleapis.com', 'xn--mail-9na.example.org', 'MAIL.example.org', '', 'mail']) {
      expectBridge(await caught(() => e.openTcp('imap', 1_000, mail(h))), 'internal');
      expectBridge(await caught(() => e.openTcp('smtp', 1_000, mail(h))), 'internal');
    }
    for (const port of [25, 143, 993, 2525, 0]) expectBridge(await caught(() => e.openTcp('smtp', 1_000, mail('smtp.example.org', port))), 'internal');
    for (const bad of [null, {}, 'mail.example.org', { account: 'x', endpoints: null }, { account: 'x', endpoints: { kind: 'other' } }]) {
      expectBridge(await caught(() => e.openTcp('imap', 1_000, bad as unknown as PasswordOwner)), 'internal');
    }
    expectBridge(await caught(() => e.openTcp('imap', 1_000, provider({ mail: null }))), 'internal');
    expect(c.calls).toEqual([]);
  });

  it('STARTTLS is asked for without options: the runtime then checks the certificate against the host connect() was given', () => {
    // Cloudflare documents startTls({ expectedServerHostname }) as not supported, and the runtime has a switch that makes it throw.
    const src = Object.values(import.meta.glob('/src/core/egress.ts', { query: '?raw', import: 'default', eager: true }))[0]!;
    const code = src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '');
    expect(code.match(/socket\.startTls\([^)]*\)/g)).toEqual(['socket.startTls()']);
    expect(code).not.toContain('expectedServerHostname');
  });
});

describe('davFetch with a login (R1, R3, R4, R12)', () => {
  it('sends the account\'s own user and password to its own hosts of that service, and reads the password once per request object', async () => {
    const r = recorder(() => ok207());
    const login = provider();
    const { e, state } = await loginEgress(r.fetch, { sealedFor: login });
    for (const url of ['https://dav.example.net/cal/', 'https://dav2.example.net/x/', 'https://dav.example.net:443/y/']) await e.davFetch(req(url, { login }));
    await e.davFetch(req('https://cards.example.net/book/', { login, service: 'carddav' }));
    expect(r.calls.map((c) => c.headers.get('authorization'))).toEqual(Array(4).fill(basicOf('alice@example.org', PROVIDER_PW)));
    expect(state.callCount('secretGet')).toBe(1);
  });

  it('refuses any other host, port, scheme or service before the password is read, and without a request', async () => {
    const login = provider();
    const { e, state } = await loginEgress(noNetworkFetch, { sealedFor: login });
    for (const url of ['https://caldav.icloud.com/', 'https://evil.example/', 'https://dav.example.net.evil.example/', 'https://xdav.example.net/',
      'https://cards.example.net/book/', 'https://mail.example.org/', 'http://dav.example.net/', 'https://dav.example.net:8443/', 'https://u:p@dav.example.net/']) {
      expectBridge(await caught(() => e.davFetch(req(url, { login }))), 'internal');
    }
    expectBridge(await caught(() => e.davFetch(req('https://dav.example.net/', { login, service: 'carddav' }))), 'internal');
    expectBridge(await caught(() => e.davFetch(req('https://dav.example.net/', { login: provider({ calendar: null }) }))), 'internal');
    // A stored host that may not be a provider's is refused again here (this deployment's own name; Apple's for a standard account).
    for (const h of ['bridge.test', 'caldav.icloud.com', '127.0.0.1']) {
      const own = provider({ calendar: { root: `https://${h}/`, hosts: [h] } });
      expectBridge(await caught(() => e.davFetch(req(`https://${h}/`, { login: own }))), 'internal');
    }
    expectBridge(await caught(() => e.davFetch(req('https://dav.example.net/', { login: null as unknown as PasswordOwner }))), 'internal');
    expect(state.callCount('secretGet')).toBe(0);
  });

  it('a password sealed for other servers, another user or another account does not open: disabled, nothing sent', async () => {
    const login = provider();
    for (const other of [
      provider({ calendar: { root: 'https://old.example.net/', hosts: [] } }), provider({ user: 'bob@example.org' }), provider({}, 'other'),
      provider({ mail: { imapHost: 'mail.example.org', smtpHost: 'smtp.example.org', smtpPort: 587 } }),
    ]) {
      const { e } = await loginEgress(noNetworkFetch, { sealedFor: other });
      expectBridge(await caught(() => e.davFetch(req('https://dav.example.net/', { login }))), 'disabled', 'account_password_missing');
    }
    const { e } = await loginEgress(noNetworkFetch);
    expectBridge(await caught(() => e.davFetch(req('https://dav.example.net/', { login }))), 'disabled', 'account_password_missing');
  });

  it('the panel\'s iCloud password: iCloud\'s hosts, the deployment\'s user name, and never the Worker secret instead', async () => {
    const r = recorder(() => ok207());
    const set = await loginEgress(r.fetch, { sealedFor: ICLOUD_PANEL_LOGIN, password: 'fake-panel-icloud-pw' });
    await set.e.davFetch(req('https://p42-caldav.icloud.com/1/', { login: ICLOUD_PANEL_LOGIN }));
    await set.e.davFetch(req('https://p42-caldav.icloud.com/1/'));
    expect(r.calls.map((c) => c.headers.get('authorization'))).toEqual([basicOf('owner@example.com', 'fake-panel-icloud-pw'), EXPECTED_AUTH]);
    const { e } = await loginEgress(noNetworkFetch);
    expectBridge(await caught(() => e.davFetch(req('https://caldav.icloud.com/', { login: ICLOUD_PANEL_LOGIN }))), 'disabled', 'account_password_missing');
    expectBridge(await caught(() => e.davFetch(req('https://dav.example.net/', { login: ICLOUD_PANEL_LOGIN }))), 'internal');
  });

  it('a state failure is refused and not kept: the next request reads again', async () => {
    const r = recorder(() => ok207());
    const login = provider();
    const { e, state } = await loginEgress(r.fetch, { sealedFor: login });
    state.failNext('secretGet', 1);
    expectBridge(await caught(() => e.davFetch(req('https://dav.example.net/', { login }))), 'internal', 'state_unavailable');
    expect((await e.davFetch(req('https://dav.example.net/', { login }))).status).toBe(207);
    expect(r.calls).toHaveLength(1);
  });
});
