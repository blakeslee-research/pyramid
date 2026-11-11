// Response helpers (DESIGN §3, §5.1, C-5, SEC-10, SEC-32): base headers always present and never overridable,
// every Access-Control-* header stripped, the SEC-10 CSP on HTML, Set-Cookie preserved.
import { describe, expect, it } from 'vitest';
import { baseHeaders, cspFor, htmlEscape, htmlResponse, jsonResponse, newNonce, textResponse, withBaseHeaders } from '../../../src/core/http';

const CSP = (n: string): string =>
  `default-src 'none'; script-src 'nonce-${n}'; style-src 'nonce-${n}'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`;

function names(h: Headers): string[] {
  const out: string[] = [];
  h.forEach((_v, k) => out.push(k));
  return out;
}

function expectBase(h: Headers): void {
  expect(h.get('cache-control')).toBe('no-store');
  expect(h.get('x-content-type-options')).toBe('nosniff');
  expect(h.get('referrer-policy')).toBe('no-referrer');
  expect(names(h).filter((n) => n.toLowerCase().startsWith('access-control-'))).toEqual([]);
}

const HOSTILE_EXTRA: [string, string][] = [
  ['Cache-Control', 'public, max-age=31536000'], ['X-Content-Type-Options', 'sniff'], ['Referrer-Policy', 'unsafe-url'],
  ['Access-Control-Allow-Origin', '*'], ['access-control-allow-credentials', 'true'], ['ACCESS-CONTROL-ALLOW-METHODS', '*'],
  ['Access-Control-Expose-Headers', '*'], ['Access-Control-Max-Age', '86400'], ['Access-Control-Allow-Headers', '*'],
];

describe('baseHeaders', () => {
  it('has exactly the three base headers, fresh each time', () => {
    const h = baseHeaders();
    expect(names(h).sort()).toEqual(['cache-control', 'referrer-policy', 'x-content-type-options']);
    expectBase(h);
    h.set('Cache-Control', 'public');
    expect(baseHeaders().get('cache-control')).toBe('no-store');
  });
});

describe('withBaseHeaders', () => {
  it('adds the base headers, overrides conflicting ones, and strips every Access-Control-* header', () => {
    const r = withBaseHeaders(new Response('x', { status: 201, headers: [...HOSTILE_EXTRA, ['X-Other', 'kept']] }));
    expect(r.status).toBe(201);
    expectBase(r.headers);
    expect(r.headers.get('x-other')).toBe('kept');
  });

  it('copies a response whose headers are immutable, preserving status and body', async () => {
    const red = Response.redirect('https://claude.ai/cb?code=1', 302);
    const r = withBaseHeaders(red);
    expect(r.status).toBe(302);
    expect(r.headers.get('location')).toBe('https://claude.ai/cb?code=1');
    expectBase(r.headers);
    expect(() => red.headers.set('x', '1')).toThrow(); // the original really was immutable
  });

  it('preserves multiple Set-Cookie headers', () => {
    const h = new Headers();
    h.append('Set-Cookie', 'a=1; Path=/');
    h.append('Set-Cookie', 'b=2; Path=/');
    const r = withBaseHeaders(new Response(null, { status: 204, headers: h }));
    expect(r.headers.getSetCookie()).toEqual(['a=1; Path=/', 'b=2; Path=/']);
  });

  it('is idempotent', () => {
    const r = withBaseHeaders(withBaseHeaders(new Response('x')));
    expectBase(r.headers);
    expect(r.headers.get('cache-control')).toBe('no-store');
  });
});

describe('jsonResponse', () => {
  it('serializes the body with the JSON content type and base headers', async () => {
    const r = jsonResponse(400, { error: 'invalid_request' });
    expect(r.status).toBe(400);
    expect(r.headers.get('content-type')).toBe('application/json; charset=utf-8');
    expectBase(r.headers);
    expect(await r.json()).toEqual({ error: 'invalid_request' });
  });

  it('extra headers cannot override base headers or the content type, and CORS headers are stripped', () => {
    const r = jsonResponse(200, {}, [...HOSTILE_EXTRA, ['Content-Type', 'text/html'], ['Retry-After', '60']]);
    expectBase(r.headers);
    expect(r.headers.get('content-type')).toBe('application/json; charset=utf-8');
    expect(r.headers.get('retry-after')).toBe('60');
  });

  it('keeps every Set-Cookie from extra', () => {
    const extra = new Headers();
    extra.append('Set-Cookie', '__Host-a=1; Secure; Path=/');
    extra.append('Set-Cookie', '__Host-b=2; Secure; Path=/');
    expect(jsonResponse(200, {}, extra).headers.getSetCookie()).toEqual(['__Host-a=1; Secure; Path=/', '__Host-b=2; Secure; Path=/']);
  });

  it('escapes nothing it should not: the body is exactly JSON.stringify', async () => {
    const body = { s: '</script><script>alert(1)</script>' };
    expect(await jsonResponse(200, body).text()).toBe(JSON.stringify(body));
  });
});

describe('textResponse', () => {
  it('is text/plain with base headers', async () => {
    const r = textResponse(404, 'Not found');
    expect(r.status).toBe(404);
    expect(r.headers.get('content-type')).toBe('text/plain; charset=utf-8');
    expectBase(r.headers);
    expect(await r.text()).toBe('Not found');
  });
});

describe('htmlResponse (SEC-10)', () => {
  const nonce = 'AbCdEfGh12345678';

  it('carries the exact CSP, X-Frame-Options DENY, HTML content type and base headers', async () => {
    const r = htmlResponse('<p>x</p>', nonce);
    expect(r.status).toBe(200);
    expect(r.headers.get('content-security-policy')).toBe(CSP(nonce));
    expect(cspFor(nonce)).toBe(CSP(nonce));
    expect(r.headers.get('x-frame-options')).toBe('DENY');
    expect(r.headers.get('content-type')).toBe('text/html; charset=utf-8');
    expectBase(r.headers);
    expect(await r.text()).toBe('<p>x</p>');
  });

  it('replaces any helper CSP/frame/content-type/base header in extra, removes report-only CSP, keeps Set-Cookie and status', () => {
    const extra = new Headers([...HOSTILE_EXTRA,
      ['Content-Security-Policy', "default-src *; script-src 'unsafe-inline'"], ['Content-Security-Policy-Report-Only', "default-src *"],
      ['X-Frame-Options', 'ALLOWALL'], ['Content-Type', 'text/plain']]);
    extra.append('Set-Cookie', '__Host-consent=abc; Secure; HttpOnly; Path=/');
    extra.append('Set-Cookie', '__Host-x=1; Secure; Path=/');
    const r = htmlResponse('<p/>', nonce, { status: 403, headers: extra });
    expect(r.status).toBe(403);
    expect(r.headers.get('content-security-policy')).toBe(CSP(nonce));
    expect(r.headers.get('content-security-policy-report-only')).toBeNull();
    expect(r.headers.get('x-frame-options')).toBe('DENY');
    expect(r.headers.get('content-type')).toBe('text/html; charset=utf-8');
    expectBase(r.headers);
    expect(r.headers.getSetCookie()).toEqual(['__Host-consent=abc; Secure; HttpOnly; Path=/', '__Host-x=1; Secure; Path=/']);
  });

  it.each(['', 'short', "abc'; script-src *", 'a b c d e f g h', 'abcdefgh\r\nX-Evil: 1', `${'a'.repeat(129)}`, "x'unsafe-inline'"])(
    'refuses a nonce %j that could break the CSP', (n) => {
      expect(() => htmlResponse('<p/>', n)).toThrow();
    },
  );
});

describe('newNonce', () => {
  it('is 22 base64url chars, unique, and accepted by htmlResponse', () => {
    const seen = new Set<string>();
    for (let i = 0; i < 200; i++) {
      const n = newNonce();
      expect(n).toMatch(/^[A-Za-z0-9_-]{22}$/);
      seen.add(n);
    }
    expect(seen.size).toBe(200);
    expect(() => htmlResponse('', newNonce())).not.toThrow();
  });
});

describe('htmlEscape', () => {
  it('escapes & < > " \' / `', () => {
    expect(htmlEscape(`&<>"'/\``)).toBe('&amp;&lt;&gt;&quot;&#39;&#x2F;&#96;');
  });

  it('neutralizes markup and attribute breakouts', () => {
    const s = htmlEscape('"><script>alert(1)</script><img src=x onerror=alert(1)> \' onfocus=\'x');
    expect(s).not.toMatch(/[<>"'`]/);
    expect(htmlEscape('&amp;')).toBe('&amp;amp;');
  });

  it('leaves other text untouched and stringifies non-strings', () => {
    expect(htmlEscape('Grüße 🙂 a=b')).toBe('Grüße 🙂 a=b');
    expect(htmlEscape(5 as unknown as string)).toBe('5');
  });
});
