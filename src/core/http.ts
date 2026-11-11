// Response helpers and base headers (DESIGN §3, §5.1, SEC-10, SEC-32).
import { randomToken } from './crypto';

const BASE_HEADERS: readonly (readonly [string, string])[] = [
  ['Cache-Control', 'no-store'],
  ['X-Content-Type-Options', 'nosniff'],
  ['Referrer-Policy', 'no-referrer'],
];

export function baseHeaders(): Headers {
  const h = new Headers();
  for (const [k, v] of BASE_HEADERS) h.set(k, v);
  return h;
}

function applyBase(h: Headers): void {
  const cors: string[] = [];
  h.forEach((_v, k) => { if (k.toLowerCase().startsWith('access-control-')) cors.push(k); });
  for (const k of cors) h.delete(k);
  for (const [k, v] of BASE_HEADERS) h.set(k, v);
}

/**
 * Adds the base headers and removes every `Access-Control-*` header. Copies the response when its
 * headers are immutable (e.g. `Response.redirect`, provider or fetch responses).
 */
export function withBaseHeaders(r: Response): Response {
  try {
    applyBase(r.headers);
    return r;
  } catch {
    const copy = new Response(r.body, { status: r.status, statusText: r.statusText, headers: new Headers(r.headers) });
    applyBase(copy.headers);
    return copy;
  }
}

const HTML_ESCAPES: Readonly<Record<string, string>> = {
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '/': '&#x2F;', '`': '&#96;',
};

/** Escapes & < > " ' / ` for HTML text and quoted attribute contexts. */
export function htmlEscape(s: string): string {
  return String(s).replace(/[&<>"'/`]/g, (c) => HTML_ESCAPES[c] ?? c);
}

function mergeExtra(h: Headers, extra: HeadersInit | undefined): void {
  if (extra === undefined) return;
  new Headers(extra).forEach((v, k) => {
    if (k.toLowerCase() === 'set-cookie') return; // handled below so multiple cookies survive
    h.set(k, v);
  });
  const src = new Headers(extra);
  const cookies = typeof src.getSetCookie === 'function' ? src.getSetCookie() : [];
  for (const c of cookies) h.append('Set-Cookie', c);
}

export function jsonResponse(status: number, body: unknown, extra?: HeadersInit): Response {
  const h = baseHeaders();
  mergeExtra(h, extra);
  h.set('Content-Type', 'application/json; charset=utf-8');
  applyBase(h);
  return new Response(JSON.stringify(body), { status, headers: h });
}

export function textResponse(status: number, text: string): Response {
  const h = baseHeaders();
  h.set('Content-Type', 'text/plain; charset=utf-8');
  return new Response(text, { status, headers: h });
}

/** SEC-10 Content-Security-Policy for a page using `nonce`. */
export function cspFor(nonce: string): string {
  return `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`;
}

/**
 * HTML page with the SEC-10 CSP and `X-Frame-Options: DENY`. `extra.headers` are merged first
 * (keeping every `Set-Cookie`); our CSP, frame options, content type and base headers always win.
 */
export function htmlResponse(html: string, nonce: string, extra?: { status?: number; headers?: HeadersInit }): Response {
  if (!/^[A-Za-z0-9_-]{8,128}$/.test(nonce)) throw new TypeError('htmlResponse: invalid nonce');
  const h = baseHeaders();
  mergeExtra(h, extra?.headers);
  h.set('Content-Security-Policy', cspFor(nonce));
  h.delete('Content-Security-Policy-Report-Only');
  h.set('X-Frame-Options', 'DENY');
  h.set('Content-Type', 'text/html; charset=utf-8');
  applyBase(h);
  return new Response(html, { status: extra?.status ?? 200, headers: h });
}

/** A fresh CSP nonce (16 random bytes, base64url). */
export function newNonce(): string {
  return randomToken(16);
}
