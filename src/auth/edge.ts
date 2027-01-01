// Edge guard (DESIGN §3.1): every request passes these checks, in this order, before the OAuth provider or any
// page handler runs. First match wins. Also the small request helpers shared by the browser-facing handlers.
import type { Config } from '../core/config';
import type { AppDeps, RequestScope } from '../core/context';
import { jsonResponse, textResponse } from '../core/http';
import { ipInCidrs, ipKey } from './ip';

/** Origins Claude's backend may send on provider routes besides our own (DESIGN §3.1 step 4, U-15). */
export const CLAUDE_ORIGINS: readonly string[] = Object.freeze(['https://claude.ai', 'https://claude.com']);

const PRM_PATH = '/.well-known/oauth-protected-resource';
const ASM_PATH = '/.well-known/oauth-authorization-server';

/** 404 `text/plain` "Not found" (DESIGN §3, "anything else"). */
export function notFound(): Response {
  return textResponse(404, 'Not found');
}

/** Routes served by the OAuth provider (Origin policy, step 4). The whole RFC 9728 namespace counts. */
export function isProviderRoute(path: string): boolean {
  return path === '/mcp' || path === '/token' || path === ASM_PATH || path === PRM_PATH || path.startsWith(`${PRM_PATH}/`);
}

/** `/mcp` and `/token`: IP allowlist, kill switches. */
export function isKillablePath(path: string): boolean {
  return path === '/mcp' || path === '/token';
}

function isUnder(path: string, base: string): boolean {
  return path === base || path.startsWith(`${base}/`);
}

/** Browser routes that load the control state into `scope.control` (step 7). */
export function loadsControl(path: string): boolean {
  return isUnder(path, '/authorize') || isUnder(path, '/owner');
}

/**
 * The exact shape of the tokens (and codes) our provider issues: `owner:<16-char grant id>:<32-char secret>`
 * (workers-oauth-provider 1.2.4 `isIssuedTokenFormat` with our only user id; asserted against real tokens in tests).
 */
export const ISSUED_TOKEN_RE = /^owner:[A-Za-z0-9_-]{16}:[A-Za-z0-9_-]{32}$/;

/**
 * The bearer token of `req` when it has the shape of a token our provider issues, else null. The header is parsed
 * the way the provider parses it (`Bearer`, any case, then spaces or tabs, then one token); a request without such
 * a token can never authenticate on /mcp.
 */
export function issuedBearer(req: Request): string | null {
  const header = req.headers.get('Authorization');
  if (header === null) return null;
  const token = /^Bearer[\t ]+([^\s,]+)$/i.exec(header)?.[1];
  return token !== undefined && ISSUED_TOKEN_RE.test(token) ? token : null;
}

/**
 * One coarse rate-limit charge: 429 with `Retry-After: 60` when the binding refuses `key`. A missing binding is
 * allowed (config problem `ratelimit_binding_missing`); so is a failing one: these limiters protect availability,
 * every authentication check still applies.
 */
export async function chargeRateLimit(
  limiter: RateLimit | undefined | null, key: string, deps: AppDeps, f: { cid: string; route: string; method: string; reason?: string },
): Promise<Response | null> {
  if (limiter === undefined || limiter === null) return null;
  let allowed = true;
  try {
    allowed = (await limiter.limit({ key })).success;
  } catch (e) {
    deps.log.error('rate_limited', { cid: f.cid, route: f.route, reason: 'binding_error', errName: errName(e) });
  }
  if (allowed) return null;
  deps.log.warn('rate_limited', { cid: f.cid, route: f.route, method: f.method, ...(f.reason !== undefined ? { reason: f.reason } : {}) });
  return jsonResponse(429, { error: 'rate_limited' }, { 'Retry-After': '60' });
}

export async function edgeGuard(req: Request, deps: AppDeps, scope: RequestScope): Promise<Response | null> {
  const { cfg, log } = deps;
  const cid = scope.correlationId;
  let url: URL;
  try {
    url = new URL(req.url);
  } catch {
    return notFound();
  }
  const path = url.pathname;
  const method = req.method;

  // 1. Host pin (and https only; the custom domain never serves plaintext to us legitimately).
  if (url.protocol !== 'https:' || url.host !== cfg.hostname) {
    log.warn('auth_reject', { cid, method, reason: 'host' });
    return notFound();
  }

  // 2. No CORS is offered anywhere.
  if (method === 'OPTIONS') return jsonResponse(405, { error: 'method_not_allowed' }, { Allow: 'GET, POST' });

  // 3. The provider's apiRoute also matches /mcp/<anything>; nothing lives there.
  if (path.startsWith('/mcp/')) return notFound();

  // 4. Origin policy on provider routes.
  if (isProviderRoute(path)) {
    const origin = req.headers.get('Origin');
    if (origin !== null && origin !== cfg.origin && !CLAUDE_ORIGINS.includes(origin)) {
      log.warn('auth_reject', { cid, route: path, method, reason: 'origin' });
      return jsonResponse(403, { error: 'forbidden' });
    }
  }

  // 5. In-Worker IP allowlist: /mcp and /token only, never browser-facing routes or metadata.
  if (isKillablePath(path) && cfg.ip.enforce && !ipInCidrs(scope.clientIp, cfg.ip.cidrs)) {
    log.warn('ip_reject', { cid, route: path, method, reason: scope.clientIp === null ? 'missing' : 'not_allowlisted' });
    return jsonResponse(403, { error: 'forbidden' });
  }

  // 6. Coarse rate limits (chargeRateLimit: a missing or failing binding allows). Everything but /mcp: RL_AUTH per
  //    address group (ipKey). /mcp (review R-1): only a request that can never authenticate (no bearer token of the
  //    shape our provider issues) is charged here, to RL_MCP under 'anon:' + its address group. A request carrying
  //    such a token is charged after the provider has validated it, to its grant (front.ts), so nobody without the
  //    owner's token, e.g. another customer behind Anthropic's shared egress addresses, can spend the owner's budget.
  const isMcp = path === '/mcp';
  if (!isMcp || issuedBearer(req) === null) {
    const ip = await ipKey(scope.clientIp);
    const limited = await chargeRateLimit(isMcp ? deps.env.RL_MCP : deps.env.RL_AUTH, isMcp ? `anon:${ip}` : ip, deps, { cid, route: path, method });
    if (limited !== null) {
      // Claude's requests come from addresses that all of its users share, so strangers can spend this budget. A token request
      // that names the owner's own client (a random id nobody else has) then gets a budget of its own: token-guard.ts.
      if (path !== '/token' || method !== 'POST' || cfg.oauth.mode !== 'own') return limited;
      scope.tokenLimited = limited;
    }
  }

  // 7. Kill switches for /mcp and /token; control state for the browser routes that need it.
  if (isKillablePath(path)) {
    if (cfg.disabledByEnv) {
      log.warn('kill_switch', { cid, route: path, reason: 'env' });
      return jsonResponse(503, { error: 'temporarily_unavailable' });
    }
    const control = await deps.state.getControl();
    scope.control = control;
    if (control.killSwitch) {
      log.warn('kill_switch', { cid, route: path, reason: 'soft' });
      return jsonResponse(503, { error: 'temporarily_unavailable' });
    }
  } else if (loadsControl(path)) {
    scope.control = await deps.state.getControl();
  }
  return null;
}

/** Constructor name only, for `errName` log fields. */
export function errName(e: unknown): string {
  return e instanceof Error ? e.constructor.name : typeof e;
}

// ---------------------------------------------------------------------------------------------
// Request helpers for the state-changing browser endpoints.

/** The request's `Origin` is exactly our origin. A missing Origin fails (browsers send it on every POST). */
export function isSameOrigin(req: Request, cfg: Pick<Config, 'origin'>): boolean {
  return req.headers.get('Origin') === cfg.origin;
}

/** The media type of `Content-Type` (parameters ignored) equals `type`, case-insensitively. */
export function hasMediaType(req: Request, type: string): boolean {
  const ct = req.headers.get('Content-Type');
  if (ct === null) return false;
  return (ct.split(';', 1)[0] ?? '').trim().toLowerCase() === type;
}

/** The body, or null when it exceeds `maxBytes` (declared or actual). */
export async function readBodyLimited(req: Request, maxBytes: number): Promise<Uint8Array | null> {
  const declared = req.headers.get('Content-Length');
  if (declared !== null) {
    const t = declared.trim();
    if (!/^\d{1,15}$/.test(t) || Number(t) > maxBytes) return null;
  }
  if (req.body === null) return new Uint8Array(0);
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value === undefined) continue;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let o = 0;
  for (const c of chunks) {
    out.set(c, o);
    o += c.byteLength;
  }
  return out;
}

/** Strict UTF-8 decoding: null for any invalid sequence. */
export function decodeUtf8(bytes: Uint8Array): string | null {
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(bytes);
  } catch {
    return null;
  }
}

/** Strict UTF-8 text of the body, or null when too large or not UTF-8. */
export async function readTextLimited(req: Request, maxBytes: number): Promise<string | null> {
  const bytes = await readBodyLimited(req, maxBytes);
  return bytes === null ? null : decodeUtf8(bytes);
}

export type JsonBody = { ok: true; value: Record<string, unknown> } | { ok: false; reason: 'too_large' | 'invalid' };

/** A JSON object body of at most `maxBytes`. Arrays and primitives are invalid. */
export async function readJsonObject(req: Request, maxBytes: number): Promise<JsonBody> {
  const bytes = await readBodyLimited(req, maxBytes);
  if (bytes === null) return { ok: false, reason: 'too_large' };
  const text = decodeUtf8(bytes);
  if (text === null) return { ok: false, reason: 'invalid' };
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { ok: false, reason: 'invalid' };
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return { ok: false, reason: 'invalid' };
  return { ok: true, value: parsed as Record<string, unknown> };
}

/**
 * The common gate for a same-origin JSON POST (SEC-50 and the owner/setup endpoints): `Origin` must be ours
 * (403) and `Content-Type` must be `application/json` (400). Checked before anything is read or changed.
 */
export function jsonPostGate(req: Request, cfg: Pick<Config, 'origin'>): Response | null {
  if (!isSameOrigin(req, cfg)) return jsonResponse(403, { error: 'origin_mismatch' });
  if (!hasMediaType(req, 'application/json')) return jsonResponse(400, { error: 'content_type' });
  return null;
}

/** 405 with an `Allow` header. */
export function methodNotAllowed(allow: string): Response {
  return jsonResponse(405, { error: 'method_not_allowed' }, { Allow: allow });
}
