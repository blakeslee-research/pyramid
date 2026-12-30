// The /mcp API handler (DESIGN §2.2 steps 3–8, §9.6). The OAuth provider calls it only after validating the bearer
// token and its audience, with `ctx.props` (the grant's props) and `ctx.auth` (what the provider verified).
//
// Order: Host/Origin re-check → auth props/scope/client pin (401 invalid_token) → POST only (405) → drop
// Mcp-Session-Id (SEC-41: no session state) → normalizeMcpRequest (1 MiB cap, header repair) → a fresh SDK handler
// whose factory builds a fresh McpServer with only the effective families' tools.
//
// Run 2 (S2): after auth and the method check, the stored panel settings are read ONCE per request (loadSettings: one
// settingsGet, reused by revision) and the request's deps get `cfg = withSettings(cfg, snap)`. With an empty document
// (or PANEL_SETTINGS=off) that is the very same Config object, so nothing a client sees changes.
//
// S3: the same snapshot's `tools` view gives the request's tool surface (src/gateway/surface.ts; no `tools` section → the
// identity surface, S2's texts), with no further storage call; and a `tools/call` request's tool name (from the parsed
// body) is passed as ToolDeps.calledName, for the old-name answer only. The same snapshot's `mailFilterPresent` (a later
// step's mail filter is stored, or the settings cannot be read) becomes ToolDeps.mailFilterPresent, set only when true.
import { createMcpHandler, type AuthInfo } from '@modelcontextprotocol/server';
import { withSettings } from '../core/config';
import type { AppDeps, RequestScope } from '../core/context';
import { randomToken } from '../core/crypto';
import type { Env, ExportedHandlerWithFetch } from '../core/env';
import { jsonResponse } from '../core/http';
import type { ControlState } from '../core/state';
import { toolSurface } from '../gateway/surface';
import { loadSettings } from '../settings/store';
import { checkHostAndOrigin, MCP_MAX_BODY_BYTES, normalizeMcpRequest } from './compat';
import { buildServer, type ToolDeps } from './server';

/** The scope every bridge token must carry (A's SCOPE_MCP). */
const REQUIRED_SCOPE = 'mcp';

interface VerifiedAuth { token: string; clientId: string; scopes: string[]; expiresAt?: number }

function invalidToken(): Response {
  return jsonResponse(401, { error: 'invalid_token' }, { 'WWW-Authenticate': 'Bearer error="invalid_token"' });
}

function errName(e: unknown): string {
  return e instanceof Error ? e.constructor.name : typeof e;
}

/** Reads and checks ctx.props / ctx.auth (§2.2 step 3). Returns null on any mismatch (fail closed). */
async function verifyAuth(ctx: unknown, deps: AppDeps, scope: RequestScope): Promise<{ auth: VerifiedAuth } | { reason: string }> {
  const c = (ctx ?? {}) as { props?: unknown; auth?: unknown };
  const props = c.props as { v?: unknown } | null | undefined;
  if (props === null || typeof props !== 'object' || props.v !== 1) return { reason: 'props' };
  const a = c.auth as { token?: unknown; scope?: unknown; clientId?: unknown; expiresAt?: unknown } | null | undefined;
  if (a === null || typeof a !== 'object') return { reason: 'auth_missing' };
  if (typeof a.token !== 'string' || a.token === '') return { reason: 'token' };
  if (!Array.isArray(a.scope) || !a.scope.every((s) => typeof s === 'string') || !a.scope.includes(REQUIRED_SCOPE)) return { reason: 'scope' };
  if (typeof a.clientId !== 'string' || a.clientId === '') return { reason: 'client' };

  if (deps.cfg.oauth.mode === 'own') {
    let control: ControlState | undefined = scope.control;
    if (control === undefined) {
      control = await deps.state.getControl();
      scope.control = control;
    }
    if (control.oauthClientId === null || control.oauthClientId !== a.clientId) return { reason: 'client' };
  } else if (!deps.cfg.oauth.cimdClientIds.includes(a.clientId)) {
    return { reason: 'client' };
  }

  const expiresAt = typeof a.expiresAt === 'number' && Number.isFinite(a.expiresAt) ? a.expiresAt : undefined;
  return { auth: { token: a.token, clientId: a.clientId, scopes: [...(a.scope as string[])], ...(expiresAt !== undefined ? { expiresAt } : {}) } };
}

/** S3: the tool name of a single `tools/call` request body, or undefined (any other method, a batch, no string name). */
export function calledNameOf(parsedBody: unknown): string | undefined {
  if (parsedBody === null || typeof parsedBody !== 'object' || Array.isArray(parsedBody)) return undefined;
  const msg = parsedBody as { method?: unknown; params?: unknown };
  if (msg.method !== 'tools/call' || msg.params === null || typeof msg.params !== 'object' || Array.isArray(msg.params)) return undefined;
  const name = (msg.params as { name?: unknown }).name;
  return typeof name === 'string' ? name : undefined;
}

function withoutSessionHeader(r: Response): Response {
  if (!r.headers.has('mcp-session-id')) return r;
  const headers = new Headers(r.headers);
  headers.delete('mcp-session-id');
  return new Response(r.body, { status: r.status, statusText: r.statusText, headers });
}

export function createMcpApiHandler(deps: AppDeps, scope: RequestScope): ExportedHandlerWithFetch<Env> {
  const serve = async (req: Request, ctx: unknown): Promise<Response> => {
    const cid = scope.correlationId;
    const log = deps.log;

    const rejected = checkHostAndOrigin(req, deps.cfg);
    if (rejected !== null) {
      log.warn('auth_reject', { cid, route: '/mcp', reason: rejected.status === 403 ? 'origin' : 'host', status: rejected.status });
      return rejected;
    }

    const verified = await verifyAuth(ctx, deps, scope);
    if ('reason' in verified) {
      log.warn('auth_reject', { cid, route: '/mcp', reason: verified.reason, status: 401 });
      return invalidToken();
    }

    if (req.method !== 'POST') {
      return jsonResponse(405, { error: 'method_not_allowed' }, { Allow: 'POST' });
    }

    // SEC-41: no MCP session state; a client-sent session id is ignored.
    let request = req;
    if (req.headers.has('mcp-session-id')) {
      const headers = new Headers(req.headers);
      headers.delete('mcp-session-id');
      request = new Request(req, { headers });
    }

    const normalized = await normalizeMcpRequest(request, MCP_MAX_BODY_BYTES);
    if (normalized instanceof Response) {
      log.warn('compat', { cid, reason: normalized.status === 413 ? 'body_too_large' : 'batch_rejected', status: normalized.status });
      return normalized;
    }
    for (const adjust of normalized.adjustments) log.info('compat', { cid, adjust });

    // The stored panel settings, once per request (never throws: an unavailable store fails closed per section).
    const settings = await loadSettings(deps, cid);
    const cfg = withSettings(deps.cfg, settings);
    const requestDeps: AppDeps = cfg === deps.cfg ? deps : { ...deps, cfg };

    // One ToolDeps per request: the tool layer (src/gateway/tools.ts) keys the request's call state on it (its service
    // context and per-call deps view, built once at the first effective tool family, as the services memo was).
    // S3: the tool surface of this request's settings (memoised per view; null → the identity surface).
    const calledName = calledNameOf(normalized.parsedBody);
    // S3 rollback guard: a stored `mailFilter` section (a later step's), or settings this code cannot read, means a filter
    // this code cannot apply, so the mail tools refuse what reads or names stored mail. Set only when true: otherwise the
    // ToolDeps object is exactly as before.
    // With the store unavailable the cause is not known, so the refusal says the settings could not be read.
    const mailFilterPresent = settings.view.mailFilterPresent === true;
    const toolDeps: ToolDeps = {
      deps: requestDeps,
      scope,
      nonce: randomToken(6),
      surface: toolSurface(settings.view.tools ?? null),
      ...(calledName !== undefined ? { calledName } : {}),
      ...(mailFilterPresent ? { mailFilterPresent: true } : {}),
      ...(mailFilterPresent && settings.source === 'unavailable' ? { mailFilterUnknown: true } : {}),
    };
    const authInfo: AuthInfo = {
      token: verified.auth.token,
      clientId: verified.auth.clientId,
      scopes: verified.auth.scopes,
      ...(verified.auth.expiresAt !== undefined ? { expiresAt: verified.auth.expiresAt } : {}),
      resource: new URL(deps.cfg.resource),
    };
    // Response mode 'auto' (set explicitly so a library default change cannot alter it): one JSON body unless
    // tool code emits a message tied to the request before its result, which would turn the reply into an event
    // stream. No code under src/ does (the source-scan rule "no server-initiated MCP messages" enforces that), and
    // the library never emits one on its own, so every reply this server gives to a request stays a single JSON body
    // (the one exception is a `subscriptions/listen` stream, which the library serves as an event stream in every mode,
    // unchanged by this option). Forced 'json' gives
    // identical replies (test/unit/mcp/response-mode.test.ts) but makes the library log a warning on every handler
    // creation, i.e. on every /mcp request. Legacy-era requests go through the library's separate stateless
    // transport, which ignores this option.
    const handler = createMcpHandler(() => buildServer(toolDeps), {
      legacy: 'stateless',
      responseMode: 'auto',
      keepAliveMs: 0,
      maxRequestBodySize: MCP_MAX_BODY_BYTES,
      onerror: (e) => log.error('internal_error', { cid, route: '/mcp', errName: errName(e) }),
    });
    const res = await handler.fetch(normalized.request, { parsedBody: normalized.parsedBody, authInfo });
    return withoutSessionHeader(res);
  };

  return {
    fetch: async (req, _env, ctx) => serve(req, ctx),
  };
}
