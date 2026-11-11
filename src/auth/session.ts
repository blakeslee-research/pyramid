// Owner session and CSRF (DESIGN §5.1, SEC-9).
// - Cookie `__Host-owner=<32 random bytes, base64url>; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=600`.
// - The Durable Object stores only sha256(token) and sha256(csrf); a fresh token is minted at every login, so a
//   value supplied by a client is never adopted (fixation resistance).
// - The CSRF token is HMAC-SHA256(key = session token, 'owner-csrf-v1'): pages can embed it on every render
//   without storing a plaintext copy, and it dies with the session. Owner POSTs also require Origin = cfg.origin.
// - Each rendered owner page also carries a single-use ACTION token (review: resubmission). It is a random nonce plus
//   a tag (HMAC under a key derived from the session token), checked on POST and then claimed once in the DO, so a
//   reloaded result page or a stale form cannot repeat an action (e.g. rotate the OAuth client a second time).
import type { AppDeps } from '../core/context';
import { b64urlEncode, randomToken, sha256Hex, timingSafeEqualStr } from '../core/crypto';
import { LIMITS } from '../core/limits';

export const SESSION_COOKIE = '__Host-owner';
const TOKEN_RE = /^[A-Za-z0-9_-]{43}$/;
const CSRF_LABEL = 'owner-csrf-v1';
const ACTION_KEY_LABEL = 'owner-action-key-v1';
/** A 16-byte nonce and a 16-byte tag, base64url, joined by a dot. */
const ACTION_TOKEN_RE = /^[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{22}$/;

export interface OwnerSession {
  /** The CSRF token to embed in this session's forms. */
  csrf: string;
  /** sha256 of the session token (the DO key; also binds add-passkey challenges to the session). */
  tokenHash: string;
  expiresAt: number;
  /** Key of this session's action-token tags (derived from the session token; never sent to the browser). */
  actionKey: string;
}

const enc = new TextEncoder();

async function hmacBytes(keyMaterial: string, message: string): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey('raw', enc.encode(keyMaterial), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(message)));
}

async function deriveCsrf(token: string): Promise<string> {
  return b64urlEncode(await hmacBytes(token, CSRF_LABEL));
}

async function actionTag(session: Pick<OwnerSession, 'actionKey'>, nonce: string): Promise<string> {
  return b64urlEncode((await hmacBytes(session.actionKey, `owner-action:${nonce}`)).slice(0, 16));
}

/** A fresh single-use action token for the forms of one rendered owner page. */
export async function issueActionToken(session: Pick<OwnerSession, 'actionKey'>): Promise<string> {
  const nonce = randomToken(16);
  return `${nonce}.${await actionTag(session, nonce)}`;
}

/** Whether `token` was issued for this session (shape and tag, constant-time). Single use is the caller's DO claim. */
export async function verifyActionToken(token: unknown, session: Pick<OwnerSession, 'actionKey'>): Promise<boolean> {
  if (typeof token !== 'string' || !ACTION_TOKEN_RE.test(token)) return false;
  const dot = token.indexOf('.');
  return timingSafeEqualStr(token.slice(dot + 1), await actionTag(session, token.slice(0, dot)));
}

function sessionCookie(token: string): string {
  return `${SESSION_COOKIE}=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${LIMITS.sessionTtlSec}`;
}

/** Expires the session cookie in the browser. */
export function clearSessionCookie(): string {
  return `${SESSION_COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`;
}

/** Mints a new session (600 s, not sliding). */
export async function createOwnerSession(deps: AppDeps): Promise<{ setCookie: string; csrf: string }> {
  const token = randomToken(32);
  const csrf = await deriveCsrf(token);
  await deps.state.createSession(await sha256Hex(token), await sha256Hex(csrf), LIMITS.sessionTtlSec);
  return { setCookie: sessionCookie(token), csrf };
}

/** The session token from exactly one well-formed `__Host-owner` cookie; anything else is no session. */
export function readSessionToken(req: Request): string | null {
  const header = req.headers.get('Cookie');
  if (header === null) return null;
  const values: string[] = [];
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq < 0) continue;
    if (part.slice(0, eq).trim() === SESSION_COOKIE) values.push(part.slice(eq + 1).trim());
  }
  if (values.length !== 1) return null;
  const v = values[0] ?? '';
  return TOKEN_RE.test(v) ? v : null;
}

/** The live session for this request, or null (missing, malformed, unknown, expired or inconsistent). */
export async function readOwnerSession(req: Request, deps: AppDeps): Promise<OwnerSession | null> {
  const token = readSessionToken(req);
  if (token === null) return null;
  const tokenHash = await sha256Hex(token);
  const stored = await deps.state.getSession(tokenHash);
  if (stored === null || !(stored.expiresAt > deps.now())) return null;
  const csrf = await deriveCsrf(token);
  if (!(await timingSafeEqualStr(await sha256Hex(csrf), stored.csrfHash))) return null;
  return { csrf, tokenHash, expiresAt: stored.expiresAt, actionKey: b64urlEncode(await hmacBytes(token, ACTION_KEY_LABEL)) };
}

/** CSRF check for an owner POST: a session, `Origin` = cfg.origin, and a constant-time (HMAC) token compare. */
export async function verifyCsrf(token: unknown, session: OwnerSession | null, req: Request, deps: AppDeps): Promise<boolean> {
  if (session === null || typeof token !== 'string' || !TOKEN_RE.test(token)) return false;
  if (req.headers.get('Origin') !== deps.cfg.origin) return false;
  return timingSafeEqualStr(token, session.csrf);
}

/** Deletes the session named by this request's cookie, if any (logout; also before minting a new one at login). */
export async function endOwnerSession(req: Request, deps: AppDeps): Promise<void> {
  const token = readSessionToken(req);
  if (token !== null) await deps.state.deleteSession(await sha256Hex(token));
}
