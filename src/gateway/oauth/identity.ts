// The identity of a signed-in REST mail account (S2, plan §3.5): a STABLE id pinned inside the sealed link, never the
// address (both providers document the address as mutable and not an identifier).
//
//   Microsoft  claims from the id_token of the AUTHORIZATION-CODE exchange (TLS, client-authenticated: read without a
//              signature check, OIDC Core §3.1.3.7; a refresh-grant id_token is never read): aud = the app's client id,
//              tid and oid GUIDs. Graph GET /v1.0/me must report the same user. Pin `ms:<tid>:<oid>`. Kind: personal for
//              the personal-accounts tenant, else organisation. Authority `consumers` requires personal, `organizations`
//              requires an organisation, a GUID authority requires that tenant. Display: mail, else userPrincipalName,
//              else preferred_username.
//   Google     claims from the code-exchange id_token: aud = the client id, iss accounts.google.com (with or without
//              https://), sub of 1..255 digits. Pin `g:<sub>`. Kind organisation when `hd` is present. Display: the Gmail
//              profile's emailAddress.
// The address is never compared; loginHint only steers the provider's account picker.
import { normalizeAddress } from '../../core/address';
import type { AppDeps } from '../../core/context';
import { b64urlDecode } from '../../core/crypto';
import { LIMITS } from '../../core/limits';
import { MS_PERSONAL_TENANT, type OAuthApp, type TokenGrant } from './providers';
import { PIN_RE } from './seal';

export type AccountKind = 'personal' | 'organisation';
/** Who signed in: the pin (sealed with the link), the display address (the `links` row) and the account kind. */
export interface LinkIdentity { pin: string; address: string; kind: AccountKind }
export type IdentityRefusal = 'identity_unreadable' | 'tenant_mismatch';

const GUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const GOOGLE_SUB_RE = /^[0-9]{1,255}$/;
const GOOGLE_ISSUERS: ReadonlySet<string> = new Set(['https://accounts.google.com', 'accounts.google.com']);
/** The identity paths (read; the checked-egress decorator excludes them byte-exact). */
export const GRAPH_ME_PATH = '/v1.0/me?$select=id,mail,userPrincipalName';
export const GMAIL_PROFILE_PATH = '/gmail/v1/users/me/profile';
/** A display address: the address rule, else (a guest UPN, say) printable ASCII without space, at most 254 characters. */
const DISPLAY_RE = /^[!-~]{3,254}$/;

/** The claims of a JWT's payload, without any signature check; null when it is not a JWT with a JSON-object payload. */
export function idTokenClaims(idToken: unknown): Record<string, unknown> | null {
  if (typeof idToken !== 'string' || idToken.length > 24_576) return null;
  const parts = idToken.split('.');
  if (parts.length !== 3) return null;
  try {
    const v: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(b64urlDecode(parts[1]!.replace(/=+$/, ''))));
    return v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/** The pin of a provider's claims, or null when the claims do not carry a usable stable id. */
export function pinOf(provider: OAuthApp['provider'], claims: Record<string, unknown>): string | null {
  if (provider === 'google') {
    const sub = claims.sub;
    return typeof sub === 'string' && GOOGLE_SUB_RE.test(sub) ? `g:${sub}` : null;
  }
  const tid = claims.tid;
  const oid = claims.oid;
  if (typeof tid !== 'string' || typeof oid !== 'string' || !GUID_RE.test(tid) || !GUID_RE.test(oid)) return null;
  const pin = `ms:${tid.toLowerCase()}:${oid.toLowerCase()}`;
  return PIN_RE.test(pin) ? pin : null;
}

/** A display address from the candidates, in order: the first that is an address (normalized), else the first printable. */
function displayOf(candidates: unknown[]): string | null {
  for (const c of candidates) if (typeof c === 'string') {
    const n = normalizeAddress(c);
    if (n !== null) return n;
  }
  for (const c of candidates) if (typeof c === 'string' && DISPLAY_RE.test(c.trim())) return c.trim();
  return null;
}

function parseJson(bytes: Uint8Array): Record<string, unknown> | null {
  try {
    const v: unknown = JSON.parse(new TextDecoder('utf-8').decode(bytes));
    return v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/**
 * Whether Graph's `/me` id names the id_token's user: equal to `oid` (case-insensitive). UNCONFIRMED for personal
 * accounts, where Graph may report a 16-hex id that is the last 16 hex of `oid` (`00000000-0000-0000-xxxx-xxxxxxxxxxxx`);
 * that form is accepted for the personal-accounts tenant only.
 */
function graphIdMatches(id: unknown, oid: string, tid: string): boolean {
  if (typeof id !== 'string') return false;
  if (id.toLowerCase() === oid.toLowerCase()) return true;
  if (tid.toLowerCase() !== MS_PERSONAL_TENANT || !/^[0-9a-f]{16}$/i.test(id)) return false;
  const o = oid.toLowerCase();
  return o.startsWith('00000000-0000-0000-') && o.slice(19).replace('-', '') === id.toLowerCase();
}

/**
 * The identity of the account `grant` (an AUTHORIZATION-CODE grant) belongs to, or why it cannot be accepted. Reads the
 * grant's id_token and one identity request (Graph /me or the Gmail profile, a read through the egress pin).
 */
export async function identityOf(deps: Pick<AppDeps, 'egress'>, app: OAuthApp, grant: Pick<TokenGrant, 'accessToken' | 'idToken'>,
  timeoutMs: number = LIMITS.linkedRequestMs): Promise<LinkIdentity | { refused: IdentityRefusal }> {
  const unreadable = { refused: 'identity_unreadable' as const };
  const claims = idTokenClaims(grant.idToken);
  if (claims === null) return unreadable;
  const aud = claims.aud;
  if (app.provider === 'google') {
    if (aud !== app.clientId || typeof claims.iss !== 'string' || !GOOGLE_ISSUERS.has(claims.iss)) return unreadable;
    const pin = pinOf('google', claims);
    if (pin === null) return unreadable;
    const res = await deps.egress.linkedFetch({
      target: 'gmail', path: GMAIL_PROFILE_PATH, bearer: grant.accessToken, timeoutMs, maxResponseBytes: 64 * 1024, abilities: { write: false, send: false },
    });
    const body = res.status === 200 ? parseJson(res.bytes) : null;
    const address = body === null ? null : displayOf([body.emailAddress]);
    if (address === null) return unreadable;
    return { pin, address, kind: typeof claims.hd === 'string' && claims.hd.length > 0 ? 'organisation' : 'personal' };
  }
  if (typeof aud !== 'string' || aud.toLowerCase() !== app.clientId.toLowerCase()) return unreadable;
  const pin = pinOf('microsoft', claims);
  if (pin === null) return unreadable;
  const tid = (claims.tid as string).toLowerCase();
  const oid = (claims.oid as string).toLowerCase();
  const kind: AccountKind = tid === MS_PERSONAL_TENANT ? 'personal' : 'organisation';
  const authority = app.authority.toLowerCase();
  if ((authority === 'consumers' && kind !== 'personal') || (authority === 'organizations' && kind !== 'organisation')
    || (GUID_RE.test(authority) && authority !== tid)) {
    return { refused: 'tenant_mismatch' };
  }
  const res = await deps.egress.linkedFetch({
    target: 'graph', path: GRAPH_ME_PATH, bearer: grant.accessToken, timeoutMs, maxResponseBytes: 64 * 1024, abilities: { write: false, send: false },
  });
  const body = res.status === 200 ? parseJson(res.bytes) : null;
  if (body === null || !graphIdMatches(body.id, oid, tid)) return unreadable;
  const address = displayOf([body.mail, body.userPrincipalName, claims.preferred_username]);
  if (address === null) return unreadable;
  return { pin, address, kind };
}
