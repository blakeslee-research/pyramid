// Sealing of OAuth refresh tokens, and the MAC of the account sign-in flow (DESIGN §14.3; GATEWAY-DESIGN §8.6, SEC-93).
// Both keys are derived (HKDF-SHA-256) from LINKED_TOKEN_KEY, which only the secrets broker reads (linkedTokenKey); the
// Durable Object only ever holds sealed values. A rotated or missing LINKED_TOKEN_KEY makes every stored token
// unreadable: the owner re-links.
//
// Pinned (test/unit/gateway/oauth/seal.test.ts): the HKDF salt, the info template `<purpose>-v1`, the two purposes and
// the `s1.` format are unchanged from DESIGN §14.3. The additional data is account-bound (P4b): a token sealed for one
// (account, provider, address) never opens for another.
import { b64urlDecode, b64urlEncode } from '../../core/crypto';
import type { Env } from '../../core/env';
import { linkedTokenKey } from '../../core/secrets';
import type { LinkProvider } from '../../core/state';

/** What a sealed token is bound to: the config account id, the provider of its link, and the linked address. */
export interface SealBinding { account: string; provider: LinkProvider; address: string }

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const SALT = encoder.encode('icloud-mcp-bridge/linked-accounts');
const SEALED_RE = /^s1\.([A-Za-z0-9_-]{16})\.([A-Za-z0-9_-]{24,16384})$/;
/** Refresh tokens are opaque printable strings; anything else is refused before sealing. */
const TOKEN_RE = /^[!-~]{8,8192}$/;

function fresh(b: Uint8Array): Uint8Array<ArrayBuffer> {
  const c = new Uint8Array(b.byteLength);
  c.set(b);
  return c;
}

/** The derived key for `purpose`, or null when LINKED_TOKEN_KEY is absent or weak (then nothing can be sealed or opened). */
async function derive(env: Env, purpose: 'seal' | 'link-state'): Promise<CryptoKey | null> {
  const secret = linkedTokenKey(env);
  if (secret === null) return null;
  const ikm = await crypto.subtle.importKey('raw', fresh(encoder.encode(secret)), 'HKDF', false, ['deriveKey']);
  const params = { name: 'HKDF', hash: 'SHA-256', salt: SALT, info: fresh(encoder.encode(`${purpose}-v1`)) };
  return purpose === 'seal'
    ? crypto.subtle.deriveKey(params, ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
    : crypto.subtle.deriveKey(params, ikm, { name: 'HMAC', hash: 'SHA-256', length: 256 }, false, ['sign']);
}

/** Additional data `link2:<account>:<provider>:<address>`. None of the three can contain ':' ambiguously before the address. */
function aad(b: SealBinding): Uint8Array<ArrayBuffer> {
  return fresh(encoder.encode(`link2:${b.account}:${b.provider}:${b.address}`));
}

/** 's1.' + b64url(12-byte IV) + '.' + b64url(AES-GCM ciphertext and tag). Throws when it cannot seal. */
export async function sealToken(env: Env, binding: SealBinding, token: string): Promise<string> {
  if (typeof token !== 'string' || !TOKEN_RE.test(token)) throw new Error('seal: token');
  const key = await derive(env, 'seal');
  if (key === null) throw new Error('seal: key');
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad(binding) }, key, fresh(encoder.encode(token)));
  return `s1.${b64urlEncode(iv)}.${b64urlEncode(new Uint8Array(ct))}`;
}

/** The token, or null when it cannot be opened (no key, another key, another binding, tampering). */
export async function openToken(env: Env, binding: SealBinding, sealed: string): Promise<string | null> {
  const m = typeof sealed === 'string' ? SEALED_RE.exec(sealed) : null;
  if (m === null) return null;
  const key = await derive(env, 'seal');
  if (key === null) return null;
  try {
    const iv = fresh(b64urlDecode(m[1]!));
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad(binding) }, key, fresh(b64urlDecode(m[2]!)));
    const token = decoder.decode(pt);
    return TOKEN_RE.test(token) ? token : null;
  } catch {
    return null;
  }
}

/** HMAC-SHA-256 (base64url, 43 chars) of `data` under the link-state key; null when LINKED_TOKEN_KEY is unusable. */
export async function linkMac(env: Env, data: string): Promise<string | null> {
  const key = await derive(env, 'link-state');
  if (key === null) return null;
  return b64urlEncode(new Uint8Array(await crypto.subtle.sign('HMAC', key, fresh(encoder.encode(data)))));
}

// ---------------------------------------------------------------------------------------------------------------------
// S2: the link3 form. A link's sealed value holds the identity pin AND the refresh token, as the JSON text
// `{"v":1,"sub":"<pin>","rt":"<refresh token>"}`, sealed with the same key (seal-v1) and the same `s1.` form as above,
// under the additional data `link3:<account>:<provider>:<appId>:<clientIdHash>`. So a link opens only for the account,
// provider and panel app (with that app's client id) it was signed in for: a changed client id, a rotated key or a row
// moved to another account never opens, and the owner removes and adds the account again. The address is display only
// and is not part of the binding. sealToken/openToken and the link2 form above are unchanged (no longer used by the vault).

/** What a link3 value is bound to. `clientIdHash`: the first 12 hex of sha256(clientId) (clientIdHash below). */
export interface LinkSealBinding { account: string; provider: LinkProvider; appId: string; clientIdHash: string }
/** The sealed content of a link: the identity pin (`ms:<tid>:<oid>` or `g:<sub>`) and the refresh token. */
export interface LinkSecret { pin: string; refreshToken: string }

/** An identity pin: Microsoft tenant id and object id (lowercase GUIDs), or a Google `sub` (1..255 digits). */
export const PIN_RE = /^(?:ms:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|g:[0-9]{1,255})$/;
const ACCOUNT_RE = /^[a-z][a-z0-9-]{1,30}$/;
const APP_RE = /^[a-z][a-z0-9-]{1,30}$/;
const HASH12_RE = /^[0-9a-f]{12}$/;

/** The first 12 hex of sha256(clientId) (UTF-8, exactly as entered): the state's `c`, the link3 AAD and the secret ref. */
export async function clientIdHash(clientId: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', fresh(encoder.encode(clientId))));
  let h = '';
  for (const b of d.subarray(0, 6)) h += b.toString(16).padStart(2, '0');
  return h;
}

/** The link3 binding of `account` signed in with `app`. */
export async function linkBindingFor(account: string, app: { id: string; provider: LinkProvider; clientId: string }): Promise<LinkSealBinding> {
  return { account, provider: app.provider, appId: app.id, clientIdHash: await clientIdHash(app.clientId) };
}

function aad3(b: LinkSealBinding): Uint8Array<ArrayBuffer> | null {
  if (!ACCOUNT_RE.test(b.account) || (b.provider !== 'microsoft' && b.provider !== 'google') || !APP_RE.test(b.appId) || !HASH12_RE.test(b.clientIdHash)) return null;
  return fresh(encoder.encode(`link3:${b.account}:${b.provider}:${b.appId}:${b.clientIdHash}`));
}

/** Seals a pin and a refresh token in the link3 form. Throws (a bare Error, no value) when it cannot seal. */
export async function sealLink(env: Env, binding: LinkSealBinding, v: LinkSecret): Promise<string> {
  if (typeof v?.pin !== 'string' || !PIN_RE.test(v.pin)) throw new Error('seal: pin');
  if (typeof v.refreshToken !== 'string' || !TOKEN_RE.test(v.refreshToken)) throw new Error('seal: token');
  const ad = aad3(binding);
  if (ad === null) throw new Error('seal: binding');
  const key = await derive(env, 'seal');
  if (key === null) throw new Error('seal: key');
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const pt = JSON.stringify({ v: 1, sub: v.pin, rt: v.refreshToken });
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: ad }, key, fresh(encoder.encode(pt)));
  return `s1.${b64urlEncode(iv)}.${b64urlEncode(new Uint8Array(ct))}`;
}

/** The pin and refresh token, or null when the value does not open (no key, another key or binding, tampering, a
 *  link2 value, or content that is not exactly the link3 JSON). */
export async function openLink(env: Env, binding: LinkSealBinding, sealed: string): Promise<LinkSecret | null> {
  const m = typeof sealed === 'string' ? SEALED_RE.exec(sealed) : null;
  if (m === null) return null;
  const ad = aad3(binding);
  if (ad === null) return null;
  const key = await derive(env, 'seal');
  if (key === null) return null;
  try {
    const iv = fresh(b64urlDecode(m[1]!));
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: ad }, key, fresh(b64urlDecode(m[2]!)));
    const v: unknown = JSON.parse(decoder.decode(pt));
    if (v === null || typeof v !== 'object' || Array.isArray(v)) return null;
    const o = v as Record<string, unknown>;
    if (Object.keys(o).length !== 3 || o.v !== 1 || typeof o.sub !== 'string' || typeof o.rt !== 'string') return null;
    if (!PIN_RE.test(o.sub) || !TOKEN_RE.test(o.rt)) return null;
    return { pin: o.sub, refreshToken: o.rt };
  } catch {
    return null;
  }
}
