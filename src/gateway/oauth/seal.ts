// Sealing of OAuth refresh tokens, and the MAC of the account-linking flow (DESIGN §14.3; GATEWAY-DESIGN §8.6, SEC-93).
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
