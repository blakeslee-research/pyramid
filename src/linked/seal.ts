// Sealing of linked-account refresh tokens, and the MAC of the account-linking flow (DESIGN §14.3). Both keys are
// derived (HKDF-SHA-256) from the LINKED_TOKEN_KEY Worker secret, which is read only here; the Durable Object only ever
// holds sealed values. A rotated or missing LINKED_TOKEN_KEY makes every stored token unreadable: the owner re-links.
import { setupTokenStrength, type LinkedProvider } from '../core/config';
import { b64urlDecode, b64urlEncode } from '../core/crypto';
import type { Env } from '../core/env';

/** LINKED_TOKEN_KEY follows the SETUP_TOKEN strength rule (config.ts raises linked_token_key_missing otherwise). */
function setupTokenStrengthIsStrong(v: unknown): v is string {
  return setupTokenStrength(v) === 'strong';
}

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
  const secret = env.LINKED_TOKEN_KEY;
  if (!setupTokenStrengthIsStrong(secret)) return null;
  const ikm = await crypto.subtle.importKey('raw', fresh(encoder.encode(secret)), 'HKDF', false, ['deriveKey']);
  const params = { name: 'HKDF', hash: 'SHA-256', salt: SALT, info: fresh(encoder.encode(`${purpose}-v1`)) };
  return purpose === 'seal'
    ? crypto.subtle.deriveKey(params, ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
    : crypto.subtle.deriveKey(params, ikm, { name: 'HMAC', hash: 'SHA-256', length: 256 }, false, ['sign']);
}

/** Additional data: a sealed token opens only for the provider and address it was sealed for. */
function aad(provider: LinkedProvider, address: string): Uint8Array<ArrayBuffer> {
  return fresh(encoder.encode(`linked:${provider}:${address}`));
}

/** 's1.' + b64url(12-byte IV) + '.' + b64url(AES-GCM ciphertext and tag). Throws when it cannot seal. */
export async function sealToken(env: Env, provider: LinkedProvider, address: string, token: string): Promise<string> {
  if (typeof token !== 'string' || !TOKEN_RE.test(token)) throw new Error('seal: token');
  const key = await derive(env, 'seal');
  if (key === null) throw new Error('seal: key');
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad(provider, address) }, key, fresh(encoder.encode(token)));
  return `s1.${b64urlEncode(iv)}.${b64urlEncode(new Uint8Array(ct))}`;
}

/** The token, or null when it cannot be opened (no key, another key, another provider or address, tampering). */
export async function openToken(env: Env, provider: LinkedProvider, address: string, sealed: string): Promise<string | null> {
  const m = typeof sealed === 'string' ? SEALED_RE.exec(sealed) : null;
  if (m === null) return null;
  const key = await derive(env, 'seal');
  if (key === null) return null;
  try {
    const iv = fresh(b64urlDecode(m[1]!));
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad(provider, address) }, key, fresh(b64urlDecode(m[2]!)));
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
