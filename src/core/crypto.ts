// WebCrypto helpers (DESIGN §5.1). Runs in workerd and Node 22 (globalThis.crypto).

const encoder = new TextEncoder();

function toBytes(d: string | Uint8Array): Uint8Array<ArrayBuffer> {
  const src = typeof d === 'string' ? encoder.encode(d) : d;
  const copy = new Uint8Array(src.byteLength);
  copy.set(src);
  return copy;
}

function hex(buf: ArrayBuffer): string {
  const b = new Uint8Array(buf);
  let s = '';
  for (const x of b) s += x.toString(16).padStart(2, '0');
  return s;
}

export async function sha256Hex(d: string | Uint8Array): Promise<string> {
  return hex(await crypto.subtle.digest('SHA-256', toBytes(d)));
}

/** `bytes` random bytes, base64url without padding. */
export function randomToken(bytes = 32): string {
  if (!Number.isInteger(bytes) || bytes < 1 || bytes > 1024) throw new RangeError('randomToken: bytes');
  const b = new Uint8Array(bytes);
  crypto.getRandomValues(b);
  return b64urlEncode(b);
}

/** Constant-time string comparison: HMAC both with a fresh random key, then compare the digests. */
export async function timingSafeEqualStr(a: string, b: string): Promise<boolean> {
  const keyBytes = new Uint8Array(32);
  crypto.getRandomValues(keyBytes);
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const [ma, mb] = await Promise.all([
    crypto.subtle.sign('HMAC', key, toBytes(String(a))),
    crypto.subtle.sign('HMAC', key, toBytes(String(b))),
  ]);
  const x = new Uint8Array(ma);
  const y = new Uint8Array(mb);
  let diff = x.length ^ y.length;
  for (let i = 0; i < x.length && i < y.length; i++) diff |= (x[i] ?? 0) ^ (y[i] ?? 0);
  return diff === 0;
}

const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const B64URL_INV: Int16Array = (() => {
  const t = new Int16Array(128).fill(-1);
  for (let i = 0; i < B64URL.length; i++) t[B64URL.charCodeAt(i)] = i;
  return t;
})();

/** base64url without padding; strings are UTF-8 encoded first. */
export function b64urlEncode(d: Uint8Array | string): string {
  const b = typeof d === 'string' ? encoder.encode(d) : d;
  let out = '';
  let i = 0;
  for (; i + 2 < b.length; i += 3) {
    const n = ((b[i] ?? 0) << 16) | ((b[i + 1] ?? 0) << 8) | (b[i + 2] ?? 0);
    out += B64URL[(n >> 18) & 63]! + B64URL[(n >> 12) & 63]! + B64URL[(n >> 6) & 63]! + B64URL[n & 63]!;
  }
  const rem = b.length - i;
  if (rem === 1) {
    const n = (b[i] ?? 0) << 16;
    out += B64URL[(n >> 18) & 63]! + B64URL[(n >> 12) & 63]!;
  } else if (rem === 2) {
    const n = ((b[i] ?? 0) << 16) | ((b[i + 1] ?? 0) << 8);
    out += B64URL[(n >> 18) & 63]! + B64URL[(n >> 12) & 63]! + B64URL[(n >> 6) & 63]!;
  }
  return out;
}

/** Strict base64url decode (no padding, no other characters); throws TypeError on malformed input. */
export function b64urlDecode(s: string): Uint8Array {
  if (typeof s !== 'string' || s.length % 4 === 1) throw new TypeError('b64urlDecode: invalid input');
  const out = new Uint8Array(Math.floor((s.length * 3) / 4));
  let o = 0;
  let acc = 0;
  let bits = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    const v = c < 128 ? (B64URL_INV[c] ?? -1) : -1;
    if (v < 0) throw new TypeError('b64urlDecode: invalid input');
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (acc >> bits) & 0xff;
      acc &= (1 << bits) - 1;
    }
  }
  // Non-canonical trailing bits are rejected so every id has exactly one encoding.
  if ((acc & ((1 << bits) - 1)) !== 0) throw new TypeError('b64urlDecode: invalid input');
  return out.subarray(0, o);
}
