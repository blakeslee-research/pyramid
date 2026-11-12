// Modified UTF-7 for IMAP mailbox names (RFC 3501 §5.1.3; DESIGN §9.1 "Quoting"). Pure, no I/O.
//
// Printable US-ASCII (0x20–0x7E) stands for itself, except '&', which is written '&-'. Every other UTF-16 code unit
// is written as modified BASE64 (',' instead of '/', no padding) between '&' and '-'. `encode` produces the
// canonical form; `decode` is strict (it rejects anything `encode` could not have produced, apart from two
// adjacent shifted runs), so callers can require `encode(decode(x)) === x`.
import { BridgeError } from '../../core/errors';

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,';
const INVERSE: Int16Array = (() => {
  const t = new Int16Array(128).fill(-1);
  for (let i = 0; i < ALPHABET.length; i++) t[ALPHABET.charCodeAt(i)] = i;
  return t;
})();

const AMP = 0x26;

/** A code unit that represents itself (printable US-ASCII; '&' is handled separately). */
function isDirect(unit: number): boolean {
  return unit >= 0x20 && unit <= 0x7e;
}

const invalidName = (): BridgeError => new BridgeError('invalid_input', { field: 'folder' });
const malformed = (): BridgeError => new BridgeError('upstream_unavailable', { reason: 'mailbox_name_invalid' });

/** BASE64 (modified alphabet, no padding) of the big-endian bytes of `units`. */
function encodeUnits(units: readonly number[]): string {
  const bytes: number[] = [];
  for (const u of units) bytes.push(u >> 8, u & 0xff);
  let out = '';
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = ((bytes[i] ?? 0) << 16) | ((bytes[i + 1] ?? 0) << 8) | (bytes[i + 2] ?? 0);
    out += ALPHABET[(n >> 18) & 63]! + ALPHABET[(n >> 12) & 63]! + ALPHABET[(n >> 6) & 63]! + ALPHABET[n & 63]!;
  }
  const rem = bytes.length - i;
  if (rem === 1) {
    const n = (bytes[i] ?? 0) << 16;
    out += ALPHABET[(n >> 18) & 63]! + ALPHABET[(n >> 12) & 63]!;
  } else if (rem === 2) {
    const n = ((bytes[i] ?? 0) << 16) | ((bytes[i + 1] ?? 0) << 8);
    out += ALPHABET[(n >> 18) & 63]! + ALPHABET[(n >> 12) & 63]! + ALPHABET[(n >> 6) & 63]!;
  }
  return out;
}

/**
 * Encodes a mailbox name (a well-formed UTF-16 string) into modified UTF-7.
 * A lone surrogate → `invalid_input{field:'folder'}`.
 */
export function encode(name: string): string {
  if (typeof name !== 'string') throw invalidName();
  let out = '';
  let i = 0;
  while (i < name.length) {
    const c = name.charCodeAt(i);
    if (c === AMP) {
      out += '&-';
      i++;
      continue;
    }
    if (isDirect(c)) {
      out += name[i];
      i++;
      continue;
    }
    const units: number[] = [];
    while (i < name.length) {
      const u = name.charCodeAt(i);
      if (isDirect(u)) break;
      if (u >= 0xd800 && u <= 0xdbff) {
        const lo = name.charCodeAt(i + 1);
        if (!(lo >= 0xdc00 && lo <= 0xdfff)) throw invalidName();
        units.push(u, lo);
        i += 2;
        continue;
      }
      if (u >= 0xdc00 && u <= 0xdfff) throw invalidName();
      units.push(u);
      i++;
    }
    out += `&${encodeUnits(units)}-`;
  }
  return out;
}

/** Decodes one shifted run (the text between '&' and '-'); throws on any non-canonical or invalid content. */
function decodeRun(run: string): string {
  let acc = 0;
  let bits = 0;
  const bytes: number[] = [];
  for (let i = 0; i < run.length; i++) {
    const code = run.charCodeAt(i);
    const v = code < 128 ? (INVERSE[code] ?? -1) : -1;
    if (v < 0) throw malformed();
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((acc >> bits) & 0xff);
      acc &= (1 << bits) - 1;
    }
  }
  // Leftover bits must be padding (fewer than 6, all zero); the bytes must form whole UTF-16 code units.
  if (bits >= 6 || acc !== 0 || bytes.length === 0 || bytes.length % 2 !== 0) throw malformed();
  let out = '';
  for (let k = 0; k < bytes.length; k += 2) {
    const unit = ((bytes[k] ?? 0) << 8) | (bytes[k + 1] ?? 0);
    // Printable US-ASCII must never be encoded (RFC 3501): it would make two spellings of one name.
    if (isDirect(unit)) throw malformed();
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = k + 3 < bytes.length ? (((bytes[k + 2] ?? 0) << 8) | (bytes[k + 3] ?? 0)) : -1;
      if (!(next >= 0xdc00 && next <= 0xdfff)) throw malformed();
      out += String.fromCharCode(unit, next);
      k += 2;
      continue;
    }
    if (unit >= 0xdc00 && unit <= 0xdfff) throw malformed();
    out += String.fromCharCode(unit);
  }
  return out;
}

/**
 * Decodes a modified UTF-7 mailbox name as received from the server.
 * Malformed input (a raw character outside printable US-ASCII, an unterminated or invalid shifted run,
 * non-zero padding bits, encoded printable ASCII, a broken surrogate pair) →
 * `upstream_unavailable{reason:'mailbox_name_invalid'}`.
 */
export function decode(wire: string): string {
  if (typeof wire !== 'string') throw malformed();
  let out = '';
  let i = 0;
  while (i < wire.length) {
    const c = wire.charCodeAt(i);
    if (!isDirect(c)) throw malformed();
    if (c !== AMP) {
      out += wire[i];
      i++;
      continue;
    }
    const end = wire.indexOf('-', i + 1);
    if (end < 0) throw malformed();
    if (end === i + 1) {
      out += '&';
      i += 2;
      continue;
    }
    out += decodeRun(wire.slice(i + 1, end));
    i = end + 1;
  }
  return out;
}

/** True when `wire` decodes and re-encodes to itself (the only names the bridge exposes and addresses). */
export function isCanonical(wire: string): boolean {
  try {
    return encode(decode(wire)) === wire;
  } catch {
    return false;
  }
}
