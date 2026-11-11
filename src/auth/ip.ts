// CIDR parsing and matching, and the per-address-group key used for lockouts, challenge caps, RL_AUTH and the
// unauthenticated /mcp bucket (DESIGN §3.1). Pure: no I/O besides WebCrypto hashing. Addresses are never logged;
// only the hashed ipKey leaves this module.
import { sha256Hex } from '../core/crypto';

/** Anthropic's published outbound IPv4 ranges (DESIGN Appendix A; same values as config.ts's defaults). */
export const ANTHROPIC_CIDRS = ['160.79.104.0/21', '153.61.208.0/20'] as const;

/** A parsed network: `network` has every host bit cleared. IPv4-mapped IPv6 networks are stored as IPv4. */
export interface Cidr { readonly family: 4 | 6; readonly network: bigint; readonly prefix: number }

interface ParsedIp { family: 4 | 6; value: bigint }

const OCTET = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
const IPV4_RE = new RegExp(`^${OCTET}(?:\\.${OCTET}){3}$`);
const HEXTET_RE = /^[0-9a-fA-F]{1,4}$/;
const V4_MAPPED_PREFIX = 0xffffn << 32n;          // ::ffff:0:0/96
const V4_MAPPED_MASK = ((1n << 96n) - 1n) << 32n; // the top 96 bits of a 128-bit value

function parseIPv4(s: string): bigint | null {
  if (!IPV4_RE.test(s)) return null;
  let v = 0n;
  for (const part of s.split('.')) v = (v << 8n) | BigInt(Number(part));
  return v;
}

/** 16-bit words of one side of `::`; a dotted quad is allowed only as the very last group of the address. */
function parseWords(part: string, endsAddress: boolean): number[] | null {
  if (part === '') return [];
  const groups = part.split(':');
  const words: number[] = [];
  for (let i = 0; i < groups.length; i++) {
    const g = groups[i] ?? '';
    if (g.includes('.')) {
      if (!endsAddress || i !== groups.length - 1) return null;
      const v4 = parseIPv4(g);
      if (v4 === null) return null;
      words.push(Number(v4 >> 16n), Number(v4 & 0xffffn));
    } else {
      if (!HEXTET_RE.test(g)) return null;
      words.push(parseInt(g, 16));
    }
  }
  return words;
}

/** Strict RFC 4291 text form: optional `::`, optional trailing dotted IPv4; no zone id, no brackets. */
function parseIPv6(s: string): bigint | null {
  if (s.length < 2 || s.length > 45 || !/^[0-9a-fA-F:.]+$/.test(s)) return null;
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const head = parseWords(halves[0] ?? '', halves.length === 1);
  const tail = halves.length === 2 ? parseWords(halves[1] ?? '', true) : [];
  if (head === null || tail === null) return null;
  let words: number[];
  if (halves.length === 2) {
    if (head.length + tail.length > 7) return null;
    words = [...head, ...new Array<number>(8 - head.length - tail.length).fill(0), ...tail];
  } else {
    if (head.length !== 8) return null;
    words = head;
  }
  let v = 0n;
  for (const w of words) v = (v << 16n) | BigInt(w);
  return v;
}

/** Parses one address. IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is the same IPv4 address and is reported as such. */
export function parseIp(s: string): ParsedIp | null {
  if (typeof s !== 'string') return null;
  const t = s.trim();
  const v4 = parseIPv4(t);
  if (v4 !== null) return { family: 4, value: v4 };
  const v6 = parseIPv6(t);
  if (v6 === null) return null;
  if ((v6 & V4_MAPPED_MASK) === V4_MAPPED_PREFIX) return { family: 4, value: v6 & 0xffffffffn };
  return { family: 6, value: v6 };
}

function bitsOf(family: 4 | 6): number {
  return family === 4 ? 32 : 128;
}

function maskOf(family: 4 | 6, prefix: number): bigint {
  const bits = bitsOf(family);
  return prefix === 0 ? 0n : ((1n << BigInt(prefix)) - 1n) << BigInt(bits - prefix);
}

/** `addr/len` with a required prefix length (as config.ts requires). Host bits are masked off. */
export function parseCidr(s: string): Cidr | null {
  if (typeof s !== 'string') return null;
  const t = s.trim();
  const slash = t.indexOf('/');
  if (slash < 0 || slash !== t.lastIndexOf('/')) return null;
  const lenText = t.slice(slash + 1);
  if (!/^(?:0|[1-9]\d{0,2})$/.test(lenText)) return null;
  const prefix = Number(lenText);
  const addrText = t.slice(0, slash);
  const v4 = parseIPv4(addrText);
  if (v4 !== null) {
    if (prefix > 32) return null;
    return { family: 4, network: v4 & maskOf(4, prefix), prefix };
  }
  const v6 = parseIPv6(addrText);
  if (v6 === null || prefix > 128) return null;
  // An IPv4-mapped network is an IPv4 network: addresses are normalised the same way in parseIp.
  if (prefix >= 96 && (v6 & V4_MAPPED_MASK) === V4_MAPPED_PREFIX) {
    const p4 = prefix - 96;
    return { family: 4, network: (v6 & 0xffffffffn) & maskOf(4, p4), prefix: p4 };
  }
  return { family: 6, network: v6 & maskOf(6, prefix), prefix };
}

const parsedLists = new WeakMap<readonly (string | Cidr)[], Cidr[]>();

function toCidrs(cidrs: readonly (string | Cidr)[]): Cidr[] {
  const cached = parsedLists.get(cidrs);
  if (cached !== undefined) return cached;
  const out: Cidr[] = [];
  for (const c of cidrs) {
    const parsed = typeof c === 'string' ? parseCidr(c) : c;
    if (parsed !== null) out.push(parsed);
  }
  parsedLists.set(cidrs, out);
  return out;
}

/** True iff `ip` parses and lies in one of `cidrs` (invalid entries are ignored). Missing/unparseable → false. */
export function ipInCidrs(ip: string | null | undefined, cidrs: readonly (string | Cidr)[]): boolean {
  if (typeof ip !== 'string') return false;
  const p = parseIp(ip);
  if (p === null) return false;
  for (const c of toCidrs(cidrs)) {
    if (c.family === p.family && (p.value & maskOf(c.family, c.prefix)) === c.network) return true;
  }
  return false;
}

function v4Text(v: bigint): string {
  return [24n, 16n, 8n, 0n].map((s) => String(Number((v >> s) & 0xffn))).join('.');
}

/**
 * IPv4: the full address. IPv6: the /56 (review R-6): a /64 per key let one subscriber allocation mint 256 (/56) to
 * 65,536 (/48) independent budgets; a /56 is the usual smallest allocation to one customer. Rendered as the first
 * four hextets with the low byte of the fourth cleared, lowercase without leading zeros, plus '/56'.
 */
export function ipKeyMaterial(ip: string | null | undefined): string | null {
  if (typeof ip !== 'string') return null;
  const p = parseIp(ip);
  if (p === null) return null;
  if (p.family === 4) return v4Text(p.value);
  const top = (p.value >> 72n) << 8n; // the top 56 bits, as a 64-bit value whose low byte is zero
  return `${[48n, 32n, 16n, 0n].map((s) => Number((top >> s) & 0xffffn).toString(16)).join(':')}/56`;
}

/**
 * `sha256Hex('ip1:' + material).slice(0, 32)`. A missing or unparseable address maps to the single
 * bucket `'none'` (so rotating garbage values cannot mint fresh lockout buckets).
 */
export async function ipKey(ip: string | null): Promise<string> {
  const material = ipKeyMaterial(ip);
  if (material === null) return 'none';
  return (await sha256Hex(`ip1:${material}`)).slice(0, 32);
}
