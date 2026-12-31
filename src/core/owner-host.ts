// Owner-configured hosts (GATEWAY-DESIGN §12.3): the rule for a host the owner names in the deployment file or on the
// panel, and the stricter one for the host of a WEB TOOL (S4). Pure: no I/O; imports only the hostname grammar.
//  - checkOwnerHost, checkOwnerUrl: moved verbatim from src/config/load.ts, which re-exports them.
//  - checkWebHost: a web tool's host (rules R2 and R3 of the S4 plan), when a definition is saved and again in the web
//    egress. checkStoredWebHost: the same without the own-hostname part, for the read-time validation of the stored
//    settings (which knows no deployment value).
//  - webHeaderNameProblem: the header names a web tool may never send (rule R6).
import { parseHostname } from './config';

const FORBIDDEN_HOST_SUFFIXES = ['localhost', 'local', 'internal', 'arpa', 'workers.dev'] as const;

/** A last label the URL parser reads as an IPv4 number: decimal, octal, or 0x-prefixed hex (even a bare `0x`). */
const NUMERIC_LAST_LABEL_RE = /^(\d+|0x[0-9a-f]*)$/i;

/**
 * The owner-host rule for a bare host: a DNS name passing HOSTNAME_RE (lowercase, so no userinfo, port or IPv6
 * bracket), whose last label is not a number in any form the URL parser accepts for IPv4 (`127.1`, `0x7f.0x1`,
 * `127.0.0.0x1`) and which the URL parser leaves unchanged; not the gateway's own public hostname or a name under it,
 * and not localhost, *.local, *.internal, *.arpa or *.workers.dev. `publicHostname` is the parsed PUBLIC_HOSTNAME ('' when
 * invalid). Returns the issue code or null.
 */
export function checkOwnerHost(host: unknown, publicHostname: string): 'host_invalid' | 'host_forbidden' | null {
  if (typeof host !== 'string') return 'host_invalid';
  const lower = host.toLowerCase();
  if (FORBIDDEN_HOST_SUFFIXES.some((s) => lower === s || lower.endsWith(`.${s}`))) return 'host_forbidden';
  if (publicHostname !== '' && (lower === publicHostname || lower.endsWith(`.${publicHostname}`))) return 'host_forbidden';
  if (parseHostname(host) === null) return 'host_invalid';
  // parseHostname (today's rule) only rejects an all-decimal last label; the URL parser also reads octal and hex
  // numbers as IPv4, so an IP literal must be refused here (owner-configured hosts are DNS names only).
  if (NUMERIC_LAST_LABEL_RE.test(host.slice(host.lastIndexOf('.') + 1))) return 'host_invalid';
  try {
    // Belt and braces: anything the URL parser rewrites is not a plain DNS name.
    if (new URL(`https://${host}/`).hostname !== host) return 'host_invalid';
  } catch {
    return 'host_invalid';
  }
  return null;
}

/** Printable ASCII only (U+0021-U+007E): no control character, space, DEL or non-ASCII character anywhere in an owner URL. */
const OWNER_URL_CHARS_RE = /^[\x21-\x7e]*$/;

/**
 * The owner-host rule for an `https://host/path` URL: printable ASCII only (anywhere, the path included), no userinfo,
 * port, query or fragment; the host as above.
 */
export function checkOwnerUrl(url: unknown, publicHostname: string): 'host_invalid' | 'host_forbidden' | null {
  if (typeof url !== 'string' || !OWNER_URL_CHARS_RE.test(url)) return 'host_invalid';
  const m = /^https:\/\/([^/?#\s]*)(?:\/[^?#\s]*)?$/.exec(url);
  return m === null ? 'host_invalid' : checkOwnerHost(m[1], publicHostname);
}

// ---------------------------------------------------------------------------------------------
// Web tools (S4)

/**
 * R3: hosts no web tool may call, each with every name under it: the mail and identity providers Pyramid itself speaks to
 * (a web tool must never be a way round the mail filter or the send allowlist) and Cloudflare (the account that runs the
 * gateway).
 */
export const WEB_DENIED_HOSTS: readonly string[] = Object.freeze([
  'mail.me.com', 'icloud.com', 'apple.com',
  'graph.microsoft.com', 'login.microsoftonline.com', 'outlook.office.com', 'outlook.office365.com',
  'graph.microsoft.us', 'login.microsoft.com', 'login.live.com', 'icloud.com.cn',
  'gmail.googleapis.com', 'www.googleapis.com', 'oauth2.googleapis.com', 'accounts.google.com',
  'cloudflare.com',
]);

/** Why a web tool's host is refused: checkOwnerHost's codes, or `host_denied` (WEB_DENIED_HOSTS). */
export type WebHostProblem = 'host_invalid' | 'host_forbidden' | 'host_denied';

/**
 * The host rule of web tools: checkOwnerHost, no punycode label (`xn--`: a name that can look like another one), and none
 * of WEB_DENIED_HOSTS or a name under one. `publicHostname` as for checkOwnerHost. Returns the reason or null.
 */
export function checkWebHost(host: unknown, publicHostname: string): WebHostProblem | null {
  const c = checkOwnerHost(host, publicHostname);
  if (c !== null) return c;
  const h = host as string;   // lowercase, by the hostname grammar
  if (h.split('.').some((l) => l.startsWith('xn--'))) return 'host_invalid';
  if (WEB_DENIED_HOSTS.some((d) => h === d || h.endsWith(`.${d}`))) return 'host_denied';
  return null;
}

/** checkWebHost without the own-hostname part (the read-time validation knows no deployment value). */
export function checkStoredWebHost(host: unknown): WebHostProblem | null {
  return checkWebHost(host, '');
}

/** A header name a web tool may use: 1 to 64 letters, digits, `-` and `_`, starting with a letter or digit. */
export const WEB_HEADER_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;

/**
 * R6: header names a web tool may never send (compared in lower case with `_` read as `-`, as some servers do). Beyond the
 * plan's list: `keep-alive`, and the names that override the method or the path at some servers, so that a placeholder in
 * a header value can never let the model choose either.
 */
export const WEB_DENIED_HEADERS: readonly string[] = Object.freeze([
  'host', 'cookie', 'authorization', 'transfer-encoding', 'connection', 'keep-alive', 'upgrade', 'te', 'trailer', 'expect',
  'via', 'forwarded', 'x-real-ip', 'origin', 'referer', 'user-agent',
  'x-http-method', 'x-http-method-override', 'x-method-override', 'x-original-url', 'x-rewrite-url',
]);
/** R6: names denied by their beginning. */
export const WEB_DENIED_HEADER_PREFIXES: readonly string[] = Object.freeze(['content-', 'x-forwarded-', 'proxy-', 'sec-', 'cf-']);

/** R6 for one header name, a fixed header's or a key header's: null when a web tool may send it. */
export function webHeaderNameProblem(name: unknown): 'header_invalid' | 'header_denied' | null {
  if (typeof name !== 'string' || !WEB_HEADER_NAME_RE.test(name)) return 'header_invalid';
  const n = name.toLowerCase().replace(/_/g, '-');
  return WEB_DENIED_HEADERS.includes(n) || WEB_DENIED_HEADER_PREFIXES.some((p) => n.startsWith(p)) ? 'header_denied' : null;
}

// ---------------------------------------------------------------------------------------------
// Accounts at other providers (S5a)

/** Apple's own domains: an Apple Account is added with the iCloud choice, whose servers are fixed in the code. */
const PROVIDER_ICLOUD_HOSTS: readonly string[] = Object.freeze(['mail.me.com', 'icloud.com', 'icloud.com.cn', 'apple.com']);
/** Google's and Microsoft's own mail domains. Their servers can show one message in several folders without saying so
 *  (Gmail's labels), so a folder rule of the mail filter would not hide it: those mailboxes are added with their sign-in. */
const PROVIDER_SIGN_IN_MAIL_HOSTS: readonly string[] = Object.freeze(['gmail.com', 'googlemail.com', 'outlook.com', 'office365.com']);
/** The rest of WEB_DENIED_HOSTS (Google's and Microsoft's API and sign-in hosts: they have their own way in), without
 *  Cloudflare, which the web tools' list has for its account API; and their mail domains. */
const PROVIDER_DENIED_HOSTS: readonly string[] = Object.freeze(
  [...WEB_DENIED_HOSTS.filter((h) => !PROVIDER_ICLOUD_HOSTS.includes(h) && h !== 'cloudflare.com'), ...PROVIDER_SIGN_IN_MAIL_HOSTS]);

/** Why a provider's server is refused: checkOwnerHost's codes, `host_is_icloud` (use the iCloud choice) or `host_denied`. */
export type ProviderHostProblem = 'host_invalid' | 'host_forbidden' | 'host_is_icloud' | 'host_denied';

/**
 * The host rule of an account of kind 'standard' (IMAP, SMTP, a DAV host), when it is saved and again before a socket or a
 * request: checkOwnerHost (a DNS name only: no IP literal in any spelling, port or userinfo, not the gateway's own hostname or
 * a name under it, no local name), no punycode label, no Apple host, no Google or Microsoft API, sign-in or mail host.
 * `publicHostname` as for checkOwnerHost ('' leaves the own-hostname part out: the read-time validation knows none).
 */
export function checkProviderHost(host: unknown, publicHostname: string): ProviderHostProblem | null {
  const c = checkOwnerHost(host, publicHostname);
  if (c !== null) return c;
  const h = host as string;   // lowercase, by the hostname grammar
  if (h.split('.').some((l) => l.startsWith('xn--'))) return 'host_invalid';
  const under = (list: readonly string[]): boolean => list.some((d) => h === d || h.endsWith(`.${d}`));
  if (under(PROVIDER_ICLOUD_HOSTS)) return 'host_is_icloud';
  return under(PROVIDER_DENIED_HOSTS) ? 'host_denied' : null;
}

/** What a root's path may not contain: an empty segment, a backslash, an encoded slash, backslash, dot or control character. */
const PROVIDER_ROOT_PATH_BAD_RE = /\/\/|\\|%(?:[01][0-9a-f]|2[ef]|5c|7f)/i;

/**
 * The rule for the address of a DAV service, `https://host/` or `https://host/path`: printable ASCII only, no userinfo, port,
 * query or fragment, written exactly as the URL parser writes it (so no dot segment), a clean path; its host passes
 * checkProviderHost. Anything wrong with the address itself is `host_invalid`.
 */
export function checkProviderRoot(url: unknown, publicHostname: string): ProviderHostProblem | null {
  if (typeof url !== 'string' || !OWNER_URL_CHARS_RE.test(url)) return 'host_invalid';
  const m = /^https:\/\/([^/?#\s]*)(\/[^?#\s]*)$/.exec(url);
  if (m === null) return 'host_invalid';
  const c = checkProviderHost(m[1], publicHostname);
  if (c !== null) return c;
  if (PROVIDER_ROOT_PATH_BAD_RE.test(m[2] ?? '')) return 'host_invalid';
  try {
    return new URL(url).href === url ? null : 'host_invalid';
  } catch {
    return 'host_invalid';
  }
}
