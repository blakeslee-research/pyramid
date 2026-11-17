// Href and resource-path validation (DESIGN §6.11, SEC-29). No Workers-runtime module imports.
// Paths are stored, compared and encoded into ids exactly as the server sent them (percent-encoded form).
// NOTHING in this module percent-decodes or normalizes a path; `new URL()` is never applied to an href
// because it would resolve dot segments.
import { BridgeError } from '../../core/errors';
import type { DavHome } from './connector-io';

const MAX_HREF_CHARS = 2048;
const PATH_CHARS_RE = /^[A-Za-z0-9._~%@+=,:/-]+$/;
const PCT_RE = /%(?![0-9A-Fa-f]{2})/;
const FORBIDDEN_SUBSTRINGS = ['//', '/./', '/../', '%2e', '%2f', '%5c', '\\', '?', '#'] as const;
// https://host[:port]/path — host is an ASCII DNS name, no userinfo.
const ABS_RE = /^https:\/\/([A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)(?::([0-9]{1,5}))?(\/.*)$/;

/** The §6.11 character rules for a server path (starts with '/', no traversal, no encoded separators or dots). */
export function isValidPath(path: string): boolean {
  if (typeof path !== 'string' || path.length === 0 || path.length > MAX_HREF_CHARS) return false;
  if (!path.startsWith('/')) return false;
  if (!PATH_CHARS_RE.test(path)) return false;
  if (PCT_RE.test(path)) return false;
  const lower = path.toLowerCase();
  for (const bad of FORBIDDEN_SUBSTRINGS) if (lower.includes(bad)) return false;
  // A trailing dot segment is traversal too ('/a/..' or '/a/.').
  if (lower.endsWith('/.') || lower.endsWith('/..')) return false;
  return true;
}

/** Splits an absolute https href into its normalized origin (default port removed, host lowercased) and raw path. */
export function splitAbsoluteHref(href: string): { origin: string; path: string } | null {
  if (typeof href !== 'string' || href.length > MAX_HREF_CHARS) return null;
  const m = ABS_RE.exec(href);
  if (m === null) return null;
  const host = m[1]!.toLowerCase();
  const port = m[2];
  if (host.includes('..')) return null;
  if (port !== undefined && (!/^[1-9][0-9]*$/.test(port) || Number(port) > 65535)) return null;
  const origin = port === undefined || port === '443' ? `https://${host}` : `https://${host}:${port}`;
  return { origin, path: m[3]! };
}

/** A path, or an https URL whose path passes the path rules. */
export function isValidHref(href: string): boolean {
  if (typeof href !== 'string') return false;
  if (href.startsWith('/')) return isValidPath(href);
  const abs = splitAbsoluteHref(href);
  return abs !== null && isValidPath(abs.path);
}

const KIND_FIELD = { calendar: 'calendarId', event: 'eventId', contact: 'id' } as const;

/**
 * Validates a resource path (from a decoded id or a server href) for `kind` and returns the absolute URL
 * `home.origin + path`. Rejects (invalid_input{field}) a path that fails the character rules, is not strictly
 * under `home.homePath` (contacts: under `home.collectionPath` when known), or has the wrong ending
 * ('.ics' events, '.vcf' contacts, '/' calendars).
 */
export function resolveResourcePath(home: DavHome, path: string, kind: 'calendar' | 'event' | 'contact'): string {
  const field = KIND_FIELD[kind];
  const bad = (): never => { throw new BridgeError('invalid_input', { field }); };
  if (field === undefined) throw new BridgeError('internal');
  if (!isValidPath(path)) return bad();
  if (!isValidPath(home.homePath) || !home.homePath.endsWith('/')) throw new BridgeError('internal');
  const prefix = kind === 'contact' && home.collectionPath !== null ? home.collectionPath : home.homePath;
  if (!path.startsWith(prefix) || path.length <= prefix.length) return bad();
  const rest = path.slice(prefix.length);
  if (kind === 'calendar') {
    if (!path.endsWith('/')) return bad();
  } else {
    const ext = kind === 'event' ? '.ics' : '.vcf';
    if (!path.toLowerCase().endsWith(ext) || rest.length <= ext.length) return bad();
    // A resource lives in a collection: contacts directly in the address book, events inside a calendar.
    if (kind === 'contact' && home.collectionPath !== null && rest.includes('/')) return bad();
    if (kind === 'event' && !rest.includes('/')) return bad();
  }
  return home.origin + path;
}

/**
 * The server path of an href. A path is returned unchanged; an absolute URL must share `home.origin`
 * (else upstream_unavailable{reason:'href_foreign'}) and its path is returned unchanged.
 * An href failing the path rules → upstream_unavailable{reason:'href_invalid'}.
 */
export function pathFromHref(home: DavHome, href: string): string {
  if (typeof href === 'string' && href.startsWith('/')) {
    if (!isValidPath(href)) throw new BridgeError('upstream_unavailable', { reason: 'href_invalid' });
    return href;
  }
  const abs = splitAbsoluteHref(href);
  if (abs === null || !isValidPath(abs.path)) throw new BridgeError('upstream_unavailable', { reason: 'href_invalid' });
  if (abs.origin !== home.origin) throw new BridgeError('upstream_unavailable', { reason: 'href_foreign' });
  return abs.path;
}
