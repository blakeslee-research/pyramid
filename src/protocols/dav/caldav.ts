// CalDAV request bodies and response readers for the CalDAV connectors (GATEWAY-CONTRACTS C§23.1). CONNECTOR-SAFE protocol
// code: it value-imports only core base modules and other connector-safe protocol modules; exports are primitives and
// functions; regular expressions stay private. The definitions are those of the old CalDAV module (src/calendar/caldav.ts
// at commit e06082c, since deleted), moved byte for byte; its CalDav class survives only as the frozen copy
// test/oracle/calendar-caldav-head.ts, which the tests compare against. Hrefs are kept exactly as received and
// validated with ./href; nothing is percent-decoded. The three helpers below (etagFromHeader, ifMatchValue, davText) are
// new here: they give a connector what it needs from src/core/etag.ts and from the old transport's text decoding, which no
// other connector-safe module exposes. Imports: src/core/errors and src/core/etag (both BASE_CORE, test/security/scan-lib.ts)
// and the protocol modules beside it; never src/core/ids, and nothing outside that base.
import { BridgeError } from '../../core/errors';
import { strongEtag, strongEtagOrNull } from '../../core/etag';
import type { DavHome } from './connector-io';
import { pathFromHref, resolveResourcePath, splitAbsoluteHref } from './href';
import { hasResourceType, propHref, propOk, type DavResponse } from './multistatus';
import { childrenNamed, el, NS, renderXml, type XmlNode } from './xml';

export const CALENDAR_CONTENT_TYPE = 'text/calendar; charset=utf-8';

const D = (l: string): string => `{${NS.DAV}}${l}`;
const C = (l: string): string => `{${NS.CALDAV}}${l}`;
const CS = (l: string): string => `{${NS.CS}}${l}`;
const IC = (l: string): string => `{${NS.ICAL}}${l}`;
const PREFIXES = { d: NS.DAV, c: NS.CALDAV, cs: NS.CS, ic: NS.ICAL };

/** §9.4 calendar PROPFIND body (Depth 1 on the home for the list; Depth 0 on one collection for the pre-write probe). */
export const CALENDAR_PROPFIND_BODY: string = renderXml(el(NS.DAV, 'propfind', [el(NS.DAV, 'prop', [
  el(NS.DAV, 'resourcetype'), el(NS.DAV, 'displayname'), el(NS.CS, 'getctag'), el(NS.CALDAV, 'supported-calendar-component-set'),
  el(NS.DAV, 'current-user-privilege-set'), el(NS.ICAL, 'calendar-color'), el(NS.ICAL, 'calendar-order'),
  el(NS.CS, 'invite'), el(NS.CS, 'publish-url'), el(NS.CS, 'shared-url'), el(NS.CS, 'source'),
])]), PREFIXES);

/** S5a: the same body asking {DAV:}owner as well, for a generic server (DavPreset.ownerMarksShared). iCloud keeps the body
 *  above, byte for byte. */
export const CALENDAR_OWNER_PROPFIND_BODY: string = renderXml(el(NS.DAV, 'propfind', [el(NS.DAV, 'prop', [
  el(NS.DAV, 'resourcetype'), el(NS.DAV, 'displayname'), el(NS.CS, 'getctag'), el(NS.CALDAV, 'supported-calendar-component-set'),
  el(NS.DAV, 'current-user-privilege-set'), el(NS.ICAL, 'calendar-color'), el(NS.ICAL, 'calendar-order'),
  el(NS.CS, 'invite'), el(NS.CS, 'publish-url'), el(NS.CS, 'shared-url'), el(NS.CS, 'source'), el(NS.DAV, 'owner'),
])]), PREFIXES);

/** Depth 0 PROPFIND body for one resource's {DAV:}getetag (event-etag, after a PUT answered without an ETag). */
export const GETETAG_BODY: string = renderXml(el(NS.DAV, 'propfind', [el(NS.DAV, 'prop', [el(NS.DAV, 'getetag')])]), { d: NS.DAV });

/** A calendar collection as reported by the server, before config is applied. */
export interface CalendarEntry {
  path: string; name: string; color: string | null; order: number | null; readOnly: boolean;
  /** Shared/published/subscribed according to the sharing properties (§9.4). */
  sharedByProps: boolean;
}

/**
 * The strong entity tag, or null, from the value of a response's `etag` header: what the old DAV client's
 * `strongEtagOrNull(res.headers.get('etag'))` answered. An ABSENT header (null, or undefined for a missing key of a header
 * record) is null; a present header is passed through strongEtag (src/core/etag.ts): a well-formed tag in strong form
 * (`W/"x"` → `"x"`), anything else verbatim, so an EMPTY header is the empty string, NOT null (callers that fall back on
 * an absent tag use `??`, which keeps the empty string, as the old code did).
 */
export function etagFromHeader(value: string | null | undefined): string | null {
  return value === undefined ? null : strongEtagOrNull(value);
}

/**
 * The `If-Match` header value for a stored entity tag: what the old DAV client sent, `strongEtag(tag)` (If-Match uses
 * strong comparison, RFC 9110 §13.1.1). It only forms the value: the refusal of an empty tag and of `*` (trimmed), which the
 * old client made before any request, is the caller's.
 */
export function ifMatchValue(etag: string): string {
  return strongEtag(etag);
}

/**
 * The text of a response body from its bytes, exactly as the old transport produced it: UTF-8, NOT fatal (an invalid
 * sequence becomes U+FFFD), and WITHOUT removing a byte-order mark. The old transport (src/core/egress.ts) decoded the
 * raw response once with a default decoder, which removed one leading mark (EF BB BF) there; the handle layer hands a
 * connector that already-decoded string as UTF-8 bytes, so this function must not remove another: a second removal
 * would change the text. The contract: davText(utf8(s)) === s for every string s the egress produced, a leading U+FEFF
 * (one that was a second mark in the raw bytes) included.
 */
export function davText(bytes: Uint8Array): string {
  return new TextDecoder('utf-8', { fatal: false, ignoreBOM: true }).decode(bytes);
}

function pad2(n: number): string {
  return String(n).padStart(2, '0');
}

/** 'YYYYMMDDTHHMMSSZ' for a CalDAV time-range. */
export function caldavUtc(ms: number): string {
  const d = new Date(ms);
  return `${String(d.getUTCFullYear()).padStart(4, '0')}${pad2(d.getUTCMonth() + 1)}${pad2(d.getUTCDate())}T${pad2(d.getUTCHours())}${pad2(d.getUTCMinutes())}${pad2(d.getUTCSeconds())}Z`;
}

/** The calendar-query REPORT body for VEVENTs overlapping [startMs, endMs): getetag and calendar-data, a VCALENDAR
 *  comp-filter holding a VEVENT comp-filter with the time-range (caldavUtc of both ends). */
export function calendarQueryBody(startMs: number, endMs: number): string {
  return renderXml(el(NS.CALDAV, 'calendar-query', [
    el(NS.DAV, 'prop', [el(NS.DAV, 'getetag'), el(NS.CALDAV, 'calendar-data')]),
    el(NS.CALDAV, 'filter', [el(NS.CALDAV, 'comp-filter', [el(NS.CALDAV, 'comp-filter', [
      el(NS.CALDAV, 'time-range', [], { start: caldavUtc(startMs), end: caldavUtc(endMs) }),
    ], { name: 'VEVENT' })], { name: 'VCALENDAR' })]),
  ]), { d: NS.DAV, c: NS.CALDAV });
}

function descendants(n: XmlNode, name: string, depth = 0): boolean {
  if (depth > 16) return false;
  return n.children.some((c) => c.name === name || descendants(c, name, depth + 1));
}

/** True when the node contains a {DAV:}href with non-empty text at any depth. */
function hrefInside(n: XmlNode | null, depth = 0): boolean {
  if (n === null || depth > 16) return false;
  return n.children.some((c) => (c.name === D('href') && c.text.trim().length > 0) || hrefInside(c, depth + 1));
}

const COLOR_RE = /^#[0-9A-Fa-f]{6}(?:[0-9A-Fa-f]{2})?$/;

/** An href (or path) as two principals are compared: its path, percent-decoded where it decodes (so `%40` is `@`), with
 *  no trailing slash. Only for the comparison; nothing is requested with it. */
function principalKey(href: string): string {
  const path = href.startsWith('/') ? href : splitAbsoluteHref(href)?.path ?? href;
  let decoded = path;
  try {
    decoded = decodeURIComponent(path);
  } catch {
    decoded = path;
  }
  return decoded.endsWith('/') ? decoded.slice(0, -1) : decoded;
}

/** One multistatus response → a calendar entry, or null when it is not an event calendar (§9.4 "Keep a collection only
 *  if": a valid href inside the home, the calendar resource type, not a scheduling inbox or outbox or a notification
 *  collection, VEVENT among the supported components when they are listed). `ownerMarks` (S5a, generic servers): a calendar
 *  whose {DAV:}owner is answered and is not the account's own principal is shared too. */
export function toCalendarEntry(home: DavHome, r: DavResponse, ownerMarks = false): CalendarEntry | null {
  let path: string;
  try {
    path = pathFromHref(home, r.href);
    resolveResourcePath(home, path, 'calendar');
  } catch {
    return null;
  }
  if (!hasResourceType(r, C('calendar'))) return null;
  for (const t of [C('schedule-inbox'), C('schedule-outbox'), CS('notification')]) if (hasResourceType(r, t)) return null;
  const comps = propOk(r, C('supported-calendar-component-set'));
  if (comps !== null) {
    const names = childrenNamed(comps, C('comp')).map((c) => (c.attrs.name ?? '').toUpperCase());
    if (!names.includes('VEVENT')) return null;
  }
  const privs = propOk(r, D('current-user-privilege-set'));
  const readOnly = privs === null || !(descendants(privs, D('write')) || descendants(privs, D('write-content')) || descendants(privs, D('all')));

  let sharedByProps = hasResourceType(r, CS('shared')) || hasResourceType(r, CS('shared-owner'));
  const invite = propOk(r, CS('invite'));
  if (invite !== null && (descendants(invite, CS('user')) || descendants(invite, D('sharee')))) sharedByProps = true;
  // Published / shared-URL / subscribed: only a NON-EMPTY href counts (trimmed). Some servers (Radicale) answer
  // 200 with an empty <href/> for every calendar, which means "not published / not subscribed".
  // cs:pre-publish-url is deliberately NOT a signal: real iCloud answers it with a non-empty webcal:// href on EVERY
  // collection (plain calendars, inbox, outbox, Reminders). It is the address the calendar would have if it were
  // published, not evidence that it is. Treating it as sharing made every calendar look shared (no default, all refused).
  for (const p of [CS('publish-url'), CS('shared-url'), CS('source')]) if (hrefInside(propOk(r, p))) sharedByProps = true;
  if (ownerMarks) {
    const owner = propHref(propOk(r, D('owner')));
    if (owner !== null && principalKey(owner) !== principalKey(home.principalPath)) sharedByProps = true;
  }

  const dn = propOk(r, D('displayname'))?.text.trim() ?? '';
  const seg = path.slice(0, -1).split('/').pop() ?? '';
  const name = (dn.length > 0 ? dn : seg).slice(0, 200);
  const colorText = propOk(r, IC('calendar-color'))?.text.trim() ?? '';
  const orderText = propOk(r, IC('calendar-order'))?.text.trim() ?? '';
  const order = /^-?\d{1,9}$/.test(orderText) ? Number(orderText) : null;
  return { path, name, color: COLOR_RE.test(colorText) ? colorText : null, order, readOnly, sharedByProps };
}

/** The collection path containing an event path ('/a/b/c.ics' → '/a/b/'); no '/' after the first character → internal. */
export function parentCollection(path: string): string {
  const i = path.lastIndexOf('/');
  if (i <= 0) throw new BridgeError('internal');
  return path.slice(0, i + 1);
}
