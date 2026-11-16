// FROZEN ORACLE - NEVER EDIT THIS FILE.
//
// What it is: a byte copy of src/calendar/caldav.ts as it was at commit e06082c (D4c-mail-4; blob
// 1aad0688b290cb76e6ddeea07f002699e933d25b), the CalDAV module of the old calendar service, before its pure parts moved to
// src/protocols/dav/caldav.ts for the CalDAV connectors. Only the relative import specifiers differ from that file: they
// resolve from test/oracle/, and the DAV client and discovery modules are imported as their frozen copies beside it instead
// of the tree's; every other byte below the end marker is the original. test/unit/oracle/calendar-heads.test.ts pins it: it
// strips this header, undoes the specifier change, and compares the result with the sha256 of
// `git show e06082c:src/calendar/caldav.ts`; any edit to the body fails it.
//
// What it is for: the CalDAV layer of the frozen calendar service (test/oracle/calendar-service-head.ts), the 'today' side
// of the calendar comparison tests. It is test code: nothing under src/ may import it.
//
// When it goes: together with test/oracle/calendar-service-head.ts.
// ===== end of the oracle header; below: src/calendar/caldav.ts at e06082c, byte for byte except relative import specifiers =====
// CalDAV requests over the shared DAV plumbing (DESIGN §9.4, §9.7, U-14). No Workers-runtime imports; DavClient
// is the only network path (it goes through egress). Hrefs are kept exactly as received and validated with
// dav/href.ts; nothing is percent-decoded.
import type { Config } from '../../src/core/config';
import { BridgeError } from '../../src/core/errors';
import { encodePathId, type CalendarId } from '../../src/core/ids';
import type { CalendarInfo } from '../../src/core/services';
import type { DavClient } from './dav-client-head';
import type { DavHome } from './dav-discovery-head';
import { pathFromHref, resolveResourcePath } from '../../src/protocols/dav/href';
import { getetagOf, hasResourceType, propOk, type DavResponse } from '../../src/protocols/dav/multistatus';
import { childrenNamed, el, NS, renderXml, type XmlNode } from '../../src/protocols/dav/xml';

/**
 * U-14 fallback switch. When false, the CalendarServer sharing properties are treated as untrusted: every calendar
 * except the writable one with the lowest calendar-order (ties by name) counts as shared, unless listed in
 * CALENDAR_WRITE_SHARED. Default true.
 */
export const SHARING_PROPS_TRUSTED: boolean = true;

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

const GETETAG_BODY = renderXml(el(NS.DAV, 'propfind', [el(NS.DAV, 'prop', [el(NS.DAV, 'getetag')])]), { d: NS.DAV });
const SYNC_TOKEN_BODY = renderXml(el(NS.DAV, 'propfind', [el(NS.DAV, 'prop', [el(NS.DAV, 'sync-token')])]), { d: NS.DAV });

/** A calendar collection as reported by the server, before config is applied. */
export interface CalendarEntry {
  path: string; name: string; color: string | null; order: number | null; readOnly: boolean;
  /** Shared/published/subscribed according to the sharing properties (§9.4). */
  sharedByProps: boolean;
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

/** One multistatus response → a calendar entry, or null when it is not an event calendar (§9.4 "Keep a collection only if"). */
export function toCalendarEntry(home: DavHome, r: DavResponse): CalendarEntry | null {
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

  const dn = propOk(r, D('displayname'))?.text.trim() ?? '';
  const seg = path.slice(0, -1).split('/').pop() ?? '';
  const name = (dn.length > 0 ? dn : seg).slice(0, 200);
  const colorText = propOk(r, IC('calendar-color'))?.text.trim() ?? '';
  const orderText = propOk(r, IC('calendar-order'))?.text.trim() ?? '';
  const order = /^-?\d{1,9}$/.test(orderText) ? Number(orderText) : null;
  return { path, name, color: COLOR_RE.test(colorText) ? colorText : null, order, readOnly, sharedByProps };
}

function byOrderThenName(a: CalendarEntry, b: CalendarEntry): number {
  const oa = a.order ?? Number.MAX_SAFE_INTEGER;
  const ob = b.order ?? Number.MAX_SAFE_INTEGER;
  if (oa !== ob) return oa - ob;
  if (a.name !== b.name) return a.name < b.name ? -1 : 1;
  return a.path < b.path ? -1 : a.path > b.path ? 1 : 0;
}

/**
 * Applies config to the entries (§6.7): `shared` from the sharing props (or, when they are untrusted, every
 * calendar but the lowest-order writable one), `writable`, and `isDefault`.
 */
export function toCalendarInfos(entries: CalendarEntry[], cfg: Pick<Config, 'calendarWriteShared'>, trusted: boolean = SHARING_PROPS_TRUSTED): CalendarInfo[] {
  const sorted = [...entries].sort(byOrderThenName);
  // Untrusted: the one calendar treated as unshared is the lowest-order writable one that the props do not already
  // mark as shared (props that DO report sharing are still honoured — the fallback only ever adds restrictions).
  const primary = trusted ? null : sorted.find((e) => !e.readOnly && !e.sharedByProps)?.path ?? null;
  const infos = sorted.map((e): CalendarInfo => {
    const id: CalendarId = encodePathId('k1', e.path);
    const shared = trusted ? e.sharedByProps : e.path !== primary || e.sharedByProps;
    const writable = !e.readOnly && (!shared || cfg.calendarWriteShared.has(id));
    return { id, name: e.name, color: e.color, readOnly: e.readOnly, shared, writable, isDefault: false };
  });
  const def = infos.find((c) => c.writable && !c.shared);
  if (def !== undefined) def.isDefault = true;
  return infos;
}

export interface EventResource { path: string; etag: string | null; ics: string }

function pad2(n: number): string {
  return String(n).padStart(2, '0');
}

/** 'YYYYMMDDTHHMMSSZ' for a CalDAV time-range. */
export function caldavUtc(ms: number): string {
  const d = new Date(ms);
  return `${String(d.getUTCFullYear()).padStart(4, '0')}${pad2(d.getUTCMonth() + 1)}${pad2(d.getUTCDate())}T${pad2(d.getUTCHours())}${pad2(d.getUTCMinutes())}${pad2(d.getUTCSeconds())}Z`;
}

export function calendarQueryBody(startMs: number, endMs: number): string {
  return renderXml(el(NS.CALDAV, 'calendar-query', [
    el(NS.DAV, 'prop', [el(NS.DAV, 'getetag'), el(NS.CALDAV, 'calendar-data')]),
    el(NS.CALDAV, 'filter', [el(NS.CALDAV, 'comp-filter', [el(NS.CALDAV, 'comp-filter', [
      el(NS.CALDAV, 'time-range', [], { start: caldavUtc(startMs), end: caldavUtc(endMs) }),
    ], { name: 'VEVENT' })], { name: 'VCALENDAR' })]),
  ]), { d: NS.DAV, c: NS.CALDAV });
}

function syncBody(token: string | null): string {
  return renderXml(el(NS.DAV, 'sync-collection', [
    el(NS.DAV, 'sync-token', token === null ? [] : [token]), el(NS.DAV, 'sync-level', ['1']), el(NS.DAV, 'prop', [el(NS.DAV, 'getetag')]),
  ]), { d: NS.DAV });
}

/** The collection path containing an event path ('/a/b/c.ics' → '/a/b/'). */
export function parentCollection(path: string): string {
  const i = path.lastIndexOf('/');
  if (i <= 0) throw new BridgeError('internal');
  return path.slice(0, i + 1);
}

export interface SyncResult { token: string | null; changed: { path: string; etag: string | null }[]; removed: string[]; reset: boolean }

export class CalDav {
  constructor(private readonly dav: DavClient, private readonly home: () => Promise<DavHome>) {
    if (dav.service !== 'caldav') throw new BridgeError('internal');
  }

  getHome(): Promise<DavHome> {
    return this.home();
  }

  /** Depth 1 listing of the home → event calendars. */
  async listCalendarsAt(home: DavHome): Promise<CalendarEntry[]> {
    const rs = await this.dav.propfind(home.origin + home.homePath, 1, CALENDAR_PROPFIND_BODY);
    const out: CalendarEntry[] = [];
    const seen = new Set<string>();
    for (const r of rs) {
      const e = toCalendarEntry(home, r);
      if (e === null || seen.has(e.path)) continue;
      seen.add(e.path);
      out.push(e);
    }
    return out;
  }

  async listCalendars(): Promise<CalendarEntry[]> {
    return this.listCalendarsAt(await this.home());
  }

  /**
   * The fresh pre-write probe (§9.4): Depth 0 PROPFIND of the collection, never cached. With untrusted sharing
   * props, a fresh Depth 1 listing of the home is needed instead (the decision depends on the other calendars).
   * Errors propagate (the caller writes nothing); a collection that is not an event calendar → not_found.
   */
  async probeCalendar(home: DavHome, path: string, cfg: Pick<Config, 'calendarWriteShared'>, trusted: boolean = SHARING_PROPS_TRUSTED): Promise<CalendarInfo> {
    const url = resolveResourcePath(home, path, 'calendar');
    let entries: CalendarEntry[];
    if (trusted) {
      const rs = await this.dav.propfind(url, 0, CALENDAR_PROPFIND_BODY);
      const exact = rs.find((r) => {
        try {
          return pathFromHref(home, r.href) === path;
        } catch {
          return false;
        }
      });
      // A Depth-0 answer describes only the requested collection; a lone response whose href is spelled differently
      // (e.g. '@' vs '%40') is still that collection. Its href must pass the same validation; our path is kept.
      const match = exact ?? (rs.length === 1 ? rs[0] : undefined);
      const e = match === undefined ? null : toCalendarEntry(home, match);
      if (e === null) throw new BridgeError('not_found');
      entries = [{ ...e, path }];
    } else {
      entries = await this.listCalendarsAt(home);
    }
    const info = toCalendarInfos(entries, cfg, trusted).find((c) => c.id === encodePathId('k1', path));
    if (info === undefined) throw new BridgeError('not_found');
    return info;
  }

  /** calendar-query REPORT for VEVENTs in [startMs, endMs) (Depth 1); only resources inside the calendar are kept. */
  async queryEvents(home: DavHome, calendarPath: string, startMs: number, endMs: number): Promise<EventResource[]> {
    const url = resolveResourcePath(home, calendarPath, 'calendar');
    const rs = await this.dav.report(url, 1, calendarQueryBody(startMs, endMs));
    const out: EventResource[] = [];
    for (const r of rs) {
      let path: string;
      try {
        path = pathFromHref(home, r.href);
        resolveResourcePath(home, path, 'event');
      } catch {
        continue;
      }
      if (parentCollection(path) !== calendarPath) continue;
      const data = propOk(r, C('calendar-data'));
      if (data === null) continue;
      out.push({ path, etag: getetagOf(r), ics: data.text });
    }
    return out;
  }

  async getEvent(home: DavHome, path: string): Promise<{ ics: string; etag: string | null }> {
    const res = await this.dav.get(resolveResourcePath(home, path, 'event'));
    return { ics: res.body, etag: res.etag };
  }

  /** Depth 0 PROPFIND for the ETag (used when a PUT response carries none). */
  async fetchEtag(home: DavHome, path: string): Promise<string | null> {
    const rs = await this.dav.propfind(resolveResourcePath(home, path, 'event'), 0, GETETAG_BODY);
    for (const r of rs) {
      const t = getetagOf(r);
      if (t !== null) return t;
    }
    return null;
  }

  /** Create: PUT `<calendar>/<UID>.ics` with If-None-Match: *. */
  async createEvent(home: DavHome, calendarPath: string, uid: string, ics: string): Promise<{ path: string; etag: string | null }> {
    if (!/^[A-F0-9-]{36}$/.test(uid)) throw new BridgeError('internal');
    const path = `${calendarPath}${uid}.ics`;
    const url = resolveResourcePath(home, path, 'event');
    const res = await this.dav.put(url, ics, CALENDAR_CONTENT_TYPE, { ifNoneMatch: '*' });
    return { path, etag: res.etag ?? (await this.fetchEtagQuietly(home, path)) };
  }

  /** Update: PUT with If-Match. */
  async putEvent(home: DavHome, path: string, ics: string, etag: string): Promise<{ etag: string | null }> {
    const res = await this.dav.put(resolveResourcePath(home, path, 'event'), ics, CALENDAR_CONTENT_TYPE, { ifMatch: etag });
    return { etag: res.etag ?? (await this.fetchEtagQuietly(home, path)) };
  }

  async deleteEvent(home: DavHome, path: string, etag: string): Promise<void> {
    await this.dav.delete(resolveResourcePath(home, path, 'event'), etag);
  }

  /** After a successful write, a failing ETag lookup must not turn the result into an error: the etag is just unknown. */
  private async fetchEtagQuietly(home: DavHome, path: string): Promise<string | null> {
    try {
      return await this.fetchEtag(home, path);
    } catch {
      return null;
    }
  }

  /**
   * sync-collection REPORT. An invalid or expired token (403 valid-sync-token, which the client maps to not_found
   * for a read) triggers one full resync without a token, reported with `reset: true`.
   */
  async syncCollection(home: DavHome, calendarPath: string, token: string | null): Promise<SyncResult> {
    const url = resolveResourcePath(home, calendarPath, 'calendar');
    // DavClient exposes only the responses (not the multistatus-level sync-token), so the next token is read with a
    // Depth 0 PROPFIND BEFORE the report: a change racing the report is then reported again next time, never lost.
    const tokRs = await this.dav.propfind(url, 0, SYNC_TOKEN_BODY);
    let newToken: string | null = null;
    for (const r of tokRs) {
      const t = propOk(r, D('sync-token'))?.text.trim();
      if (t !== undefined && t.length > 0 && t.length <= 1024) newToken = t;
    }
    let reset = token === null;
    let rs: DavResponse[];
    try {
      rs = await this.dav.report(url, 1, syncBody(token));
    } catch (e) {
      if (token === null || !(e instanceof BridgeError) || e.code !== 'not_found') throw e;
      reset = true;
      rs = await this.dav.report(url, 1, syncBody(null));
    }
    const changed: SyncResult['changed'] = [];
    const removed: string[] = [];
    for (const r of rs) {
      let path: string;
      try {
        path = pathFromHref(home, r.href);
        resolveResourcePath(home, path, 'event');
      } catch {
        continue;
      }
      if (parentCollection(path) !== calendarPath) continue;
      if (r.status === 404) removed.push(path);
      else changed.push({ path, etag: getetagOf(r) });
    }
    return { token: newToken, changed, removed, reset };
  }
}
