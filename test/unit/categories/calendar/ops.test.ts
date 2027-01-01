// The calendar operations (src/categories/calendar/ops/{list,get,write}.ts) side by side with the frozen old service
// (test/oracle/calendar-service-head.ts, src/calendar/service.ts at commit e06082c) over ONE scripted world per case.
//
// The two sides and their common timeline. Each side records, in order, one line per observable step:
//  - `H` / `W`: the home acquired with getHome's or withHome's semantics (old: the frozen discovery's discoverHome and
//    withHome, replaced here by the world's answer; new: the fake connector's first method that needs the home);
//  - `R <route> …`: one CalDAV request with its arguments (old: the frozen DavClient's propfind/report/get/put/delete,
//    whose answers come from the world; new: the fake checked connector, a reference model of the CalDAV connector that
//    answers from the same world with the same frozen helpers the old CalDav class used: toCalendarEntry, pathFromHref,
//    resolveResourcePath, parentCollection, getetagOf, calendarQueryBody);
//  - `S <method> …`: one storage call with its arguments (countQuota, consumeQuota, putBackup), on a recording state;
//  - `now`, `uuid`: a clock read and a random UUID draw;
//  - `L <level> <event> <fields>`: one log line, recorded RAW with its fields in the order the code wrote them (the real
//    logger re-orders fields, so a re-ordered line would not show through it).
// The old service runs whole (its family checks and input checks included); the new side runs a copy of those checks,
// which is what the facade will keep, then the operation over the fake connector and a fake call context whose quota
// and backup are the old consume() and backup() verbatim over the same recording state (the call context's contract).
// The new side's timeline also carries `# …` markers for what has no old counterpart (the call context's outbound
// decision, its quota and backup entries, the snapshot reads, containerOf, the gate view); they are dropped before the
// comparison and used by the rule tests. Equality of the two timelines is equality of every storage call, request, clock
// read, random draw and log line, in order; the result or the error (code, detail with its key order, message) must be
// equal too.
//
// After the cases, each rule (a)-(k) of the operations is tested directly, and the operations' sources are scanned for
// the structural rules (untrusted text is built by the presenter only, the clock is read only where the old code read it).
import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../oracle/dav-discovery-head', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../../oracle/dav-discovery-head')>();
  return { ...real, discoverHome: vi.fn(real.discoverHome), withHome: vi.fn(real.withHome) };
});

import * as discovery from '../../../oracle/dav-discovery-head';
import type { DavHome } from '../../../oracle/dav-discovery-head';
import { __setIcsMutatorForTest, createCalendarService } from '../../../oracle/calendar-service-head';
import {
  CALENDAR_CONTENT_TYPE, CALENDAR_PROPFIND_BODY, calendarQueryBody, parentCollection, toCalendarEntry, type CalendarEntry,
} from '../../../oracle/calendar-caldav-head';
import { DavClient } from '../../../oracle/dav-client-head';
import {
  CalCreatedDto, CalendarEntryDto as CalendarEntrySchema, CalendarEntryListDto, CalPutDto, EventResourceListDto, type CalendarConnector,
} from '../../../../src/categories/calendar/dto';
import { getEventOp } from '../../../../src/categories/calendar/ops/get';
import { listCalendarsOp, listEventsOp, type CalendarOpsEnv } from '../../../../src/categories/calendar/ops/list';
import { createEventOp, deleteEventOp, respondOp, updateEventOp, type CheckedDelete } from '../../../../src/categories/calendar/ops/write';
import { requireBindingPolicy } from '../../../../src/config/binding-policy';
import { parseConfig } from '../../../../src/core/config';
import type { AppDeps, ServiceContext } from '../../../../src/core/context';
import type { Egress } from '../../../../src/core/egress';
import type { Env } from '../../../../src/core/env';
import { BridgeError, type ErrorCode, type SafeDetail } from '../../../../src/core/errors';
import { decodeCursor, decodePathId, encodePathId, queryHash } from '../../../../src/core/ids';
import { LIMITS } from '../../../../src/core/limits';
import type { LogFields, Logger } from '../../../../src/core/log';
import { capFor, type EffectivePolicy } from '../../../../src/core/policy';
import type { CalendarService, EventFields, EventTimeIn, ListEventsQuery } from '../../../../src/core/services';
import type { BridgeStateApi } from '../../../../src/core/state';
import type { CalendarCallContext, CalendarOperation } from '../../../../src/gateway/calendar-call';
import type { Checked, OutboundDecision, RecordedSnapshot } from '../../../../src/gateway/contract';
import { pathFromHref, resolveResourcePath } from '../../../../src/protocols/dav/href';
import { getetagOf, parseMultistatus, propOk, type DavResponse } from '../../../../src/protocols/dav/multistatus';
import { NS } from '../../../../src/protocols/dav/xml';
import { buildNewEvent, collectParticipants, parseTimeIn, participantKey, type CreateFields } from '../../../../src/protocols/ical/ical-map';
import { parseIcs } from '../../../../src/protocols/ical/recurrence';
import {
  ALL_DAY_MULTI, ALL_DAY_NO_END, APPLE_INVITATION, DAILY_TEN_YEARS, FLOATING_AND_UTC, FOREIGN_ATTENDEE, FOREIGN_INVITATION,
  HOSTILE_VTIMEZONE, OVERRIDE_EXTRA_ATTENDEE, PLAIN, PLAIN_WITH_EMAIL_ALARM, TZID_NO_VTIMEZONE, WEEKLY_DST,
} from '../../../fixtures/ical/events';
import { testEnv } from '../../../fakes/test-deps';
import { moduleRefsOf, SRC_FILES, stripSource } from '../../../security/scan-lib';

// =====================================================================================================================
// The scripted world

const ORIGIN = 'https://p01-caldav.icloud.com';
const HOME: DavHome = Object.freeze({ origin: ORIGIN, principalPath: '/123/principal/', homePath: '/123/calendars/', collectionPath: null });
const CID = 'cid-ops-0001';
const T0 = Date.UTC(2026, 10, 16, 9, 30, 0);
const CAL = {
  home: '/123/calendars/home/',
  work: '/123/calendars/work/',
  family: '/123/calendars/family/',
  ro: '/123/calendars/ro/',
  at: '/123/calendars/a%40b/',
} as const;
const GETETAG_BODY = '<d:propfind xmlns:d="DAV:"><d:prop><d:getetag/></d:prop></d:propfind>';
const NO_LOG: Logger = { info: () => undefined, warn: () => undefined, error: () => undefined };
const CALDATA = `{${NS.CALDAV}}calendar-data`;

type Err = () => BridgeError;
const err = (code: ErrorCode, detail?: SafeDetail): Err => () => new BridgeError(code, detail);
type Answer<T> = T | Err;
const isErr = <T>(a: Answer<T>): a is Err => typeof a === 'function';

interface World {
  /** Home acquisition (getHome's or withHome's) fails with this. */
  readonly home?: Err;
  /** The Depth-1 home listing: a multistatus, or an error. */
  readonly listing?: Answer<string>;
  /** The Depth-0 probes, by requested collection path. */
  readonly probes?: Readonly<Record<string, Answer<string>>>;
  /** The calendar-query REPORTs, by collection path. */
  readonly queries?: Readonly<Record<string, Answer<string>>>;
  /** The GETs, by event path: the body text and the tag as the transport returns them (strong form or null). */
  readonly gets?: Readonly<Record<string, Answer<{ readonly body: string; readonly etag: string | null }>>>;
  readonly create?: Answer<{ readonly etag: string | null }>;
  readonly put?: Answer<{ readonly etag: string | null }>;
  readonly del?: Err;
  /** The event-etag PROPFIND after a PUT without an ETag header. */
  readonly etagLookup?: Answer<string>;
  /** countQuota throws a plain Error or a BridgeError. */
  readonly count?: 'error' | 'bridge';
  /** consumeQuota's answer by key (default: allowed). */
  readonly consume?: Readonly<Record<string, { readonly allowed: boolean; readonly used: number; readonly limit: number } | 'error' | 'bridge'>>;
  readonly backup?: 'error';
  /** Configuration (caps, allowlist, time zone, writable shared calendars). */
  readonly env?: Partial<Env>;
  /** The guarded finalBody seam (__setIcsMutatorForTest on the old side, env.finalBody on the new). */
  readonly mutator?: (ics: string) => string;
  /** New side only: the recorded snapshot's collection, when it is not the event's parent without its slash. */
  readonly snapshotCollection?: string;
  /** New side only: what the fake connector's snapshot() returns (the real checked connector parses it to null; a decoy
   *  here shows that the operation never reads it). */
  readonly snapshotReturns?: unknown;
  /** New side only: the body text and tag the call context recorded, when they differ from what the world served. */
  readonly recordedText?: string;
  readonly recordedEtag?: string | null;
  /** New side only: the connector does NOT validate paths (it answers containerOf with this collection for any path),
   *  to show which path the operation passed. */
  readonly lenientContainer?: string;
}

const MS_OPEN = `<d:multistatus xmlns:d="${NS.DAV}" xmlns:c="${NS.CALDAV}" xmlns:cs="${NS.CS}" xmlns:ic="${NS.ICAL}">`;
const ms = (...responses: string[]): string => `${MS_OPEN}${responses.join('')}</d:multistatus>`;
const xmlText = (s: string): string => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

interface CalOpts {
  readonly name?: string; readonly color?: string; readonly order?: number; readonly write?: boolean;
  readonly types?: readonly string[]; readonly comps?: readonly string[]; readonly sharedUrl?: string;
}
/** One calendar collection's PROPFIND response. */
function calXml(href: string, o: CalOpts = {}): string {
  const types = ['<d:collection/>', '<c:calendar/>', ...(o.types ?? [])].join('');
  const comps = o.comps === undefined ? '' : `<c:supported-calendar-component-set>${o.comps.map((c) => `<c:comp name="${c}"/>`).join('')}</c:supported-calendar-component-set>`;
  const privs = o.write === false
    ? '<d:current-user-privilege-set><d:privilege><d:read/></d:privilege></d:current-user-privilege-set>'
    : '<d:current-user-privilege-set><d:privilege><d:read/></d:privilege><d:privilege><d:write/></d:privilege></d:current-user-privilege-set>';
  const name = o.name === undefined ? '' : `<d:displayname>${xmlText(o.name)}</d:displayname>`;
  const color = o.color === undefined ? '' : `<ic:calendar-color>${o.color}</ic:calendar-color>`;
  const order = o.order === undefined ? '' : `<ic:calendar-order>${o.order}</ic:calendar-order>`;
  const shared = o.sharedUrl === undefined ? '' : `<cs:shared-url><d:href>${o.sharedUrl}</d:href></cs:shared-url>`;
  return `<d:response><d:href>${href}</d:href><d:propstat><d:prop><d:resourcetype>${types}</d:resourcetype>${comps}${privs}${name}${color}${order}${shared}`
    + '</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>';
}
/** One event resource of a calendar-query answer. */
function evXml(href: string, ics: string, etag?: string): string {
  const tag = etag === undefined ? '' : `<d:getetag>${xmlText(etag)}</d:getetag>`;
  return `<d:response><d:href>${href}</d:href><d:propstat><d:prop>${tag}<c:calendar-data>${xmlText(ics)}</c:calendar-data></d:prop>`
    + '<d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>';
}
/** The event-etag PROPFIND's answer. */
const etagXml = (href: string, etag: string): string => ms(`<d:response><d:href>${href}</d:href><d:propstat><d:prop><d:getetag>${xmlText(etag)}</d:getetag></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>`);

/** The standard home: Home (default), Work, a shared Family, a read-only calendar, a scheduling inbox and a tasks list. */
const LISTING = ms(
  calXml(CAL.work, { name: 'Work', order: 2, color: '#FF2968' }),
  calXml(CAL.home, { name: 'Home', order: 1, color: '#1BADF8' }),
  calXml(CAL.family, { name: 'Family', order: 3, types: ['<cs:shared-owner/>'] }),
  calXml(CAL.ro, { name: 'Holidays', write: false }),
  calXml('/123/calendars/inbox/', { types: ['<c:schedule-inbox/>'] }),
  calXml('/123/calendars/tasks/', { name: 'Tasks', comps: ['VTODO'] }),
);
const PROBE: Readonly<Record<string, string>> = Object.freeze({
  [CAL.home]: ms(calXml(CAL.home, { name: 'Home', order: 1 })),
  [CAL.work]: ms(calXml(CAL.work, { name: 'Work', order: 2 })),
  [CAL.family]: ms(calXml(CAL.family, { name: 'Family', types: ['<cs:shared-owner/>'] })),
  [CAL.ro]: ms(calXml(CAL.ro, { name: 'Holidays', write: false })),
  [CAL.at]: ms(calXml('/123/calendars/a@b/', { name: 'At' })),
});

const ev = (cal: string, name: string): string => `${cal}${name}`;
const idOf = (path: string): string => encodePathId('e1', path);
const calId = (path: string): string => encodePathId('k1', path);

// =====================================================================================================================
// Recording helpers shared by the two sides

/** A logger that records every call RAW: level, event and the fields in the order the caller wrote them. */
function recordingLog(tl: string[]): Logger {
  const rec = (level: string) => (e: string, f?: object): void => { tl.push(`L ${level} ${e} ${JSON.stringify(f ?? null)}`); };
  return { info: rec('info'), warn: rec('warn'), error: rec('error') } as Logger;
}

/** The three state methods the calendar path calls, recording; any other method is a test failure. */
function recordingState(w: World, tl: string[]): BridgeStateApi {
  let backups = 0;
  const s: Record<string, unknown> = {
    async countQuota(key: string, n: number) {
      tl.push(`S countQuota ${key} ${n}`);
      if (w.count === 'error') throw new TypeError('count failed');
      if (w.count === 'bridge') throw new BridgeError('upstream_unavailable', { reason: 'state' });
      return { used: 1 };
    },
    async consumeQuota(key: string, n: number, limit: number, window: string) {
      tl.push(`S consumeQuota ${key} ${n} ${limit} ${window}`);
      const c = w.consume?.[key] ?? { allowed: true, used: 1, limit };
      if (c === 'error') throw new TypeError('consume failed');
      if (c === 'bridge') throw new BridgeError('busy', { retryAfterSec: 2 });
      return c;
    },
    async putBackup(arg: unknown) {
      tl.push(`S putBackup ${JSON.stringify(arg)}`);
      if (w.backup === 'error') throw new Error('backup failed');
      return ++backups;
    },
  };
  return new Proxy(s, {
    get(t, p) {
      if (typeof p === 'string' && Object.hasOwn(t, p)) return t[p];
      if (p === 'then') return undefined;
      throw new Error(`unexpected state access ${String(p)}`);
    },
  }) as unknown as BridgeStateApi;
}

function recordingClock(tl: string[]): () => number {
  let n = 0;
  return () => { tl.push('now'); return T0 + 1_000 * n++; };
}

/** crypto.randomUUID replaced for one run: a fixed sequence, each draw recorded. */
function patchUuid(tl: string[]): () => void {
  const own = Object.getOwnPropertyDescriptor(crypto, 'randomUUID');
  let n = 0;
  Object.defineProperty(crypto, 'randomUUID', {
    configurable: true, writable: true,
    value: (): string => { tl.push('uuid'); n++; return `0000000${n}-aaaa-4bbb-8ccc-dddddddddddd`.slice(-36); },
  });
  return () => {
    if (own === undefined) delete (crypto as unknown as Record<string, unknown>).randomUUID;
    else Object.defineProperty(crypto, 'randomUUID', own);
  };
}

const answerOf = <T>(a: Answer<T> | undefined, what: string): T => {
  if (a === undefined) throw new Error(`the world has no answer for ${what}`);
  if (isErr(a)) throw a();
  return a;
};
const responses = (xml: string): DavResponse[] => parseMultistatus(xml, NO_LOG);
const pathOfUrl = (url: string): string => {
  if (!url.startsWith(ORIGIN)) throw new Error(`unexpected origin ${url}`);
  return url.slice(ORIGIN.length);
};

// =====================================================================================================================
// The old side: the frozen service over the world

interface Run {
  readonly tl: string[];
  readonly value?: unknown;
  readonly error?: unknown;
}

const unusedEgress = new Proxy({}, { get: (_t, p) => { if (p === 'then') return undefined; throw new Error(`egress used (${String(p)})`); } }) as Egress;

async function runOld(w: World, call: (svc: CalendarService) => Promise<unknown>): Promise<Run> {
  const tl: string[] = [];
  const log = recordingLog(tl);
  const env = testEnv(w.env ?? {});
  const cfg = parseConfig(env);
  const deps: AppDeps = { env, cfg, log, state: recordingState(w, tl), egress: unusedEgress, now: recordingClock(tl) };
  const sctx: ServiceContext = { correlationId: CID, deadlineAt: Date.now() + 60_000, signal: new AbortController().signal, log };
  vi.mocked(discovery.discoverHome).mockImplementation(async () => {
    tl.push('H');
    if (w.home !== undefined) throw w.home();
    return { ...HOME };
  });
  vi.mocked(discovery.withHome).mockImplementation((async (_c: unknown, _s: unknown, _st: unknown, fn: (h: DavHome) => Promise<unknown>) => {
    tl.push('W');
    if (w.home !== undefined) throw w.home();
    return fn({ ...HOME });
  }) as typeof discovery.withHome);
  const spies = [
    vi.spyOn(DavClient.prototype, 'propfind').mockImplementation(async (url: string, depth: 0 | 1, body: string) => {
      const path = pathOfUrl(url);
      if (depth === 1 && body === CALENDAR_PROPFIND_BODY && path === HOME.homePath) {
        tl.push('R home-list');
        return responses(answerOf(w.listing, 'the listing'));
      }
      if (depth === 0 && body === CALENDAR_PROPFIND_BODY) {
        tl.push(`R probe ${path}`);
        return responses(answerOf(w.probes?.[path], `the probe of ${path}`));
      }
      if (depth === 0 && body === GETETAG_BODY) {
        tl.push(`R etag ${path}`);
        return responses(answerOf(w.etagLookup, 'the etag lookup'));
      }
      throw new Error(`unexpected PROPFIND ${url} ${depth}`);
    }),
    vi.spyOn(DavClient.prototype, 'report').mockImplementation(async (url: string, depth: 0 | 1, body: string) => {
      const path = pathOfUrl(url);
      tl.push(`R query ${path} ${depth} ${body}`);
      return responses(answerOf(w.queries?.[path], `the query of ${path}`));
    }),
    vi.spyOn(DavClient.prototype, 'get').mockImplementation(async (url: string) => {
      const path = pathOfUrl(url);
      tl.push(`R get ${path}`);
      const g = answerOf(w.gets?.[path], `the GET of ${path}`);
      return { body: g.body, etag: g.etag };
    }),
    vi.spyOn(DavClient.prototype, 'put').mockImplementation(async (url: string, body: string, contentType: string, cond: { ifMatch: string } | { ifNoneMatch: '*' }) => {
      const path = pathOfUrl(url);
      if ('ifNoneMatch' in cond) {
        tl.push(`R create ${path} ${contentType} ${body}`);
        return { etag: answerOf(w.create, 'the create').etag };
      }
      // The frozen client's own refusals, before any request.
      if (typeof cond.ifMatch !== 'string' || cond.ifMatch.length === 0 || cond.ifMatch.trim() === '*') throw new BridgeError('internal');
      tl.push(`R put ${path} ${cond.ifMatch} ${contentType} ${body}`);
      return { etag: answerOf(w.put, 'the put').etag };
    }),
    vi.spyOn(DavClient.prototype, 'delete').mockImplementation(async (url: string, ifMatch: string) => {
      const path = pathOfUrl(url);
      if (typeof ifMatch !== 'string' || ifMatch.length === 0 || ifMatch.trim() === '*') throw new BridgeError('internal');
      tl.push(`R delete ${path} ${ifMatch}`);
      if (w.del !== undefined) throw w.del();
    }),
  ];
  const restoreUuid = patchUuid(tl);
  __setIcsMutatorForTest(w.mutator ?? null);
  try {
    const svc = createCalendarService(deps, sctx);
    try {
      return { tl, value: await call(svc) };
    } catch (e) {
      return { tl, error: e };
    }
  } finally {
    for (const s of spies) s.mockRestore();
    vi.mocked(discovery.discoverHome).mockReset();
    vi.mocked(discovery.withHome).mockReset();
    restoreUuid();
    __setIcsMutatorForTest(null);
  }
}

// =====================================================================================================================
// The new side: the operation over a fake checked connector and a fake call context, behind a copy of the old checks

const dtoOf = (e: CalendarEntry) => ({ local: e.path, name: e.name, color: e.color, order: e.order, readOnly: e.readOnly, sharedByProps: e.sharedByProps });
const decodedOr = (s: string): string => { try { return decodeURIComponent(s); } catch { return s; } };

interface FakeCall {
  readonly conn: Checked<CalendarConnector>;
  readonly ctx: CalendarCallContext;
  readonly decisions: OutboundDecision[];
  readonly connectorArgs: string[];
}

/**
 * The checked connector as a reference model of the CalDAV connector over the world (each method as its interface doc
 * describes it, with the old CalDav class's statements and the data model's schemas), and the calendar call context with
 * quota and backup as the old consume() and backup() over the same recording state.
 */
function fakeCall(w: World, tl: string[], state: BridgeStateApi, log: Logger, policy: () => EffectivePolicy, backupTarget: string | undefined): FakeCall {
  let home: DavHome | null = null;
  let snap: RecordedSnapshot | null = null;
  let text: string | null = null;
  const decisions: OutboundDecision[] = [];
  const connectorArgs: string[] = [];
  const getHome = (): DavHome => {
    if (home !== null) return home;
    tl.push('H');
    if (w.home !== undefined) throw w.home();
    home = { ...HOME };
    return home;
  };
  const parsed = <T>(schema: { safeParse(v: unknown): { success: boolean; data?: unknown } }, v: unknown): T => {
    const r = schema.safeParse(v);
    if (!r.success) throw new BridgeError('internal');
    return r.data as T;
  };
  const fetchEtagQuietly = async (h: DavHome, path: string): Promise<string | null> => {
    try {
      resolveResourcePath(h, path, 'event');
      tl.push(`R etag ${path}`);
      for (const r of responses(answerOf(w.etagLookup, 'the etag lookup'))) {
        const t = getetagOf(r);
        if (t !== null) return t;
      }
      return null;
    } catch {
      return null;
    }
  };
  const conn: CalendarConnector = {
    async listCalendars() {
      connectorArgs.push('listCalendars');
      tl.push('W');
      if (w.home !== undefined) throw w.home();
      const h: DavHome = { ...HOME };
      home = h;
      tl.push('R home-list');
      const out: unknown[] = [];
      const seen = new Set<string>();
      for (const r of responses(answerOf(w.listing, 'the listing'))) {
        const e = toCalendarEntry(h, r);
        if (e === null || seen.has(e.path)) continue;
        seen.add(e.path);
        out.push(dtoOf(e));
      }
      return parsed(CalendarEntryListDto, out);
    },
    async containerOf(event) {
      connectorArgs.push(`containerOf ${event}`);
      tl.push(`# containerOf ${event}`);
      const h = getHome();
      if (w.lenientContainer !== undefined) return w.lenientContainer;
      resolveResourcePath(h, event, 'event');
      return parentCollection(event);
    },
    async probeCalendar(calendar) {
      connectorArgs.push(`probeCalendar ${calendar}`);
      const h = getHome();
      resolveResourcePath(h, calendar, 'calendar');
      tl.push(`R probe ${calendar}`);
      const rs = responses(answerOf(w.probes?.[calendar], `the probe of ${calendar}`));
      const exact = rs.find((r) => {
        try {
          return pathFromHref(h, r.href) === calendar;
        } catch {
          return false;
        }
      });
      const match = exact ?? (rs.length === 1 ? rs[0] : undefined);
      const e = match === undefined ? null : toCalendarEntry(h, match);
      if (e === null) throw new BridgeError('not_found');
      return parsed(CalendarEntrySchema, { ...dtoOf(e), local: calendar });
    },
    async queryEvents(calendar, startMs, endMs) {
      connectorArgs.push(`queryEvents ${calendar} ${startMs} ${endMs}`);
      const h = getHome();
      resolveResourcePath(h, calendar, 'calendar');
      tl.push(`R query ${calendar} 1 ${calendarQueryBody(startMs, endMs)}`);
      const out: unknown[] = [];
      for (const r of responses(answerOf(w.queries?.[calendar], `the query of ${calendar}`))) {
        let path: string;
        try {
          path = pathFromHref(h, r.href);
          resolveResourcePath(h, path, 'event');
        } catch {
          continue;
        }
        if (parentCollection(path) !== calendar) continue;
        const data = propOk(r, CALDATA);
        if (data === null) continue;
        out.push({ local: path, etag: getetagOf(r), ics: data.text });
      }
      return parsed(EventResourceListDto, out);
    },
    async snapshot(event) {
      connectorArgs.push(`snapshot ${event}`);
      const h = getHome();
      resolveResourcePath(h, event, 'event');
      tl.push(`R get ${event}`);
      const g = answerOf(w.gets?.[event], `the GET of ${event}`);
      const parent = parentCollection(event);
      const collection = w.snapshotCollection ?? parent.slice(0, -1);
      snap = {
        route: 'event-get', item: decodedOr(event.slice(parent.length)), owner: decodedOr(collection.slice(collection.lastIndexOf('/') + 1)),
        host: 'p01-caldav.icloud.com', collection, path: event, container: null, status: 200,
        etag: w.recordedEtag !== undefined ? w.recordedEtag : g.etag, parsed: null,
      };
      text = w.recordedText ?? g.body;
      return (w.snapshotReturns ?? null) as null;
    },
    async createEvent(calendar, uid, ics) {
      connectorArgs.push(`createEvent ${calendar} ${uid}`);
      const h = getHome();
      if (!/^[A-F0-9-]{36}$/.test(uid)) throw new BridgeError('internal');
      const path = `${calendar}${uid}.ics`;
      resolveResourcePath(h, path, 'event');
      tl.push(`R create ${path} ${CALENDAR_CONTENT_TYPE} ${ics}`);
      const res = answerOf(w.create, 'the create');
      return parsed(CalCreatedDto, { local: path, etag: res.etag ?? (await fetchEtagQuietly(h, path)) });
    },
    async putEvent(event, ics, etag) {
      connectorArgs.push(`putEvent ${event} ${etag}`);
      const h = getHome();
      resolveResourcePath(h, event, 'event');
      if (etag.length === 0 || etag.trim() === '*') throw new BridgeError('internal');
      tl.push(`R put ${event} ${etag} ${CALENDAR_CONTENT_TYPE} ${ics}`);
      const res = answerOf(w.put, 'the put');
      return parsed(CalPutDto, { etag: res.etag ?? (await fetchEtagQuietly(h, event)) });
    },
    async deleteEvent(event, etag) {
      connectorArgs.push(`deleteEvent ${event} ${etag}`);
      const h = getHome();
      resolveResourcePath(h, event, 'event');
      if (etag.length === 0 || etag.trim() === '*') throw new BridgeError('internal');
      tl.push(`R delete ${event} ${etag}`);
      if (w.del !== undefined) throw w.del();
      return null;
    },
  };
  const ctx: CalendarCallContext = {
    // The call's log: a line reaches the recording logger with its fields in the order the old code wrote them.
    log: {
      event: () => { throw new Error('ops.test: unexpected ctx.log.event'); },
      line: (l) => {
        const f: LogFields = {};
        if (l.cid !== false) f.cid = CID;
        if (l.upstream !== undefined) f.upstream = l.upstream;
        if (l.decision !== undefined) f.decision = l.decision;
        if (l.reason !== undefined) f.reason = l.reason;
        if (l.count !== undefined) f.count = l.count;
        log[l.level](l.event, f);
      },
    },
    async quota(action) {
      tl.push(`# quota ${action}`);
      const limit = capFor(policy(), action);
      if (limit === null) {
        try {
          await state.countQuota(action, 1);
        } catch (e) {
          log.warn('quota', { cid: CID, reason: action, decision: 'count_failed', errName: e instanceof Error ? e.constructor.name : typeof e });
        }
        return;
      }
      let r: Awaited<ReturnType<BridgeStateApi['consumeQuota']>>;
      try {
        r = await state.consumeQuota(action, 1, limit, 'utc-day');
      } catch (e) {
        if (e instanceof BridgeError) throw e;
        throw new BridgeError('internal');
      }
      if (!r.allowed) {
        log.warn('quota', { cid: CID, reason: action, count: r.used });
        throw new BridgeError('daily_cap_reached', { limit: r.limit });
      }
    },
    outbound(d) {
      tl.push(`# outbound ${JSON.stringify(d)}`);
      decisions.push(d);
    },
    snapshotOf() {
      tl.push('# snapshotOf');
      return snap;
    },
    snapshotText() {
      tl.push('# snapshotText');
      return text;
    },
    async backup(op) {
      tl.push(`# backup ${op}`);
      if (snap === null || text === null) throw new BridgeError('internal', { reason: 'snapshot_missing' });
      let decoded: string | null = null;
      try {
        decoded = backupTarget === undefined ? null : decodePathId('e1', backupTarget);
      } catch {
        decoded = null;
      }
      if (backupTarget === undefined || decoded !== snap.path) throw new BridgeError('internal');
      if (text.length > LIMITS.maxBackupChars) throw new BridgeError('too_large', { reason: 'backup_too_large' });
      try {
        return await state.putBackup({ cid: CID, kind: 'event', target: backupTarget, op, body: text });
      } catch {
        log.error('upstream', { cid: CID, reason: 'backup_failed' });
        throw new BridgeError('internal', { reason: 'backup_failed' });
      }
    },
  };
  return { conn, ctx, decisions, connectorArgs };
}

type CreateInput = CreateFields & { calendarId?: string };
type Call =
  | { readonly tool: 'list_calendars' }
  | { readonly tool: 'list_events'; readonly q: ListEventsQuery }
  | { readonly tool: 'get_event'; readonly id: string; readonly rid?: string }
  | { readonly tool: 'create_event'; readonly i: CreateInput }
  | { readonly tool: 'update_event'; readonly i: { eventId: string; etag: string; recurrenceId?: string; scope: 'this' | 'all'; changes: EventFields } }
  | { readonly tool: 'delete_event'; readonly i: { eventId: string; etag: string; recurrenceId?: string; scope: 'this' | 'all' } }
  | { readonly tool: 'respond'; readonly i: { eventId: string; etag: string; recurrenceId?: string; response: 'accepted' | 'declined' | 'tentative' } };

function callOld(svc: CalendarService, c: Call): Promise<unknown> {
  switch (c.tool) {
    case 'list_calendars': return svc.listCalendars();
    case 'list_events': return svc.listEvents(c.q);
    case 'get_event': return c.rid === undefined ? svc.getEvent(c.id) : svc.getEvent(c.id, c.rid);
    case 'create_event': return svc.createEvent(c.i);
    case 'update_event': return svc.updateEvent(c.i);
    case 'delete_event': return svc.deleteEvent(c.i);
    case 'respond': return svc.respond(c.i);
  }
}

/** The old checkEtag (the facade keeps it). */
function checkEtag(v: unknown): string {
  if (typeof v !== 'string' || v.length === 0 || v.length > 256 || /[\u0000-\u001f\u007f]/.test(v)) throw new BridgeError('invalid_input', { field: 'etag' });
  return v;
}

interface NewRun extends Run {
  readonly decisions: OutboundDecision[];
  readonly connectorArgs: string[];
}

async function runNew(w: World, c: Call): Promise<NewRun> {
  const tl: string[] = [];
  const log = recordingLog(tl);
  const env = testEnv(w.env ?? {});
  const cfg = parseConfig(env);
  const state = recordingState(w, tl);
  const now = recordingClock(tl);
  let policy: EffectivePolicy | null = null;
  const writePolicy = (): EffectivePolicy => (policy ??= requireBindingPolicy({ env, cfg, log }, 'calendar'));
  const gateView = () => ({ policy: writePolicy(), selfAddresses: cfg.selfAddresses });
  const opsEnv: CalendarOpsEnv = {
    cfg, now,
    gate: () => { tl.push('# gate'); return gateView(); },
    finalBody: (ics) => (w.mutator === undefined ? ics : w.mutator(ics)),
  };
  const backupTarget = c.tool === 'update_event' || c.tool === 'delete_event' || c.tool === 'respond' ? c.i.eventId : undefined;
  const side = fakeCall(w, tl, state, log, writePolicy, backupTarget);
  const run = <T>(op: CalendarOperation<T>): Promise<T> => op(side.ctx, side.conn);
  // The facade: the old method's statements before its first CalDAV or storage call, then the operation.
  const facade = async (): Promise<unknown> => {
    switch (c.tool) {
      case 'list_calendars': return run(listCalendarsOp(opsEnv));
      case 'list_events': {
        const q = c.q;
        const start = parseTimeIn(q.start, cfg.timeZone, 'start');
        const end = parseTimeIn(q.end, cfg.timeZone, 'end');
        if (end.ms <= start.ms || end.ms - start.ms > LIMITS.eventRangeMaxDays * 86_400_000) throw new BridgeError('invalid_input', { field: 'end' });
        const limit = q.limit;
        if (!Number.isInteger(limit) || limit < 1 || limit > LIMITS.eventsMax) throw new BridgeError('invalid_input', { field: 'limit' });
        let text: string | null = null;
        if (q.text !== undefined) {
          if (typeof q.text !== 'string' || q.text.length > 200) throw new BridgeError('invalid_input', { field: 'text' });
          text = q.text.replace(/[\u0000-\u001f\u007f-\u009f]/g, '').trim() || null;
        }
        let wanted: Set<string> | null = null;
        if (q.calendarIds !== undefined) {
          if (!Array.isArray(q.calendarIds) || q.calendarIds.length > 20) throw new BridgeError('invalid_input', { field: 'calendarIds' });
          wanted = new Set(q.calendarIds.map((id) => encodePathId('k1', decodePathId('k1', id))));
        }
        const qh = await queryHash({ start: q.start, end: q.end, calendarIds: q.calendarIds ?? null, text: q.text ?? null });
        const offset = q.cursor === undefined ? 0 : Number(decodeCursor(q.cursor, 'cal', qh).o);
        return run(listEventsOp(opsEnv, { start, end, limit, text, wanted, offset, qh }));
      }
      case 'get_event': return run(getEventOp(opsEnv, c.id, c.rid));
      case 'create_event': {
        writePolicy();
        const built = buildNewEvent(c.i, { cfg, nowMs: now(), gate: gateView() });
        return run(createEventOp(opsEnv, built, c.i.calendarId));
      }
      case 'update_event': {
        const i = c.i;
        const etag = checkEtag(i.etag);
        if (i.scope !== 'this' && i.scope !== 'all') throw new BridgeError('invalid_input', { field: 'scope' });
        writePolicy();
        return run(updateEventOp(opsEnv, { eventId: i.eventId, etag, scope: i.scope, changes: i.changes, ...(i.recurrenceId !== undefined ? { recurrenceId: i.recurrenceId } : {}) }));
      }
      case 'delete_event': {
        const i = c.i;
        const etag = checkEtag(i.etag);
        if (i.scope === 'this' && i.recurrenceId === undefined) throw new BridgeError('invalid_input', { field: 'recurrenceId' });
        writePolicy();
        const d: CheckedDelete = i.scope === 'this'
          ? { eventId: i.eventId, etag, scope: 'this', recurrenceId: i.recurrenceId! }
          : { eventId: i.eventId, etag, scope: 'all', ...(i.recurrenceId !== undefined ? { recurrenceId: i.recurrenceId } : {}) };
        return run(deleteEventOp(opsEnv, d));
      }
      case 'respond': {
        const i = c.i;
        const etag = checkEtag(i.etag);
        writePolicy();
        return run(respondOp(opsEnv, { eventId: i.eventId, etag, response: i.response, ...(i.recurrenceId !== undefined ? { recurrenceId: i.recurrenceId } : {}) }));
      }
    }
  };
  const restoreUuid = patchUuid(tl);
  try {
    return { tl, value: await facade(), decisions: side.decisions, connectorArgs: side.connectorArgs };
  } catch (e) {
    return { tl, error: e, decisions: side.decisions, connectorArgs: side.connectorArgs };
  } finally {
    restoreUuid();
  }
}

const unmarked = (tl: readonly string[]): string[] => tl.filter((l) => !l.startsWith('# '));
const errorOf = (e: unknown): unknown => (e instanceof BridgeError
  ? { name: e.name, code: e.code, detail: JSON.stringify(e.detail), message: e.message }
  : { notABridgeError: String(e) });

/** Runs both sides over the world and asserts the same timeline and the same outcome. */
async function compare(w: World, c: Call): Promise<{ old: Run; neu: NewRun }> {
  const old = await runOld(w, (svc) => callOld(svc, c));
  const neu = await runNew(w, c);
  // A world that lacks an answer makes both sides fail the same untyped way: never accepted as equality.
  if (old.error !== undefined) expect(old.error, String(old.error)).toBeInstanceOf(BridgeError);
  expect(unmarked(neu.tl)).toEqual(old.tl);
  expect(errorOf(neu.error ?? null)).toEqual(errorOf(old.error ?? null));
  if (old.error === undefined) {
    expect(JSON.stringify(neu.value)).toBe(JSON.stringify(old.value));
    expect(neu.value).toStrictEqual(old.value);
  }
  return { old, neu };
}

/** The error a run ended with (a BridgeError, asserted). */
function failure(r: Run): BridgeError {
  expect(r.error).toBeInstanceOf(BridgeError);
  return r.error as BridgeError;
}

afterEach(() => {
  __setIcsMutatorForTest(null);
});

// =====================================================================================================================
// The worlds of the cases

const crlf = (lines: readonly string[]): string => `${lines.join('\r\n')}\r\n`;
const vcal = (...vevents: (readonly string[])[]): string => crlf(['BEGIN:VCALENDAR', 'VERSION:2.0', ...vevents.flat(), 'END:VCALENDAR']);
/** A series whose iteration runs out of budget before the window's end (expansion_limit). */
const SECONDLY = vcal(['BEGIN:VEVENT', 'UID:SEC-1', 'DTSTAMP:20261101T080000Z', 'SUMMARY:Too often', 'DTSTART:20261110T090000Z',
  'DTEND:20261110T090001Z', 'RRULE:FREQ=SECONDLY', 'END:VEVENT']);
/** A series the D-1 guard refuses (two rules: skipped with its reason, shown as stored). */
const TWO_RULES = vcal(['BEGIN:VEVENT', 'UID:TWO-1', 'DTSTAMP:20261101T080000Z', 'SUMMARY:Two rules', 'DTSTART:20261102T090000Z',
  'DTEND:20261102T093000Z', 'RRULE:FREQ=DAILY', 'RRULE:FREQ=WEEKLY', 'END:VEVENT']);
const BROKEN = 'BEGIN:VCALENDAR\r\nthis is not ical';
/** An event path whose `e1.` id is longer than today's id pattern allows: one such address fails a whole listing. */
const LONG_EVENT = `${CAL.home}${'x'.repeat(1_100)}.ics`;
const LONG_CAL = `/123/calendars/${'c'.repeat(1_100)}/`;
/** A plain event whose body is larger than a backup may be. */
const HUGE = PLAIN.replace('SUMMARY:Gym', `SUMMARY:Gym\r\nDESCRIPTION:${'x'.repeat(LIMITS.maxBackupChars)}`);

const QUERIES: Readonly<Record<string, string>> = Object.freeze({
  [CAL.home]: ms(
    evXml(ev(CAL.home, 'weekly.ics'), WEEKLY_DST, '"w1"'), evXml(ev(CAL.home, 'trip.ics'), ALL_DAY_MULTI, '"t1"'),
    evXml(ev(CAL.home, 'daily.ics'), DAILY_TEN_YEARS, 'W/"d1"'), evXml(ev(CAL.home, 'plain.ics'), PLAIN),
    // Dropped by the query (another calendar's resource; no calendar data): the connector's business, both sides alike.
    evXml(ev(CAL.work, 'stray.ics'), PLAIN, '"s"'),
    `<d:response><d:href>${ev(CAL.home, 'nodata.ics')}</d:href><d:propstat><d:prop><d:getetag>"n"</d:getetag></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>`,
  ),
  [CAL.work]: ms(evXml(ev(CAL.work, 'mixed.ics'), FLOATING_AND_UTC, '"m1"'), evXml(ev(CAL.work, 'novtz.ics'), TZID_NO_VTIMEZONE, '"n1"'),
    evXml(ev(CAL.work, 'hostile.ics'), HOSTILE_VTIMEZONE, '"h1"')),
  [CAL.family]: ms(evXml(ev(CAL.family, 'invite.ics'), APPLE_INVITATION, '"i1"'), evXml(ev(CAL.family, 'allday.ics'), ALL_DAY_NO_END)),
  [CAL.ro]: ms(),
});

const GETS: Readonly<Record<string, Answer<{ body: string; etag: string | null }>>> = Object.freeze({
  [ev(CAL.home, 'weekly.ics')]: { body: WEEKLY_DST, etag: '"w1"' },
  [ev(CAL.home, 'plain.ics')]: { body: PLAIN, etag: '"p1"' },
  [ev(CAL.home, 'invite.ics')]: { body: APPLE_INVITATION, etag: '"i1"' },
  [ev(CAL.home, 'foreign.ics')]: { body: FOREIGN_ATTENDEE, etag: '"f1"' },
  [ev(CAL.home, 'extra.ics')]: { body: OVERRIDE_EXTRA_ATTENDEE, etag: '"x1"' },
  [ev(CAL.home, 'alarm.ics')]: { body: PLAIN_WITH_EMAIL_ALARM, etag: '"a1"' },
  [ev(CAL.home, 'foreign-invite.ics')]: { body: FOREIGN_INVITATION, etag: '"fi1"' },
  [ev(CAL.home, 'daily.ics')]: { body: DAILY_TEN_YEARS, etag: '"d1"' },
  [ev(CAL.home, 'notag.ics')]: { body: PLAIN, etag: null },
  [ev(CAL.home, 'broken.ics')]: { body: BROKEN, etag: '"b1"' },
  [ev(CAL.home, 'huge.ics')]: { body: HUGE, etag: '"hg"' },
  [ev(CAL.home, 'gone.ics')]: err('not_found'),
  [ev(CAL.ro, 'plain.ics')]: { body: PLAIN, etag: '"r1"' },
  [ev(CAL.family, 'plain.ics')]: { body: PLAIN, etag: '"s1"' },
  [ev(CAL.at, 'plain.ics')]: { body: PLAIN, etag: '"at1"' },
});

/** Every request answered: the standard home, its probes, queries and events, and successful writes. */
const WORLD: World = Object.freeze({
  listing: LISTING, probes: PROBE, queries: QUERIES, gets: GETS, create: { etag: '"c1"' }, put: { etag: '"new"' },
});
const w = (o: World = {}): World => ({ ...WORLD, ...o });
const CAP5 = { LIMIT_CALENDAR_WRITES_PER_DAY: '5' } as const;
const CAPS_DELETE = { LIMIT_CALENDAR_WRITES_PER_DAY: '5', LIMIT_DELETES_PER_DAY: '1' } as const;
const REFUSED = (limit: number) => ({ allowed: false, used: limit, limit });
/** Breaks the participant set of whatever body is about to be written (the guarded finalBody seam). */
const ADD_STRANGER = (ics: string): string => ics.replace('END:VEVENT', 'ATTENDEE:mailto:stranger@evil.example\r\nEND:VEVENT');

const Q_NOV: ListEventsQuery = { start: { date: '2026-11-01' }, end: { date: '2026-12-01' }, limit: 200 };
const WHEN: { start: EventTimeIn; end: EventTimeIn } = { start: { dateTime: '2026-11-20T12:00Z' }, end: { dateTime: '2026-11-20T13:00Z' } };
const lunch = (o: Partial<CreateInput> = {}): Call => ({ tool: 'create_event', i: { summary: 'Lunch', ...WHEN, ...o } });
const P = ev(CAL.home, 'plain.ics');
const WK = ev(CAL.home, 'weekly.ics');
const INV = ev(CAL.home, 'invite.ics');
const update = (path: string, etag: string, changes: EventFields, o: { scope?: 'this' | 'all'; recurrenceId?: string } = {}): Call =>
  ({ tool: 'update_event', i: { eventId: idOf(path), etag, scope: o.scope ?? 'all', changes, ...(o.recurrenceId !== undefined ? { recurrenceId: o.recurrenceId } : {}) } });
const del = (path: string, etag: string, scope: 'this' | 'all', recurrenceId?: string): Call =>
  ({ tool: 'delete_event', i: { eventId: idOf(path), etag, scope, ...(recurrenceId !== undefined ? { recurrenceId } : {}) } });
const respond = (path: string, etag: string, response: 'accepted' | 'declined' | 'tentative', recurrenceId?: string): Call =>
  ({ tool: 'respond', i: { eventId: idOf(path), etag, response, ...(recurrenceId !== undefined ? { recurrenceId } : {}) } });
const get = (path: string, rid?: string): Call => ({ tool: 'get_event', id: idOf(path), ...(rid !== undefined ? { rid } : {}) });

type Case = readonly [string, World, Call];

// =====================================================================================================================
// The cases: the success path and every early exit of the step tables, per tool, scope and mode

describe('calendar_list_calendars: the frozen service and the operation make the same steps and answer the same', () => {
  const CASES: readonly Case[] = [
    ['a home of every kind of collection (sorted, shared, read-only, the default; inbox and tasks dropped)', w(), { tool: 'list_calendars' }],
    ['a shared calendar listed as writable by configuration', w({ env: { CALENDAR_WRITE_SHARED: calId(CAL.family) } }), { tool: 'list_calendars' }],
    ['an empty home', w({ listing: ms() }), { tool: 'list_calendars' }],
    ['order ties, a missing display name, 8-digit and invalid colours', w({ listing: ms(
      calXml('/123/calendars/b/', { name: 'Same', order: 5, color: '#11223344' }), calXml('/123/calendars/a/', { name: 'Same', order: 5, color: 'red' }),
      calXml('/123/calendars/noname/', { order: -3 }), calXml('/123/calendars/a/', { name: 'Repeated', order: 0 })) }), { tool: 'list_calendars' }],
    ['the home acquisition fails', w({ home: err('upstream_unavailable', { reason: 'principal_missing' }) }), { tool: 'list_calendars' }],
    ['the listing fails', w({ listing: err('upstream_auth_failed') }), { tool: 'list_calendars' }],
    ['the listing is not found', w({ listing: err('not_found') }), { tool: 'list_calendars' }],
    ['a calendar path too long for an id: internal', w({ listing: ms(calXml(CAL.home, { name: 'Home' }), calXml(LONG_CAL, { name: 'Long' })) }), { tool: 'list_calendars' }],
  ];
  it.each(CASES)('%s', async (_name, world, call) => {
    await compare(world, call);
  });
});

describe('calendar_list_events: the frozen service and the operation make the same steps and answer the same', () => {
  const CASES: readonly Case[] = [
    ['every calendar and every kind of event, one page', w(), { tool: 'list_events', q: Q_NOV }],
    ['a short page and its cursor', w(), { tool: 'list_events', q: { ...Q_NOV, limit: 7 } }],
    ['the text filter', w(), { tool: 'list_events', q: { ...Q_NOV, text: ' Sync\u0007 ' } }],
    ['a subset of the calendars, in any order', w(), { tool: 'list_events', q: { ...Q_NOV, calendarIds: [calId(CAL.work), calId(CAL.home)] } }],
    ['an unknown calendar id: not_found before any query', w(), { tool: 'list_events', q: { ...Q_NOV, calendarIds: [calId(CAL.home), calId('/123/calendars/nope/')] } }],
    ['a calendar that vanished (its query is not found) is skipped', w({ queries: { ...QUERIES, [CAL.work]: err('not_found') } }), { tool: 'list_events', q: Q_NOV }],
    ['any other query error aborts the listing', w({ queries: { ...QUERIES, [CAL.work]: err('upstream_unavailable', { reason: 'server_error' }) } }), { tool: 'list_events', q: Q_NOV }],
    ['an event path too long for an id aborts the listing (one over-long event address fails the whole listing)', w({ queries: { ...QUERIES, [CAL.home]: ms(evXml(P, PLAIN, '"p"'), evXml(LONG_EVENT, PLAIN, '"l"')) } }),
      { tool: 'list_events', q: Q_NOV }],
    ['a calendar path too long for an id: internal before any query', w({ listing: ms(calXml(CAL.home, { name: 'Home' }), calXml(LONG_CAL, { name: 'Long' })) }),
      { tool: 'list_events', q: Q_NOV }],
    ['an unsafe series is skipped with its reason, shown as stored and counted', w({ queries: { ...QUERIES, [CAL.home]: ms(evXml(ev(CAL.home, 'two.ics'), TWO_RULES, '"t"'), evXml(P, PLAIN)) } }),
      { tool: 'list_events', q: Q_NOV }],
    ['the iteration cap far after the start: expansion_limit', w({ queries: { [CAL.home]: ms(evXml(ev(CAL.home, 'daily.ics'), DAILY_TEN_YEARS, '"d"')), [CAL.work]: ms(), [CAL.family]: ms(), [CAL.ro]: ms() } }),
      { tool: 'list_events', q: { start: { date: '2200-01-01' }, end: { date: '2200-02-01' }, limit: 50 } }],
    ['a zone the guard removes is logged by its reason', w({ queries: { [CAL.home]: ms(evXml(ev(CAL.home, 'hostile.ics'), HOSTILE_VTIMEZONE, '"h"')), [CAL.work]: ms(), [CAL.family]: ms(), [CAL.ro]: ms() } }),
      { tool: 'list_events', q: Q_NOV }],
    ['the home acquisition fails', w({ home: err('upstream_unavailable', { reason: 'discovery_invalid' }) }), { tool: 'list_events', q: Q_NOV }],
    ['the listing fails', w({ listing: err('circuit_open') }), { tool: 'list_events', q: Q_NOV }],
    ['an empty home', w({ listing: ms() }), { tool: 'list_events', q: Q_NOV }],
  ];
  it.each(CASES)('%s', async (_name, world, call) => {
    await compare(world, call);
  }, 60_000); // CPU-bound (the recurrence-budget case): its own budget so the full parallel suite cannot push it past vitest's 5 s default

  // Declared differences from the frozen service: a listing says when events are missing, and one event cannot fill it.
  it('an unreadable event is logged as before and now also counted in skipped', async () => {
    const world = w({ queries: { ...QUERIES, [CAL.home]: ms(evXml(ev(CAL.home, 'broken.ics'), BROKEN, '"b"'), evXml(P, PLAIN, '"p"')) } });
    const call: Call = { tool: 'list_events', q: Q_NOV };
    const old = await runOld(world, (svc) => callOld(svc, call));
    const neu = await runNew(world, call);
    expect(unmarked(neu.tl)).toEqual(old.tl);
    expect(neu.value).toEqual({ ...(old.value as object), skipped: 1 });
  });

  it('a series that repeats every second runs out of its budget, is counted once, and no longer hides the other events', async () => {
    const world = w({ queries: { ...QUERIES, [CAL.home]: ms(evXml(ev(CAL.home, 'sec.ics'), SECONDLY, '"s"'), evXml(P, PLAIN)) } });
    const call: Call = { tool: 'list_events', q: Q_NOV };
    const old = await runOld(world, (svc) => callOld(svc, call));
    const neu = await runNew(world, call);
    expect(unmarked(neu.tl)).toEqual(old.tl);   // the same requests and the same expansion_limit line
    expect((neu.value as { skipped?: number }).skipped).toBe(1);
    const ids = (v: unknown): Set<string> => new Set((v as { items: { eventId: string }[] }).items.map((i) => i.eventId));
    const hostile = [...ids(neu.value)].filter((id) => !ids(old.value).has(id));
    expect(hostile.length).toBeGreaterThan(0);   // events of the later calendars, which the old cap had dropped
  }, 60_000);

  it('a minutely series inside its budget is cut at the per-event cap, logged and counted', async () => {
    const MINUTELY = vcal(['BEGIN:VEVENT', 'UID:MIN-1', 'DTSTAMP:20261101T080000Z', 'SUMMARY:Spam', 'DTSTART:20261110T090000Z', 'DTEND:20261110T090100Z',
      'RRULE:FREQ=MINUTELY;COUNT=4000', 'END:VEVENT']);
    const r = await runNew(w({ queries: { ...QUERIES, [CAL.home]: ms(evXml(ev(CAL.home, 'min.ics'), MINUTELY, '"m"'), evXml(P, PLAIN)) } }), { tool: 'list_events', q: Q_NOV });
    expect((r.value as { skipped?: number }).skipped).toBe(1);
    expect(r.tl.filter((l) => l.includes('instance_limit'))).toEqual([`L warn upstream ${JSON.stringify({ cid: CID, upstream: 'caldav', reason: 'instance_limit', count: 1 })}`]);
  }, 60_000);

  it('the next page by the first page\'s cursor: the same offset, items and cursor bytes', async () => {
    const first = await compare(w(), { tool: 'list_events', q: { ...Q_NOV, limit: 7 } });
    const cursor = (first.old.value as { nextCursor: string | null }).nextCursor;
    expect(cursor).toMatch(/^p1\./);
    const second = await compare(w(), { tool: 'list_events', q: { ...Q_NOV, limit: 7, cursor: cursor! } });
    expect((second.neu.value as { items: unknown[] }).items).toHaveLength(7);
  });
});

describe('calendar_get_event: the frozen service and the operation make the same steps and answer the same', () => {
  const CASES: readonly Case[] = [
    ['the master of a recurring event', w(), get(WK)],
    ['a moved occurrence', w(), get(WK, '2026-11-04T08:00:00Z')],
    ['a generated occurrence', w(), get(WK, '2026-10-21T07:00:00Z')],
    ['an excluded occurrence: not_found', w(), get(WK, '2026-10-14T07:00:00Z')],
    ['a malformed recurrence id', w(), get(WK, 'x')],
    ['a recurrence id years away widens the zone window', w(), get(ev(CAL.home, 'daily.ics'), '2017-03-01T07:30:00Z')],
    ['an invitation', w(), get(INV)],
    ['a GET without a tag: the tag is null', w(), get(ev(CAL.home, 'notag.ics'))],
    ['an event of a read-only calendar is not writable', w(), get(ev(CAL.ro, 'plain.ics'))],
    ['a calendar whose probe answers with another spelling of its href', w(), get(ev(CAL.at, 'plain.ics'))],
    ['an id that does not decode: invalid_input after the home', w(), { tool: 'get_event', id: 'e1.not*valid' }],
    ['an id outside the home: invalid_input after the home', w(), get('/999/calendars/home/x.ics')],
    ['the home acquisition fails', w({ home: err('upstream_unavailable', { reason: 'home_missing' }) }), get(P)],
    ['the probe fails', w({ probes: { ...PROBE, [CAL.home]: err('upstream_unavailable', { reason: 'timeout' }) } }), get(P)],
    ['the probe answers no calendar: not_found', w({ probes: { ...PROBE, [CAL.home]: ms(calXml('/123/calendars/a/'), calXml('/123/calendars/b/')) } }), get(P)],
    ['the GET is not found', w(), get(ev(CAL.home, 'gone.ics'))],
    ['an unparseable body', w(), get(ev(CAL.home, 'broken.ics'))],
  ];
  it.each(CASES)('%s', async (_name, world, call) => {
    await compare(world, call);
  });
});

describe('calendar_create_event: the frozen service and the operation make the same steps and answer the same', () => {
  const CASES: readonly Case[] = [
    ['in a given calendar', w(), lunch({ calendarId: calId(CAL.home) })],
    ['in the default calendar (the listing first)', w(), lunch()],
    ['no default calendar: invalid_input{calendarId}', w({ listing: ms(calXml(CAL.family, { name: 'Family', types: ['<cs:shared-owner/>'] }), calXml(CAL.ro, { write: false })) }), lunch()],
    ['a calendar id that does not decode: invalid_input after the home', w(), lunch({ calendarId: 'k1.@@@@' })],
    ['a calendar id outside the home: invalid_input after the home', w(), lunch({ calendarId: calId('/999/calendars/x/') })],
    ['a read-only calendar: readonly_calendar', w(), lunch({ calendarId: calId(CAL.ro) })],
    ['a shared calendar: gate_refused{shared_calendar}', w(), lunch({ calendarId: calId(CAL.family) })],
    ['a shared calendar listed as writable', w({ env: { CALENDAR_WRITE_SHARED: calId(CAL.family) } }), lunch({ calendarId: calId(CAL.family) })],
    ['allowlisted attendees: allow', w(), lunch({ attendees: [{ email: 'friend@example.org', name: 'Friend' }, { email: 'owner@me.com' }] })],
    ['an attendee not allowlisted: stripped', w(), lunch({ attendees: [{ email: 'stranger@evil.example' }] })],
    ['a body whose participants changed after the build: refused before the quota', w({ mutator: ADD_STRANGER }), lunch()],
    ['the daily cap reached', w({ env: CAP5, consume: { 'calendar-writes': REFUSED(5) } }), lunch()],
    ['counting fails (no cap): logged, the write goes on', w({ count: 'error' }), lunch()],
    ['counting fails with a typed error (no cap)', w({ count: 'bridge' }), lunch()],
    ['the capped charge fails untyped: internal', w({ env: CAP5, consume: { 'calendar-writes': 'error' } }), lunch()],
    ['the capped charge fails typed: passed on', w({ env: CAP5, consume: { 'calendar-writes': 'bridge' } }), lunch()],
    ['the PUT outcome is unknown: the hint', w({ create: err('outcome_unknown') }), lunch()],
    ['the PUT conflicts', w({ create: err('conflict') }), lunch()],
    ['the PUT carried no tag: the etag lookup', w({ create: { etag: null }, etagLookup: etagXml(ev(CAL.home, 'x.ics'), 'W/"e9"') }), lunch()],
    ['the PUT carried no tag and the lookup fails: null', w({ create: { etag: null }, etagLookup: err('upstream_unavailable', { reason: 'server_error' }) }), lunch()],
    ['the PUT carried an empty tag: kept, no lookup', w({ create: { etag: '' } }), lunch()],
    ['the home acquisition fails (a given calendar)', w({ home: err('upstream_unavailable', { reason: 'principal_missing' }) }), lunch({ calendarId: calId(CAL.home) })],
    ['the home acquisition fails (the default calendar)', w({ home: err('upstream_unavailable', { reason: 'principal_missing' }) }), lunch()],
    ['the probe is not found', w({ probes: { ...PROBE, [CAL.home]: err('not_found') } }), lunch({ calendarId: calId(CAL.home) })],
    ['a recurring all-day event with alarms', w(), lunch({ start: { date: '2026-11-21' }, end: { date: '2026-11-22' }, rrule: 'FREQ=WEEKLY;COUNT=3', alarmsMinutesBefore: [15, 60], transparency: 'transparent' })],
  ];
  it.each(CASES)('%s', async (_name, world, call) => {
    await compare(world, call);
  });
});

describe('calendar_update_event: the frozen service and the operation make the same steps and answer the same', () => {
  const CASES: readonly Case[] = [
    ['a whole event', w(), update(P, '"p1"', { summary: 'Gym (moved)', location: 'Hall' })],
    ['one occurrence', w(), update(WK, '"w1"', { summary: 'One-off' }, { scope: 'this', recurrenceId: '2026-10-21T07:00:00Z' })],
    ['a series\' rule removed', w(), update(WK, '"w1"', { rrule: null })],
    ['the client\'s weak tag of the same version', w(), update(P, 'W/"p1"', { summary: 'x' })],
    ['a stale tag: conflict', w(), update(P, '"p0"', { summary: 'x' })],
    ['a GET without a tag: upstream_unavailable{etag_missing}', w(), update(ev(CAL.home, 'notag.ics'), '"p1"', { summary: 'x' })],
    ['the GET is not found', w(), update(ev(CAL.home, 'gone.ics'), '"g"', { summary: 'x' })],
    ['a read-only calendar', w(), update(ev(CAL.ro, 'plain.ics'), '"r1"', { summary: 'x' })],
    ['a shared calendar', w(), update(ev(CAL.family, 'plain.ics'), '"s1"', { summary: 'x' })],
    ['an id that does not decode', w(), { tool: 'update_event', i: { eventId: 'e1.@@@@', etag: '"p1"', scope: 'all', changes: { summary: 'x' } } }],
    ['an id outside the home', w(), update('/999/calendars/home/x.ics', '"p1"', { summary: 'x' })],
    ['the home acquisition fails', w({ home: err('circuit_open') }), update(P, '"p1"', { summary: 'x' })],
    ['an unparseable body', w(), update(ev(CAL.home, 'broken.ics'), '"b1"', { summary: 'x' })],
    ['no change: invalid_input{changes} after both clock reads', w(), update(P, '"p1"', {})],
    ['an existing participant not allowlisted: the gate refuses', w(), update(ev(CAL.home, 'foreign.ics'), '"f1"', { summary: 'x' })],
    ['an override adds a participant not allowlisted: the gate refuses', w(), update(ev(CAL.home, 'extra.ics'), '"x1"', { summary: 'x' })],
    ['an allowlisted attendee added', w(), update(P, '"p1"', { attendees: [{ email: 'friend@example.org' }] })],
    ['an EMAIL alarm is stripped', w(), update(ev(CAL.home, 'alarm.ics'), '"a1"', { summary: 'Dentist (moved)' })],
    ['a body whose participants changed after the edit', w({ mutator: ADD_STRANGER }), update(P, '"p1"', { summary: 'x' })],
    ['the daily cap reached', w({ env: CAP5, consume: { 'calendar-writes': REFUSED(5) } }), update(P, '"p1"', { summary: 'x' })],
    ['counting fails (no cap)', w({ count: 'error' }), update(P, '"p1"', { summary: 'x' })],
    ['the backup fails', w({ backup: 'error' }), update(P, '"p1"', { summary: 'x' })],
    ['the body is too large to back up', w(), update(ev(CAL.home, 'huge.ics'), '"hg"', { summary: 'x' })],
    ['the PUT outcome is unknown: the hint', w({ put: err('outcome_unknown') }), update(P, '"p1"', { summary: 'x' })],
    ['the PUT conflicts', w({ put: err('conflict') }), update(P, '"p1"', { summary: 'x' })],
    ['the PUT carried no tag: the etag lookup', w({ put: { etag: null }, etagLookup: etagXml(P, '"p2"') }), update(P, '"p1"', { summary: 'x' })],
    ['the PUT carried no tag and the lookup answers none: null', w({ put: { etag: null }, etagLookup: ms() }), update(P, '"p1"', { summary: 'x' })],
    ['a calendar whose path holds an escape', w(), update(ev(CAL.at, 'plain.ics'), '"at1"', { summary: 'x' })],
    ['an unknown outcome before the write (the probe) gets no hint', w({ probes: { ...PROBE, [CAL.home]: err('outcome_unknown') } }), update(P, '"p1"', { summary: 'x' })],
  ];
  it.each(CASES)('%s', async (_name, world, call) => {
    await compare(world, call);
  });
});

describe('calendar_delete_event: the frozen service and the operation make the same steps and answer the same', () => {
  const CASES: readonly Case[] = [
    ['one occurrence', w(), del(WK, '"w1"', 'this', '2026-10-21T07:00:00Z')],
    ['one occurrence of an event that does not recur: invalid_input{scope}', w(), del(P, '"p1"', 'this', '2026-11-17T17:00:00Z')],
    ['an excluded occurrence: not_found', w(), del(WK, '"w1"', 'this', '2026-10-14T07:00:00Z')],
    ['one occurrence, the backup fails', w({ backup: 'error' }), del(WK, '"w1"', 'this', '2026-10-21T07:00:00Z')],
    ['one occurrence, the daily cap reached', w({ env: CAP5, consume: { 'calendar-writes': REFUSED(5) } }), del(WK, '"w1"', 'this', '2026-10-21T07:00:00Z')],
    ['one occurrence, the PUT outcome is unknown', w({ put: err('outcome_unknown') }), del(WK, '"w1"', 'this', '2026-10-21T07:00:00Z')],
    ['a whole event', w(), del(P, '"p1"', 'all')],
    ['a whole event, a recurrence id ignored', w(), del(P, '"p1"', 'all', '2026-11-17T17:00:00Z')],
    ['a whole invitation of allowlisted participants', w(), del(INV, '"i1"', 'all')],
    ['a whole event with a participant not allowlisted: the gate refuses', w(), del(ev(CAL.home, 'foreign.ics'), '"f1"', 'all')],
    ['a whole series whose override adds one: the gate refuses', w(), del(ev(CAL.home, 'extra.ics'), '"x1"', 'all')],
    ['a whole event, the deletes cap reached (nothing else charged)', w({ env: CAPS_DELETE, consume: { deletes: REFUSED(1) } }), del(P, '"p1"', 'all')],
    ['a whole event, the write cap reached after the delete was charged', w({ env: CAPS_DELETE, consume: { 'calendar-writes': REFUSED(5) } }), del(P, '"p1"', 'all')],
    ['a whole event, counting fails for both (no caps)', w({ count: 'error' }), del(P, '"p1"', 'all')],
    ['a whole event, the backup fails', w({ backup: 'error' }), del(P, '"p1"', 'all')],
    ['a whole event, the DELETE conflicts', w({ del: err('conflict') }), del(P, '"p1"', 'all')],
    ['a whole event, the DELETE outcome is unknown: the hint', w({ del: err('outcome_unknown') }), del(P, '"p1"', 'all')],
    ['a whole event with an unparseable body', w(), del(ev(CAL.home, 'broken.ics'), '"b1"', 'all')],
    ['a whole event, a stale tag', w(), del(P, '"p0"', 'all')],
    ['a whole event, a GET without a tag', w(), del(ev(CAL.home, 'notag.ics'), '"p1"', 'all')],
    ['a whole event of a read-only calendar', w(), del(ev(CAL.ro, 'plain.ics'), '"r1"', 'all')],
    ['a whole event, an id that does not decode', w(), { tool: 'delete_event', i: { eventId: 'e1.@', etag: '"p1"', scope: 'all' } }],
  ];
  it.each(CASES)('%s', async (_name, world, call) => {
    await compare(world, call);
  });
});

describe('calendar_respond: the frozen service and the operation make the same steps and answer the same', () => {
  const CASES: readonly Case[] = [
    ['accept an invitation', w(), respond(INV, '"i1"', 'accepted')],
    ['decline an invitation', w(), respond(INV, '"i1"', 'declined')],
    ['tentative, the weak tag of the same version', w(), respond(INV, 'W/"i1"', 'tentative')],
    ['an invitation from someone not allowlisted: the gate refuses', w(), respond(ev(CAL.home, 'foreign-invite.ics'), '"fi1"', 'accepted')],
    ['an event without an organizer: not_found{not_invited}', w(), respond(P, '"p1"', 'accepted')],
    ['one occurrence of an event that does not recur', w(), respond(INV, '"i1"', 'accepted', '2026-11-18T18:00:00Z')],
    ['the daily cap reached', w({ env: CAP5, consume: { 'calendar-writes': REFUSED(5) } }), respond(INV, '"i1"', 'accepted')],
    ['the backup fails', w({ backup: 'error' }), respond(INV, '"i1"', 'accepted')],
    ['the PUT outcome is unknown', w({ put: err('outcome_unknown') }), respond(INV, '"i1"', 'accepted')],
    ['a stale tag', w(), respond(INV, '"i0"', 'accepted')],
    ['a body whose participants changed after the edit', w({ mutator: ADD_STRANGER }), respond(INV, '"i1"', 'accepted')],
  ];
  it.each(CASES)('%s', async (_name, world, call) => {
    await compare(world, call);
  });
});

// =====================================================================================================================
// The rules, one by one, on the new side's timeline (with its markers)

/** A step's shape: its kind and the argument that names it (bodies left out). */
function steps(tl: readonly string[]): string[] {
  return tl.map((l) => {
    const m = /^L (\S+) (\S+) (.*)$/.exec(l);
    if (m !== null) {
      const f = JSON.parse(m[3]!) as { decision?: string; reason?: string } | null;
      return ['L', m[1], m[2], f?.decision, f?.reason].filter((x) => x !== undefined).join(' ');
    }
    if (l.startsWith('S putBackup ')) return `S putBackup ${(JSON.parse(l.slice('S putBackup '.length)) as { op: string }).op}`;
    if (l.startsWith('# outbound ')) return `# outbound ${(JSON.parse(l.slice('# outbound '.length)) as { mode: string }).mode}`;
    return l.split(' ').slice(0, 3).join(' ');
  });
}
/** The body of the one PUT on a timeline. */
function putBody(tl: readonly string[]): string {
  const puts = tl.filter((l) => l.startsWith('R put ') || l.startsWith('R create '));
  expect(puts).toHaveLength(1);
  const l = puts[0]!;
  return l.slice(l.indexOf(CALENDAR_CONTENT_TYPE) + CALENDAR_CONTENT_TYPE.length + 1);
}
function participantsOf(ics: string): Set<string> {
  const { organizers, attendees } = collectParticipants(parseIcs(ics));
  return new Set([...organizers, ...attendees].map((p) => participantKey(p)));
}
const indexOf = (tl: readonly string[], pred: (l: string) => boolean): number => tl.findIndex(pred);
/** The `allowed` list of an attendee decision (asserted to be one). */
function allowedOf(d: OutboundDecision | undefined): readonly string[] {
  if (d === undefined || d.kind !== 'attendee') throw new Error('not an attendee decision');
  return d.allowed;
}

describe('rule (a): an id is decoded before the connector sees it, and one that does not decode is passed as the empty string', () => {
  it('get: containerOf receives \'\' and the connector raises invalid_input{eventId} after the home acquisition', async () => {
    const r = await runNew(w(), { tool: 'get_event', id: 'e1.not*valid' });
    expect(r.connectorArgs).toEqual(['containerOf ']);
    expect(steps(r.tl)).toEqual(['# containerOf ', 'H']);
    expect(failure(r)).toMatchObject({ code: 'invalid_input', detail: { field: 'eventId' } });
  });

  it('the operation never raises the invalid-id error itself: a connector that accepts \'\' is asked on with \'\'', async () => {
    const r = await runNew(w({ lenientContainer: CAL.home }), { tool: 'get_event', id: 'e1.not*valid' });
    expect(r.connectorArgs).toEqual(['containerOf ', `probeCalendar ${CAL.home}`, 'snapshot ']);
    expect(failure(r)).toMatchObject({ code: 'invalid_input', detail: { field: 'eventId' } });
    const u = await runNew(w({ lenientContainer: CAL.home }), { tool: 'update_event', i: { eventId: 'e1.@@@@', etag: '"p1"', scope: 'all', changes: { summary: 'x' } } });
    expect(u.connectorArgs).toEqual(['containerOf ', `probeCalendar ${CAL.home}`, 'snapshot ']);
  });

  it('update, delete (both scopes) and respond pass \'\' to containerOf; create passes \'\' to probeCalendar', async () => {
    const bad = 'e1.@@@@';
    for (const c of [
      { tool: 'update_event', i: { eventId: bad, etag: '"p1"', scope: 'all', changes: { summary: 'x' } } },
      { tool: 'delete_event', i: { eventId: bad, etag: '"p1"', scope: 'all' } },
      { tool: 'delete_event', i: { eventId: bad, etag: '"p1"', scope: 'this', recurrenceId: '2026-10-21T07:00:00Z' } },
      { tool: 'respond', i: { eventId: bad, etag: '"p1"', response: 'accepted' } },
    ] as const satisfies readonly Call[]) {
      const r = await runNew(w(), c);
      expect(r.connectorArgs, c.tool).toEqual(['containerOf ']);
      expect(failure(r)).toMatchObject({ code: 'invalid_input', detail: { field: 'eventId' } });
    }
    const cr = await runNew(w(), lunch({ calendarId: 'k1.@@@@' }));
    expect(cr.connectorArgs).toEqual(['probeCalendar ']);
    expect(failure(cr)).toMatchObject({ code: 'invalid_input', detail: { field: 'calendarId' } });
  });

  it('a decodable id is passed decoded, byte for byte (an escape kept as it is)', async () => {
    const r = await runNew(w(), update(ev(CAL.at, 'plain.ics'), '"at1"', { summary: 'x' }));
    expect(r.connectorArgs).toEqual([`containerOf ${CAL.at}plain.ics`, `probeCalendar ${CAL.at}`, `snapshot ${CAL.at}plain.ics`, `putEvent ${CAL.at}plain.ics "at1"`]);
  });
});

describe('rule (b): a write reads containerOf, probeCalendar, snapshot, and takes the body and tag from the call context', () => {
  it('the connector calls of each write, in order', async () => {
    expect((await runNew(w(), update(P, '"p1"', { summary: 'x' }))).connectorArgs).toEqual([`containerOf ${P}`, `probeCalendar ${CAL.home}`, `snapshot ${P}`, `putEvent ${P} "p1"`]);
    expect((await runNew(w(), respond(INV, '"i1"', 'accepted'))).connectorArgs).toEqual([`containerOf ${INV}`, `probeCalendar ${CAL.home}`, `snapshot ${INV}`, `putEvent ${INV} "i1"`]);
    expect((await runNew(w(), del(WK, '"w1"', 'this', '2026-10-21T07:00:00Z'))).connectorArgs).toEqual([`containerOf ${WK}`, `probeCalendar ${CAL.home}`, `snapshot ${WK}`, `putEvent ${WK} "w1"`]);
    expect((await runNew(w(), del(P, '"p1"', 'all'))).connectorArgs).toEqual([`containerOf ${P}`, `probeCalendar ${CAL.home}`, `snapshot ${P}`, `deleteEvent ${P} "p1"`]);
    expect((await runNew(w(), lunch())).connectorArgs).toEqual(['listCalendars', `probeCalendar ${CAL.home}`, `createEvent ${CAL.home} 00000001-AAAA-4BBB-8CCC-DDDDDDDDDDDD`]);
    expect((await runNew(w(), get(P))).connectorArgs).toEqual([`containerOf ${P}`, `probeCalendar ${CAL.home}`, `snapshot ${P}`]);
  });

  it('the body and tag a write starts from are the recorded ones, never what the connector returned or served', async () => {
    const recorded = PLAIN.replace('SUMMARY:Gym', 'SUMMARY:Recorded');
    const decoy = { ics: PLAIN.replace('SUMMARY:Gym', 'SUMMARY:Decoy'), body: 'decoy', etag: '"p1"' };
    const world = w({ recordedText: recorded, recordedEtag: '"p9"', snapshotReturns: decoy });
    const r = await runNew(world, update(P, '"p9"', { location: 'Hall' }));
    expect(r.error).toBeUndefined();
    const body = putBody(r.tl);
    expect(body).toContain('SUMMARY:Recorded');
    expect(body).not.toContain('Decoy');
    expect(r.connectorArgs.at(-1)).toBe(`putEvent ${P} "p9"`);
    // The client's tag is compared with the RECORDED tag: the world's own GET tag ("p1") is a conflict.
    expect(failure(await runNew(world, update(P, '"p1"', { location: 'Hall' })))).toMatchObject({ code: 'conflict' });
    // The backup stores the recorded body.
    const backup = r.tl.find((l) => l.startsWith('S putBackup '))!;
    expect((JSON.parse(backup.slice('S putBackup '.length)) as { body: string }).body).toBe(recorded);
    // A read too.
    const g = await runNew(world, get(P));
    expect((g.value as { summary: { text: string }; etag: string }).summary.text).toBe('Recorded');
    expect((g.value as { etag: string }).etag).toBe('"p9"');
  });

  it('respond and a whole-event delete start from the recorded body as well', async () => {
    const recorded = APPLE_INVITATION.replace('SUMMARY:Dinner', 'SUMMARY:Recorded dinner');
    const world = w({ recordedText: recorded, snapshotReturns: { ics: PLAIN } });
    expect(putBody((await runNew(world, respond(INV, '"i1"', 'accepted'))).tl)).toContain('SUMMARY:Recorded dinner');
    const d = await runNew(w({ recordedText: FOREIGN_ATTENDEE, snapshotReturns: { ics: PLAIN } }), del(P, '"p1"', 'all'));
    expect(failure(d)).toMatchObject({ code: 'gate_refused', detail: { reason: 'participants_not_allowlisted' } });
  });

  it('no snapshot recorded after a successful GET is the bare internal error, before anything else', async () => {
    const r = await runNewWithoutSnapshot(update(P, '"p1"', { summary: 'x' }));
    expect(failure(r)).toMatchObject({ code: 'internal' });
    expect({ ...failure(r).detail }).toEqual({});
    expect(steps(r.tl).filter((s) => s.startsWith('# outbound') || s.startsWith('# quota') || s === 'now')).toEqual([]);
  });
});

/** The new side with a call context that never records a snapshot (a core defect the operations must refuse). */
async function runNewWithoutSnapshot(c: Call): Promise<NewRun> {
  const world = w();
  const tl: string[] = [];
  const log = recordingLog(tl);
  const env = testEnv();
  const cfg = parseConfig(env);
  const state = recordingState(world, tl);
  const policy = requireBindingPolicy({ env, cfg, log }, 'calendar');
  const side = fakeCall(world, tl, state, log, () => policy, c.tool === 'update_event' ? c.i.eventId : undefined);
  const ctx: CalendarCallContext = { ...side.ctx, snapshotOf: () => null, snapshotText: () => null };
  const opsEnv: CalendarOpsEnv = { cfg, now: recordingClock(tl), gate: () => ({ policy, selfAddresses: cfg.selfAddresses }), finalBody: (s) => s };
  if (c.tool !== 'update_event') throw new Error('update only');
  try {
    return { tl, value: await updateEventOp(opsEnv, { ...c.i })(ctx, side.conn), decisions: side.decisions, connectorArgs: side.connectorArgs };
  } catch (e) {
    return { tl, error: e, decisions: side.decisions, connectorArgs: side.connectorArgs };
  }
}

describe('rule (c): the snapshot\'s collection plus \'/\' must equal containerOf\'s answer raw, byte for byte', () => {
  const WRITES: readonly [string, (path: string, etag: string) => Call][] = [
    ['update', (p, e) => update(p, e, { summary: 'x' })],
    ['delete one occurrence', (p, e) => del(p, e, 'this', '2026-10-21T07:00:00Z')],
    ['delete a whole event', (p, e) => del(p, e, 'all')],
    ['respond', (p, e) => respond(p, e, 'accepted')],
  ];
  const BAD: readonly [string, string][] = [
    ['the same collection with its trailing slash', '/123/calendars/home/'],
    ['the same collection spelled with an escape', '/123/calendars/hom%65'],
    ['another letter case', '/123/calendars/Home'],
    ['another collection', '/123/calendars/work'],
    ['a parent of the collection', '/123/calendars'],
  ];
  for (const [name, call] of WRITES) {
    it.each(BAD)(`${name}: %s → the bare internal error, after the tag checks and before the clock, the decision and any charge`, async (_label, collection) => {
      const path = name === 'respond' ? INV : name === 'delete one occurrence' ? WK : P;
      const etag = name === 'respond' ? '"i1"' : name === 'delete one occurrence' ? '"w1"' : '"p1"';
      const r = await runNew(w({ snapshotCollection: collection }), call(path, etag));
      const e = failure(r);
      expect(e.code).toBe('internal');
      expect({ ...e.detail }).toEqual({});
      expect(steps(r.tl).slice(-3)).toEqual([`R get ${path}`, '# snapshotOf', '# snapshotText']);
      expect(r.decisions).toEqual([]);
    });
  }

  it('decoding is never applied: \'%40\' in the probed path against \'@\' in the recorded collection is refused', async () => {
    const r = await runNew(w({ snapshotCollection: '/123/calendars/a@b' }), update(ev(CAL.at, 'plain.ics'), '"at1"', { summary: 'x' }));
    expect(failure(r).code).toBe('internal');
    // and the raw spelling passes
    expect((await runNew(w({ snapshotCollection: '/123/calendars/a%40b' }), update(ev(CAL.at, 'plain.ics'), '"at1"', { summary: 'x' }))).error).toBeUndefined();
  });

  it('a missing tag and a stale tag are reported first, as the old readForWrite did', async () => {
    const missing = await runNew(w({ snapshotCollection: '/x', recordedEtag: null }), update(P, '"p1"', { summary: 'x' }));
    expect(failure(missing)).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'etag_missing' } });
    const stale = await runNew(w({ snapshotCollection: '/x' }), update(P, '"p0"', { summary: 'x' }));
    expect(failure(stale).code).toBe('conflict');
  });
});

describe('rule (d): the order of every write, step by step', () => {
  it('update: read, tag checks, parse, clock, edit (clock, gate view), assert, decision, quota, backup, PUT, gate line', async () => {
    const r = await runNew(w(), update(P, '"p1"', { summary: 'x' }));
    expect(steps(r.tl)).toEqual([
      `# containerOf ${P}`, 'H', `R probe ${CAL.home}`, `R get ${P}`, '# snapshotOf', '# snapshotText', 'now', 'now', '# gate',
      '# outbound write', '# quota calendar-writes', 'S countQuota calendar-writes', '# backup update', 'S putBackup update', `R put ${P}`,
      'L info gate none update',
    ]);
  });

  it('delete one occurrence: the same, with backup op update', async () => {
    const r = await runNew(w(), del(WK, '"w1"', 'this', '2026-10-21T07:00:00Z'));
    expect(steps(r.tl)).toEqual([
      `# containerOf ${WK}`, 'H', `R probe ${CAL.home}`, `R get ${WK}`, '# snapshotOf', '# snapshotText', 'now', 'now', '# gate',
      '# outbound write', '# quota calendar-writes', 'S countQuota calendar-writes', '# backup update', 'S putBackup update', `R put ${WK}`,
      'L info gate none delete',
    ]);
  });

  it('respond: the same, decision mode respond', async () => {
    const r = await runNew(w(), respond(INV, '"i1"', 'accepted'));
    expect(steps(r.tl)).toEqual([
      `# containerOf ${INV}`, 'H', `R probe ${CAL.home}`, `R get ${INV}`, '# snapshotOf', '# snapshotText', 'now', 'now', '# gate',
      '# outbound respond', '# quota calendar-writes', 'S countQuota calendar-writes', '# backup update', 'S putBackup update', `R put ${INV}`,
      'L info gate allow respond',
    ]);
  });

  it('delete a whole event: no clock, the gate view, the decision, two charges (deletes first), backup delete, DELETE', async () => {
    const r = await runNew(w(), del(P, '"p1"', 'all'));
    expect(steps(r.tl)).toEqual([
      `# containerOf ${P}`, 'H', `R probe ${CAL.home}`, `R get ${P}`, '# snapshotOf', '# snapshotText', '# gate',
      '# outbound write', '# quota deletes', 'S countQuota deletes', '# quota calendar-writes', 'S countQuota calendar-writes',
      '# backup delete', 'S putBackup delete', `R delete ${P}`, 'L info gate none delete',
    ]);
  });

  it('create: the facade\'s clock and UUID, then the listing, probe, assert, decision, quota, PUT, gate line', async () => {
    const r = await runNew(w(), lunch());
    expect(steps(r.tl)).toEqual([
      'now', 'uuid', 'W', 'R home-list', `R probe ${CAL.home}`, '# outbound write', '# quota calendar-writes', 'S countQuota calendar-writes',
      `R create ${CAL.home}00000001-AAAA-4BBB-8CCC-DDDDDDDDDDDD.ics`, 'L info gate none create',
    ]);
    const given = await runNew(w(), lunch({ calendarId: calId(CAL.home) }));
    expect(steps(given.tl).slice(0, 4)).toEqual(['now', 'uuid', 'H', `R probe ${CAL.home}`]);
  });

  it('every early exit of an edit ends where the old code ended: gate refusal, assertion, cap, backup, PUT', async () => {
    const gate = await runNew(w(), update(ev(CAL.home, 'foreign.ics'), '"f1"', { summary: 'x' }));
    expect(steps(gate.tl).slice(-4)).toEqual(['now', 'now', '# gate', 'L warn gate refused:participants_not_allowlisted update']);
    const asserted = await runNew(w({ mutator: ADD_STRANGER }), update(P, '"p1"', { summary: 'x' }));
    expect(steps(asserted.tl).slice(-2)).toEqual(['# gate', 'L error gate refused:participant_mismatch assert_participants']);
    const cap = await runNew(w({ env: CAP5, consume: { 'calendar-writes': REFUSED(5) } }), update(P, '"p1"', { summary: 'x' }));
    expect(steps(cap.tl).slice(-4)).toEqual(['# outbound write', '# quota calendar-writes', 'S consumeQuota calendar-writes', 'L warn quota calendar-writes']);
    const backup = await runNew(w({ backup: 'error' }), update(P, '"p1"', { summary: 'x' }));
    expect(steps(backup.tl).slice(-3)).toEqual(['# backup update', 'S putBackup update', 'L error upstream backup_failed']);
    const put = await runNew(w({ put: err('outcome_unknown') }), update(P, '"p1"', { summary: 'x' }));
    expect(steps(put.tl).slice(-1)).toEqual([`R put ${P}`]);
    expect(failure(put)).toMatchObject({ code: 'outcome_unknown', detail: { hint: 'Fetch the event or list that time range before retrying.' } });
  });

  it('a whole-event delete stops at its first charge when the deletes cap is reached (calendar-writes never charged)', async () => {
    const r = await runNew(w({ env: CAPS_DELETE, consume: { deletes: REFUSED(1) } }), del(P, '"p1"', 'all'));
    expect(steps(r.tl).slice(-4)).toEqual(['# outbound write', '# quota deletes', 'S consumeQuota deletes', 'L warn quota deletes']);
    expect(failure(r)).toMatchObject({ code: 'daily_cap_reached', detail: { limit: 1 } });
  });
});

describe('rule (e): the attendee decision, recorded once, after the assertion and before the quota', () => {
  const decisionAt = (r: NewRun): number => indexOf(r.tl, (l) => l.startsWith('# outbound '));
  const firstQuota = (r: NewRun): number => indexOf(r.tl, (l) => l.startsWith('# quota '));

  it('create, update, delete one occurrence: mode write, allowed exactly the participants of the body written', async () => {
    for (const c of [
      lunch({ attendees: [{ email: 'friend@example.org' }, { email: 'owner@me.com' }] }), lunch(),
      update(P, '"p1"', { attendees: [{ email: 'Friend@Example.org' }] }), update(ev(CAL.home, 'alarm.ics'), '"a1"', { summary: 'x' }),
      del(WK, '"w1"', 'this', '2026-10-21T07:00:00Z'),
    ]) {
      const r = await runNew(w(), c);
      expect(r.error, c.tool).toBeUndefined();
      expect(r.decisions).toHaveLength(1);
      const d = r.decisions[0]!;
      expect(d.kind).toBe('attendee');
      if (d.kind !== 'attendee') continue;
      expect(d.mode).toBe('write');
      expect(new Set(d.allowed)).toEqual(participantsOf(putBody(r.tl)));
      expect(d.allowed).toHaveLength(new Set(d.allowed).size);
      const self = parseConfig(testEnv()).selfAddresses;
      expect(d.notify).toBe(d.allowed.some((a) => !self.has(a)));
      expect(decisionAt(r)).toBeGreaterThan(-1);
      expect(decisionAt(r)).toBeLessThan(firstQuota(r));
    }
  });

  it('create with an allowlisted attendee notifies; without participants it does not', async () => {
    const withFriend = await runNew(w(), lunch({ attendees: [{ email: 'friend@example.org' }] }));
    expect(withFriend.decisions[0]).toMatchObject({ kind: 'attendee', mode: 'write', notify: true });
    expect(new Set(allowedOf(withFriend.decisions[0]))).toEqual(new Set(['friend@example.org', 'owner@icloud.com']));
    expect((await runNew(w(), lunch())).decisions).toEqual([{ kind: 'attendee', mode: 'write', allowed: [], notify: false }]);
  });

  it('respond: mode respond, allowed the invitation\'s participants, notify (the organizer is not the owner)', async () => {
    const r = await runNew(w(), respond(INV, '"i1"', 'accepted'));
    expect(r.decisions).toHaveLength(1);
    expect(r.decisions[0]).toMatchObject({ kind: 'attendee', mode: 'respond', notify: true });
    expect(new Set(allowedOf(r.decisions[0]))).toEqual(new Set(['friend@example.org', 'owner@me.com']));
    expect(decisionAt(r)).toBeLessThan(firstQuota(r));
  });

  it('a whole-event delete: mode write, the gate\'s allow attendees (notify) or nobody (no notify), after the gate', async () => {
    const inv = await runNew(w(), del(INV, '"i1"', 'all'));
    expect(inv.decisions).toEqual([{ kind: 'attendee', mode: 'write', allowed: ['friend@example.org'], notify: true }]);
    expect((inv.value as { gate: unknown }).gate).toEqual({ decision: 'allow', attendees: ['friend@example.org'] });
    const plain = await runNew(w(), del(P, '"p1"', 'all'));
    expect(plain.decisions).toEqual([{ kind: 'attendee', mode: 'write', allowed: [], notify: false }]);
    expect(decisionAt(plain)).toBeGreaterThan(indexOf(plain.tl, (l) => l === '# gate'));
    expect(decisionAt(plain)).toBeLessThan(firstQuota(plain));
  });

  it('nothing is recorded when the call ends before the assertion passed (gate refusal, mismatch, a refused probe)', async () => {
    for (const [world, c] of [
      [w(), update(ev(CAL.home, 'foreign.ics'), '"f1"', { summary: 'x' })],
      [w({ mutator: ADD_STRANGER }), lunch()],
      [w(), lunch({ calendarId: calId(CAL.ro) })],
      [w(), del(ev(CAL.home, 'foreign.ics'), '"f1"', 'all')],
    ] as const) {
      const r = await runNew(world, c);
      expect(r.error).toBeInstanceOf(BridgeError);
      expect(r.decisions).toEqual([]);
    }
  });
});

describe('rule (f): backup names and the two charges of a whole-event delete', () => {
  const backupsOf = (r: NewRun): unknown[] => r.tl.filter((l) => l.startsWith('S putBackup ')).map((l) => JSON.parse(l.slice('S putBackup '.length)) as unknown);

  it('every write that PUTs backs up as update; only a whole-event delete as delete; the target is the client\'s id', async () => {
    const body = (path: string): string => (GETS[path] as { body: string }).body;
    expect(backupsOf(await runNew(w(), update(P, '"p1"', { summary: 'x' })))).toEqual([{ cid: CID, kind: 'event', target: idOf(P), op: 'update', body: body(P) }]);
    expect(backupsOf(await runNew(w(), del(WK, '"w1"', 'this', '2026-10-21T07:00:00Z')))).toEqual([{ cid: CID, kind: 'event', target: idOf(WK), op: 'update', body: body(WK) }]);
    expect(backupsOf(await runNew(w(), respond(INV, '"i1"', 'accepted')))).toEqual([{ cid: CID, kind: 'event', target: idOf(INV), op: 'update', body: body(INV) }]);
    expect(backupsOf(await runNew(w(), del(P, '"p1"', 'all')))).toEqual([{ cid: CID, kind: 'event', target: idOf(P), op: 'delete', body: body(P) }]);
    expect(backupsOf(await runNew(w(), lunch()))).toEqual([]);
  });

  it('a whole-event delete charges deletes, then calendar-writes, each once', async () => {
    const r = await runNew(w({ env: CAPS_DELETE }), del(P, '"p1"', 'all'));
    expect(r.tl.filter((l) => l.startsWith('S consume'))).toEqual(['S consumeQuota deletes 1 1 utc-day', 'S consumeQuota calendar-writes 1 5 utc-day']);
    const writesRefused = await runNew(w({ env: CAPS_DELETE, consume: { 'calendar-writes': REFUSED(5) } }), del(P, '"p1"', 'all'));
    expect(writesRefused.tl.filter((l) => l.startsWith('S '))).toEqual(['S consumeQuota deletes 1 1 utc-day', 'S consumeQuota calendar-writes 1 5 utc-day']);
  });
});

describe('rule (g): the listing\'s queries, skips and order', () => {
  it('one query per event calendar in the infos\' order, the window\'s instants, each path decoded from the calendar\'s id', async () => {
    const r = await runNew(w(), { tool: 'list_events', q: Q_NOV });
    const s = Date.UTC(2026, 10, 1);
    const e = Date.UTC(2026, 11, 1);
    expect(r.connectorArgs).toEqual(['listCalendars', `queryEvents ${CAL.home} ${s} ${e}`, `queryEvents ${CAL.work} ${s} ${e}`, `queryEvents ${CAL.family} ${s} ${e}`, `queryEvents ${CAL.ro} ${s} ${e}`]);
  });

  it('a calendar\'s not_found skips only that calendar; the next calendar is still queried', async () => {
    const r = await runNew(w({ queries: { ...QUERIES, [CAL.home]: err('not_found') } }), { tool: 'list_events', q: Q_NOV });
    expect(r.error).toBeUndefined();
    expect(r.connectorArgs.filter((a) => a.startsWith('queryEvents'))).toHaveLength(4);
    const ids = new Set((r.value as { items: { calendarId: string }[] }).items.map((i) => i.calendarId));
    expect(ids.has(calId(CAL.home))).toBe(false);
    expect(ids.has(calId(CAL.work))).toBe(true);
  });

  it('the listing lines are the old ones, in the old order, with the call id', async () => {
    const r = await runNew(w({ queries: {
      ...QUERIES,
      [CAL.home]: ms(evXml(ev(CAL.home, 'broken.ics'), BROKEN), evXml(ev(CAL.home, 'sec.ics'), SECONDLY), evXml(ev(CAL.home, 'two.ics'), TWO_RULES),
        evXml(ev(CAL.home, 'hostile.ics'), HOSTILE_VTIMEZONE)),
    } }), { tool: 'list_events', q: Q_NOV });
    const line = (reason: string, count: number): string => `L warn upstream ${JSON.stringify({ cid: CID, upstream: 'caldav', reason, count })}`;
    // ical_skipped, expansion_limit, each series_skipped reason, then each zone reason: the old order, keys in the old order.
    expect(r.tl.filter((l) => l.startsWith('L '))).toEqual([
      line('ical_skipped', 1), line('expansion_limit', 1), line('series_skipped:rrule_multiple', 1), line('vtimezone_unsafe', 2),
    ]);
    expect((r.value as { skipped?: number }).skipped).toBe(3);   // the unreadable event counts too
  });
});

describe('rule (h): the clock is read exactly where the old code read it', () => {
  const nows = (r: NewRun): number => r.tl.filter((l) => l === 'now').length;

  it('the reads: none for the listings, one for get (after the snapshot)', async () => {
    expect(nows(await runNew(w(), { tool: 'list_calendars' }))).toBe(0);
    expect(nows(await runNew(w(), { tool: 'list_events', q: Q_NOV }))).toBe(0);
    const g = await runNew(w(), get(WK, '2026-10-21T07:00:00Z'));
    expect(nows(g)).toBe(1);
    expect(indexOf(g.tl, (l) => l === 'now')).toBe(indexOf(g.tl, (l) => l === '# snapshotText') + 1);
  });

  it('the writes: two for update, delete one occurrence and respond; none for a whole-event delete; create\'s one is the facade\'s', async () => {
    for (const c of [update(P, '"p1"', { summary: 'x' }), del(WK, '"w1"', 'this', '2026-10-21T07:00:00Z'), respond(INV, '"i1"', 'accepted')]) {
      const r = await runNew(w(), c);
      expect(nows(r), c.tool).toBe(2);
      const first = indexOf(r.tl, (l) => l === 'now');
      expect(first).toBe(indexOf(r.tl, (l) => l === '# snapshotText') + 1);
      expect(r.tl[first + 1]).toBe('now');
      expect(r.tl[first + 2]).toBe('# gate');
    }
    expect(nows(await runNew(w(), del(P, '"p1"', 'all')))).toBe(0);
    const cr = await runNew(w(), lunch());
    expect(nows(cr)).toBe(1);
    expect(cr.tl[0]).toBe('now');
  });

  it('an unparseable body ends before the first read; an edit error after both', async () => {
    expect(nows(await runNew(w(), update(ev(CAL.home, 'broken.ics'), '"b1"', { summary: 'x' })))).toBe(0);
    expect(nows(await runNew(w(), update(P, '"p1"', {})))).toBe(2);
  });
});

describe('rule (i): the facade\'s gate view and finalBody, used at the old points only', () => {
  it('a read never asks for the gate view', async () => {
    for (const c of [{ tool: 'list_calendars' }, { tool: 'list_events', q: Q_NOV }, get(WK)] as const satisfies readonly Call[]) {
      expect((await runNew(w(), c)).tl.filter((l) => l === '# gate'), c.tool).toEqual([]);
    }
  });

  it('finalBody runs once per body about to be written, before the assertion; never for a whole-event delete', async () => {
    for (const [c, n] of [[lunch(), 1], [update(P, '"p1"', { summary: 'x' }), 1], [respond(INV, '"i1"', 'accepted'), 1], [del(WK, '"w1"', 'this', '2026-10-21T07:00:00Z'), 1], [del(P, '"p1"', 'all'), 0], [get(P), 0]] as const) {
      const seen: string[] = [];
      const r = await runNew(w({ mutator: (ics) => { seen.push(ics); return ics; } }), c);
      expect(r.error).toBeUndefined();
      expect(seen, c.tool).toHaveLength(n);
      if (n === 1) expect(putBody(r.tl)).toBe(seen[0]);
    }
  });
});

describe('rule (j): category errors raised as the old service raised them', () => {
  it('withOutcomeHint wraps only the write: an unknown outcome of the PUT or DELETE gets the hint, any other error passes unchanged', async () => {
    const hint = 'Fetch the event or list that time range before retrying.';
    expect(failure(await runNew(w({ create: err('outcome_unknown') }), lunch()))).toMatchObject({ code: 'outcome_unknown', detail: { hint } });
    expect(failure(await runNew(w({ del: err('outcome_unknown') }), del(P, '"p1"', 'all')))).toMatchObject({ code: 'outcome_unknown', detail: { hint } });
    const before = failure(await runNew(w({ probes: { ...PROBE, [CAL.home]: err('outcome_unknown') } }), update(P, '"p1"', { summary: 'x' })));
    expect({ code: before.code, detail: { ...before.detail } }).toEqual({ code: 'outcome_unknown', detail: {} });
    const conflict = err('conflict')();
    const passed = failure(await runNew(w({ put: () => conflict }), update(P, '"p1"', { summary: 'x' })));
    expect(passed).toBe(conflict);
  });

  it('a connector without the write method the tool needs: unsupported{capability_missing}, before anything is asked', async () => {
    const world = w();
    const tl: string[] = [];
    const log = recordingLog(tl);
    const env = testEnv();
    const cfg = parseConfig(env);
    const policy = requireBindingPolicy({ env, cfg, log }, 'calendar');
    const side = fakeCall(world, tl, recordingState(world, tl), log, () => policy, idOf(P));
    const opsEnv: CalendarOpsEnv = { cfg, now: recordingClock(tl), gate: () => ({ policy, selfAddresses: cfg.selfAddresses }), finalBody: (s) => s };
    const readOnlyConn = { ...side.conn, createEvent: undefined, putEvent: undefined, deleteEvent: undefined } as unknown as Checked<CalendarConnector>;
    const built = buildNewEvent({ summary: 'x', ...WHEN }, { cfg, nowMs: T0, gate: { policy, selfAddresses: cfg.selfAddresses } });
    for (const op of [
      createEventOp(opsEnv, built), updateEventOp(opsEnv, { eventId: idOf(P), etag: '"p1"', scope: 'all', changes: { summary: 'x' } }),
      deleteEventOp(opsEnv, { eventId: idOf(P), etag: '"p1"', scope: 'all' }), deleteEventOp(opsEnv, { eventId: idOf(WK), etag: '"w1"', scope: 'this', recurrenceId: '2026-10-21T07:00:00Z' }),
      respondOp(opsEnv, { eventId: idOf(INV), etag: '"i1"', response: 'accepted' }),
    ]) {
      let e: unknown = null;
      try {
        await op(side.ctx, readOnlyConn);
      } catch (x) {
        e = x;
      }
      expect(e).toMatchObject({ code: 'unsupported', detail: { reason: 'capability_missing' } });
    }
    expect(tl).toEqual([]);
    expect(side.connectorArgs).toEqual([]);
  });
});

describe('rule (k): the address a create answers must be the event it asked for, in the calendar it probed', () => {
  const UID = '00000001-AAAA-4BBB-8CCC-DDDDDDDDDDDD';
  /**
   * calendar_create_event into the calendar `cal` (its id given, so no listing) over the reference model, whose createEvent
   * sends the request exactly as it always does and then, when `answer` is given, reports `answer(cal)` as the new
   * event's address instead of the one it built (bypassing the data model's schema, so the operation's own check is what
   * is tested).
   */
  async function createAnswering(cal: string, answer?: (calendar: string) => string): Promise<Run> {
    const world = w();
    const tl: string[] = [];
    const log = recordingLog(tl);
    const env = testEnv();
    const cfg = parseConfig(env);
    const policy = requireBindingPolicy({ env, cfg, log }, 'calendar');
    const side = fakeCall(world, tl, recordingState(world, tl), log, () => policy, undefined);
    const opsEnv: CalendarOpsEnv = { cfg, now: recordingClock(tl), gate: () => ({ policy, selfAddresses: cfg.selfAddresses }), finalBody: (s) => s };
    const restoreUuid = patchUuid(tl);
    const built = ((): ReturnType<typeof buildNewEvent> => {
      try {
        return buildNewEvent({ summary: 'Lunch', ...WHEN }, { cfg, nowMs: T0, gate: { policy, selfAddresses: cfg.selfAddresses } });
      } finally {
        restoreUuid();
      }
    })();
    const conn = answer === undefined ? side.conn : {
      ...side.conn,
      createEvent: async (calendar: string, uid: string, ics: string) => ({ ...(await side.conn.createEvent!(calendar, uid, ics)), local: answer(calendar) }),
    } as unknown as Checked<CalendarConnector>;
    try {
      return { tl, value: await createEventOp(opsEnv, built, calId(cal))(side.ctx, conn) };
    } catch (e) {
      return { tl, error: e };
    }
  }
  const stepsInto = (cal: string): string[] => [
    'uuid', 'H', `R probe ${cal}`, '# outbound write', '# quota calendar-writes', 'S countQuota calendar-writes', `R create ${cal}${UID}.ics`,
    'L info gate none create',
  ];

  it('the address asked for: the result names it (the reference model answers exactly the calendar path, the UID and `.ics`)', async () => {
    const r = await createAnswering(CAL.home);
    expect(r.error).toBeUndefined();
    expect(steps(r.tl)).toEqual(stepsInto(CAL.home));
    expect(r.value).toMatchObject({ eventId: idOf(`${CAL.home}${UID}.ics`), etag: '"c1"', recurrenceId: null, backupId: null });
    const same = await createAnswering(CAL.home, (calendar) => `${calendar}${UID}.ics`);
    expect(same.value).toEqual(r.value);
  });

  it.each([
    ['another calendar', CAL.home, `${CAL.work}${UID}.ics`],
    ['another name in the calendar probed', CAL.home, `${CAL.home}OTHER.ics`],
    ['the name without its ending', CAL.home, `${CAL.home}${UID}`],
    ['the ending in upper case', CAL.home, `${CAL.home}${UID}.ICS`],
    ['an empty string', CAL.home, ''],
    ['the calendar probed under another spelling', CAL.at, `/123/calendars/a@b/${UID}.ics`],
  ] as const)('%s: the bare internal error, after the request was sent and the gate line written', async (_label, cal, local) => {
    const r = await createAnswering(cal, () => local);
    expect(steps(r.tl)).toEqual(stepsInto(cal));
    const e = failure(r);
    expect([e.code, e.detail]).toEqual(['internal', {}]);
  });
});

// =====================================================================================================================
// The sources: untrusted text is built by the presenter only; the clock is read only where the old code read it

describe('the operations\' sources', () => {
  const OPS = ['src/categories/calendar/ops/list.ts', 'src/categories/calendar/ops/get.ts', 'src/categories/calendar/ops/write.ts'] as const;
  const PRESENTER = 'src/categories/calendar/present/icloud.ts';
  const code = (f: string): string => {
    const src = SRC_FILES.get(f);
    expect(typeof src, f).toBe('string');
    return stripSource(src!).code;
  };

  it('no operation builds untrusted text: none names a result builder or a text helper, and every result comes from the presenter', () => {
    const BUILDERS = /\b(toInstance|toDetail|toCalendarInfos|untrusted|sanitizeText|truncateChars)\b/;
    for (const f of OPS) {
      expect(BUILDERS.exec(code(f))?.[0] ?? null, f).toBeNull();
      for (const r of moduleRefsOf(stripSource(SRC_FILES.get(f)!))) expect(r.spec ?? '', f).not.toMatch(/core\/content|category-kit|body-text/);
    }
    expect(code(PRESENTER)).toMatch(/\btoInstance\(occ, m\)/);
    expect(code(PRESENTER)).toMatch(/\btoDetail\(occ, m\)/);
    expect(code(OPS[0])).toMatch(/\bpresentInstance\(occ,/);
    expect(code(OPS[0])).toMatch(/\bpresentCalendars\(/);
    expect(code(OPS[1])).toMatch(/\bpresentDetail\(occ,/);
    // the scan sees the files (not vacuous): a builder named in an operation is found
    expect(BUILDERS.test(`${code(OPS[0])}\nconst x = toInstance(a, b);`)).toBe(true);
  });

  it('the clock is env.now() only: none in the listings, once in get, twice in the edits (runEdit and its build context)', () => {
    for (const f of [...OPS, PRESENTER]) expect(code(f), f).not.toMatch(/Date\.now\(|new Date\(\s*\)|performance\.now\(/);
    const count = (f: string): number => (code(f).match(/\benv\.now\(\)/g) ?? []).length;
    expect(OPS.map(count)).toEqual([0, 1, 2]);
    expect(code(PRESENTER)).not.toMatch(/\bnow\b/);
  });
});
