// The calendar step's interfaces (GATEWAY-CONTRACTS C§23.1 to C§23.6): the data model's caps, the connector method table
// against the connector interface, every new module's exports with their arities, the two connector files as legal
// connector source, and that the value-import closure of the entry module sees the new files (the exact live bundle is
// pinned in test/security/source-scan.test.ts).
//
// The caps are measured against the OLD code (the frozen CalDAV module, test/oracle/calendar-caldav-head.ts, over the
// unchanged multistatus parser): the smallest response that yields one calendar entry or one event resource is built and
// shown to be accepted, each of its parts is shown to be needed, and a full 8 MiB answer of such responses is parsed by
// the old code and then by the list schemas, which must accept it.
import { describe, expect, it } from 'vitest';
import * as dto from '../../../../src/categories/calendar/dto';
import type { CalendarCapability, CalendarConnector } from '../../../../src/categories/calendar/dto';
import * as hooksMod from '../../../../src/categories/calendar/hooks';
import * as inspectMod from '../../../../src/categories/calendar/inspect';
import * as moduleMod from '../../../../src/categories/calendar/module';
import * as getOps from '../../../../src/categories/calendar/ops/get';
import * as listOps from '../../../../src/categories/calendar/ops/list';
import * as writeOps from '../../../../src/categories/calendar/ops/write';
import * as presenter from '../../../../src/categories/calendar/present/icloud';
import * as caldavConn from '../../../../src/connectors/caldav/index';
import { caldav } from '../../../../src/connectors/caldav/manifest';
import * as icloudConn from '../../../../src/connectors/icloud-calendar/index';
import { icloudCalendar } from '../../../../src/connectors/icloud-calendar/manifest';
import { parseConfig } from '../../../../src/core/config';
import { createEgress } from '../../../../src/core/egress';
import { BridgeError } from '../../../../src/core/errors';
import { strongEtag, strongEtagOrNull } from '../../../../src/core/etag';
import { LIMITS } from '../../../../src/core/limits';
import { POLICY_MAX_DAILY } from '../../../../src/core/policy';
import * as callEntry from '../../../../src/gateway/calendar-call';
import type { ConnectorManifest, ConnectorMethodTable, RecordedSnapshot } from '../../../../src/gateway/contract';
import * as caldavProto from '../../../../src/protocols/dav/caldav';
import * as connectorIo from '../../../../src/protocols/dav/connector-io';
import { parseMultistatus } from '../../../../src/protocols/dav/multistatus';
import { CalDav, CALENDAR_CONTENT_TYPE as OLD_CONTENT_TYPE, CALENDAR_PROPFIND_BODY as OLD_PROPFIND_BODY } from '../../../oracle/calendar-caldav-head';
import { DavClient } from '../../../oracle/dav-client-head';
import { testEnv } from '../../../fakes/test-deps';
import {
  BASE_CORE, BASE_PACKAGES, cloudflareBan, connectorImportTargets, connectorRulesAll, moduleRefsOf, resolveModuleFile, SRC_FILES, stripSource, valueImportClosure,
} from '../../../security/scan-lib';

const NEW_FILES = [
  'src/categories/calendar/dto.ts', 'src/categories/calendar/hooks.ts', 'src/categories/calendar/inspect.ts', 'src/categories/calendar/module.ts',
  'src/categories/calendar/ops/get.ts', 'src/categories/calendar/ops/list.ts', 'src/categories/calendar/ops/write.ts',
  'src/categories/calendar/present/icloud.ts', 'src/connectors/caldav/index.ts', 'src/connectors/icloud-calendar/index.ts',
  'src/gateway/calendar-call.ts', 'src/protocols/dav/caldav.ts', 'src/protocols/dav/connector-io.ts',
] as const;

const bytes = (s: string): number => new TextEncoder().encode(s).byteLength;

/** Asserts that `f` throws (or rejects with) the bare internal error: code internal, no detail. */
async function bareInternal(f: () => unknown): Promise<void> {
  let err: unknown = null;
  try {
    await f();
  } catch (e) {
    err = e;
  }
  expect(err).toBeInstanceOf(BridgeError);
  expect((err as BridgeError).code).toBe('internal');
  expect({ ...(err as BridgeError).detail }).toEqual({});
}

// =====================================================================================================================
// The data model's caps

/** The answer's root: DAV: as the default namespace, the CalDAV namespace on the prefix `C`. */
const ROOT_OPEN = '<multistatus xmlns="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">';
const ROOT_CLOSE = '</multistatus>';
const entryOf = (href: string, inner = '<resourcetype><C:calendar/></resourcetype>', status = 'HTTP/1 200'): string =>
  `<response><href>${href}</href><propstat><prop>${inner}</prop><status>${status}</status></propstat></response>`;
const resourceOf = (href: string, inner = '<C:calendar-data/>', status = 'HTTP/1 200'): string =>
  `<response><href>${href}</href><propstat><prop>${inner}</prop><status>${status}</status></propstat></response>`;
const SMALLEST_ENTRY = entryOf('/a/');
const SMALLEST_RESOURCE = resourceOf('/c/.ics');
/** The shortest home the old code accepts (a valid path ending in '/'). */
const HOME = { origin: 'https://p1-caldav.icloud.com', principalPath: '/1/principal/', homePath: '/', collectionPath: null };
const NO_LOG = { info: (): void => undefined, warn: (): void => undefined, error: (): void => undefined };

/** The old CalDAV module over a client that answers every PROPFIND and REPORT with `xml` (and records the bodies sent). */
function oldCalDav(xml: string, sent: string[] = []): CalDav {
  const reply = async (_url: string, _depth: 0 | 1, body: string) => { sent.push(body); return parseMultistatus(xml, NO_LOG); };
  const client = { service: 'caldav', propfind: reply, report: reply } as unknown as DavClient;
  return new CalDav(client, async () => HOME);
}
const answer = (...responses: string[]): string => `${ROOT_OPEN}${responses.join('')}${ROOT_CLOSE}`;
const entries = async (xml: string) => oldCalDav(xml).listCalendarsAt(HOME);
const resources = async (xml: string) => oldCalDav(xml).queryEvents(HOME, '/c/', 0, 86_400_000);

describe('the data model\'s caps: no 8 MiB answer can reach a list cap', () => {
  it('the smallest response that yields a calendar entry is CALENDAR_ENTRY_MIN_RESPONSE_BYTES (140) bytes, and each part of it is needed', async () => {
    expect(bytes(SMALLEST_ENTRY)).toBe(dto.CALENDAR_ENTRY_MIN_RESPONSE_BYTES);
    expect(dto.CALENDAR_ENTRY_MIN_RESPONSE_BYTES).toBe(140);
    const got = await entries(answer(SMALLEST_ENTRY));
    expect(got).toEqual([{ path: '/a/', name: 'a', color: null, order: null, readOnly: true, sharedByProps: false }]);
    // Each part is needed: without it, or with it any shorter, the old code yields no entry.
    for (const variant of [
      entryOf('/a/', ''), entryOf('/a/', '<resourcetype></resourcetype>'), entryOf('/a/', '<resourcetype><calendar/></resourcetype>'),
      entryOf('/a/', undefined, 'HTTP/1 20'), entryOf('/a/', undefined, 'HTTP/1 404'), entryOf('/a', undefined), entryOf('//', undefined),
      entryOf('/', undefined), SMALLEST_ENTRY.replace('<status>HTTP/1 200</status>', ''),
      SMALLEST_ENTRY.replace('<propstat><prop>', '<propstat>').replace('</prop><status>', '<status>'),
    ]) expect(await entries(answer(variant)), variant).toEqual([]);
    // The listing drops a repeated path, so every entry of an answer needs its own href.
    expect(await entries(answer(SMALLEST_ENTRY, SMALLEST_ENTRY))).toHaveLength(1);
  });

  it('the smallest response that yields an event resource is EVENT_RESOURCE_MIN_RESPONSE_BYTES (120) bytes, and each part of it is needed', async () => {
    expect(bytes(SMALLEST_RESOURCE)).toBe(dto.EVENT_RESOURCE_MIN_RESPONSE_BYTES);
    expect(dto.EVENT_RESOURCE_MIN_RESPONSE_BYTES).toBe(120);
    expect(await resources(answer(SMALLEST_RESOURCE))).toEqual([{ path: '/c/.ics', etag: null, ics: '' }]);
    for (const variant of [
      resourceOf('/c/.ics', ''), resourceOf('/c/.ics', '<calendar-data/>'), resourceOf('/c/.ics', undefined, 'HTTP/1 20'),
      resourceOf('/c/.ic'), resourceOf('/c.ics'), resourceOf('/d/.ics'), SMALLEST_RESOURCE.replace('<status>HTTP/1 200</status>', ''),
    ]) expect(await resources(answer(variant)), variant).toEqual([]);
    // The query keeps a repeated path, so every resource of an answer may repeat the shortest href.
    expect(await resources(answer(SMALLEST_RESOURCE, SMALLEST_RESOURCE))).toHaveLength(2);
  });

  it('the list caps exceed what an 8 MiB answer can hold', () => {
    expect(LIMITS.davMaxResponseBytes).toBe(8 * 1024 * 1024);
    for (const route of caldav.egress.http[0].routes) expect(route.maxResponseBytes, route.name).toBe(LIMITS.davMaxResponseBytes);
    expect(Math.floor(LIMITS.davMaxResponseBytes / dto.CALENDAR_ENTRY_MIN_RESPONSE_BYTES)).toBe(59_918);
    expect(Math.floor(LIMITS.davMaxResponseBytes / dto.EVENT_RESOURCE_MIN_RESPONSE_BYTES)).toBe(69_905);
    expect(dto.CALENDAR_DTO_CAPS.calendarEntries).toBeGreaterThan(59_918);
    expect(dto.CALENDAR_DTO_CAPS.eventResources).toBeGreaterThan(69_905);
    expect(dto.CALENDAR_DTO_CAPS.textChars).toBe(LIMITS.davMaxResponseBytes);
  });

  it('a full 8 MiB answer of the smallest calendar entries passes the old code and the list schema', async () => {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    const segment = (i: number): string => {
      let s = '';
      let n = i;
      do { s += alphabet[n % alphabet.length]; n = Math.floor(n / alphabet.length); } while (n > 0);
      return s;
    };
    const parts: string[] = [];
    let size = bytes(ROOT_OPEN) + bytes(ROOT_CLOSE);
    for (let i = 0; ; i++) {
      const e = entryOf(`/${segment(i)}/`);
      if (size + e.length > LIMITS.davMaxResponseBytes) break;
      parts.push(e);
      size += e.length;
    }
    const xml = answer(...parts);
    expect(bytes(xml)).toBeLessThanOrEqual(LIMITS.davMaxResponseBytes);
    const old = await entries(xml);
    expect(old).toHaveLength(parts.length);
    expect(old.length).toBeLessThanOrEqual(Math.floor(LIMITS.davMaxResponseBytes / dto.CALENDAR_ENTRY_MIN_RESPONSE_BYTES));
    const r = dto.CalendarEntryListDto.safeParse(old.map((e) => ({
      local: e.path, name: e.name, color: e.color, order: e.order, readOnly: e.readOnly, sharedByProps: e.sharedByProps,
    })));
    expect(r.success).toBe(true);
    expect(r.data).toHaveLength(parts.length);
  }, 120_000);

  it('a full 8 MiB answer of the smallest event resources passes the old code and the list schema', async () => {
    const room = LIMITS.davMaxResponseBytes - bytes(ROOT_OPEN) - bytes(ROOT_CLOSE);
    const n = Math.floor(room / bytes(SMALLEST_RESOURCE));
    const xml = `${ROOT_OPEN}${SMALLEST_RESOURCE.repeat(n)}${ROOT_CLOSE}`;
    expect(bytes(xml)).toBeLessThanOrEqual(LIMITS.davMaxResponseBytes);
    const old = await resources(xml);
    expect(old).toHaveLength(n);
    expect(n).toBeLessThanOrEqual(Math.floor(LIMITS.davMaxResponseBytes / dto.EVENT_RESOURCE_MIN_RESPONSE_BYTES));
    const r = dto.EventResourceListDto.safeParse(old.map((x) => ({ local: x.path, etag: x.etag, ics: x.ics })));
    expect(r.success).toBe(true);
    expect(r.data).toHaveLength(n);
  }, 120_000);

  it('one more element than the cap is refused (the caps are real)', () => {
    const entry = { local: '/a/', name: 'a', color: null, order: null, readOnly: true, sharedByProps: false };
    expect(dto.CalendarEntryListDto.safeParse(Array.from({ length: dto.CALENDAR_DTO_CAPS.calendarEntries }, () => entry)).success).toBe(true);
    expect(dto.CalendarEntryListDto.safeParse(Array.from({ length: dto.CALENDAR_DTO_CAPS.calendarEntries + 1 }, () => entry)).success).toBe(false);
    const res = { local: '/c/.ics', etag: null, ics: '' };
    expect(dto.EventResourceListDto.safeParse(Array.from({ length: dto.CALENDAR_DTO_CAPS.eventResources + 1 }, () => res)).success).toBe(false);
  });
});

describe('the data model\'s schemas: today\'s bounds, the snapshot, unknown keys refused, a copy yielded', () => {
  const ENTRY = { local: '/1/calendars/home/', name: 'Home', color: '#1BADF8', order: 1, readOnly: false, sharedByProps: false };

  it('a calendar entry: a collection path, a name of at most 200 units, a 6- or 8-digit colour, an order of at most 9 digits', () => {
    const ok = (v: unknown): boolean => dto.CalendarEntryDto.safeParse(v).success;
    expect(ok(ENTRY)).toBe(true);
    for (const v of [{ name: 'x'.repeat(200) }, { name: '' }, { color: '#1BADF8FF' }, { color: null }, { order: 999_999_999 }, { order: -999_999_999 },
      { order: null }, { local: `/${'a'.repeat(2046)}/` }, { local: '/a%40b/' }]) expect(ok({ ...ENTRY, ...v }), JSON.stringify(v).slice(0, 80)).toBe(true);
    for (const v of [{ name: 'x'.repeat(201) }, { color: '#1BADF' }, { color: '1BADF8' }, { order: 1_000_000_000 }, { order: 1.5 },
      { local: '/1/calendars/home' }, { local: '/a/../b/' }, { local: 'a/' }, { local: `/${'a'.repeat(2047)}/` }, { local: '/a%2Fb/' },
      { readOnly: 'no' }]) expect(ok({ ...ENTRY, ...v }), JSON.stringify(v).slice(0, 80)).toBe(false);
  });

  it('an event resource, a created event, a new tag, a collection path and null', () => {
    expect(dto.EventResourceDto.safeParse({ local: '/1/calendars/home/x.ICS', etag: '"7"', ics: 'BEGIN:VCALENDAR' }).success).toBe(true);
    expect(dto.EventResourceDto.safeParse({ local: '/1/calendars/home/x.ICS', etag: null, ics: '' }).success).toBe(true);
    expect(dto.EventResourceDto.safeParse({ local: '/1/calendars/home/x.ic', etag: null, ics: '' }).success).toBe(false);
    expect(dto.CalCreatedDto.safeParse({ local: '/1/calendars/home/0A1B2C3D-4E5F-4A6B-8C7D-9E0F1A2B3C4D.ics', etag: '' }).success).toBe(true);
    expect(dto.CalPutDto.safeParse({ etag: null }).success).toBe(true);
    expect(dto.CalPutDto.safeParse({}).success).toBe(false);
    expect(dto.DavCollectionPathDto.safeParse('/1/calendars/home/').success).toBe(true);
    expect(dto.DavCollectionPathDto.safeParse('/1/calendars/home/x.ics').success).toBe(false);
    expect(dto.CalNullDto.safeParse(null).success).toBe(true);
    for (const v of [undefined, 0, '', {}]) expect(dto.CalNullDto.safeParse(v).success).toBe(false);
  });

  it('refuses an unknown key with the fixed message, never runs a getter, and yields a fresh copy', () => {
    const r = dto.CalendarEntryDto.safeParse({ ...ENTRY, secret: 'canary-value' });
    expect(r.success).toBe(false);
    expect(JSON.stringify(r.error?.issues)).toContain('unknown key');
    expect(JSON.stringify(r.error?.issues)).not.toContain('canary-value');
    expect(JSON.stringify(r.error?.issues)).not.toContain('secret');
    let runs = 0;
    const withGetter = { ...ENTRY };
    Object.defineProperty(withGetter, 'name', { enumerable: true, get: () => { runs++; return 'Home'; } });
    expect(dto.CalendarEntryDto.safeParse(withGetter).success).toBe(false);
    expect(runs).toBe(0);
    const input = [ENTRY];
    const out = dto.CalendarEntryListDto.safeParse(input);
    expect(out.success).toBe(true);
    expect(out.data).toEqual(input);
    expect(out.data).not.toBe(input);
    expect(out.data![0]).not.toBe(input[0]);
  });

  it('the capability vocabulary holds the declarations\' base capabilities, and the error codes every ErrorCode', () => {
    for (const c of [...caldav.baseCapabilities, ...icloudCalendar.baseCapabilities]) expect(dto.CALENDAR_CAPABILITIES).toContain(c);
    expect(new Set(dto.CALENDAR_CAPABILITIES).size).toBe(10);
    expect(new Set(dto.CALENDAR_ERROR_CODES).size).toBe(18);
    expect(Object.isFrozen(dto.CALENDAR_CAPABILITIES) && Object.isFrozen(dto.CALENDAR_ERROR_CODES) && Object.isFrozen(dto.CALENDAR_DTO_CAPS)).toBe(true);
  });
});

describe('the connector error vocabulary: its type is fixed here, its entries are the category\'s, between the markers', () => {
  it('the entries stand in one marked region inside the table literal', () => {
    const src = SRC_FILES.get('src/categories/calendar/dto.ts')!;
    const begin = '// calendar connector errors: begin';
    const end = '// calendar connector errors: end';
    expect(src.split(begin)).toHaveLength(2);
    expect(src.split(end)).toHaveLength(2);
    const decl = src.indexOf('export const CALENDAR_CONNECTOR_ERRORS: CalendarConnectorErrorTable = freeze({\n');
    expect(decl).toBeGreaterThan(0);
    const b = src.indexOf(begin);
    const e = src.indexOf(end);
    expect(decl < b && b < e).toBe(true);
    expect(src.slice(e + end.length, e + end.length + 5)).toBe('\n});\n');
  });

  it('the table is deep-frozen, holds the bare internal error, and the schema refuses what no row admits', () => {
    const t = dto.CALENDAR_CONNECTOR_ERRORS;
    expect(Object.isFrozen(t)).toBe(true);
    for (const row of Object.values(t)) {
      expect(Object.isFrozen(row) && Object.isFrozen(row!.keys) && Object.isFrozen(row!.reasons) && Object.isFrozen(row!.fields)).toBe(true);
    }
    expect(t.internal).toEqual({ keys: [], reasons: [], fields: [] });
    const ok = (v: unknown): boolean => dto.CalendarConnectorErrorDto.safeParse(v).success;
    expect(ok({ code: 'internal', detail: {} })).toBe(true);
    // Codes only the core or the category raise are never a connector's; a reason or field outside the row is refused.
    for (const v of [
      { code: 'daily_cap_reached', detail: {} }, { code: 'gate_refused', detail: {} }, { code: 'internal', detail: { reason: 'route_refused' } },
      { code: 'internal', detail: { field: 'eventId' } }, { code: 'internal', detail: { hint: 'retry' } }, { code: 'nope', detail: {} },
      { code: 'internal' }, { code: 'internal', detail: {}, extra: 1 },
    ]) expect(ok(v), JSON.stringify(v)).toBe(false);
    expect(dto.CALENDAR_ERROR_FIELDS).toEqual(['calendarId', 'eventId']);
  });
});

// =====================================================================================================================
// The method table against the interface

describe('the connector method table: one row per CalendarConnector method, with its op, schema, optional flag and capability', () => {
  const M = moduleMod.CALENDAR_CONNECTOR_METHODS;

  it('lists every method of the interface, in the interface\'s order, with the rows of C§23.2', () => {
    expect(Object.keys(M)).toEqual(['listCalendars', 'containerOf', 'probeCalendar', 'queryEvents', 'snapshot', 'createEvent', 'putEvent', 'deleteEvent']);
    expect(M).toEqual({
      listCalendars: { op: 'read', output: dto.CalendarEntryListDto, optional: false, requires: 'cal.list.clientExpand' },
      containerOf: { op: 'read', output: dto.DavCollectionPathDto, optional: false },
      probeCalendar: { op: 'read', output: dto.CalendarEntryDto, optional: false },
      queryEvents: { op: 'read', output: dto.EventResourceListDto, optional: false, requires: 'cal.list.clientExpand' },
      snapshot: { op: 'read', output: dto.CalNullDto, optional: false },
      createEvent: { op: 'write', output: dto.CalCreatedDto, optional: true },
      putEvent: { op: 'write', output: dto.CalPutDto, optional: true },
      deleteEvent: { op: 'write', output: dto.CalNullDto, optional: true },
    });
    expect(M.listCalendars.output).toBe(dto.CalendarEntryListDto);
    expect(M.snapshot.output).toBe(dto.CalNullDto);
    expect(M.deleteEvent.output).toBe(dto.CalNullDto);
  });

  it('every output schema is defined, is one of the data model\'s schemas, and parses', () => {
    const schemas = new Set<unknown>(Object.values(dto.CALENDAR_DTO));
    for (const [name, row] of Object.entries(M)) {
      expect(typeof row.output.safeParse, name).toBe('function');
      expect(schemas.has(row.output), name).toBe(true);
    }
    const samples: Record<string, unknown> = {
      listCalendars: [], containerOf: '/1/calendars/home/', probeCalendar: { local: '/1/calendars/home/', name: 'Home', color: null, order: null, readOnly: false, sharedByProps: false },
      queryEvents: [], snapshot: null, createEvent: { local: '/1/calendars/home/a.ics', etag: null }, putEvent: { etag: '"2"' }, deleteEvent: null,
    };
    for (const [name, row] of Object.entries(M)) expect(row.output.safeParse(samples[name]).success, name).toBe(true);
  });

  it('the optional rows are exactly the write methods, and only the two listing reads require a capability (in the vocabulary)', () => {
    expect(Object.entries(M).filter(([, r]) => r.optional).map(([n]) => n)).toEqual(['createEvent', 'putEvent', 'deleteEvent']);
    expect(Object.entries(M).filter(([, r]) => r.op === 'write').map(([n]) => n)).toEqual(['createEvent', 'putEvent', 'deleteEvent']);
    const requiring = Object.entries(M).filter(([, r]) => 'requires' in r);
    expect(requiring.map(([n]) => n)).toEqual(['listCalendars', 'queryEvents']);
    for (const [, r] of requiring) expect(dto.CALENDAR_CAPABILITIES).toContain((r as { requires: string }).requires);
  });

  it('the table type has teeth (compile time)', () => {
    const exact: moduleMod.CalendarMethodRowsAreExact = true;
    // @ts-expect-error createEvent is optional in the interface, so its row must say optional: true
    const wrongFlag: ConnectorMethodTable<CalendarConnector, CalendarCapability>['createEvent'] = { op: 'write', output: dto.CalCreatedDto, optional: false };
    // @ts-expect-error snapshot answers null, which the CalPutDto schema does not parse to
    const wrongOutput: ConnectorMethodTable<CalendarConnector, CalendarCapability>['snapshot'] = { op: 'read', output: dto.CalPutDto, optional: false };
    // @ts-expect-error a capability outside the calendar vocabulary
    const wrongCapability: ConnectorMethodTable<CalendarConnector, CalendarCapability>['queryEvents'] = { op: 'read', output: dto.EventResourceListDto, optional: false, requires: 'mail.send' };
    expect([exact, wrongFlag.optional, wrongOutput.op, wrongCapability.op]).toEqual([true, false, 'read', 'read']);
  });
});

// =====================================================================================================================
// The new modules: exports, arities, bodies

describe('every new module exports exactly the agreed names, with their arities', () => {
  const fns = (m: Readonly<Record<string, unknown>>): Record<string, number> => Object.fromEntries(Object.entries(m)
    .filter(([, v]) => typeof v === 'function').map(([k, v]) => [k, (v as (...a: unknown[]) => unknown).length]));

  it('the data model, the module, the hooks and the inspector', () => {
    expect(Object.keys(dto).sort()).toEqual([
      'CALENDAR_CAPABILITIES', 'CALENDAR_CONNECTOR_ERRORS', 'CALENDAR_DTO', 'CALENDAR_DTO_CAPS', 'CALENDAR_ENTRY_MIN_RESPONSE_BYTES',
      'CALENDAR_ERROR_CODES', 'CALENDAR_ERROR_FIELDS', 'CalCreatedDto', 'CalNullDto', 'CalPutDto', 'CalendarConnectorErrorDto', 'CalendarEntryDto',
      'CalendarEntryListDto', 'DavCollectionPathDto', 'EVENT_RESOURCE_MIN_RESPONSE_BYTES', 'EventResourceDto', 'EventResourceListDto',
    ]);
    expect(Object.keys(moduleMod).sort()).toEqual(['CALENDAR_CONNECTOR_METHODS', 'calendarModule']);
    expect(Object.keys(hooksMod)).toEqual(['calendarHooks']);
    expect(Object.keys(inspectMod)).toEqual(['icsParticipantsInspector']);
  });

  it('the operations, the presenter and the call entry', () => {
    expect(fns(listOps)).toEqual({ listCalendarsOp: 1, listEventsOp: 2 });
    expect(Object.keys(listOps).sort()).toEqual(['listCalendarsOp', 'listEventsOp']);
    expect(fns(getOps)).toEqual({ getEventOp: 3 });
    expect(Object.keys(getOps)).toEqual(['getEventOp']);
    expect(fns(writeOps)).toEqual({ createEventOp: 3, deleteEventOp: 2, respondOp: 2, updateEventOp: 2 });
    expect(Object.keys(writeOps).sort()).toEqual(['createEventOp', 'deleteEventOp', 'respondOp', 'updateEventOp']);
    expect(fns(presenter)).toEqual({ presentCalendars: 2, presentDetail: 2, presentInstance: 2 });
    expect(Object.keys(presenter).sort()).toEqual(['presentCalendars', 'presentDetail', 'presentInstance']);
    expect(fns(callEntry)).toEqual({ __setCalendarConnectorsForTest: 1, runCalendarCall: 4 });
    expect(Object.keys(callEntry).sort()).toEqual(['CALENDAR_CONNECTORS', '__setCalendarConnectorsForTest', 'runCalendarCall']);
  });

  it('the protocol modules and the connectors', () => {
    expect(fns(caldavProto)).toEqual({ caldavUtc: 1, calendarQueryBody: 2, davText: 1, etagFromHeader: 1, ifMatchValue: 1, parentCollection: 1, toCalendarEntry: 2 });
    expect(Object.keys(caldavProto).sort()).toEqual([
      'CALENDAR_CONTENT_TYPE', 'CALENDAR_OWNER_PROPFIND_BODY', 'CALENDAR_PROPFIND_BODY', 'GETETAG_BODY', 'caldavUtc', 'calendarQueryBody', 'davText', 'etagFromHeader', 'ifMatchValue',
      'parentCollection', 'toCalendarEntry',
    ]);
    expect(fns(connectorIo)).toEqual({
      addressBooksVia: 3, davHomeCacheKey: 1, discoverHomeVia: 2, homeCacheValue: 1, isIcloudDavOrigin: 2, multistatusCounted: 1, parseCachedHome: 2, withHomeVia: 3,
    });
    expect(Object.keys(connectorIo).sort()).toEqual([
      'DAV_HOME_TTL_SEC', 'addressBooksVia', 'davHomeCacheKey', 'discoverHomeVia', 'homeCacheValue', 'isIcloudDavOrigin', 'multistatusCounted', 'parseCachedHome', 'withHomeVia',
    ]);
    expect(Object.keys(caldavConn).sort()).toEqual(['caldavConnector', 'caldavImpl']);
    expect(fns(caldavConn)).toEqual({ caldavImpl: 1 });
    expect(Object.keys(icloudConn)).toEqual(['icloudCalendarConnector']);
  });
});

describe('the bodies are in place (the call entry refuses a malformed spec with the bare internal error); values hold the agreed data', () => {
  const env = {} as never;

  it('the operations, the presenter, the call entry and its test seam (guarded, so it runs only here)', async () => {
    // The operations and the presenter have their bodies (their behaviour: ops.test.ts, present.test.ts): each factory
    // returns an operation of (ctx, conn) and reads nothing of its env or input until the operation runs.
    for (const op of [listOps.listCalendarsOp(env), listOps.listEventsOp(env, {} as never), getOps.getEventOp(env, 'e1.x'), writeOps.createEventOp(env, {} as never),
      writeOps.updateEventOp(env, {} as never), writeOps.deleteEventOp(env, {} as never), writeOps.respondOp(env, {} as never)]) expect([typeof op, op.length]).toEqual(['function', 2]);
    expect(presenter.presentCalendars([], { calendarWriteShared: new Set() })).toEqual([]);
    await bareInternal(() => callEntry.runCalendarCall({} as never, {} as never, {} as never, async () => 1));
    expect(callEntry.__setCalendarConnectorsForTest(null)).toBeUndefined();
  });

  it('the protocol functions; the constants are the old module\'s, byte for byte', async () => {
    // Each is an exported function of the agreed arity (what each does: the protocol and connector-io tests).
    for (const [f, arity] of [[caldavProto.caldavUtc, 1], [caldavProto.calendarQueryBody, 2], [caldavProto.toCalendarEntry, 2], [caldavProto.parentCollection, 1],
      [connectorIo.davHomeCacheKey, 1], [connectorIo.isIcloudDavOrigin, 2], [connectorIo.parseCachedHome, 2], [connectorIo.homeCacheValue, 1],
      [connectorIo.discoverHomeVia, 2], [connectorIo.withHomeVia, 3], [connectorIo.multistatusCounted, 1], [connectorIo.addressBooksVia, 3]] as const) {
      expect([typeof f, f.length]).toEqual(['function', arity]);
    }
    expect(connectorIo.DAV_HOME_TTL_SEC).toBe(86_400);
    expect(caldavProto.CALENDAR_CONTENT_TYPE).toBe(OLD_CONTENT_TYPE);
    expect(caldavProto.CALENDAR_PROPFIND_BODY).toBe(OLD_PROPFIND_BODY);
    // The old module kept the getetag body private: compare with what its fetchEtag and listing really send.
    const sent: string[] = [];
    await oldCalDav(answer(), sent).fetchEtag(HOME, '/c/x.ics');
    await oldCalDav(answer(), sent).listCalendarsAt(HOME);
    expect(sent).toEqual([caldavProto.GETETAG_BODY, caldavProto.CALENDAR_PROPFIND_BODY]);
    expect(caldavProto.GETETAG_BODY).toBe('<d:propfind xmlns:d="DAV:"><d:prop><d:getetag/></d:prop></d:propfind>');
  });

  it('the connectors: each a frozen manifest over its own declaration', () => {
    for (const [m, decl] of [[caldavConn.caldavConnector, caldav], [icloudConn.icloudCalendarConnector, icloudCalendar]] as const) {
      expect(Object.keys(m).sort()).toEqual(['capabilities', 'create', 'decl']);
      expect(m.decl).toBe(decl);
      expect(Object.isFrozen(m)).toBe(true);
      expect([typeof m.capabilities, typeof m.create]).toEqual(['function', 'function']);
    }
    const impl = caldavConn.caldavImpl({ baseCapabilities: [], davPreset: () => null });
    expect(Object.keys(impl).sort()).toEqual(['capabilities', 'create']);
    expect([typeof impl.capabilities, typeof impl.create]).toEqual(['function', 'function']);
    // Compile time: each is assignable to the registry entry type its id will need (the declaration's literal type).
    const asCaldav: ConnectorManifest<'calendar', CalendarConnector, CalendarCapability, unknown, typeof caldav> = caldavConn.caldavConnector;
    const asIcloud: ConnectorManifest<'calendar', CalendarConnector, CalendarCapability, unknown, typeof icloudCalendar> = icloudConn.icloudCalendarConnector;
    expect([asCaldav.decl.id, asIcloud.decl.id]).toEqual(['caldav', 'icloud-calendar']);
  });

  it('the inspector: a frozen object with id ics-participants, format ics, needs an outbound decision; parse and check are functions', () => {
    const s = inspectMod.icsParticipantsInspector;
    expect([s.id, s.format, s.needsOutbound]).toEqual(['ics-participants', 'ics', true]);
    expect(Object.isFrozen(s)).toBe(true);
    expect([typeof s.parse, typeof s.check]).toEqual(['function', 'function']);
  });

  it('the hooks and the module hold the agreed data', () => {
    const h = hooksMod.calendarHooks;
    const writes = ['calendar_create_event', 'calendar_update_event', 'calendar_delete_event', 'calendar_respond'];
    expect(h.outbound).toEqual(Object.fromEntries(writes.map((t) => [t, 'attendee'])));
    expect(h.backup).toEqual({ calendar_create_event: 'none', calendar_update_event: 'snapshot', calendar_delete_event: 'snapshot', calendar_respond: 'snapshot' });
    expect(h.protectedRoles).toEqual({});
    expect(h.inspectors['ics-participants']).toBe(inspectMod.icsParticipantsInspector);
    expect(Object.keys(h.inspectors)).toEqual(['ics-participants']);
    expect(h.validate).toBeUndefined();
    const m = moduleMod.calendarModule;
    expect([m.id, m.title]).toEqual(['calendar', 'Calendar']);
    expect(m.ops).toEqual({ read: true, write: true, send: false });
    expect(m.capabilities).toBe(dto.CALENDAR_CAPABILITIES);
    expect(m.idKinds).toEqual({ calendar: { letter: 'k' }, event: { letter: 'e' } });
    expect(m.quotaActions).toEqual([{ name: 'calendar-writes', maxDaily: POLICY_MAX_DAILY['calendar-writes'] }, { name: 'deletes', maxDaily: POLICY_MAX_DAILY.deletes }]);
    expect(m.dto).toBe(dto.CALENDAR_DTO);
    expect(m.connectorMethods).toBe(moduleMod.CALENDAR_CONNECTOR_METHODS);
    expect(m.hooks).toBe(h);
    expect(m.tools).toEqual([]);
    expect(m.instructions).toMatch(/^Calendar: [^.]+\.$/);
    expect(Object.hasOwn(m, 'conformance')).toBe(false);
    expect(Object.isFrozen(m) && Object.isFrozen(m.hooks.backup) && Object.isFrozen(m.idKinds.event)).toBe(true);
    for (const s of Object.values(dto.CALENDAR_DTO)) expect(Object.isFrozen(s)).toBe(false);
  });
});

// =====================================================================================================================
// The recorded snapshot's coordinates (compile time) and the three connector-legal helpers (against the frozen client)

type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2) ? true : false;
type Assert<T extends true> = T;
/** Compile time: a recorded snapshot carries its checked request's host, its raw path and its collection, all required. */
export type SnapshotCoordinatesAreRequired = Assert<Equal<
  Pick<RecordedSnapshot, 'host' | 'collection' | 'path'>, { readonly host: string; readonly collection: string; readonly path: string }>>;

describe('RecordedSnapshot carries host, collection and path (all required)', () => {
  it('a literal with all three typechecks, and one without any of them does not (compile time)', () => {
    const base = { route: 'event-get', item: 'e.ics', owner: 'home', container: null, status: 200, etag: null, parsed: null } as const;
    const full: RecordedSnapshot = { ...base, host: 'p01-caldav.icloud.com', collection: '/1/calendars/home', path: '/1/calendars/home/e.ics' };
    // @ts-expect-error path is required
    const noPath: RecordedSnapshot = { ...base, host: 'p01-caldav.icloud.com', collection: '/1/calendars/home' };
    // @ts-expect-error collection is required
    const noCollection: RecordedSnapshot = { ...base, host: 'p01-caldav.icloud.com', path: '/1/calendars/home/e.ics' };
    // @ts-expect-error host is required
    const noHost: RecordedSnapshot = { ...base, collection: '/1/calendars/home', path: '/1/calendars/home/e.ics' };
    expect(full.collection + '/').toBe(full.path.slice(0, full.collection.length + 1));
    expect([noPath, noCollection, noHost]).toHaveLength(3);
  });
});

describe('etagFromHeader, ifMatchValue and davText: the old DAV client\'s and transport\'s behaviour, byte for byte', () => {
  const URL_OF = 'https://p1-caldav.icloud.com/1/calendars/home/x.ics';
  const NO_CIRCUIT = { check: async () => 'fp', note: async () => undefined };
  const SCTX = { signal: new AbortController().signal, deadlineAt: Number.MAX_SAFE_INTEGER, correlationId: 'cid' } as never;

  interface Seen { ifMatch: string | null }
  /** The frozen client over the real egress, whose only faked part is the final fetch: it answers `answer`. */
  function oldClient(answer: () => Response, seen: Seen[] = []): DavClient {
    const e = testEnv();
    const fetchImpl = (async (_input: RequestInfo | URL, init?: RequestInit) => {
      seen.push({ ifMatch: new Headers(init?.headers).get('if-match') });
      return answer();
    }) as typeof fetch;
    const egress = createEgress(e, parseConfig(e), { fetch: fetchImpl });
    return new DavClient({ egress, service: 'caldav', circuit: NO_CIRCUIT, log: NO_LOG as never, sctx: SCTX });
  }

  const HEADER_CORPUS: readonly (string | null)[] = [
    null, '', '"x"', 'W/"x"', 'w/"x"', '*', 'x', '"a b"', 'W/"a"b', '"a""b"', '""', 'W/""', '"7"', '"x",W/"y"', 'W/"0123456789abcdef"',
  ];

  it('etagFromHeader: an absent header is null, an empty header the empty string, a tag its strong form; as the old client gives it', async () => {
    expect(caldavProto.etagFromHeader(null)).toBeNull();
    expect(caldavProto.etagFromHeader(undefined)).toBeNull();
    expect(caldavProto.etagFromHeader('')).toBe('');
    expect(caldavProto.etagFromHeader('W/"x"')).toBe('"x"');
    expect(caldavProto.etagFromHeader('x')).toBe('x');
    for (const h of HEADER_CORPUS) {
      const headers = new Headers(h === null ? {} : { etag: h });
      const old = await oldClient(() => new Response('b', { status: 200, headers })).get(URL_OF);
      // The handle layer's record: lower-case names, a missing key is undefined.
      const record: Readonly<Record<string, string>> = Object.fromEntries(headers.entries());
      expect(caldavProto.etagFromHeader(record['etag']), JSON.stringify(h)).toBe(old.etag);
      expect(caldavProto.etagFromHeader(headers.get('etag')), JSON.stringify(h)).toBe(strongEtagOrNull(headers.get('etag')));
    }
    // `??` keeps the empty string (the old createEvent and putEvent fall back on an ABSENT tag only).
    expect(caldavProto.etagFromHeader('') ?? 'fallback').toBe('');
    expect(caldavProto.etagFromHeader(undefined) ?? 'fallback').toBe('fallback');
  });

  it('etagFromHeader is the old PUT response\'s tag too', async () => {
    for (const h of HEADER_CORPUS) {
      const headers = new Headers(h === null ? {} : { etag: h });
      const old = await oldClient(() => new Response(null, { status: 204, headers })).put(URL_OF, 'b', 'text/calendar', { ifNoneMatch: '*' });
      expect(caldavProto.etagFromHeader(headers.get('etag')), JSON.stringify(h)).toBe(old.etag);
    }
  });

  it('ifMatchValue is the header the old client sends, and is the core\'s strongEtag over a corpus', async () => {
    const tags = HEADER_CORPUS.filter((t): t is string => t !== null && t !== '' && t !== '*');
    for (const t of tags) {
      const seen: Seen[] = [];
      await oldClient(() => new Response(null, { status: 204 }), seen).put(URL_OF, 'b', 'text/calendar', { ifMatch: t });
      await oldClient(() => new Response(null, { status: 204 }), seen).delete(URL_OF, t);
      expect(seen.map((s) => s.ifMatch), JSON.stringify(t)).toEqual([caldavProto.ifMatchValue(t), caldavProto.ifMatchValue(t)]);
      expect(caldavProto.ifMatchValue(t)).toBe(strongEtag(t));
    }
    expect(caldavProto.ifMatchValue('W/"x"')).toBe('"x"');
    expect(caldavProto.ifMatchValue('"x"')).toBe('"x"');
    expect(caldavProto.ifMatchValue(caldavProto.ifMatchValue('W/"x"'))).toBe('"x"');
    // The refusal of an empty or `*` tag is the caller's: the old client refuses both before any request.
    const seen: Seen[] = [];
    for (const t of ['', '*', ' * ']) {
      await expect(oldClient(() => new Response(null, { status: 204 }), seen).delete(URL_OF, t)).rejects.toBeInstanceOf(BridgeError);
    }
    expect(seen).toEqual([]);
  });

  const enc = (...parts: (string | number[])[]): Uint8Array => new Uint8Array(parts.flatMap((p) => (typeof p === 'string' ? [...new TextEncoder().encode(p)] : p)));
  const BOM = [0xef, 0xbb, 0xbf];
  const BODY_CORPUS: readonly (readonly [string, Uint8Array])[] = [
    ['empty', enc()],
    ['ascii', enc('BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n')],
    ['one mark', enc(BOM, 'BEGIN:VCALENDAR')],
    ['two marks', enc(BOM, BOM, 'BEGIN:VCALENDAR')],
    ['a mark alone', enc(BOM)],
    ['two marks alone', enc(BOM, BOM)],
    ['a mark in the middle', enc('A', BOM, 'B')],
    ['multibyte', enc('SUMMARY:Café 日本語 😀')],
    ['an invalid byte', enc('A', [0xff], 'B')],
    ['an overlong sequence', enc('A', [0xc0, 0x80], 'B')],
    ['a truncated sequence at the end', enc('A', [0xe2, 0x82])],
    ['a lone continuation byte', enc([0x80])],
    ['an encoded surrogate', enc('A', [0xed, 0xa0, 0x80], 'B')],
    ['a mark then an invalid byte', enc(BOM, [0xff])],
  ];

  it('davText: UTF-8, not fatal, and it removes NO byte-order mark', () => {
    expect(caldavProto.davText(enc('abc'))).toBe('abc');
    expect(caldavProto.davText(enc())).toBe('');
    expect(caldavProto.davText(enc(BOM, 'a'))).toBe('\ufeffa');
    expect(caldavProto.davText(enc(BOM, BOM, 'a'))).toBe('\ufeff\ufeffa');
    expect(caldavProto.davText(enc('A', [0xff], 'B'))).toBe('A�B');
    expect(caldavProto.davText(enc('A', [0xe2, 0x82]))).toBe('A�');
  });

  it('davText over the bytes the handle layer hands a connector gives exactly the string the old transport returned, over a corpus and any chunking', async () => {
    for (const [name, raw] of BODY_CORPUS) {
      for (const chunk of [raw.length || 1, 1, 2, 3]) {
        const stream = new ReadableStream<Uint8Array>({
          start(c) {
            for (let i = 0; i < raw.length; i += chunk) c.enqueue(raw.slice(i, i + chunk));
            c.close();
          },
        });
        // The old transport's string (the frozen client over the real egress: one mark removed there, nothing else).
        const old = await oldClient(() => new Response(stream, { status: 200 })).get(URL_OF);
        // What a connector receives for it: those bytes re-encoded as UTF-8 (the handle layer's body).
        const delivered = new TextEncoder().encode(old.body);
        expect(caldavProto.davText(delivered), `${name} / chunk ${chunk}`).toBe(old.body);
      }
    }
    // The one removal happened in the egress: a double mark leaves one in the old string, and davText keeps it.
    const two = await oldClient(() => new Response(enc(BOM, BOM, 'x'), { status: 200 })).get(URL_OF);
    expect(two.body).toBe('\ufeffx');
    expect(caldavProto.davText(new TextEncoder().encode(two.body))).toBe('\ufeffx');
    const one = await oldClient(() => new Response(enc(BOM, 'x'), { status: 200 })).get(URL_OF);
    expect(one.body).toBe('x');
    // A default decode of the delivered bytes would remove the second mark: this is the difference the contract pins.
    expect(new TextDecoder('utf-8').decode(new TextEncoder().encode(two.body))).toBe('x');
  });

  it('src/protocols/dav/caldav.ts may value-import src/core/etag (a base module) and stays connector-safe; neither DAV protocol module imports core/ids', () => {
    for (const f of ['src/protocols/dav/caldav.ts', 'src/protocols/dav/connector-io.ts']) {
      const closure = valueImportClosure(SRC_FILES, f);
      const mods = [...closure.modules.keys()];
      expect(mods.filter((m) => !BASE_CORE.has(m) && !m.startsWith('src/protocols/dav/')), f).toEqual([]);
      expect(mods, f).not.toContain('src/core/ids.ts');
      expect([...closure.packages.keys()].filter((p) => !BASE_PACKAGES.has(p)), f).toEqual([]);
      expect([...closure.unresolved.keys()], f).toEqual([]);
    }
    expect(BASE_CORE.has('src/core/etag.ts')).toBe(true);
    const imports = moduleRefsOf(stripSource(SRC_FILES.get('src/protocols/dav/caldav.ts')!)).filter((r) => !r.typeOnly).map((r) => r.spec);
    expect(imports).toContain('../../core/etag');
  });
});

// =====================================================================================================================
// Connector source rules and the live path

describe('the two connector files are legal connector source already (rules C0 to C17, import targets, the cloudflare ban)', () => {
  it.each(['src/connectors/caldav/index.ts', 'src/connectors/icloud-calendar/index.ts'])('%s', (file) => {
    const src = SRC_FILES.get(file);
    expect(typeof src).toBe('string');
    expect(connectorRulesAll(file, src!)).toEqual([]);
    expect(connectorImportTargets(file, src!, SRC_FILES)).toEqual([]);
    expect(cloudflareBan(file, src!)).toEqual([]);
  });

  it('the rules see these files (not vacuous): a module-scope object, a class and a fetch are each refused', () => {
    const file = 'src/connectors/icloud-calendar/index.ts';
    const src = SRC_FILES.get(file)!;
    for (const bad of ['\nexport const PRESET = { rootUrl: \'https://caldav.icloud.com/\' };\n', '\nclass Home {}\n', '\nconst f = () => fetch(\'x\');\n']) {
      expect(connectorRulesAll(file, src + bad).length, bad).toBeGreaterThan(0);
    }
  });
});

describe('the new files and the value-import closure', () => {
  it('the new files exist', () => {
    for (const f of NEW_FILES) expect(SRC_FILES.has(f), f).toBe(true);
  });

  it('the entry module\'s closure holds every new file; the walk is not vacuous: the conformance cases, outside it, join once the entry imports them', () => {
    const live = valueImportClosure(SRC_FILES, 'src/index.ts').modules;
    for (const f of NEW_FILES) expect(live.has(f), f).toBe(true);
    expect(live.has('src/categories/calendar/conformance.ts')).toBe(false);
    const files = new Map([...SRC_FILES, ['src/index.ts', `${SRC_FILES.get('src/index.ts')!}\nimport { calendarConformance } from './categories/calendar/conformance';\n`]]);
    expect(valueImportClosure(files, 'src/index.ts').modules.has('src/categories/calendar/conformance.ts')).toBe(true);
  });
});
