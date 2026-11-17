// The randomized comparison of the live calendar facade (src/calendar/service.ts createCalendarService: the facade, the
// calendar call entry, the category operations, the checked connector, the iCloud CalDAV connector, the connector handles
// with the enforcing request checker and the participants inspector, and DavClient.send) against the frozen old service
// (test/oracle/calendar-service-head.ts: src/calendar/service.ts at commit e06082c, with its CalDAV module, DAV client and
// DAV discovery frozen beside it): worlds, the case generator, faults, one recorded run, the judge with an independent
// detector, the comparison, the classifier of declared differences and the statistics. Test code, used by
// test/unit/calendar/facade-differential.test.ts (its header says how to run each budget).
//
// One COMPARISON = one run of the OLD side and one run of the NEW side over identical inputs. Each run builds its OWN
// world from the case's plain description, so neither side can see the other's effects:
//  - a CalDAV server (FakeDav behind the real egress): the iCloud layout (a principal, a calendar home on a partition host
//    reached by discovery from https://caldav.icloud.com/, optionally through a redirect), calendars with names, colours,
//    order, privileges, sharing properties and non-event collections, events of every kind the old code reads, ETag
//    styles, and ONE optional fault at a given wire-request position (statuses with and without Retry-After, once or on
//    every attempt of a retry, a 503 whose retry gets 412, a timeout, a connection error before or after a write, redirects
//    to another partition, the entry host, the same path respelled, another path, another owner, another account's home, a
//    contacts host or a foreign host, a redirect loop, truncated, malformed or non-multistatus bodies, a document type
//    declaration with an entity, an oversized answer, a body that breaks while it is read, a weak, missing or Latin-1
//    ETag, the deadline passing, the call being aborted);
//  - a FakeState behind a recording proxy, primed with the DAV home cache (absent, valid, stale: a home of the declared
//    shape that no longer exists on the server, expired, or corrupted; the scenarios also use a home of another path
//    shape), daily counters near and at their caps, a full backup store and the circuit breaker's state (closed, open,
//    opened under an older credential, two failures), with ONE optional fault at a given state-call position (a plain
//    error, state_method_missing, a missing RPC method);
//  - the same configuration (env, and optionally a declared gateway config: read-only, draft-only, an allowlist, caps, an
//    invalid model), the same correlation id, the same clock start and deadline.
// THE GENERATOR draws every case from one seeded stream per chunk; a REALISTIC LAYER draws from forks of it (Rng.fork:
// seeded from the stream's state without drawing from it), so the base stream, and with it every tool, input, fault
// variant and budget size, is what it was before the layer: collections and events named as servers name them
// (realisticName: upper- and lower-case UUIDs with hyphens, each of - _ ~ + = , : @ ! as such and percent-escaped in
// upper- or lower-case hex, mixed case, literal percent signs, Google-style addresses; a rename is kept only where no id
// becomes formable or unformable), homes with a dozen and with thirty to forty-eight more calendars, typed text (summary,
// location, description, display names) and server text with a hidden line break before harmless words (`End: 10:00`,
// `Organizer: Jane`, `Attendees: ann@example.org`), an allowlisted attendee repeated with another status, components
// nested one to four levels without participants, and (alarmLines' fork) an EMAIL alarm without a recipient and two EMAIL
// alarms side by side, and (foldPhrase's forks, in stored and typed notes) hidden folds: BEGIN, ATTENDEE, ORGANIZER and
// addresses cut by [hidden break][SP or HT] pairs, blank runs of several breaks, and runs ical.js's own fold may land
// beside. The random part generates these shapes a declared class depends on: forged nested ids and redirected writes
// (D-CAL-REFUSED), two adjacent EMAIL alarms the old stripping leaves one of (D8), hidden folds (D1, D10), and a display
// name with a hidden break and `Organizer: Jane` on a line whose value is an allowed mailto: address (D1, under the final
// inspector rules: the hidden line's value runs to the end of the visible line); the deterministic scenarios
// (coverageScenarios) hold everything a declared class or a pin depends on, and every equal control.
// Determinism: per run, one clock object drives Date (Date.now, and new Date() without an argument, which the shared
// recurrence code reads), deps.now and the state; Math.random (the retry jitter of src/core/retry.ts), crypto.randomUUID
// (the UID of a new event, src/protocols/ical/ical-map.ts) and crypto.getRandomValues draw from streams seeded by the case,
// the same on both sides; a retry wait fires at once and advances the clock by its delay; the egress timeout timer never
// fires by itself (the timeout fault fires it); and the recurrence guard's module-level analysis cache
// (src/protocols/ical/rrule-safety.ts, which charges a listing's work budget only for the analyses it computes afresh, so
// a warm cache lets a second run expand more than the first) is emptied before every run. Globals are replaced by hand,
// not with vi.spyOn, so that nothing keeps every call's arguments alive for the rest of the process. The facade's path
// adds no source of its own: the connector handles read the clock through Date.now (driven, and as unrecorded as the old
// DAV client's own Date.now reads), and neither the handles, the call state, the checked connector nor the connector draw
// randomness (a draw would appear on the timeline); the realm check the handle factory runs covers none of the globals
// replaced here, so it writes no line.
//
// Recorded per run and compared EXACTLY (REC_FIELDS):
//  - state: every state-port call, method and canonical arguments, in order;
//  - egress: every davFetch call as the egress sees it (service, method, URL, headers as an ordered list, the body as
//    UTF-8 bytes, timeout and response limit) and what it answered (status and final URL, or the error);
//  - wire: every request the server receives (method, URL, headers as delivered, body bytes; the credential by hash), and
//    the status it got;
//  - outcome: the result in canonical form (own keys in order, prototypes, undefined kept apart from absent) and as JSON,
//    or the error (canonical form, message, class, the tool error payload and the rendered error a client is shown);
//  - logs: every log line, in order;
//  - after: every stored resource with its ETag, content type and body, every state table (cache, counters, backups,
//    circuit, per-account rows, audit, idempotency, claims, leases) and the clock;
//  - draws: the random draws by kind and the retry waits;
//  - timeline: all of the above merged in the order it happened, with every read of deps.now(): an operation moved across
//    another (a quota charge after the write) shows here even where every list alone is unchanged.
// Bodies and strings are compared whole up to 4,096 characters and by length and two hashes above that.
//
// FakeDav serves the world; what it cannot script by itself is done by this file's fetch in front of it (wireFetch): a
// fault at a request POSITION (FakeDav's rules match method and path), a fault repeated on the following attempts, a
// timeout (by firing the egress's own abort timer), a body that breaks mid-read or exceeds the response limit, a weak,
// missing or Latin-1 ETag on an answer it built, hrefs spelled with '%40' (and requests in either spelling), and odd
// responses (bad, foreign, nested, other-calendar, data-less hrefs) appended to one calendar's query answer. FakeDav's own
// fixtures supply the discovery shapes (relative and foreign home sets, missing properties) and the root redirect. The
// server receives a request body as the wire carries it: fetch sends a string body as its UTF-8 bytes (a lone surrogate
// becomes U+FFFD), so FakeDav gets those bytes, the ones the wire line records (the facade's connector already sends an
// event body as UTF-8 bytes; the old client sent the string). The participant assertion's refusal path is reached through
// the services' test seam (__setIcsMutatorForTest), set in both service modules so that whichever module a side runs sees
// the same mutation. Metadata kept and never compared: what the egress answered each call (the judge replays a snapshot
// GET from it; the classifier reads the home listings from it), where each logical request (the DAV client's exchange)
// began on the timeline, which storage tables each storage call changed (observed at FakeState, before and after the
// call: the after-state rule below), the paths of the ids the client passed and the home the run's cache held, and the
// run's world (a dedicated test runs a second call on it).
//
// THE NEW SIDE is built by ONE function, newSideService: the facade, constructed as the tool layer constructs it
// (createCalendarService(deps, sctx), one instance per run). The old side stays the frozen service.
//
// THE JUDGE (judgeOldSide, read through the seam REQUEST_JUDGE) runs after both sides of a comparison ran, on the OLD side's
// recorded requests, with the product's own code and inputs, never a model of it: each request as the connector would hand
// it to h.http (connectorRequestOf) through the calendar call entry's checker, compiled and bound as runCalendarCall does it,
// with the legacy-spellings option the call's handles pass (checkRequest); each write through the product's own handles
// (createConnectorHandles, built as the call entry builds them) over a transport that replays the old side's server: the
// snapshot GET of that call, the backed-up mark, the decision the facade records, then the write with every redirect hop the
// old side followed offered in order to the handle's own hop re-check. Every event body the old side sent is READ TWICE:
// by the real `ics-participants` inspector with the decision the facade records (and, for an overwrite, the snapshot its
// parser reads from the old side's GET answer), and by an INDEPENDENT DETECTOR of the shapes the inspector keeps stricter
// than the old code (detectStrictShape, written from the specification of those shapes, the final inspector rules and
// the rules the inspector's header states; it reads the body and, for D9S, the snapshot body; it imports and calls no
// inspector code). The two must agree:
// an inspector refusal the detector does not explain, or a detector hit the inspector does not refuse, is a finding (a
// defect; the budgets require none). A request the facade sent unchanged must never be judged refused (a contradiction;
// none may occur).
//
// DECLARED DIFFERENCES. The classifier admits a difference only into a named class with a written reason, a closed list
// of shapes and a pinned count per shape (DECLARED_CLASSES, DECLARED_SHAPES); anything else is unclassified:
//  - D-CAL-REFUSED: the old code sent a request (or followed a write's redirect to a hop) that the enforcing path refuses,
//    judged only by the judge above, never under the ceiling's rule, and under a rule of the three legacy spellings
//    (LEGACY_SPELLING_RULES: those must keep working) only as a documented GUARD of those spellings that an independent
//    reading of the request names (guardRuleOf: legacyPathRule's R2 a-e and R4 a-e; the C1 range of an If-Match value).
//    Each admitted refusal is classified by a CLOSED combination (REFUSED_COMBINATIONS) of where its path came from
//    (pathSource: (i) the home the run's cache held, (ii) an id the client passed, (iii) a write's redirect hop, (iv) a home
//    listing the server answered earlier in the call, (v) the entity tag the server answered on the call's snapshot GET),
//    the route, the rule, the refused request's FORM (formOf, read from the request alone), and what the old side's breaker
//    or deadline did: nothing; it answered first, open or failing, so the old side never sent the request (the request is
//    then a CONTROL run's: the old side in the same world with the breaker closed or without the failing storage call;
//    refusedBeforeBreaker); its check reset a breaker opened under an older credential (a state difference the new side
//    defers to the next call that reaches the transport); or the call's deadline had passed, which the old client tests
//    first (the control run: the same world with the deadline not passed; refusedAfterDeadline). Every combination has one
//    sentence in the class's reason.
//  - D-CAL-INSPECTED: the participants inspector refuses an event body the old code wrote, in one of the strict shapes
//    D1 to D10 and D9S (STRICT_SHAPES; inspectedRefusal): only when the old side completed the write, the judge's handles
//    and the real inspector refuse it with the rule the shape's reason names, the detector finds that shape, and the new
//    side ends exactly before the write.
//  - D-CAL-CEILING: a listing of events over a home of more than 996 event calendars makes more logical requests than the
//    per-call ceiling; the new side refuses the first one over it (overCeiling).
//  D6b stage 2 (stage2Class, tried only after the classes above):
//  - D-ETAG512: the etag bound moved from 256 to 512 (plan section 2). Recognised from the INPUT (an update, delete or
//    response whose etag is 257 to 512 characters without a control character): the old side is exactly
//    invalid_input{etag} with no storage call, egress or wire request; the new side sends no PUT or DELETE, takes no
//    backup, and its records equal, field for field, those of a control run of the new side in the same world with a short
//    etag no server hands out (the outcome a mismatching tag gets).
//  - D-FIX-HOME: a cached home the route checker refuses (the world's cache holds a home of another shape, 'stale-shape')
//    is dropped and discovered once (new side only); the new side never sends a request under that home. Its soundness is
//    shown by the revert-and-count method (the plan's step 2): with the fix's hunk reverted these cases are D-CAL-REFUSED (i)
//    and nothing is unclassified.
// Every shape compares the new side's outcome with an exact LITERAL (EXPECTED_OUTCOMES: code, detail, message, the tool
// payload and the rendered error), its events, storage calls, egress, wire and log lines with the old side's before the
// cut plus exactly the one refusal line, its draws with the old side's before the cut, and its after-state by the
// AFTER-STATE RULE (afterStateExplained): every line equal except the storage tables the old side's storage calls from
// the cut on changed, the resources its writes from the cut on addressed, and the clock when it waited after the cut.
//
// WHAT THE COMPARISON CANNOT SEE. Everything both sides share moves both alike and is invisible here: the iCalendar
// mapping, expansion, recurrence guard and time-zone code (src/protocols/ical/*), the multistatus, XML and href helpers
// (src/protocols/dav/{multistatus,xml,href}.ts), the core modules (gate, policy, etag, ids, errors, retry, limits, config,
// address, secrets, crypto, log), the binding policy and the circuit port, all pinned by checksum in
// test/unit/oracle/calendar-heads.test.ts and checked by their own unit tests, and the scripted world itself (the real
// egress over FakeDav, FakeState: the egress's host pin, for one, refuses a redirect to a foreign host on both sides before
// any hook, so that case is equal). It sees one call at a time on a fresh service instance (no concurrency; state carried
// between two calls only in the dedicated two-call test), the service result before the tool layer renders it
// (idempotency, audit, the result-size cap and the observe-mode egress decorator that createServices puts around every
// service's egress live there), no elapsed time (the clock moves only on retry waits, so the inspector's 250 ms budget
// and the handle's deadline never expire on their own), bodies only as the old code writes them (a strict shape that
// ical.js normalizes when the old code serializes an event never reaches a written body: an END naming another
// component, a duplicated parameter, a two-valued PARTSTAT, a stray quote, a backslash escape in a PARTSTAT; the
// inspector's own tests read those), paths only as the generator and the scenarios spell them (the random generator spells
// no name a guard of the legacy spellings refuses; guardScenarios hold one name per guard rule, R2 a-e and R4 a-e, and the
// literal-percent names the guards accept), and calendar only (contacts share the DAV client and discovery but are not
// driven here).
import { __setIcsMutatorForTest as setTreeIcsMutator, createCalendarService } from '../../../src/calendar/service';
import {
  etagWidened, idRefusal, resetToolSideCalls, SHORT_NONMATCHING_ETAG, schemaRefusal, toolCalendarService, toolSideCalls, TOOL_SIDE, type ToolSideCall,
} from '../gateway/tool-sides';
import { __setGatewayConfigForTest } from '../../../src/config/load';
import { parseConfig } from '../../../src/core/config';
import type { AppDeps, ServiceContext } from '../../../src/core/context';
import { createEgress, type DavHttpRequest, type DavHttpResponse, type Egress } from '../../../src/core/egress';
import { BridgeError, toToolError } from '../../../src/core/errors';
import { decodePathId, encodeCursor, encodePathId, queryHash } from '../../../src/core/ids';
import { LIMITS } from '../../../src/core/limits';
import { createLogger, type Logger } from '../../../src/core/log';
import { secretFingerprint } from '../../../src/core/secrets';
import type { CalendarService } from '../../../src/core/services';
import type { BackupMeta } from '../../../src/core/state';
import { CALENDAR_CONNECTORS } from '../../../src/gateway/calendar-call';
import type { ConnectorManifestDecl, Counter, OutboundDecision } from '../../../src/gateway/contract';
import { createConnectorHandles } from '../../../src/gateway/handles';
import { createCallState, INSPECTORS, runInspector, runParser } from '../../../src/gateway/inspect';
import { connectorManifest } from '../../../src/gateway/registry';
import { bindSettings, type BoundChecker, checkRequest, type CheckOptions, compileManifest, REFUSAL_RULES } from '../../../src/gateway/routes';
import { renderError } from '../../../src/mcp/render';
import { DavClient as TreeDavClient } from '../../../src/protocols/dav/client';
import { collectParticipants, participantKey } from '../../../src/protocols/ical/ical-map';
import { parseIcs } from '../../../src/protocols/ical/recurrence';
import { __clearRuleCacheForTest } from '../../../src/protocols/ical/rrule-safety';
import { localToUtcMs } from '../../../src/protocols/ical/vtimezone';
import { FakeDav, type CalendarOptions, type FakeEtagStyle } from '../../fakes/fake-dav';
import { FakeState } from '../../fakes/fake-state';
import { noNetworkConnect, TEST_PASSWORD, testEnv } from '../../fakes/test-deps';
import {
  ALL_DAY_MULTI, APPLE_INVITATION, DAILY_TEN_YEARS, FLOATING_AND_UTC, FOREIGN_ATTENDEE, FOREIGN_INVITATION, HOSTILE_VTIMEZONE,
  OVERRIDE_EXTRA_ATTENDEE, PLAIN, PLAIN_WITH_EMAIL_ALARM, TZID_NO_VTIMEZONE, WEEKLY_DST,
} from '../../fixtures/ical/events';
import { ACCEPTED_RULES, REJECTED_RULES } from '../../fixtures/ical/rrule-corpus';
import { __setIcsMutatorForTest as setFrozenIcsMutator, createCalendarService as frozenCalendarService } from '../../oracle/calendar-service-head';
import { DavClient as FrozenDavClient } from '../../oracle/dav-client-head';

// =====================================================================================================================
// Constants

/** The seeds of the random generator (the FULL budget runs all six, one per process; DEFAULT the first three). */
export const SEEDS: readonly number[] = [0xca1e0001, 0xca1e0002, 0xca1e0003, 0xca1e0004, 0xca1e0005, 0xca1e0006];
/** Random base cases per chunk and chunks per seed of the FULL budget (each base case then runs its fault variants). */
export const FULL_CASES_PER_CHUNK = 160;
export const FULL_CHUNKS_PER_SEED = 10;
/** The DEFAULT budget runs the first DEFAULT_CASES_PER_SEED random cases of each of its seeds (chunks 0, 1 and half of 2). */
export const DEFAULT_CASES_PER_SEED = 400;
/** The clock every case starts from (plus the case's offset): Monday 2026-11-16 09:30 UTC. */
export const T0 = Date.UTC(2026, 10, 16, 9, 30, 0);
const DAY_MS = 86_400_000;
const DSID = '123';
const HOME = `/${DSID}/calendars/`;
const PRINCIPAL = `/${DSID}/principal/`;
const OWNER = 'owner@icloud.com';
const OWNER_ME = 'owner@me.com';
const DAV_USER = 'owner@example.com';
const FRIEND = 'friend@example.org';
const STRANGER = 'stranger@example.net';
const CID = 'cid-cal-diff-0001';
const enc = new TextEncoder();
/** A string from code points (keeps this file's source free of literal non-ASCII and invisible characters). */
const ch = (...cps: number[]): string => String.fromCodePoint(...cps);
/** Above this many characters a recorded string is shown by length and two hashes. */
const WHOLE_MAX = 4096;

// =====================================================================================================================
// Seeded randomness

export interface Rng {
  next(): number; int(lo: number, hi: number): number; pick<T>(a: readonly T[]): T; chance(p: number): boolean;
  /** A stream of its own, seeded from this one's present state and `salt`, WITHOUT drawing from this one: what a fork
   *  draws never moves this stream, so every draw of the base generator (and so every budget's size) is unchanged. */
  fork(salt: number): Rng;
}
export function rng(seed: number): Rng {
  let s = seed >>> 0;
  const next = (): number => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  return {
    next,
    int: (lo, hi) => lo + Math.floor(next() * (hi - lo + 1)),
    pick: (a) => a[Math.floor(next() * a.length)]!,
    chance: (p) => next() < p,
    fork: (salt) => rng(Math.imul(s ^ salt, 0x9e3779b1) ^ (salt >>> 3)),
  };
}

/** A version-4-shaped UUID from a seeded stream (what crypto.randomUUID returns, lowercase). */
export function uuidOf(x: Rng): string {
  const h = (n: number): string => Array.from({ length: n }, () => x.int(0, 15).toString(16)).join('');
  return `${h(8)}-${h(4)}-4${h(3)}-${x.pick(['8', '9', 'a', 'b'])}${h(3)}-${h(12)}`;
}
// =====================================================================================================================
// Canonical forms (key order, types and prototypes kept; long strings and byte arrays by length and two hashes)

function hashUnits(n: number, at: (i: number) => number): string {
  let h1 = 0x811c9dc5;
  let h2 = 7;
  for (let i = 0; i < n; i++) {
    h1 = Math.imul(h1 ^ at(i), 0x01000193) >>> 0;
    h2 = (Math.imul(h2, 31) + at(i)) >>> 0;
  }
  return `${n}:${h1.toString(16)}:${h2.toString(16)}`;
}
/** Length and two hashes of a byte array. */
export function hashBytes(b: Uint8Array): string {
  return hashUnits(b.length, (i) => b[i]!);
}
/** Length and two hashes of a string's UTF-16 code units (a lone surrogate stays distinct from U+FFFD). */
export function hashString(s: string): string {
  return hashUnits(s.length, (i) => s.charCodeAt(i));
}
/** A string as recorded: whole (JSON-quoted) up to WHOLE_MAX characters, else by length and hashes. */
function shown(s: string): string {
  return s.length <= WHOLE_MAX ? JSON.stringify(s) : `s<${hashString(s)}>`;
}
/** Bytes as recorded: their Latin-1 rendering (JSON-quoted) up to WHOLE_MAX bytes, else by length and hashes. */
function shownBytes(b: Uint8Array): string {
  if (b.length > WHOLE_MAX) return `b<${hashBytes(b)}>`;
  let s = '';
  for (const x of b) s += String.fromCharCode(x);
  return `b${JSON.stringify(s)}`;
}

/** The canonical form of a value: own enumerable keys in order, prototypes named, undefined and -0 kept, cycles marked. */
export function canon(v: unknown, seen: Set<unknown> = new Set()): string {
  if (v === null) return 'null';
  if (v === undefined) return 'undefined';
  const t = typeof v;
  if (t === 'string') return shown(v as string);
  if (t === 'number') return Object.is(v, -0) ? '-0' : String(v);
  if (t === 'boolean' || t === 'bigint') return String(v);
  if (t === 'function') return 'fn';
  if (t === 'symbol') return String(v);
  if (v instanceof Uint8Array) return `u8<${Object.getPrototypeOf(v) === Uint8Array.prototype ? '' : 'sub'}${hashBytes(v)}>`;
  if (seen.has(v)) return '<cycle>';
  seen.add(v);
  let out: string;
  if (Array.isArray(v)) {
    out = `[${v.map((x) => canon(x, seen)).join(',')}]`;
  } else if (v instanceof Set) {
    out = `Set{${[...v].map((x) => canon(x, seen)).join(',')}}`;
  } else if (v instanceof Map) {
    out = `Map{${[...v].map(([k, x]) => `${canon(k, seen)}=>${canon(x, seen)}`).join(',')}}`;
  } else {
    const proto = Object.getPrototypeOf(v) as { constructor?: { name?: string } } | null;
    const tag = proto === Object.prototype ? '' : proto === null ? 'null:' : `${proto.constructor?.name ?? '?'}:`;
    const o = v as Record<string, unknown>;
    out = `${tag}{${Object.keys(o).map((k) => `${JSON.stringify(k)}:${canon(o[k], seen)}`).join(',')}}`;
  }
  seen.delete(v);
  return out;
}
// =====================================================================================================================
// iCalendar resources

const crlf = (lines: readonly string[]): string => `${lines.join('\r\n')}\r\n`;
const pad2 = (n: number): string => String(n).padStart(2, '0');
/** 'YYYYMMDDTHHMMSSZ' of an instant. */
export function icsUtc(ms: number): string {
  const d = new Date(ms);
  return `${String(d.getUTCFullYear()).padStart(4, '0')}${pad2(d.getUTCMonth() + 1)}${pad2(d.getUTCDate())}T${pad2(d.getUTCHours())}${pad2(d.getUTCMinutes())}${pad2(d.getUTCSeconds())}Z`;
}
/** 'YYYYMMDDTHHMMSS': the UTC fields of `ms` read as a wall time. */
const icsWall = (ms: number): string => icsUtc(ms).slice(0, 15);
const icsDate = (ms: number): string => icsUtc(ms).slice(0, 8);
/** A RecurrenceId of a timed instance ('YYYY-MM-DDTHH:MM:SSZ') or of an all-day one ('YYYY-MM-DD'). */
const ridUtc = (ms: number): string => `${new Date(ms).toISOString().slice(0, 19)}Z`;
const ridDate = (ms: number): string => new Date(ms).toISOString().slice(0, 10);
/** Midnight UTC of the day `days` after T0's day. */
const dayAt = (days: number): number => Math.floor(T0 / DAY_MS) * DAY_MS + days * DAY_MS;
/** The instant of a Berlin wall time given as the UTC fields of `wallMs`. */
function berlinUtc(wallMs: number): number {
  const d = new Date(wallMs);
  return localToUtcMs('Europe/Berlin', { year: d.getUTCFullYear(), month: d.getUTCMonth() + 1, day: d.getUTCDate(),
    hour: d.getUTCHours(), minute: d.getUTCMinutes(), second: d.getUTCSeconds() });
}

/** Europe/Berlin as Apple writes it (the fixture's lines, kept here so the generator is self-contained). */
const BERLIN_VTZ: readonly string[] = [
  'BEGIN:VTIMEZONE', 'TZID:Europe/Berlin',
  'BEGIN:DAYLIGHT', 'TZOFFSETFROM:+0100', 'RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU', 'DTSTART:19810329T020000', 'TZNAME:CEST',
  'TZOFFSETTO:+0200', 'END:DAYLIGHT',
  'BEGIN:STANDARD', 'TZOFFSETFROM:+0200', 'RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU', 'DTSTART:19961027T030000', 'TZNAME:CET',
  'TZOFFSETTO:+0100', 'END:STANDARD',
  'END:VTIMEZONE',
];
/** A VTIMEZONE whose observance recurs SECONDLY: the guard must refuse to register it (vtimezone_unsafe). */
const HOSTILE_VTZ: readonly string[] = [
  'BEGIN:VTIMEZONE', 'TZID:Europe/Berlin', 'BEGIN:STANDARD', 'DTSTART:19700101T000000', 'RRULE:FREQ=SECONDLY',
  'TZOFFSETFROM:+0500', 'TZOFFSETTO:+0500', 'END:STANDARD', 'END:VTIMEZONE',
];

export function vcal(parts: readonly (readonly string[])[], top: readonly string[] = []): string {
  return crlf(['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//Example Corp.//Calendar 9.1//EN', 'CALSCALE:GREGORIAN', ...top, ...parts.flat(), 'END:VCALENDAR']);
}
const vevent = (lines: readonly string[]): string[] => ['BEGIN:VEVENT', ...lines, 'END:VEVENT'];

/** The hidden line breaks: a bare CR, VT, FF, U+001C-U+001E, NEL, U+2028 and U+2029 (a reader that splits lines at one
 *  of them reads what follows as a new line, where ical.js reads more of the same value). */
export const HIDDEN_BREAKS: readonly number[] = [0x0d, 0x0b, 0x0c, 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029];
/** The hidden breaks an XML 1.0 answer can carry (stored text the random worlds also list goes through REPORT answers;
 *  VT, FF and U+001C-U+001E are kept to the scenarios, which read events by GET). */
const XML_BREAKS: readonly number[] = [0x0d, 0x85, 0x2028, 0x2029];
/** Words after a hidden break that only look like a line: no participant name, or one without an address. */
export const HARMLESS_WORDS: readonly string[] = ['End: 10:00', 'Organizer: Jane', 'Attendees: ann@example.org'];
/** `s`, sometimes followed by a hidden break and harmless words (drawn from `x`, a fork: the base stream is untouched). */
function withHiddenBreak(x: Rng, s: string, p: number, breaks: readonly number[] = XML_BREAKS): string {
  return x.chance(p) ? `${s}${ch(x.pick(breaks))}${x.pick(HARMLESS_WORDS)}` : s;
}

/** Organizer and attendee lines in every form the old code reads: self (three spellings), allowlisted, not, invalid; from a
 *  fork, sometimes a display name with a hidden break and harmless words, and the allowlisted attendee repeated with
 *  another status. */
function participantLines(r: Rng): { lines: string[]; invite: boolean } {
  const x = r.fork(0x9a77);
  const org = r.pick(['self', 'self-me', 'self-dav', 'friend', 'friend', 'stranger', 'none'] as const);
  const addr = { self: OWNER, 'self-me': OWNER_ME, 'self-dav': DAV_USER, friend: FRIEND, stranger: STRANGER } as const;
  const lines: string[] = [];
  if (org !== 'none') lines.push(`ORGANIZER;CN=${org === 'friend' ? 'Friend' : 'Org'}:mailto:${addr[org]}`);
  let self = false;
  for (const a of ['self', 'friend', 'stranger', 'bad', 'upper', 'urn'] as const) {
    if (!r.chance(a === 'self' ? 0.7 : a === 'friend' ? 0.5 : 0.15)) continue;
    if (a === 'self') {
      self = true;
      lines.push(`ATTENDEE;CN=Owner;PARTSTAT=${r.pick(['NEEDS-ACTION', 'ACCEPTED', 'TENTATIVE', 'DECLINED'])};RSVP=TRUE:mailto:${r.pick([OWNER, OWNER_ME, DAV_USER])}`);
    } else if (a === 'friend') {
      const cn = withHiddenBreak(x, 'Friend', 0.15);
      lines.push(`ATTENDEE;CN=${cn === 'Friend' ? cn : `"${cn}"`};PARTSTAT=ACCEPTED;ROLE=CHAIR:mailto:${FRIEND}`);
      if (x.chance(0.15)) lines.push(`ATTENDEE;PARTSTAT=${x.pick(['DECLINED', 'TENTATIVE', 'NEEDS-ACTION'])}:mailto:${FRIEND}`);
    } else if (a === 'stranger') lines.push(`ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:${STRANGER}`);
    else if (a === 'bad') lines.push('ATTENDEE:mailto:not an address');
    else if (a === 'upper') lines.push('ATTENDEE;PARTSTAT=ACCEPTED:MAILTO:Friend@Example.ORG');
    else lines.push('ATTENDEE:urn:uuid:00000000-0000-4000-8000-000000000001');
  }
  return { lines, invite: self && (org === 'friend' || org === 'stranger') };
}

/** Components nested `depth` levels inside an event, without participants (X- names, as other clients write them). */
export function nestedLines(depth: number): string[] {
  return [...Array.from({ length: depth }, (_, i) => `BEGIN:X-L${i % 7}`), 'X-NOTE:deep',
    ...Array.from({ length: depth }, (_, i) => `END:X-L${(depth - 1 - i) % 7}`)];
}

/** An EMAIL alarm without an ATTENDEE of its own (the old stripping removes one; a second one right after it, it skips). */
export const EMAIL_ALARM_NO_RECIPIENT: readonly string[] = ['BEGIN:VALARM', 'ACTION:EMAIL', 'TRIGGER:-PT30M', 'SUMMARY:x', 'DESCRIPTION:No recipient', 'END:VALARM'];
function alarmLines(r: Rng): string[] {
  const forms: readonly (readonly string[])[] = [
    ['BEGIN:VALARM', 'ACTION:DISPLAY', 'TRIGGER:-PT15M', 'DESCRIPTION:Reminder', 'END:VALARM'],
    ['BEGIN:VALARM', 'ACTION:EMAIL', 'TRIGGER:-PT1H', 'SUMMARY:x', 'DESCRIPTION:x', `ATTENDEE:mailto:${STRANGER}`, 'END:VALARM'],
    ['BEGIN:VALARM', 'ACTION:AUDIO', 'TRIGGER;RELATED=END:PT5M', 'END:VALARM'],
    ['BEGIN:VALARM', 'ACTION:DISPLAY', 'TRIGGER;VALUE=DATE-TIME:20261115T080000Z', 'DESCRIPTION:At a time', 'END:VALARM'],
    ['BEGIN:VALARM', 'ACTION:DISPLAY', 'TRIGGER:-P2D', 'DESCRIPTION:Two days', 'END:VALARM'],
  ];
  const out: string[] = [];
  for (let i = r.int(1, 2); i > 0; i--) out.push(...r.pick(forms));
  // From a fork (the base stream is untouched): sometimes an EMAIL alarm without an ATTENDEE (the old stripping removes
  // it: equal), sometimes two EMAIL alarms side by side (the old stripping skips the second: D8).
  const x = r.fork(0xa1a7);
  if (x.chance(0.3)) out.push(...EMAIL_ALARM_NO_RECIPIENT);
  if (x.chance(0.15)) {
    const f = x.chance(0.5) ? forms[1]! : EMAIL_ALARM_NO_RECIPIENT;
    out.push(...f, ...f);
  }
  return out;
}

/** A phrase of hidden folds (drawn from `y`, a fork): BEGIN, ATTENDEE and ORGANIZER cut by [hidden break][SP or HT] pairs
 *  and blank runs of several breaks, an address cut the same way, a run ical.js's own 75-byte fold may land beside (a
 *  random padding), and folds before harmless text (equal). Escaped characters (';', ',') are avoided: TEXT values escape
 *  them, which makes such a phrase text. */
export function foldPhrase(y: Rng, breaks: readonly number[], seps: readonly string[]): string {
  const b = (): string => ch(y.pick(breaks));
  const s = y.pick(seps);
  switch (y.int(0, 6)) {
    case 0: return `${b()}ATT${b()}${s}ENDEE:mailto:x@evil.example`;
    case 1: return `${b()}BE${b()}${b()}${s}GIN:VALARM`;
    case 2: return `${b()}ORGAN${b()}${s}IZER:mailto:y@evil.example`;
    case 3: return `${b()}Attendee: bob${b()}${s}@evil.example`;
    case 4: return `${b()}${s}continued text`;
    case 5: return `${'p'.repeat(y.int(30, 70))}${b()}ATT${b()}ENDEE:mailto:x@evil.example`;
    default: return `${b()}Organizer: Jane${b()}${s}Smith`;
  }
}

/** SUMMARY, LOCATION, DESCRIPTION, STATUS, URL, TRANSP and other text in usual and unusual forms; from a fork, sometimes
 *  a hidden break and harmless words after the summary, the location or the description (server text). */
function textLines(r: Rng): string[] {
  const x = r.fork(0x7e47);
  const out: string[] = [];
  const s = r.next();
  if (s < 0.6) out.push(`SUMMARY:${withHiddenBreak(x, r.pick(['Gym', 'Team sync', 'Lunch\\, with Ann', 'Dentist', 'Flight LH 123']), 0.1)}`);
  else if (s < 0.7) out.push(`SUMMARY:${ch(0x1f600)} Party ${ch(0x65e5, 0x672c)} ${ch(0x202e)}rtl${ch(0x200b)}`);
  else if (s < 0.78) out.push(`SUMMARY:${'Long title '.repeat(60)}`);
  else if (s < 0.84) out.push('SUMMARY:Line one\\nline two\\; with escapes \\\\ end');
  else if (s < 0.9) out.push('SUMMARY:');
  if (r.chance(0.3)) out.push(`LOCATION:${withHiddenBreak(x, r.pick(['Room 4', `Caf${ch(0xe9)} M${ch(0xfc)}ller`, 'L'.repeat(700)]), 0.1)}`);
  if (r.chance(0.3)) {
    // From a second fork: sometimes a phrase of hidden folds after the description (foldPhrase).
    const y = r.fork(0xf01d);
    const fold = y.chance(0.12) ? foldPhrase(y, XML_BREAKS, [' ', '\t']) : '';
    out.push(`DESCRIPTION:${withHiddenBreak(x, r.pick(['Bring the slides.', 'Agenda:\\n1. a\\n2. b', 'd'.repeat(19_990), 'x'.repeat(20_500)]), 0.1)}${fold}`);
  }
  if (r.chance(0.35)) out.push(`STATUS:${r.pick(['CONFIRMED', 'TENTATIVE', 'CANCELLED', 'X-ODD'])}`);
  if (r.chance(0.12)) out.push(`URL:${r.pick(['', 'https://example.com/event/1', `https://example.com/${'u'.repeat(1500)}`])}`);
  if (r.chance(0.2)) out.push(`TRANSP:${r.pick(['TRANSPARENT', 'OPAQUE'])}`);
  if (r.chance(0.1)) out.push('CLASS:PRIVATE', 'CATEGORIES:Work,Home', 'X-APPLE-TRAVEL-ADVISORY-BEHAVIOR:AUTOMATIC');
  if (r.chance(0.3)) out.push(`SEQUENCE:${r.pick([0, 1, 4, 999_999, 2_000_000])}`);
  return out;
}
/** A recurrence rule of any shape the old code's guard may meet (accepted or refused by it; the guard decides). */
function genRule(r: Rng, allDay: boolean): string {
  const freq = r.pick(['DAILY', 'WEEKLY', 'MONTHLY', 'YEARLY'] as const);
  const parts = [`FREQ=${freq}`];
  if (r.chance(0.3)) parts.push(`INTERVAL=${r.pick([1, 2, 3, 7, 14, 52])}`);
  const end = r.next();
  if (end < 0.3) parts.push(`COUNT=${r.pick([1, 3, 10, 52, 1000])}`);
  else if (end < 0.5) parts.push(`UNTIL=${allDay ? icsDate(dayAt(r.int(-20, 400))) : icsUtc(dayAt(r.int(-20, 400)) + 3_600_000)}`);
  if (freq === 'WEEKLY' && r.chance(0.5)) parts.push(`BYDAY=${r.pick(['MO', 'MO,WE,FR', 'TU,TH', 'SA,SU', '1MO'])}`);
  if (freq === 'MONTHLY') {
    const m = r.next();
    if (m < 0.3) parts.push(`BYMONTHDAY=${r.pick(['1', '15', '-1', '31', '1,15', '-3'])}`);
    else if (m < 0.6) parts.push(`BYDAY=${r.pick(['2TU', '-1FR', '1MO', '5MO', '3WE'])}`);
    else if (m < 0.75) parts.push('BYDAY=MO,TU,WE,TH,FR', `BYSETPOS=${r.pick(['-1', '1', '2', '6'])}`);
  }
  if (freq === 'YEARLY') {
    const y = r.next();
    if (y < 0.3) parts.push(`BYMONTH=${r.pick(['1', '3', '11', '6,7'])}`, ...(r.chance(0.5) ? [`BYDAY=${r.pick(['4TH', '-1MO', '1SU', '5MO'])}`] : []));
    else if (y < 0.45) parts.push(`BYYEARDAY=${r.pick(['1', '100', '1,100,200', '-1'])}`);
    else if (y < 0.55) parts.push('BYMONTH=2', 'BYMONTHDAY=29');
  }
  if (freq === 'DAILY' && r.chance(0.15)) parts.push(r.pick(['BYMONTH=1', 'BYDAY=MO,TU,WE,TH,FR', 'BYMONTHDAY=13', 'BYMONTH=2;BYMONTHDAY=30']));
  if (r.chance(0.1)) parts.push(`WKST=${r.pick(['SU', 'MO'])}`);
  return parts.join(';');
}

/** A generated resource: its body, its first UID, RecurrenceIds worth asking for (and those known to name an instance),
 *  and whether it invites the owner. */
export interface GenEvent {
  readonly ics: string; readonly uid: string; readonly rids: readonly string[]; readonly goodRids: readonly string[];
  readonly kind: string; readonly invite: boolean;
}
/** Simple rules, and the day offsets from DTSTART at which each has an instance. */
const SIMPLE_RULES: readonly (readonly [string, readonly number[]])[] = [
  ['FREQ=DAILY', [0, 1, 7, 14, 30]], ['FREQ=WEEKLY', [0, 7, 14]], ['FREQ=DAILY;COUNT=10', [0, 1, 7]], ['FREQ=WEEKLY;INTERVAL=2', [0, 14]],
  ['FREQ=DAILY;INTERVAL=7', [0, 7, 14]],
];

const EVENT_KINDS = ['utc', 'utc', 'utc', 'floating', 'berlin', 'berlin', 'intl', 'bogus-tz', 'dst-edge', 'allday', 'allday',
  'series', 'series', 'series', 'series', 'corpus', 'rejected', 'overrides', 'overrides', 'invite', 'orphan', 'multi-uid', 'two-rrules',
  'zone-cap', 'hostile-tz', 'malformed', 'vtodo'] as const;
const MALFORMED: readonly string[] = [
  'BEGIN:VCALENDAR\r\nthis is not ical',
  crlf(['BEGIN:VCALENDAR', 'VERSION:2.0', 'BEGIN:VEVENT', 'UID:no-start', 'SUMMARY:No start', 'END:VEVENT', 'END:VCALENDAR']),
  crlf(['BEGIN:VCALENDAR', 'VERSION:2.0', 'BEGIN:VEVENT', 'UID:bad-date', 'DTSTART:2026111', 'END:VEVENT', 'END:VCALENDAR']),
  crlf(['BEGIN:VCARD', 'VERSION:3.0', 'FN:Not an event', 'END:VCARD']),
  crlf(['BEGIN:VCALENDAR', 'VERSION:2.0', 'BEGIN:VEVENT', 'UID:open', 'DTSTART:20261120T100000Z']),
  `${ch(0xfffd, 0xfffd)}junk${ch(0x0)}`,
];
const INTL_ZONES = ['America/New_York', 'Asia/Kolkata', 'Australia/Lord_Howe', 'Pacific/Chatham'] as const;
const NINE_ZONES = ['America/New_York', 'America/Chicago', 'America/Denver', 'America/Los_Angeles', 'Europe/London', 'Europe/Paris',
  'Asia/Tokyo', 'Australia/Sydney', 'Asia/Kolkata'] as const;

/** Kinds that read cleanly (the success-focused worlds use only these). */
export const CLEAN_KINDS = ['utc', 'utc', 'floating', 'berlin', 'intl', 'allday', 'series', 'series', 'overrides', 'invite', 'invite'] as const;

/** One resource of a random kind (see EVENT_KINDS; `kinds` narrows the choice), with random text, participants and alarms. */
export function genEvent(r: Rng, uid: string, kinds: readonly string[] = EVENT_KINDS): GenEvent {
  const kind = r.pick(kinds);
  const day = r.chance(0.15) ? r.int(-400, -31) : r.int(-30, 60);
  const startMs = dayAt(day) + r.int(6, 21) * 3_600_000 + r.pick([0, 0, 1_800_000]);
  const durMs = r.pick([1_800_000, 3_600_000, 5_400_000, 2 * DAY_MS]);
  let invite = false;
  // From a fork (the base stream is untouched): sometimes components nested one to four levels, without participants.
  const nest = r.fork(0x4e57);
  const deco = (): string[] => {
    const p = r.chance(0.3) ? participantLines(r) : { lines: [], invite: false };
    invite = p.invite;
    return [...textLines(r), ...p.lines, ...(r.chance(0.2) ? alarmLines(r) : []), ...(nest.chance(0.06) ? nestedLines(nest.int(1, 4)) : [])];
  };
  const head = [`UID:${uid}`, 'DTSTAMP:20261101T080000Z'];
  const out = (ics: string, rids: readonly string[] = [], goodRids: readonly string[] = []): GenEvent => ({ ics, uid, rids, goodRids, kind, invite });
  const ks = [0, 1, 7, 14, 30];
  switch (kind) {
    case 'utc': {
      const end = r.chance(0.2) ? [`DURATION:PT${durMs / 60_000}M`] : r.chance(0.1) ? [] : [`DTEND:${icsUtc(startMs + durMs)}`];
      return out(vcal([vevent([...head, `DTSTART:${icsUtc(startMs)}`, ...end, ...deco()])]));
    }
    case 'floating':
      return out(vcal([vevent([...head, `DTSTART:${icsWall(startMs)}`, `DTEND:${icsWall(startMs + durMs)}`, ...deco()])]));
    case 'berlin': {
      const withVtz = r.chance(0.7);
      return out(vcal([vevent([...head, `DTSTART;TZID=Europe/Berlin:${icsWall(startMs)}`, `DTEND;TZID=Europe/Berlin:${icsWall(startMs + durMs)}`, ...deco()])],
        withVtz ? BERLIN_VTZ : []));
    }
    case 'intl': {
      const z = r.pick(INTL_ZONES);
      return out(vcal([vevent([...head, `DTSTART;TZID=${z}:${icsWall(startMs)}`, `DTEND;TZID=${z}:${icsWall(startMs + durMs)}`, ...deco()])]));
    }
    case 'bogus-tz':
      return out(vcal([vevent([...head, `DTSTART;TZID=Bogus/Nowhere:${icsWall(startMs)}`, `DTEND;TZID=Bogus/Nowhere:${icsWall(startMs + durMs)}`, ...deco()])]));
    case 'dst-edge': {
      const [z, wall] = r.pick([['Europe/Berlin', Date.UTC(2026, 2, 29, 2, 30)], ['Europe/Berlin', Date.UTC(2026, 9, 25, 2, 30)],
        ['America/New_York', Date.UTC(2026, 2, 8, 2, 30)], ['America/New_York', Date.UTC(2026, 10, 1, 1, 30)]] as const);
      const rule = r.chance(0.5) ? ['RRULE:FREQ=DAILY;COUNT=5'] : [];
      return out(vcal([vevent([...head, `DTSTART;TZID=${z}:${icsWall(wall - DAY_MS)}`, `DTEND;TZID=${z}:${icsWall(wall - DAY_MS + 3_600_000)}`, ...rule, ...deco()])],
        z === 'Europe/Berlin' && r.chance(0.6) ? BERLIN_VTZ : []), rule.length > 0 && z === 'Europe/Berlin' ? [0, 1, 2].map((k) => ridUtc(berlinUtc(wall + (k - 1) * DAY_MS))) : []);
    }
    case 'allday': {
      const d0 = dayAt(day);
      const end = r.pick([[`DTEND;VALUE=DATE:${icsDate(d0 + DAY_MS)}`], [`DTEND;VALUE=DATE:${icsDate(d0 + r.int(2, 4) * DAY_MS)}`], [],
        [`DTEND;VALUE=DATE:${icsDate(d0)}`], [`DTEND;VALUE=DATE:${icsDate(d0 - DAY_MS)}`]]);
      return out(vcal([vevent([...head, `DTSTART;VALUE=DATE:${icsDate(d0)}`, ...end, ...deco()])]));
    }
    case 'series':
    case 'overrides':
    case 'invite': {
      const form = kind === 'invite' ? r.pick(['utc', 'berlin'] as const) : r.pick(['utc', 'utc', 'berlin', 'date'] as const);
      const recurring = kind !== 'invite' || r.chance(0.45);
      const simple = kind !== 'series' || r.chance(0.5);
      const [rule, valid] = simple ? r.pick(SIMPLE_RULES) : [genRule(r, form === 'date'), [] as readonly number[]];
      const d0 = dayAt(day);
      const at = (k: number): string => (form === 'date' ? icsDate(d0 + k * DAY_MS) : form === 'utc' ? icsUtc(startMs + k * DAY_MS) : icsWall(startMs + k * DAY_MS));
      const p = (name: string): string => (form === 'date' ? `${name};VALUE=DATE` : form === 'berlin' ? `${name};TZID=Europe/Berlin` : name);
      const rid = (k: number): string => (form === 'date' ? ridDate(d0 + k * DAY_MS) : form === 'utc' ? ridUtc(startMs + k * DAY_MS) : ridUtc(berlinUtc(startMs + k * DAY_MS)));
      const endOf = (k: number): string => (form === 'date' ? icsDate(d0 + (k + 1) * DAY_MS) : form === 'utc' ? icsUtc(startMs + k * DAY_MS + durMs % DAY_MS + 1_800_000) : icsWall(startMs + k * DAY_MS + 3_600_000));
      const invitation = kind === 'invite' ? [`ORGANIZER;CN=Friend:mailto:${FRIEND}`, `ATTENDEE;CN=Friend;PARTSTAT=ACCEPTED;ROLE=CHAIR:mailto:${FRIEND}`,
        `ATTENDEE;CN=Owner;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:${r.pick([OWNER, OWNER_ME, DAV_USER])}`] : [];
      const master = [...head, `${p('DTSTART')}:${at(0)}`, `${p('DTEND')}:${endOf(0)}`, ...(recurring ? [`RRULE:${rule}`] : []),
        ...(kind === 'invite' ? [...textLines(r), ...invitation] : deco())];
      let good = recurring ? [...valid] : [];
      if (recurring && r.chance(0.25)) {
        master.push(`${p('EXDATE')}:${at(14)}`);
        good = good.filter((k) => k !== 14);
      }
      if (recurring && r.chance(0.1) && form === 'utc') master.push(`RDATE:${icsUtc(startMs + 3 * DAY_MS + 7_200_000)}`);
      const parts: string[][] = [vevent(master)];
      if (recurring && (kind === 'overrides' || (kind === 'invite' && r.chance(0.5)))) {
        for (const k of r.chance(0.5) ? [1] : [1, 7]) {
          if (simple && !valid.includes(k)) continue;
          const ov = [`UID:${uid}`, 'DTSTAMP:20261101T080000Z', `${p('RECURRENCE-ID')}:${at(k)}`];
          const how = kind === 'invite' ? 'moved' : r.pick(['moved', 'moved', 'cancelled', 'guest'] as const);
          if (how === 'cancelled') {
            ov.push(`${p('DTSTART')}:${at(k)}`, `${p('DTEND')}:${endOf(k)}`, 'STATUS:CANCELLED');
            good = good.filter((x) => x !== k);
          } else if (how === 'moved') {
            ov.push(`${p('DTSTART')}:${form === 'date' ? at(k + 1) : at(k).replace(/T(\d\d)/, (_m, h: string) => `T${pad2((Number(h) + 2) % 24)}`)}`,
              `${p('DTEND')}:${endOf(k + 1)}`, 'SUMMARY:Moved', ...invitation);
          } else {
            ov.push(`${p('DTSTART')}:${at(k)}`, `${p('DTEND')}:${endOf(k)}`, `ORGANIZER:mailto:${OWNER}`, `ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:${r.pick([FRIEND, STRANGER])}`);
          }
          parts.push(vevent(ov));
        }
      }
      if (kind === 'invite') invite = true;
      return out(vcal(parts, form === 'berlin' && r.chance(0.8) ? BERLIN_VTZ : []),
        recurring ? [...ks.map(rid), ridUtc(startMs + 3 * DAY_MS + 60_000)] : [], good.map(rid));
    }
    case 'corpus':
    case 'rejected': {
      const c = kind === 'corpus' ? r.pick(ACCEPTED_RULES) : r.pick(REJECTED_RULES);
      const isDate = c.dtstart.length === 8;
      const startProp = isDate ? `DTSTART;VALUE=DATE:${c.dtstart}` : `DTSTART:${c.dtstart}`;
      const s0 = Date.UTC(Number(c.dtstart.slice(0, 4)), Number(c.dtstart.slice(4, 6)) - 1, Number(c.dtstart.slice(6, 8)),
        isDate ? 0 : Number(c.dtstart.slice(9, 11)), isDate ? 0 : Number(c.dtstart.slice(11, 13)));
      const endProp = isDate ? `DTEND;VALUE=DATE:${icsDate(s0 + DAY_MS)}` : `DTEND:${c.dtstart.endsWith('Z') ? icsUtc(s0 + 3_600_000) : icsWall(s0 + 3_600_000)}`;
      return out(vcal([vevent([...head, startProp, endProp, `RRULE:${c.rule}`, ...deco()])]),
        isDate ? [ridDate(s0), ridDate(s0 + 7 * DAY_MS)] : [ridUtc(s0), ridUtc(s0 + DAY_MS), ridUtc(s0 + 7 * DAY_MS)]);
    }
    case 'orphan': {
      const p = r.chance(0.5) ? [`ORGANIZER;CN=Friend:mailto:${FRIEND}`, `ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:${OWNER}`] : [];
      invite = p.length > 0;
      return out(vcal([vevent([...head, `RECURRENCE-ID:${icsUtc(startMs)}`, `DTSTART:${icsUtc(startMs)}`, `DTEND:${icsUtc(startMs + durMs)}`, 'SUMMARY:One instance', ...p])]),
        [ridUtc(startMs)]);
    }
    case 'multi-uid':
      return out(vcal([vevent([...head, `DTSTART:${icsUtc(startMs)}`, `DTEND:${icsUtc(startMs + durMs)}`, ...deco()]),
        vevent([`UID:${uid}-2`, 'DTSTAMP:20261101T080000Z', `DTSTART:${icsUtc(startMs + DAY_MS)}`, 'SUMMARY:Second'])]));
    case 'two-rrules':
      return out(vcal([vevent([...head, `DTSTART:${icsUtc(startMs)}`, `DTEND:${icsUtc(startMs + durMs)}`, 'RRULE:FREQ=DAILY', 'RRULE:FREQ=WEEKLY', 'SUMMARY:Two rules'])]),
        [ridUtc(startMs), ridUtc(startMs + DAY_MS)]);
    case 'zone-cap':
      return out(vcal(NINE_ZONES.map((z, i) => vevent([`UID:${uid}-${i}`, 'DTSTAMP:20261101T080000Z', `DTSTART;TZID=${z}:${icsWall(startMs + i * 3_600_000)}`, `SUMMARY:Zone ${i}`]))));
    case 'hostile-tz':
      return out(vcal([vevent([...head, `DTSTART;TZID=Europe/Berlin:${icsWall(startMs)}`, `DTEND;TZID=Europe/Berlin:${icsWall(startMs + durMs)}`, 'SUMMARY:Hostile zone'])], HOSTILE_VTZ));
    case 'malformed':
      return out(r.pick(MALFORMED));
    default:
      return out(vcal([['BEGIN:VTODO', ...head, `DUE:${icsUtc(startMs)}`, 'SUMMARY:A task', 'END:VTODO']]));
  }
}

// =====================================================================================================================
// The world: a plain description (the same for both sides), and one instance of it built per run

/** One collection of the calendar home. */
export interface CalSpec {
  /** The collection's last path segment, as the server spells it. */
  readonly seg: string;
  /** 'plain': a collection without the calendar type. */
  readonly kind?: 'calendar' | 'plain';
  readonly displayname?: string; readonly color?: string; readonly order?: number; readonly readOnly?: boolean;
  readonly components?: string[] | null; readonly sharing?: CalendarOptions['sharing'];
  /** Extra resourcetype children (Clark names), e.g. a scheduling inbox. */
  readonly types?: string[];
  readonly props?: Record<string, string | null>;
}
export interface ResSpec { readonly cal: number; readonly name: string; readonly ics: string }
export type DiscoveryShape = 'standard' | 'root-redirect' | 'relative-home' | 'principal-elsewhere' | 'principal-missing' | 'home-missing'
  | 'home-foreign' | 'home-contacts' | 'home-no-slash';
export interface DavSpec {
  /** The calendar home's partition host. */
  readonly host: string;
  readonly discovery: DiscoveryShape;
  readonly calendars: readonly CalSpec[];
  readonly resources: readonly ResSpec[];
  readonly etagStyle: FakeEtagStyle; readonly omitPutEtag: boolean; readonly badPassword: boolean;
  /** The server spells '@' as '%40' in every href it returns, and accepts both spellings in requests. */
  readonly pct40: boolean;
  /** The calendar (index) whose calendar-query answer carries extra odd responses (bad, foreign, nested, other-calendar hrefs). */
  readonly oddHrefs: number | null;
}
/** 'stale': a home of the declared shape that no longer exists on the server (another account number), so its listing
 *  answers 404 and both sides drop the entry and discover again; 'stale-shape' (scenarios only): a home of another path
 *  shape, which the enforcing path refuses at once. */
export type CacheKind = 'absent' | 'valid' | 'other-partition' | 'stale' | 'stale-shape' | 'expired' | 'json' | 'version' | 'origin' | 'home-path'
  | 'collection' | 'principal';
export interface StateSpec {
  readonly cache: CacheKind;
  /** Today's counters already used ('calendar-writes', 'deletes'). */
  readonly quotas: readonly (readonly [string, number])[];
  readonly backups: 'empty' | 'full';
  readonly circuit: 'closed' | 'open' | 'open-other' | 'two-failures';
}

export const calPath = (c: CalSpec): string => `${HOME}${c.seg}/`;
const xmlEsc = (s: string): string => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const MS_HEAD = '<?xml version="1.0" encoding="UTF-8"?>\n<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">';
function oneResponse(href: string, okProps: string, missing = ''): string {
  const ok = okProps === '' ? '' : `<d:propstat><d:prop>${okProps}</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>`;
  const nf = missing === '' ? '' : `<d:propstat><d:prop>${missing}</d:prop><d:status>HTTP/1.1 404 Not Found</d:status></d:propstat>`;
  return `${MS_HEAD}<d:response><d:href>${xmlEsc(href)}</d:href>${ok}${nf}</d:response></d:multistatus>`;
}
const homeSetAnswer = (href: string): string => oneResponse(PRINCIPAL, `<c:calendar-home-set><d:href>${xmlEsc(href)}</d:href></c:calendar-home-set>`);

/** A FakeDav server holding the described home, calendars and resources (ETags follow the order resources are listed). */
export function buildDav(d: DavSpec): FakeDav {
  const dav = FakeDav.icloud({ user: DAV_USER, password: d.badPassword ? 'not-the-app-password' : TEST_PASSWORD, calHost: d.host,
    etagStyle: d.etagStyle, omitPutEtag: d.omitPutEtag });
  for (const c of d.calendars) {
    if (c.kind === 'plain') {
      dav.addCollection(calPath(c), c.displayname === undefined ? {} : { displayname: c.displayname });
      continue;
    }
    const o: CalendarOptions = {};
    if (c.displayname !== undefined) o.displayname = c.displayname;
    if (c.color !== undefined) o.color = c.color;
    if (c.order !== undefined) o.order = c.order;
    if (c.readOnly !== undefined) o.readOnly = c.readOnly;
    if (c.components !== undefined) o.components = c.components === null ? null : [...c.components];
    if (c.sharing !== undefined) o.sharing = { ...c.sharing };
    if (c.types !== undefined) o.resourcetype = [...c.types];
    if (c.props !== undefined) o.props = { ...c.props };
    dav.addCalendar(calPath(c), o);
  }
  for (const res of d.resources) dav.putResource(`${calPath(d.calendars[res.cal]!)}${res.name}`, res.ics);
  switch (d.discovery) {
    case 'root-redirect': dav.redirect({ host: 'caldav.icloud.com', path: '/', to: `https://${d.host}/`, status: 301 }); break;
    case 'relative-home': dav.fixture('PROPFIND', PRINCIPAL, homeSetAnswer(HOME), { depth: '0' }); break;
    case 'principal-elsewhere':
      dav.fixture('PROPFIND', '/', oneResponse('/', `<d:current-user-principal><d:href>https://p99-caldav.icloud.com${PRINCIPAL}</d:href></d:current-user-principal>`), { depth: '0' });
      break;
    case 'principal-missing': dav.fixture('PROPFIND', '/', oneResponse('/', '', '<d:current-user-principal/>'), { depth: '0' }); break;
    case 'home-missing': dav.fixture('PROPFIND', PRINCIPAL, oneResponse(PRINCIPAL, '', '<c:calendar-home-set/>'), { depth: '0' }); break;
    case 'home-foreign': dav.fixture('PROPFIND', PRINCIPAL, homeSetAnswer(`https://evil.example.com${HOME}`), { depth: '0' }); break;
    case 'home-contacts': dav.fixture('PROPFIND', PRINCIPAL, homeSetAnswer(`https://p42-contacts.icloud.com${HOME}`), { depth: '0' }); break;
    case 'home-no-slash': dav.fixture('PROPFIND', PRINCIPAL, homeSetAnswer(`https://${d.host}/${DSID}/calendars`), { depth: '0' }); break;
    default: break;
  }
  return dav;
}

/** The extra responses of an odd calendar-query answer: hrefs the old code must skip or drop, and one it keeps. */
function oddResponses(d: DavSpec, cal: CalSpec): string {
  const p = calPath(cal);
  const other = d.calendars.find((c) => c !== cal && c.kind !== 'plain');
  const data = xmlEsc(vcal([vevent(['UID:odd-1', 'DTSTAMP:20261101T080000Z', `DTSTART:${icsUtc(T0 + 3_600_000)}`, 'SUMMARY:Odd'])]));
  const resp = (href: string, etag = '"odd1"'): string => `<d:response><d:href>${xmlEsc(href)}</d:href><d:propstat><d:prop><d:getetag>${xmlEsc(etag)}</d:getetag>`
    + `<c:calendar-data>${data}</c:calendar-data></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>`;
  return [
    resp(`${p}../escape.ics`), resp(`https://${d.host}${p}absolute.ics`, 'W/"odd2"'), resp(`https://evil.example.com${p}foreign.ics`),
    resp(`${p}sub/nested.ics`), resp(`${p}no-extension`), resp(other === undefined ? `${p}twice.ics` : `${calPath(other)}other.ics`),
    `<d:response><d:href>${xmlEsc(`${p}nodata.ics`)}</d:href><d:propstat><d:prop><d:getetag>"odd3"</d:getetag></d:prop><d:status>HTTP/1.1 200 OK</d:status>`
      + '</d:propstat><d:propstat><d:prop><c:calendar-data/></d:prop><d:status>HTTP/1.1 404 Not Found</d:status></d:propstat></d:response>',
  ].join('');
}

let FINGERPRINT: string | null = null;
/** The credential fingerprint the circuit port computes for the test password. */
async function testFingerprint(): Promise<string> {
  if (FINGERPRINT === null) FINGERPRINT = await secretFingerprint(testEnv(), 'APPLE_APP_PASSWORD');
  return FINGERPRINT;
}

/** A FakeState primed as described (written directly or through the API before recording starts). */
export async function buildState(s: StateSpec, d: DavSpec, clock: { t: number }): Promise<FakeState> {
  const fake = new FakeState({ now: () => clock.t });
  const home = { v: 1, origin: `https://${d.host}`, principalPath: PRINCIPAL, homePath: HOME, collectionPath: null };
  let value: string | null = null;
  let expiresAt = clock.t + 3_600_000;
  switch (s.cache) {
    case 'valid': value = JSON.stringify(home); break;
    case 'other-partition': value = JSON.stringify({ ...home, origin: 'https://p7-caldav.icloud.com' }); break;
    case 'stale': value = JSON.stringify({ ...home, homePath: '/999/calendars/' }); break;
    case 'stale-shape': value = JSON.stringify({ ...home, homePath: `/${DSID}/oldcalendars/` }); break;
    case 'expired': value = JSON.stringify(home); expiresAt = clock.t - 1; break;
    case 'json': value = '{"v":1,"origin":"https://p42-'; break;
    case 'version': value = JSON.stringify({ ...home, v: 2 }); break;
    case 'origin': value = JSON.stringify({ ...home, origin: 'https://evil.example.com' }); break;
    case 'home-path': value = JSON.stringify({ ...home, homePath: `/${DSID}/calendars` }); break;
    case 'collection': value = JSON.stringify({ ...home, collectionPath: '/elsewhere/' }); break;
    case 'principal': value = JSON.stringify({ ...home, principalPath: '/a/../b/' }); break;
    default: break;
  }
  if (value !== null) fake.cache.set('dav:caldav', { value, expiresAt });
  for (const [k, used] of s.quotas) if (used > 0) await fake.countQuota(k as 'calendar-writes', used);
  if (s.backups === 'full') {
    const meta: BackupMeta = { id: 0, at: clock.t, cid: 'cid-earlier', kind: 'event', target: 'e1.earlier', op: 'update', bytes: LIMITS.backupMaxTotalBytes - 16 };
    fake.backups.push({ meta, body: '' });
  }
  if (s.circuit !== 'closed') {
    const fp = await testFingerprint();
    fake.circuit = s.circuit === 'two-failures' ? { open: false, consecutiveFailures: 2, openedAt: null } : { open: true, consecutiveFailures: 3, openedAt: clock.t - 60_000 };
    fake.circuitFingerprint = s.circuit === 'open-other' ? 'fp-of-an-older-pw' : fp;
  }
  fake.calls.length = 0;
  return fake;
}
// =====================================================================================================================
// Faults

/** A fault at one wire request (the n-th request the server receives in the run: attempts and redirect hops count). */
export type DavFaultKind = '401' | '403' | '404' | '409' | '412' | '413' | '429' | '429-ra' | '500' | '502' | '503' | '503-ra'
  | '503-ra-long' | '503-ra-date' | '504' | '500-always' | '503-always' | 'busy-then-412' | 'timeout' | 'timeout-always' | 'network'
  | 'network-always' | 'network-after' | 'body-error' | 'redirect-partition' | 'redirect-path' | 'redirect-foreign' | 'redirect-contacts'
  | 'redirect-entry' | 'redirect-respelled' | 'redirect-owner' | 'redirect-account'
  | 'redirect-loop' | 'truncated' | 'malformed' | 'doctype' | 'not-multistatus' | 'oversized' | 'weak-etag' | 'no-etag' | 'latin1-etag'
  | 'deadline' | 'aborted' | 'c1-etag';
/** An entity tag with a C1 control character (U+0085), which the 'c1-etag' fault puts on an answer (scenarios only: it is
 *  in no list of DAV_FAULTS, so no sweep or random variant draws it). */
export const C1_ETAG = `"caf${ch(0x85)}-1"`;
/** Every DAV fault kind. A '-always' kind repeats on the next three requests too (every attempt of a read's retry fails);
 *  'busy-then-412' answers 503 with Retry-After 0, then 412 to the retry; 'latin1-etag' gives an ETag with U+00E9, which
 *  workerd warns about on stderr each time, so it is left out of the random variants. The redirects of one request: to
 *  another partition at the same path, to the entry host caldav.icloud.com at the same path, to the same path respelled
 *  (every '@' as '%40', else the first letter of its last segment percent-escaped), to another path (the home), to
 *  another owner (the calendar segment swapped for another calendar), to another account's home (the account number
 *  swapped), to the contacts host, to a foreign host, and to itself until the redirect limit. */
export const DAV_FAULTS: readonly DavFaultKind[] = ['401', '403', '404', '409', '412', '413', '429', '429-ra', '500', '502', '503',
  '503-ra', '503-ra-long', '503-ra-date', '504', '500-always', '503-always', 'busy-then-412', 'timeout', 'timeout-always', 'network',
  'network-always', 'network-after', 'body-error', 'redirect-partition', 'redirect-path', 'redirect-foreign', 'redirect-contacts',
  'redirect-entry', 'redirect-respelled', 'redirect-owner', 'redirect-account',
  'redirect-loop', 'truncated', 'malformed', 'doctype', 'not-multistatus', 'oversized', 'weak-etag', 'no-etag', 'latin1-etag', 'deadline', 'aborted'];
const RANDOM_DAV_FAULTS: readonly DavFaultKind[] = DAV_FAULTS.filter((k) => k !== 'latin1-etag');
/** A fault at one state call: a plain error, state_method_missing, or a missing RPC method. */
export type StateFaultKind = 'error' | 'missing' | 'type';
export const STATE_FAULTS: readonly StateFaultKind[] = ['error', 'missing', 'type'];
export interface Faults {
  readonly dav: { readonly at: number; readonly kind: DavFaultKind } | null;
  readonly state: { readonly at: number; readonly kind: StateFaultKind } | null;
}
export const NO_FAULTS: Faults = { dav: null, state: null };
export function faultLabel(f: Faults): string {
  const p: string[] = [];
  if (f.dav !== null) p.push(`dav@${f.dav.at}:${f.dav.kind}`);
  if (f.state !== null) p.push(`state@${f.state.at}:${f.state.kind}`);
  return p.join(',') || 'none';
}

// =====================================================================================================================
// One run's world: the server, the state, the clock, the timers, and every recorder

interface PendingTimer { readonly fn: () => void; readonly ms: number }
/** What a judge of a request (and the comparison's diagnostics) sees of one egress call. */
export interface RecordedRequest {
  readonly index: number; readonly exchange: number; readonly service: string; readonly method: string; readonly url: string;
  readonly headers: readonly (readonly [string, string])[]; readonly body: string | undefined;
  readonly timeoutMs: number; readonly maxResponseBytes: number;
  /** The wire position of this call's first request, and the URL of every wire request it made (the redirect hops). */
  readonly wireAt: number; readonly hops: string[];
  /** Never compared: the timeline position at which this call's logical request (the DAV client's exchange) began, or -1
   *  outside one. The old client's circuit check of its first request happens there, before the egress entry. */
  readonly exchangeAt: number;
  /** Never compared: what the egress answered (null when it threw), from which the judge replays a snapshot GET. */
  answer: { readonly status: number; readonly finalUrl: string; readonly etag: string | null; readonly body: string } | null;
  /** Never compared: the enforcing path's verdict on this request (judgeOldSide; old side only, once judged). */
  verdict?: JudgeVerdict;
  /** Never compared: for an event body the old side sent, the real inspector's rule (null when it approves) and the
   *  independent detector's shape (null when it finds none) (judgeOldSide). */
  inspection?: { readonly rule: string | null; readonly detected: Detected | null };
}
interface RunWorld {
  readonly dav: FakeDav; readonly fake: FakeState; readonly spec: DavSpec;
  readonly clock: { t: number }; readonly abort: AbortController; deadlineAt: number;
  readonly faults: Faults;
  readonly timeline: string[]; readonly stateLines: string[]; readonly egressLines: string[]; readonly wireLines: string[];
  readonly logLines: string[]; readonly waits: number[];
  readonly requests: RecordedRequest[];
  readonly timers: Map<object, PendingTimer>;
  draws: { uuid: number; random: number; bytes: number };
  wireN: number; stateN: number; exchangeN: number; currentExchange: number; inFlight: number; maxInFlight: number;
  fired: string | null;
  /** A fault that keeps firing on the following requests (the redirect loop). */
  sticky: { kind: DavFaultKind; left: number } | null;
  /** The timeline position at which the call's deadline had passed or its signal was aborted (-1: never; never
   *  compared): 0 when the budget was spent at the start, else where the deadline or aborted fault, or a retry wait,
   *  passed it. */
  deadlinePassedAt: number;
  /** The exchanges (logical requests) that reached the wire, and the route of each. */
  readonly exchangeRoutes: Map<number, string>;
  /** Per exchange, the timeline position at which it began (metadata for the classifier's cut). */
  readonly exchangeStarts: Map<number, number>;
  /** Per storage call (by its index), the storage tables it changed (tableDigests before and after it; metadata). */
  readonly stateWrites: string[][];
}

/** One short text per storage table the after-state shows (afterState: C, Q, B, K, KA, A, I, CL, LE lines), to tell which
 *  tables a storage call changed. FakeState applies every change synchronously inside the call. */
function tableDigests(f: FakeState): Record<string, string> {
  return {
    cache: JSON.stringify([...f.cache]), quotas: JSON.stringify([...f.quotas]), backups: f.backups.map((b) => b.meta.id).join(','),
    circuit: `${JSON.stringify(f.circuit)} ${f.circuitFingerprint ?? '-'}`, circuits: JSON.stringify([...f.circuits]), audit: String(f.audit.length),
    idem: JSON.stringify([...f.idem]), claims: JSON.stringify([...f.claims]), leases: JSON.stringify([...f.leases].map(([k, m]) => [k, [...m]])),
  };
}
/** The storage table of an after-state line, by its prefix (afterState); 'resource' and 'clock' for the other lines. */
function tableOfLine(l: string): string {
  const p = l.slice(0, l.indexOf(' ') < 0 ? l.length : l.indexOf(' '));
  return ({ R: 'resource', C: 'cache', Q: 'quotas', B: 'backups', K: 'circuit', KA: 'circuits', A: 'audit', I: 'idem', CL: 'claims', LE: 'leases' } as Record<string, string>)[p]
    ?? (l.startsWith('clock=') ? 'clock' : `?${p}`);
}

const LONG_BODY = new Uint8Array(1 << 20).fill(0x61);
/** A body of more than LIMITS.davMaxResponseBytes, streamed in 1 MiB chunks. */
function oversizedBody(): ReadableStream<Uint8Array> {
  let sent = 0;
  return new ReadableStream<Uint8Array>({
    pull(c) {
      if (sent > LIMITS.davMaxResponseBytes) { c.close(); return; }
      sent += LONG_BODY.length;
      c.enqueue(LONG_BODY);
    },
  });
}
/** A body that breaks after its first bytes. */
function breakingBody(): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({ start(c) { c.enqueue(enc.encode('<?xml version="1.0"?><d:multi')); c.error(new TypeError('connection reset')); } });
}
/** The route of an egress call, named as the declaration names CalDAV routes (for fan-out tables and judges). */
export function routeOf(method: string, url: string, headers: readonly (readonly [string, string])[], body: string | undefined): string {
  const h = (n: string): string | undefined => headers.find(([k]) => k.toLowerCase() === n)?.[1];
  if (method === 'GET') return 'event-get';
  if (method === 'DELETE') return 'event-delete';
  if (method === 'REPORT') return 'events-query';
  if (method === 'PUT') return h('if-none-match') !== undefined ? 'event-create' : 'event-put';
  const b = body ?? '';
  if (b.includes('current-user-principal')) return 'principal';
  if (b.includes('calendar-home-set')) return 'home-set';
  if (b.includes('getetag') && !b.includes('resourcetype')) return 'event-etag';
  return h('depth') === '1' ? 'home-list' : 'calendar-probe';
}
const REAL_SET_TIMEOUT = globalThis.setTimeout;
const REAL_CLEAR_TIMEOUT = globalThis.clearTimeout;
/** How the server reads a request body's bytes: UTF-8, invalid sequences replaced, a leading byte-order mark kept. */
const WIRE_DECODER = new TextDecoder('utf-8', { fatal: false, ignoreBOM: true });
const XML_HEADERS = { 'Content-Type': 'application/xml; charset=utf-8' } as const;

/** The same path in another spelling: every '@' as '%40'; without one, the first ASCII letter of the last segment
 *  percent-escaped (`plain.ics` as `%70lain.ics`); unchanged when there is none. */
export function respelled(path: string): string {
  if (path.includes('@')) return path.replace(/@/g, '%40');
  const segs = path.split('/');
  let i = segs.length - 1;
  if (segs[i] === '' && i > 0) i--;
  const s = segs[i]!;
  const m = /[A-Za-z]/.exec(s);
  if (m === null) return path;
  segs[i] = `${s.slice(0, m.index)}%${s.charCodeAt(m.index).toString(16).toUpperCase()}${s.slice(m.index + 1)}`;
  return segs.join('/');
}
/** The same path under another owner: the calendar segment of `/<n>/calendars/<calendar>/...` swapped for another
 *  calendar ('family', or 'home' when it is 'family'); the home's 'family/' for any other path. */
export function ownerMoved(path: string): string {
  const segs = path.split('/');
  if (segs.length < 5 || segs[2] !== 'calendars' || segs[3] === '') return `${HOME}family/`;
  segs[3] = segs[3] === 'family' ? 'home' : 'family';
  return segs.join('/');
}

/** A copy of `res` with its headers and body text rewritten (the original body is consumed). */
async function rewritten(res: Response, f: (h: Headers, body: string) => string): Promise<Response> {
  const h = new Headers(res.headers);
  const body = f(h, res.status === 204 || res.status === 304 ? '' : await res.text());
  return new Response(res.status === 204 ? null : body, { status: res.status, headers: h });
}

/** The server as the egress reaches it: records each wire request, applies the run's DAV fault, rewrites hrefs. */
function wireFetch(w: RunWorld): typeof fetch {
  return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const n = w.wireN++;
    const url = new URL(input instanceof Request ? input.url : String(input));
    const method = (init?.method ?? 'GET').toUpperCase();
    const hs: string[] = [];
    new Headers(init?.headers ?? undefined).forEach((v, k) => { hs.push(`${k}: ${k === 'authorization' ? `<${hashString(v)}>` : v}`); });
    const body = typeof init?.body === 'string' ? init.body : undefined;
    w.wireLines.push(`W#${n} ${method} ${url.href} {${hs.join(' | ')}} body=${body === undefined ? '-' : shownBytes(enc.encode(body))}`);
    w.timeline.push(`W#${n}`);
    w.requests[w.requests.length - 1]?.hops.push(url.href);
    let fault: DavFaultKind | null = null;
    if (w.sticky !== null && w.sticky.left > 0) {
      fault = w.sticky.kind;
      w.sticky.left--;
    } else if (w.faults.dav !== null && w.faults.dav.at === n) {
      fault = w.faults.dav.kind;
      w.fired = `dav:${fault}`;
      if (fault === 'redirect-loop') w.sticky = { kind: fault, left: 3 };
      if (fault === 'busy-then-412') w.sticky = { kind: '412', left: 1 };
      if (fault.endsWith('-always')) {
        fault = fault.slice(0, -'-always'.length) as DavFaultKind;
        w.sticky = { kind: fault, left: 3 };
      }
    }
    const answered = (res: Response, note = ''): Response => {
      w.wireLines.push(`w#${n} <- ${res.status}${note}`);
      return res;
    };
    const target = w.spec.pct40 ? url.href.replace(/%40/g, '@') : url.href;
    // The server gets the body as the wire carries it: fetch sends a string body as its UTF-8 bytes (a lone surrogate
    // becomes U+FFFD), which is what the wire line records; FakeDav reads those bytes back (a byte-order mark kept).
    const delivered: RequestInit | undefined = body === undefined ? init : { ...init, body: WIRE_DECODER.decode(enc.encode(body)) };
    const serve = async (): Promise<Response> => {
      const res = await w.dav.fetch(target, delivered);
      const odd = w.spec.oddHrefs === null ? undefined : w.spec.calendars[w.spec.oddHrefs];
      const needOdd = odd !== undefined && method === 'REPORT' && url.pathname === calPath(odd);
      if (res.status !== 207 || (!w.spec.pct40 && !needOdd)) return res;
      return rewritten(res, (_h, text) => {
        let t = w.spec.pct40 ? text.replace(/<d:href>([^<]*)<\/d:href>/g, (_m, href: string) => `<d:href>${href.replace(/@/g, '%40')}</d:href>`) : text;
        if (needOdd) t = t.replace('</d:multistatus>', `${oddResponses(w.spec, odd)}</d:multistatus>`);
        return t;
      });
    };
    if (fault === null) return answered(await serve());
    if (/^\d{3}$/.test(fault)) return answered(new Response(null, { status: Number(fault) }), ` (${fault})`);
    switch (fault) {
      case '429-ra': return answered(new Response(null, { status: 429, headers: { 'Retry-After': '0' } }), ' (429-ra)');
      case '503-ra': return answered(new Response(null, { status: 503, headers: { 'Retry-After': '0' } }), ' (503-ra)');
      case '503-ra-long': return answered(new Response(null, { status: 503, headers: { 'Retry-After': '2' } }), ' (503-ra-long)');
      case '503-ra-date':
        return answered(new Response(null, { status: 503, headers: { 'Retry-After': new Date(w.clock.t + 1_000).toUTCString() } }), ' (503-ra-date)');
      case 'busy-then-412': return answered(new Response(null, { status: 503, headers: { 'Retry-After': '0' } }), ' (busy, then 412)');
      case 'timeout': {
        const pending = [...w.timers.values()];
        pending[pending.length - 1]?.fn();
        w.wireLines.push(`w#${n} <- timeout`);
        throw new TypeError('The operation was aborted');
      }
      case 'network':
        w.wireLines.push(`w#${n} <- network error`);
        throw new TypeError('Network connection lost');
      case 'network-after':
        await w.dav.fetch(target, delivered);
        w.wireLines.push(`w#${n} <- applied, then network error`);
        throw new TypeError('Network connection lost');
      case 'body-error': return answered(new Response(breakingBody(), { status: 207, headers: XML_HEADERS }), ' (body-error)');
      case 'redirect-partition': return answered(new Response(null, { status: 307, headers: { Location: `https://p7-caldav.icloud.com${url.pathname}` } }), ' (redirect)');
      case 'redirect-path': return answered(new Response(null, { status: 307, headers: { Location: `https://${url.host}${HOME}` } }), ' (redirect)');
      case 'redirect-foreign': return answered(new Response(null, { status: 302, headers: { Location: `https://evil.example.com${url.pathname}` } }), ' (redirect)');
      case 'redirect-contacts': return answered(new Response(null, { status: 301, headers: { Location: `https://p42-contacts.icloud.com${url.pathname}` } }), ' (redirect)');
      case 'redirect-entry': return answered(new Response(null, { status: 307, headers: { Location: `https://caldav.icloud.com${url.pathname}` } }), ' (redirect)');
      case 'redirect-respelled': return answered(new Response(null, { status: 307, headers: { Location: `https://${url.host}${respelled(url.pathname)}` } }), ' (redirect)');
      case 'redirect-owner': return answered(new Response(null, { status: 307, headers: { Location: `https://${url.host}${ownerMoved(url.pathname)}` } }), ' (redirect)');
      case 'redirect-account':
        return answered(new Response(null, { status: 307, headers: { Location: `https://${url.host}${url.pathname.replace(/^\/[0-9]+\//, '/999/')}` } }), ' (redirect)');
      case 'redirect-loop': return answered(new Response(null, { status: 301, headers: { Location: url.href } }), ' (redirect)');
      case 'truncated': return answered(await rewritten(await serve(), (_h, t) => t.slice(0, Math.floor(t.length / 2))), ' (truncated)');
      case 'malformed':
        return answered(new Response('<d:multistatus xmlns:d="DAV:"><d:response><d:href>/x</d:href></d:propstat></d:multistatus>', { status: 207, headers: XML_HEADERS }), ' (malformed)');
      case 'doctype':
        return answered(new Response('<?xml version="1.0"?><!DOCTYPE d [<!ENTITY x "y">]><d:multistatus xmlns:d="DAV:"/>', { status: 207, headers: XML_HEADERS }), ' (doctype)');
      case 'not-multistatus':
        return answered(new Response('<?xml version="1.0"?><d:error xmlns:d="DAV:"><d:valid-sync-token/></d:error>', { status: 207, headers: XML_HEADERS }), ' (not-multistatus)');
      case 'oversized': return answered(new Response(oversizedBody(), { status: 207, headers: XML_HEADERS }), ' (oversized)');
      case 'weak-etag':
        return answered(await rewritten(await serve(), (h, t) => {
          const e = h.get('etag');
          if (e !== null && !e.startsWith('W/')) h.set('ETag', `W/${e}`);
          return t.replace(/<d:getetag>&quot;/g, '<d:getetag>W/&quot;');
        }), ' (weak-etag)');
      case 'no-etag':
        return answered(await rewritten(await serve(), (h, t) => { h.delete('etag'); return t.replace(/<d:getetag>[^<]*<\/d:getetag>/g, ''); }), ' (no-etag)');
      case 'latin1-etag':
        return answered(await rewritten(await serve(), (h, t) => { if (h.get('etag') !== null) h.set('ETag', `"caf${ch(0xe9)}-1"`); return t; }), ' (latin1-etag)');
      case 'c1-etag':
        return answered(await rewritten(await serve(), (h, t) => { if (h.get('etag') !== null) h.set('ETag', C1_ETAG); return t; }), ' (c1-etag)');
      case 'deadline': {
        const res = await serve();
        w.clock.t = Math.max(w.clock.t, w.deadlineAt);
        if (w.deadlinePassedAt < 0) w.deadlinePassedAt = w.timeline.length;
        return answered(res, ' (deadline passes)');
      }
      default: {
        const res = await serve();
        w.abort.abort();
        if (w.deadlinePassedAt < 0) w.deadlinePassedAt = w.timeline.length;
        return answered(res, ' (aborted)');
      }
    }
  };
}

/** The egress as the service sees it: records every call (and its answer) before and after the real egress. */
function recordingEgress(w: RunWorld, real: Egress): Egress {
  return {
    openTcp: (service, timeoutMs) => {
      w.egressLines.push(`openTcp ${service} ${timeoutMs}`);
      w.timeline.push('X openTcp');
      return real.openTcp(service, timeoutMs);
    },
    linkedFetch: (req) => {
      w.egressLines.push(`linkedFetch ${canon(req)}`);
      w.timeline.push('X linkedFetch');
      return real.linkedFetch(req);
    },
    davFetch: async (req: DavHttpRequest): Promise<DavHttpResponse> => {
      const i = w.requests.length;
      const headers = Object.entries(req.headers ?? {});
      const recorded: RecordedRequest = { index: i, exchange: w.currentExchange, service: req.service, method: req.method, url: req.url, headers,
        body: req.body, timeoutMs: req.timeoutMs, maxResponseBytes: req.maxResponseBytes, wireAt: w.wireN, hops: [],
        exchangeAt: w.exchangeStarts.get(w.currentExchange) ?? -1, answer: null };
      w.requests.push(recorded);
      if (w.currentExchange > 0 && !w.exchangeRoutes.has(w.currentExchange)) w.exchangeRoutes.set(w.currentExchange, routeOf(req.method, req.url, headers, req.body));
      w.egressLines.push(`E#${i} ${req.service} ${req.method} ${req.url} [${headers.map(([k, v]) => `${JSON.stringify(k)}:${JSON.stringify(v)}`).join(',')}]`
        + ` body=${req.body === undefined ? '-' : shownBytes(enc.encode(req.body))} timeout=${req.timeoutMs} limit=${req.maxResponseBytes}`);
      w.timeline.push(`E#${i}`);
      w.inFlight++;
      w.maxInFlight = Math.max(w.maxInFlight, w.inFlight);
      try {
        const res = await real.davFetch(req);
        w.egressLines.push(`e#${i} -> ${res.status} ${res.finalUrl} etag=${res.headers.get('etag') ?? '-'} body=${hashString(res.body)}`);
        w.timeline.push(`e#${i}`);
        recorded.answer = { status: res.status, finalUrl: res.finalUrl, etag: res.headers.get('etag'), body: res.body };
        return res;
      } catch (e) {
        w.egressLines.push(`e#${i} -> throws ${canon(e)}`);
        w.timeline.push(`e#${i}!`);
        throw e;
      } finally {
        w.inFlight--;
      }
    },
  };
}

/** The state port behind a recorder: every call and its arguments, in order, with the run's state fault at its position. */
function recordingState(w: RunWorld): FakeState {
  return new Proxy(w.fake, {
    get(t, p) {
      const v: unknown = Reflect.get(t, p, t);
      if (typeof v !== 'function' || typeof p !== 'string' || p === 'constructor') return v;
      return (...args: unknown[]): unknown => {
        const i = w.stateN++;
        w.stateLines.push(`S#${i} ${p}(${canon(args)})`);
        w.timeline.push(`S#${i}`);
        const f = w.faults.state;
        w.stateWrites[i] = [];
        if (f !== null && f.at === i) {
          w.fired = `state:${f.kind}`;
          w.stateLines.push(`s#${i} <- ${f.kind}`);
          if (f.kind === 'error') return Promise.reject(new Error('fake-state: injected failure'));
          if (f.kind === 'missing') return Promise.reject(new BridgeError('internal', { reason: 'state_method_missing' }));
          return Promise.reject(new TypeError(`The RPC receiver does not implement "${p}".`));
        }
        const before = tableDigests(t);
        const out = (v as (...a: unknown[]) => unknown).apply(t, args);
        const after = tableDigests(t);
        w.stateWrites[i] = Object.keys(after).filter((k) => after[k] !== before[k]);
        return out;
      };
    },
  });
}
/**
 * Replaces, for one run, every source of time and randomness the calendar path reads: Date (Date.now and a Date built
 * without an argument read the run's clock), Math.random, crypto.randomUUID and crypto.getRandomValues (seeded, counted,
 * put on the timeline), and setTimeout/clearTimeout (a retry wait, whose callback is a promise's native resolver, fires
 * at once and advances the clock by its delay; any other timer, the egress's abort timer, never fires by itself).
 */
function patchGlobals(w: RunWorld, seed: number): () => void {
  const rand = rng(seed);
  const uuids = rng(seed ^ 0x2545f491);
  const g = globalThis as unknown as Record<string, unknown>;
  const RealDate = globalThis.Date;
  const realRandom = Math.random;
  const ownUuid = Object.getOwnPropertyDescriptor(crypto, 'randomUUID');
  const ownValues = Object.getOwnPropertyDescriptor(crypto, 'getRandomValues');
  const clock = w.clock;
  class ClockDate extends RealDate {
    constructor(...a: unknown[]) {
      if (a.length === 0) super(clock.t);
      else super(...(a as [number]));
    }
    static override now(): number {
      return clock.t;
    }
  }
  g.Date = ClockDate;
  Math.random = (): number => {
    w.draws.random++;
    w.timeline.push('D random');
    return rand.next();
  };
  Object.defineProperty(crypto, 'randomUUID', {
    configurable: true, writable: true,
    value: (): string => {
      w.draws.uuid++;
      w.timeline.push('D uuid');
      return uuidOf(uuids);
    },
  });
  Object.defineProperty(crypto, 'getRandomValues', {
    configurable: true, writable: true,
    value: <T extends ArrayBufferView | null>(a: T): T => {
      if (a !== null) {
        const b = new Uint8Array(a.buffer, a.byteOffset, a.byteLength);
        for (let i = 0; i < b.length; i++) b[i] = rand.int(0, 255);
        w.draws.bytes += b.length;
        w.timeline.push(`D bytes ${b.length}`);
      }
      return a;
    },
  });
  g.setTimeout = (fn: unknown, ms?: unknown, ...rest: unknown[]): unknown => {
    const f = fn as (...x: unknown[]) => void;
    const delay = typeof ms === 'number' && Number.isFinite(ms) ? Math.max(0, ms) : 0;
    if (Function.prototype.toString.call(f).includes('[native code]')) {
      w.waits.push(delay);
      w.timeline.push(`T wait ${delay}`);
      clock.t += Math.ceil(delay);
      if (w.deadlinePassedAt < 0 && clock.t >= w.deadlineAt) w.deadlinePassedAt = w.timeline.length;
      return REAL_SET_TIMEOUT(f, 0, ...rest);
    }
    const handle = {};
    w.timers.set(handle, { fn: () => f(...rest), ms: delay });
    w.timeline.push(`T timer ${delay}`);
    return handle;
  };
  g.clearTimeout = (h: unknown): void => {
    if (h !== null && typeof h === 'object' && w.timers.has(h)) {
      w.timers.delete(h);
      return;
    }
    REAL_CLEAR_TIMEOUT(h as Parameters<typeof clearTimeout>[0]);
  };
  return () => {
    g.Date = RealDate;
    Math.random = realRandom;
    g.setTimeout = REAL_SET_TIMEOUT;
    g.clearTimeout = REAL_CLEAR_TIMEOUT;
    const c = crypto as unknown as Record<string, unknown>;
    if (ownUuid === undefined) delete c.randomUUID;
    else Object.defineProperty(crypto, 'randomUUID', ownUuid);
    if (ownValues === undefined) delete c.getRandomValues;
    else Object.defineProperty(crypto, 'getRandomValues', ownValues);
  };
}

/** The DAV client classes whose exchanges (one per logical request; the retries are inside an exchange) a run counts: the
 *  frozen one (the old side's) and the tree's (the facade's transport, once the new side is the facade). */
const COUNTED_CLIENTS: readonly { prototype: unknown }[] = [FrozenDavClient, TreeDavClient];
function patchExchanges(w: RunWorld): () => void {
  const undo: (() => void)[] = [];
  for (const cls of COUNTED_CLIENTS) {
    const proto = cls.prototype as { exchange?: (...a: unknown[]) => Promise<unknown> };
    const real = proto.exchange;
    if (typeof real !== 'function') continue;
    proto.exchange = function exchange(this: unknown, ...a: unknown[]): Promise<unknown> {
      const outer = w.currentExchange;
      w.currentExchange = ++w.exchangeN;
      w.exchangeStarts.set(w.currentExchange, w.timeline.length);
      return real.apply(this, a).finally(() => { w.currentExchange = outer; });
    };
    undo.push(() => { proto.exchange = real; });
  }
  return () => { for (const u of undo) u(); };
}

/** The world after the call: every stored resource, every state table, the clock. */
function afterState(w: RunWorld): string {
  const byKey = <T>(m: Iterable<[string, T]>): [string, T][] => [...m].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const f = w.fake;
  return [
    ...[...w.dav.resources.values()].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))
      .map((r) => `R ${r.path} ${r.etag} ${r.contentType} ${shown(r.body)}`),
    ...byKey(f.cache).map(([k, v]) => `C ${k}=${shown(v.value)}@${v.expiresAt}`),
    ...byKey(f.quotas).map(([k, v]) => `Q ${JSON.stringify(k)}=${v}`),
    ...f.backups.map((b) => `B ${canon(b.meta)} ${shown(b.body)}`),
    `K ${canon(f.circuit)} fp=${f.circuitFingerprint ?? '-'}`,
    ...byKey(f.circuits).map(([k, v]) => `KA ${k} ${canon(v)}`),
    ...f.audit.map((a) => `A ${canon(a)}`),
    ...byKey(f.idem).map(([k, v]) => `I ${k} ${canon(v)}`),
    ...byKey(f.claims).map(([k, v]) => `CL ${JSON.stringify(k)}=${v}`),
    ...byKey(f.leases).map(([k, m]) => `LE ${k} ${canon([...m])}`),
    `clock=${w.clock.t}`,
  ].join('\n');
}

// =====================================================================================================================
// Cases, the new side, adapters, one run

export type Tool = 'list_calendars' | 'list_events' | 'get_event' | 'create_event' | 'update_event' | 'delete_event' | 'respond';
export const TOOLS: readonly Tool[] = ['list_calendars', 'list_events', 'get_event', 'create_event', 'update_event', 'delete_event', 'respond'];
/** A fault variant drawn with its case: run after the fault-free comparison at position `raw` modulo the old side's count. */
export interface Variant { readonly target: 'dav' | 'state'; readonly kind: DavFaultKind | StateFaultKind; readonly raw: number }
export interface CaseSpec {
  readonly label: string; readonly tool: Tool;
  /** The sub-shape, e.g. the scope of an update or 'calendarId' for a create into a given calendar. */
  readonly sub: string;
  readonly env: Record<string, string>;
  /** A declared gateway config literal, or null for the shipped one. */
  readonly declared: unknown;
  readonly dav: DavSpec; readonly state: StateSpec;
  readonly clockOffsetMs: number; readonly budgetMs: number; readonly randSeed: number;
  /** The tool input as JSON: what the tool layer hands the service (undefined keys dropped). */
  readonly input: string;
  readonly variants: readonly Variant[];
  /** Scenarios only: a write body gains a participant just before the participant assertion (the services' test seam). */
  readonly mutate?: boolean;
}
/** The test seam's mutation: an extra attendee in the first VEVENT (so the participant assertion must refuse the body). */
const EXTRA_ATTENDEE = (ics: string): string => ics.replace('END:VEVENT', `ATTENDEE:mailto:${STRANGER}\r\nEND:VEVENT`);

/** Calls the service exactly as the tool layer does (src/mcp/tools/calendar.ts). */
export async function invoke(svc: CalendarService, tool: Tool, input: string): Promise<unknown> {
  const i = (input === '' ? {} : JSON.parse(input)) as Record<string, unknown>;
  switch (tool) {
    case 'list_calendars': return svc.listCalendars();
    case 'list_events': return svc.listEvents(i as never);
    case 'get_event': return i.recurrenceId === undefined ? svc.getEvent(i.eventId as never) : svc.getEvent(i.eventId as never, i.recurrenceId as never);
    case 'create_event': return svc.createEvent(i as never);
    case 'update_event': return svc.updateEvent(i as never);
    case 'delete_event': return svc.deleteEvent(i as never);
    default: return svc.respond(i as never);
  }
}

/**
 * THE NEW SIDE: the live calendar facade, createCalendarService(deps, sctx) from src/calendar/service.ts, constructed as the
 * tool layer constructs it (src/services/registry.ts createServices: one instance per call; its construction does no I/O).
 */
export function newSideService(deps: AppDeps, sctx: ServiceContext): CalendarService {
  // VITE_DIFF_SIDE=tool: the same service driven through the tool core (test/unit/gateway/tool-sides.ts), over this run's deps and context.
  return TOOL_SIDE ? toolCalendarService(deps, sctx, () => createCalendarService(deps, sctx)) : createCalendarService(deps, sctx);
}

/** The pieces of one run an adapter may wrap. */
export interface RunParts { readonly deps: AppDeps; readonly sctx: ServiceContext; readonly dav: FakeDav; readonly fake: FakeState }
/** A deliberately faulty new side (the comparison's teeth): wraps the parts, the service, or changes the world afterwards. */
export interface Adapter {
  readonly name: string;
  parts?(p: RunParts): { deps: AppDeps; sctx: ServiceContext };
  service?(svc: CalendarService, p: RunParts): CalendarService;
  after?(p: RunParts): void;
}

export interface Rec {
  outcome: string; state: string; egress: string; wire: string; logs: string; after: string; draws: string; timeline: string;
  /** Metadata, never compared: counts, the logical requests and their routes, the fault that fired, raw requests and lines. */
  wireN: number; stateN: number; exchanges: number; routes: readonly string[]; maxInFlight: number; fired: string | null;
  requests: readonly RecordedRequest[]; logLines: readonly string[]; events: readonly string[];
  /** What the judge needs of the run's configuration: the public hostname, the owner's own addresses, the owner's time zone
   *  (the call entry's account descriptor) and the tool (a response's decision mode). */
  context: JudgeContext;
  /** Per storage call (by index), the storage tables it changed (observed at the world, never compared). */
  stateWrites: readonly (readonly string[])[];
  /** Where a request path can come from, for the classifier's shapes: the paths of the ids the client passed (an event's
   *  path and its calendar's, a calendar's), and the URL of the listing of the home the run started with in its cache. */
  origin: { readonly clientPaths: readonly string[]; readonly cachedHomeUrl: string | null };
  /** The run's world after the call (the server, the store, the clock), for a second call on it (runOnce's `world`). */
  world: WorldParts;
  /** Where on the timeline the call's deadline had passed or its signal was aborted, or -1 (RunWorld; never compared). */
  deadlinePassedAt: number;
}
/** The fields a comparison compares, exactly. */
export const REC_FIELDS = ['outcome', 'state', 'egress', 'wire', 'logs', 'after', 'draws', 'timeline'] as const;
export type RecField = (typeof REC_FIELDS)[number];
/** A run's world, kept for a second call (runOnce's `world` argument). */
export interface WorldParts { readonly dav: FakeDav; readonly fake: FakeState; readonly clock: { t: number } }

/** The outcome text the recorder writes for a thrown value: its canonical form, name and message, whether it is a
 *  BridgeError, the tool error payload, and the rendered error a client is shown. */
export function errorOutcome(e: unknown): string {
  return `err ${canon(e)}\nmsg ${e instanceof Error ? `${e.name}:${e.message}` : typeof e}\nbridge ${e instanceof BridgeError}`
    + `\ntool ${JSON.stringify(toToolError(e, CID))}\nrender ${JSON.stringify(renderError(e, CID))}`;
}

/** The errors a declared shape ends with (or that the old side's breaker answered with, D-CAL-REFUSED's breaker
 *  sub-shapes), by `code{reason}`. */
export const EXPECTED_ERRORS: readonly (readonly [string, string | null])[] = Object.freeze([
  ['internal', 'route_refused'], ['internal', 'host_refused'], ['internal', 'inspector_refused'], ['gate_refused', 'participant_mismatch'],
  ['upstream_unavailable', 'redirect_rejected'], ['circuit_open', null], ['internal', null], ['internal', 'state_method_missing'],
  ['upstream_unavailable', 'deadline'],
] as const);
/** The outcome text of one error, written out from its parts: the canonical error (code and detail), its name and
 *  message, the tool payload a client gets (reason, code, message, retryable, correlation id, in the tool layer's key
 *  order) and the rendered error (that payload as the text of one content item, flagged as an error). */
function outcomeLiteral(code: string, reason: string | null, message: string, retryable: boolean): string {
  const tool = JSON.stringify({ error: { ...(reason === null ? {} : { reason }), code, message, retryable, correlationId: CID } });
  return `err BridgeError:{"code":"${code}","detail":{${reason === null ? '' : `"reason":"${reason}"`}},"name":"BridgeError"}\nmsg BridgeError:${code}\nbridge true`
    + `\ntool ${tool}\nrender ${JSON.stringify({ content: [{ type: 'text', text: tool }], isError: true })}`;
}
/**
 * The exact outcome text of each of EXPECTED_ERRORS: the canonical error, its name and message, the tool payload and the
 * rendered error a client sees, written out as LITERALS (no product function computes them). Every declared shape compares
 * the new side's outcome with one of these, string for string; the test file checks each one against what the recorder
 * writes for a freshly built error (errorOutcome).
 */
export const EXPECTED_OUTCOMES: Readonly<Record<string, string>> = Object.freeze({
  'internal{route_refused}': outcomeLiteral('internal', 'route_refused', 'Internal error.', false),
  'internal{host_refused}': outcomeLiteral('internal', 'host_refused', 'Internal error.', false),
  'internal{inspector_refused}': outcomeLiteral('internal', 'inspector_refused', 'Internal error.', false),
  'gate_refused{participant_mismatch}': outcomeLiteral('gate_refused', 'participant_mismatch', 'Refused by the outbound safety policy.', false),
  'upstream_unavailable{redirect_rejected}': outcomeLiteral('upstream_unavailable', 'redirect_rejected', 'iCloud is temporarily unavailable; retry later.', true),
  circuit_open: outcomeLiteral('circuit_open', null, 'iCloud access is paused after repeated authentication failures. The owner must update the '
    + 'app-specific password and reset the breaker on the owner page.', false),
  internal: outcomeLiteral('internal', null, 'Internal error.', false),
  'internal{state_method_missing}': outcomeLiteral('internal', 'state_method_missing', 'Internal error.', false),
  'upstream_unavailable{deadline}': outcomeLiteral('upstream_unavailable', 'deadline', 'iCloud is temporarily unavailable; retry later.', true),
});
/** The literal outcome of `code` with `reason` (null: no detail). */
export function expectedOutcome(code: string, reason: string | null): string {
  const o = EXPECTED_OUTCOMES[reason === null ? code : `${code}{${reason}}`];
  if (o === undefined) throw new Error(`no expected outcome for ${code}{${reason ?? ''}}`);
  return o;
}

/** The paths the ids of a tool input name: an event id's path and its calendar's, a calendar id's, each calendar id's. */
export function clientPathsOf(input: string): string[] {
  const i = (input === '' ? {} : JSON.parse(input)) as Record<string, unknown>;
  const paths: string[] = [];
  const add = (kind: 'e1' | 'k1', id: unknown): void => {
    if (typeof id !== 'string') return;
    try {
      const p = decodePathId(kind, id);
      paths.push(p);
      if (kind === 'e1') paths.push(p.slice(0, p.lastIndexOf('/') + 1));
    } catch {
      // not a decodable id: no path
    }
  };
  add('e1', i.eventId);
  add('k1', i.calendarId);
  if (Array.isArray(i.calendarIds)) for (const id of i.calendarIds) add('k1', id);
  return paths;
}
/**
 * One run of the old side or the new side over the case's world, with at most one DAV fault and one state fault, and
 * (new side only) an adapter. Builds everything afresh, so two runs of one case never share a server, a store or a clock.
 */
export async function runOnce(side: 'old' | 'new', c: CaseSpec, faults: Faults, adapter: Adapter | null = null, world: WorldParts | null = null): Promise<Rec> {
  // A second call on a kept world (`world`) uses its server, store and clock as the first call left them; its own
  // records start empty. Otherwise everything is built afresh.
  const clock = world?.clock ?? { t: T0 + c.clockOffsetMs };
  const dav = world?.dav ?? buildDav(c.dav);
  const fake = world?.fake ?? await buildState(c.state, c.dav, clock);
  const w: RunWorld = {
    dav, fake, spec: c.dav, clock, abort: new AbortController(), deadlineAt: clock.t + c.budgetMs, faults,
    timeline: [], stateLines: [], egressLines: [], wireLines: [], logLines: [], waits: [], requests: [], timers: new Map(),
    draws: { uuid: 0, random: 0, bytes: 0 }, wireN: 0, stateN: 0, exchangeN: 0, currentExchange: 0, inFlight: 0, maxInFlight: 0,
    fired: null, sticky: null, exchangeRoutes: new Map(), exchangeStarts: new Map(), stateWrites: [],
    deadlinePassedAt: c.budgetMs <= 0 ? 0 : -1,
  };
  let cachedHomeUrl: string | null = null;
  try {
    const v = JSON.parse(fake.cache.get('dav:caldav')?.value ?? 'null') as { origin?: unknown; homePath?: unknown } | null;
    if (v !== null && typeof v.origin === 'string' && typeof v.homePath === 'string') cachedHomeUrl = `${v.origin}${v.homePath}`;
  } catch {
    // a corrupted entry names no home
  }
  __setGatewayConfigForTest(c.declared === null ? null : c.declared);
  __clearRuleCacheForTest();
  // Each service module has its own seam; both are set, so whichever module a side runs sees the same mutation.
  setFrozenIcsMutator(c.mutate === true ? EXTRA_ATTENDEE : null);
  setTreeIcsMutator(c.mutate === true ? EXTRA_ATTENDEE : null);
  const unpatchGlobals = patchGlobals(w, c.randSeed);
  const unpatchExchanges = patchExchanges(w);
  try {
    const env = testEnv(c.env);
    const cfg = parseConfig(env);
    const log: Logger = createLogger((line) => {
      w.logLines.push(line);
      w.timeline.push(`L#${w.logLines.length - 1}`);
    });
    const real = createEgress(env, cfg, { fetch: wireFetch(w), connect: noNetworkConnect });
    const now = (): number => {
      w.timeline.push(`N ${clock.t}`);
      return clock.t;
    };
    let deps: AppDeps = { env, cfg, log, state: recordingState(w), egress: recordingEgress(w, real), now };
    let sctx: ServiceContext = { correlationId: CID, deadlineAt: w.deadlineAt, signal: w.abort.signal, log };
    if (side === 'new' && adapter?.parts !== undefined) ({ deps, sctx } = adapter.parts({ deps, sctx, dav, fake }));
    let svc = side === 'old' ? frozenCalendarService(deps, sctx) : newSideService(deps, sctx);
    if (side === 'new' && adapter?.service !== undefined) svc = adapter.service(svc, { deps, sctx, dav, fake });
    let outcome: string;
    try {
      const got = await invoke(svc, c.tool, c.input);
      outcome = `ok ${canon(got)}\njson ${JSON.stringify(got)}`;
    } catch (e) {
      outcome = errorOutcome(e);
    }
    w.timeline.push('END');
    await new Promise((res) => REAL_SET_TIMEOUT(res, 0));
    if (side === 'new' && adapter?.after !== undefined) adapter.after({ deps, sctx, dav, fake });
    const exchanges = new Set(w.requests.map((q) => q.exchange).filter((x) => x > 0)).size;
    return {
      outcome, state: w.stateLines.join('\n'), egress: w.egressLines.join('\n'), wire: w.wireLines.join('\n'), logs: w.logLines.join('\n'),
      after: afterState(w), draws: drawsText(w.draws, w.waits),
      timeline: w.timeline.join(' '),
      wireN: w.wireN, stateN: w.stateN, exchanges, routes: [...w.exchangeRoutes.values()], maxInFlight: w.maxInFlight, fired: w.fired,
      requests: w.requests, logLines: w.logLines, events: w.timeline,
      context: { hostname: cfg.hostname, self: [...cfg.selfAddresses], timeZone: cfg.timeZone, tool: c.tool },
      stateWrites: w.stateWrites, origin: { clientPaths: clientPathsOf(c.input), cachedHomeUrl }, world: { dav, fake, clock },
      deadlinePassedAt: w.deadlinePassedAt,
    };
  } finally {
    unpatchExchanges();
    unpatchGlobals();
    setFrozenIcsMutator(null);
    setTreeIcsMutator(null);
    __setGatewayConfigForTest(null);
  }
}
// =====================================================================================================================
// The classifier: a difference is either none, or of a declared class with a written reason and a pinned count

/** The declared classes (DECLARED_CLASSES, after the classifier): refused requests and hops, inspector refusals, the
 *  per-call request ceiling. */
export type DeclaredId = 'D-CAL-REFUSED' | 'D-CAL-INSPECTED' | 'D-CAL-CEILING' | 'D-ETAG512' | 'D-FIX-HOME' | 'D-SCOPES';
/** A declared class: its written reason (every shape in one sentence) and its count in the DEFAULT budget (each shape's
 *  count is pinned in test/unit/calendar/facade-differential.test.ts, in both budgets and per FULL seed). */
export interface DeclaredClass { readonly id: DeclaredId; readonly pinned: number; readonly reason: string }
/** The per-call request ceiling the new path declares (limits.requestsPerCall). */
export const REQUESTS_PER_CALL = 1_000;

/**
 * The enforcing path's verdict on one request the old side sent. `at` names the part of the product that refused it:
 * 'request', the route checker on the request itself (h.http step 1); 'hop', the handle's re-check of a write's redirect hop;
 * 'handle', any other check of the handle (the snapshot binding, the If-Match rule, the backed-up mark, the inspector, the
 * transport). `route`, `code` and `rule` are exactly what the handle's refusal line names; `hop`, for 'hop', is the index in
 * RecordedRequest.hops of the hop the handle's hook refused (the old side's wire requests before it were sent by both).
 */
export type JudgeVerdict = { readonly refused: false }
  | { readonly refused: true; readonly at: 'request' | 'hop' | 'handle'; readonly route: string | null; readonly code: string; readonly rule: string;
    readonly hop?: number };
/** A judge of one request the old side sent. */
export type RequestJudge = (req: RecordedRequest) => JudgeVerdict;
/** What the judge needs of a run's configuration (Rec.context). */
export interface JudgeContext { readonly hostname: string; readonly self: readonly string[]; readonly timeZone: string; readonly tool: Tool }

const NOT_REFUSED: JudgeVerdict = Object.freeze({ refused: false as const });
/** The checker option of the calendar call's handles, on every request and every redirect hop of a write (the handle's
 *  DAV_LEGACY_CHECK: runCalendarCall builds its instance with davLegacy true). */
const DAV_LEGACY_OPTION: CheckOptions = Object.freeze({ davLegacySpellings: true });
/** The clock of the judge's handle instance (it only bounds the inspector's time and the deadline, both far off). */
const JUDGE_NOW = T0;

interface CalendarChecker { readonly decl: ConnectorManifestDecl; readonly checker: BoundChecker; readonly endpointOf: ReadonlyMap<string, string> }
const CALENDAR_CHECKERS = new Map<string, CalendarChecker>();
/**
 * The route checker of a calendar call, compiled and bound as runCalendarCall compiles and binds it (calendarWiring in
 * src/gateway/calendar-call.ts): the connector CALENDAR_CONNECTORS names for the legacy account, its manifest from the
 * registry, compileManifest of its declaration for the run's public hostname, bindSettings with the empty settings; once per
 * hostname, as the call entry caches it. Throws when it cannot (the live wiring would answer the bare internal error).
 */
export function calendarChecker(hostname: string): CalendarChecker {
  const hit = CALENDAR_CHECKERS.get(hostname);
  if (hit !== undefined) return hit;
  const manifest = connectorManifest(CALENDAR_CONNECTORS.icloud);
  if (manifest === undefined) throw new Error(`no manifest for ${CALENDAR_CONNECTORS.icloud}`);
  const decl = manifest.decl as ConnectorManifestDecl;
  const compiled = compileManifest(decl, hostname);
  if (!compiled.ok) throw new Error(`the calendar declaration does not compile: ${compiled.problems[0]?.code ?? '?'}`);
  const bound = bindSettings(compiled.manifest, {});
  if (!bound.ok) throw new Error(`the calendar checker does not bind: ${bound.problems[0]?.code ?? '?'}`);
  const endpointOf = new Map<string, string>();
  for (const ep of decl.egress.http ?? []) for (const r of ep.routes) endpointOf.set(r.name, ep.name);
  const out: CalendarChecker = Object.freeze({ decl, checker: bound.checker, endpointOf });
  CALENDAR_CHECKERS.set(hostname, out);
  return out;
}

/** The request the connector hands h.http for one old request. */
export interface ConnectorRequest {
  readonly route: string; readonly method: string; readonly host: string; readonly path: string;
  readonly headers?: Readonly<Record<string, string>>; readonly body?: string | Uint8Array;
}
/**
 * What the connector (src/connectors/caldav/index.ts) hands h.http for the step the old client took: the route it names
 * (routeOf), the method, the host and the RAW path of the URL the old client built (`origin + path`, so the URL the handle
 * sends, `https://<host><path>`, is that URL byte for byte), the header names in lower case with their values unchanged (no
 * headers on a GET), and the body: an XML body as its string, an event body as its UTF-8 bytes. Null for any other URL form.
 */
export function connectorRequestOf(q: RecordedRequest): ConnectorRequest | null {
  const m = /^https:\/\/([^/]+)(\/.*)$/.exec(q.url);
  if (m === null) return null;
  const headers: Record<string, string> = {};
  for (const [k, v] of q.headers) headers[k.toLowerCase()] = v;
  const body = q.body === undefined ? undefined : q.method === 'PUT' ? enc.encode(q.body) : q.body;
  return Object.freeze({
    route: routeOf(q.method, q.url, q.headers, q.body), method: q.method, host: m[1]!, path: m[2]!,
    ...(q.headers.length > 0 ? { headers } : {}), ...(body === undefined ? {} : { body }),
  });
}

/** The route checker on the request itself, as h.http step 1 runs it (no calendar route has a forced query value, so the
 *  values the recorded decision would supply are none). */
function checkerVerdict(chk: CalendarChecker, r: ConnectorRequest): JudgeVerdict {
  const v = checkRequest(chk.checker, chk.endpointOf.get(r.route) ?? '', r, {}, DAV_LEGACY_OPTION);
  return v.ok ? NOT_REFUSED : Object.freeze({ refused: true as const, at: 'request' as const, route: v.route, code: v.reason, rule: v.rule });
}

/**
 * The decision the facade records before it writes an event body (bodyDecision in src/categories/calendar/ops/write.ts):
 * `allowed` is the set assertParticipants required the body's participants to EQUAL, so it is the participant set of the
 * body written (ORGANIZER and ATTENDEE values of every VEVENT through participantKey, read with the product's own
 * functions); mode 'respond' for calendar_respond, 'write' otherwise; notify when someone other than the owner remains.
 * Null when the body does not parse (the old code then wrote nothing).
 */
function decisionFor(body: string, ctx: JudgeContext): OutboundDecision | null {
  let allowed: string[];
  try {
    const { organizers, attendees } = collectParticipants(parseIcs(body));
    allowed = [...new Set([...organizers, ...attendees].map(participantKey))];
  } catch {
    return null;
  }
  const self = new Set(ctx.self);
  return { kind: 'attendee', mode: ctx.tool === 'respond' ? 'respond' : 'write', allowed, notify: allowed.some((k) => !self.has(k)) };
}

/** The last 2xx GET of the same URL before a write: the snapshot the handles recorded in that call. */
function snapshotGetOf(q: RecordedRequest, earlier: readonly RecordedRequest[]): RecordedRequest | null {
  for (let i = earlier.length - 1; i >= 0; i--) {
    const e = earlier[i]!;
    if (e.method === 'GET' && e.url === q.url && e.answer !== null && e.answer.status >= 200 && e.answer.status <= 299) return e;
  }
  return null;
}

/**
 * The real `ics-participants` inspector (INSPECTORS) on an event body the old side sent, with the decision the facade
 * records (decisionFor) and, for an overwrite, the snapshot parsed by the inspector's own parser from the old side's GET
 * answer: what the handle hands the inspector (h.http step 5). Null when it approves, else the rule it refused with.
 */
function inspectorVerdict(chk: CalendarChecker, r: ConnectorRequest, q: RecordedRequest, earlier: readonly RecordedRequest[], ctx: JudgeContext): string | null {
  const decision = decisionFor(q.body ?? '', ctx);
  if (decision === null) return 'decision_unavailable';
  const m = checkRequest(chk.checker, chk.endpointOf.get(r.route) ?? '', r, {}, DAV_LEGACY_OPTION);
  const get = r.route === 'event-put' ? snapshotGetOf(q, earlier) : null;
  const snapshot = get?.answer ? runParser(INSPECTORS, 'ics-participants', enc.encode(get.answer.body), () => JUDGE_NOW) : null;
  const o = runInspector(INSPECTORS, 'ics-participants', {
    route: r.route, method: 'PUT', pathname: m.ok ? m.pathname : r.path.split('?')[0]!, query: m.ok ? m.query : {}, body: enc.encode(q.body ?? ''),
  }, { outbound: decision, self: ctx.self, snapshot, resolved: [], composed: [] }, () => JUDGE_NOW);
  return o.ok ? null : o.rule;
}

/** A call's expansion budget, as the call entry builds one (the calendar connectors expand nothing). */
function judgeBudget(): Counter {
  let left: number = LIMITS.expansionMaxIterations;
  return { take: (n: number) => (Number.isSafeInteger(n) && n >= 0 && n <= left ? ((left -= n), true) : false), get remaining() { return left; } };
}

/**
 * A write the old side sent, through the PRODUCT'S OWN handles (createConnectorHandles) built as runCalendarCall builds them
 * (the call's checker, the legacy account with the owner's addresses, writable, a write call, davLegacy, a fresh call
 * state) over a transport that replays what the old side's server did: for an overwrite, the snapshot GET of that call
 * answered as the old side's GET was answered (the handle records the snapshot, the inspector's parser included), then
 * marked backed up as the call context's backup marks it (the old code wrote this request only after its backup
 * resolved); the decision the facade records (decisionFor); then the request itself, whose every redirect hop the old side
 * followed is offered, in order, to the hook the handle hands the egress (the egress refuses the hop the hook refuses, as
 * src/core/egress.ts does). The verdict is the handle's: not refused, or the refusal its line names.
 */
async function handleVerdict(chk: CalendarChecker, r: ConnectorRequest, q: RecordedRequest, earlier: readonly RecordedRequest[], ctx: JudgeContext): Promise<JudgeVerdict> {
  const lines: string[] = [];
  const state = createCallState();
  let answer: ((req: DavHttpRequest) => DavHttpResponse) | null = null;
  const instance = createConnectorHandles<unknown>({
    decl: chk.decl, checker: chk.checker,
    account: { id: 'icloud', address: null, selfAddresses: [...ctx.self], timeZone: ctx.timeZone },
    writable: true, callKind: 'write', settings: {},
    transports: { basic: { service: 'caldav', davFetch: async (req) => { if (answer === null) throw new Error('judge: unexpected request'); return answer(req); } } },
    cache: { get: async () => null, put: async () => undefined, delete: async () => undefined },
    log: createLogger((line) => { lines.push(line); }), correlationId: CID, now: () => JUDGE_NOW, deadlineAt: JUDGE_NOW + 3_600_000,
    signal: new AbortController().signal, budget: judgeBudget(), call: state, davLegacy: true,
  });
  /** The hop index the hook refused while the judged request was sent, if it refused one. */
  let refusedHop: number | undefined;
  const refusal = (e: unknown, route: string): JudgeVerdict => {
    const line = [...lines].reverse().map((l) => JSON.parse(l) as Record<string, unknown>).find((f) => f.event === 'upstream' && typeof f.reason === 'string');
    if (line === undefined) return Object.freeze({ refused: true as const, at: 'handle' as const, route, code: e instanceof BridgeError ? e.code : 'thrown', rule: 'unlogged' });
    const rule = String(line.reason);
    const at = (REFUSAL_RULES as readonly string[]).includes(rule) ? 'request' : rule === 'redirect_refused' || rule === 'final_url' ? 'hop' : 'handle';
    return Object.freeze({
      refused: true as const, at, route: typeof line.route === 'string' ? line.route : null, code: String(line.code), rule,
      ...(at === 'hop' && refusedHop !== undefined ? { hop: refusedHop } : {}),
    });
  };
  try {
    if (r.route === 'event-put' || r.route === 'event-delete') {
      const get = snapshotGetOf(q, earlier);
      const g = get === null ? null : connectorRequestOf(get);
      if (get?.answer && g !== null) {
        const a = get.answer;
        answer = () => ({ status: a.status, headers: new Headers(a.etag === null ? {} : { etag: a.etag }), body: a.body, finalUrl: a.finalUrl });
        try {
          await instance.handles.http(g as never);
        } catch (e) {
          return refusal(e, 'event-get');
        }
        state.snapshotText();
        state.markBackedUp();
      }
    }
    if (r.route !== 'event-delete') {
      const d = decisionFor(q.body ?? '', ctx);
      if (d !== null) state.recordOutbound(d);
    }
    answer = (req) => {
      for (let j = 1; j < q.hops.length; j++) {
        if (typeof req.onRedirect !== 'function' || req.onRedirect(q.hops[j]!) !== true) {
          refusedHop = j;
          throw new BridgeError('upstream_unavailable', { reason: 'redirect_rejected' });
        }
      }
      return { status: 204, headers: new Headers(), body: '', finalUrl: q.hops.length > 1 ? q.hops[q.hops.length - 1]! : req.url };
    };
    try {
      await instance.handles.http(r as never);
      return NOT_REFUSED;
    } catch (e) {
      return refusal(e, r.route);
    }
  } finally {
    instance.end();
  }
}

// =====================================================================================================================
// The independent detector of the shapes the participants inspector keeps stricter than the old code
//
// Written from the specification of the shapes (what the old code writes and the inspector refuses; for D1, D8, D9, D9S
// and D10 the FF builder's final inspector specification, rule by rule) and from the rules the inspector's header states
// in words; it imports, calls and copies no code of src/categories/calendar/inspect.ts (or of anything that file imports
// for reading a body: no ical.js, no participantKey). Every helper below is this file's own.

/** The shapes: D1 a hidden participant line that carries an address, D2 a property name outside the token set (an empty
 *  line, a continuation line first, or a line without a delimiter included), D3 a grouped participant, D4 a malformed
 *  BEGIN or END, D5 participant parameters outside the grammar, D6 a backslash escape in a PARTSTAT or a VALUE=TEXT
 *  participant, D7 a participant in a nested VEVENT, D8 an EMAIL alarm left in the body the old code wrote, D9 a line
 *  over the parameter cap, D9S a response over an event (its snapshot) holding a line over the cap while the response's
 *  own body is under it, D10 a hidden BEGIN. */
export type StrictShape = 'D1' | 'D2' | 'D3' | 'D4' | 'D5' | 'D6' | 'D7' | 'D8' | 'D9' | 'D9S' | 'D10';
/** Every shape, in the order the inspector refuses (unparseable, then the stray rule's participant_mismatch, then
 *  forbidden_field, then a response's snapshot body_mismatch): the detector reports the first one it finds. */
export const STRICT_SHAPES: readonly StrictShape[] = ['D1', 'D2', 'D3', 'D4', 'D5', 'D6', 'D9', 'D10', 'D7', 'D8', 'D9S'];
export type StrictRule = 'unparseable' | 'participant_mismatch' | 'forbidden_field' | 'body_mismatch';
/** The inspector rule each shape must be refused with: D1-D6, D9, D10 unparseable, D7 participant_mismatch, D8
 *  forbidden_field, D9S body_mismatch. */
export const SHAPE_RULE: Readonly<Record<StrictShape, StrictRule>> = Object.freeze({
  D1: 'unparseable', D2: 'unparseable', D3: 'unparseable', D4: 'unparseable', D5: 'unparseable', D6: 'unparseable',
  D7: 'participant_mismatch', D8: 'forbidden_field', D9: 'unparseable', D9S: 'body_mismatch', D10: 'unparseable',
});
export interface Detected { readonly shape: StrictShape; readonly rule: StrictRule }
/** What the detector reads besides the body: the tool (a response's mode) and, for an overwrite, the body of that call's
 *  snapshot GET as the old side's egress answered it (null for a create). */
export interface DetectContext { readonly tool: Tool; readonly snapshot: string | null }
/** A detector: the old body as the wire carried it, and its context. */
export type Detector = (body: string, ctx?: DetectContext) => Detected | null;

/** A hidden break: U+000D, U+000B, U+000C, U+001C-U+001E, U+0085, U+2028, U+2029. */
const detBreak = (c: number): boolean => HIDDEN_BREAKS.includes(c);
/** A blank: U+0000-U+0020, U+0085, U+00A0, U+1680, U+180E, U+2000-U+200B, U+2028, U+2029, U+202F, U+205F, U+3000, U+FEFF
 *  (every hidden break is one). */
const detBlank = (c: number): boolean => c <= 0x20 || c === 0x85 || c === 0xa0 || c === 0x1680 || c === 0x180e
  || (c >= 0x2000 && c <= 0x200b) || c === 0x202f || c === 0x205f || c === 0x3000 || c === 0x2028 || c === 0x2029 || c === 0xfeff;
/** A character of a name after a hidden break: ASCII letters, digits, '-', '_', '.', U+0130 and U+0131. */
const detNameChar = (c: number): boolean => (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a)
  || c === 0x2e || c === 0x2d || c === 0x5f || c === 0x130 || c === 0x131;
/** ASCII letters lower-cased, U+0130 and U+0131 read as 'i'; nothing else changed (one code unit for one). */
function detFold(s: string): string {
  let out = '';
  for (const c of s) out += c === ch(0x130) || c === ch(0x131) ? 'i' : c >= 'A' && c <= 'Z' ? c.toLowerCase() : c;
  return out;
}
/** The words that name someone a server can reach, matched anywhere in a hidden participant line's value (the value test
 *  only; the parameter test reads 'mailto:' alone). */
const DET_WORDS: readonly string[] = ['mailto:', 'urn:', 'http:', 'https:', 'tel:', 'sip:', 'sips:'];
const DET_OPENING: ReadonlySet<string> = new Set(['"', "'", '<', '(']);

/** D1, the path test: from `v`, after blanks and any of the opening marks '"', "'", '<', '(' in any mix, a '/'. (This
 *  replaces detAngleAddress, whose gap was the blank handling: it never skipped blanks, hidden breaks included, between
 *  an opening mark and what follows; the '@' of a name-and-address form is now the value test's.) */
function detPathFirst(line: string, v: number): boolean {
  let s = v;
  while (s < line.length && (detBlank(line.charCodeAt(s)) || DET_OPENING.has(line[s]!))) s++;
  return line[s] === '/';
}
/** D1, the value test: from `v`, blanks (hidden breaks included) skipped, up to the next hidden break or the end of the
 *  line, an '@' anywhere or a scheme word anywhere (inside words too: `Attendee: turn: left` carries `urn:`). */
function detValueWord(line: string, v: number): boolean {
  let s = v;
  while (s < line.length && detBlank(line.charCodeAt(s))) s++;
  let e = s;
  while (e < line.length && !detBreak(line.charCodeAt(e))) e++;
  const value = detFold(line.slice(s, e));
  return value.includes('@') || DET_WORDS.some((w) => value.includes(w));
}
/** D1: the hidden ORGANIZER or ATTENDEE line whose delimiter is at `d` carries an address. Parameters (delimiter ';'):
 *  between d+1 and COLON (the first ':' outside double quotes, or the end of the line) a hidden break, an '@' or
 *  'mailto:'. FIRST is the first ':' after the name, inside or outside quotes (both are d for a ':' delimiter); without
 *  FIRST no address unless the parameter test fired. Value: detValueWord at FIRST+1. Path: detPathFirst at FIRST+1, or
 *  at COLON+1 when that differs. */
function detCarriesAddress(line: string, d: number, seams: ReadonlySet<number> = NO_SEAMS): boolean {
  let first = -1;
  let colon = -1;
  if (line[d] === ':') {
    first = d;
    colon = d;
  } else {
    let quoted = false;
    for (let p = d + 1; p < line.length; p++) {
      const c = line[p]!;
      if (c === ':' && first < 0) first = p;
      if (c === '"') quoted = !quoted;
      else if (c === ':' && !quoted) {
        colon = p;
        break;
      }
    }
    // To COLON inclusive: a 'mailto:' whose ':' is COLON itself starts inside the parameters.
    const params = line.slice(d + 1, colon < 0 ? line.length : colon + 1);
    for (let p = 0; p < params.length; p++) if (detBreak(params.charCodeAt(p))) return true;
    if (params.includes('@') || detFold(params).includes('mailto:')) return true;
    // F(L): a seam s with d < s <= c (c the terminating ':' or the end of the line) counts like a hidden break.
    const c = colon < 0 ? line.length : colon;
    for (const s of seams) if (s > d && s <= c) return true;
  }
  if (first < 0) return false;
  if (detValueWord(line, first + 1)) return true;
  return detPathFirst(line, first + 1) || (colon >= 0 && colon !== first && detPathFirst(line, colon + 1));
}
/** The hidden lines of one logical line (a line starting after a hidden break inside it): D10 a hidden BEGIN (whatever
 *  follows), D1 a hidden participant line that carries an address, else null. At each hidden break: blanks skipped, a
 *  name (the run of name characters, the part after its last '.'), compared with detFold, optional blanks, then ':' or
 *  ';'. A hidden END, or any other name, is text. */
const NO_SEAMS: ReadonlySet<number> = new Set();
/** The hidden-line tests on one reading of a line (`seams`: none for L; the seams of F(L)): a hidden line starts after
 *  every hidden break once the blanks after it are skipped, and (F(L)) at every seam below the line's length. */
function detHiddenTests(line: string, seams: ReadonlySet<number>): 'D1' | 'D10' | null {
  const starts: number[] = [];
  for (let i = 0; i < line.length; i++) {
    if (!detBreak(line.charCodeAt(i))) continue;
    let k = i + 1;
    while (k < line.length && detBlank(line.charCodeAt(k))) k++;
    starts.push(k);
  }
  for (const s of seams) if (s < line.length) starts.push(s);
  let d1 = false;
  for (const start of starts) {
    let k = start;
    while (k < line.length && detNameChar(line.charCodeAt(k))) k++;
    const run = line.slice(start, k);
    const name = detFold(run.slice(run.lastIndexOf('.') + 1));
    if (name !== 'begin' && name !== 'attendee' && name !== 'organizer') continue;
    while (k < line.length && detBlank(line.charCodeAt(k))) k++;
    if (line[k] !== ':' && line[k] !== ';') continue;
    if (name === 'begin') return 'D10';
    if (detCarriesAddress(line, k, seams)) d1 = true;
  }
  return d1 ? 'D1' : null;
}
/**
 * The fold reading F(L) of a logical line L with its real folds (the offsets where an appended continuation piece began):
 * over L's runs (maximal stretches [a, b) of blanks), a FOLD RUN is one holding a hidden break followed by U+0020 or
 * U+0009, or touched by a real fold p with a <= p <= b; every fold run is removed whole (one pass), every other run kept;
 * a SEAM is recorded where a removed run that held a hidden break stood (its index in F(L)).
 */
export function detFoldReading(line: string, folds: readonly number[]): { text: string; seams: Set<number> } {
  let text = '';
  const seams = new Set<number>();
  for (let i = 0; i < line.length;) {
    if (!detBlank(line.charCodeAt(i))) {
      text += line[i];
      i++;
      continue;
    }
    const a = i;
    while (i < line.length && detBlank(line.charCodeAt(i))) i++;
    const b = i;
    let pair = false;
    let hidden = false;
    for (let j = a; j < b; j++) {
      if (!detBreak(line.charCodeAt(j))) continue;
      hidden = true;
      if (line[j + 1] === ' ' || line[j + 1] === '\t') pair = true;
    }
    if (pair || folds.some((p) => p >= a && p <= b)) {
      if (hidden) seams.add(text.length);
    } else text += line.slice(a, b);
  }
  return { text, seams };
}
/** D10 or D1 on L, else on F(L) (detFoldReading), else null. */
function detHiddenLine(line: string, folds: readonly number[] = []): 'D1' | 'D10' | null {
  const plain = detHiddenTests(line, NO_SEAMS);
  const f = detFoldReading(line, folds);
  const folded = detHiddenTests(f.text, f.seams);
  return plain === 'D10' || folded === 'D10' ? 'D10' : plain ?? folded;
}

/** D9: the parameter cap (MAX_LINE_PARAMETERS) and the two sets of joined names. */
export const DET_PARAMETER_CAP = 100;
const DET_J1: ReadonlySet<string> = new Set(['member', 'delegated-to', 'delegated-from']);
const DET_J2: ReadonlySet<string> = new Set(['type']);
/** D9: the parameter count of one logical line with the joined names `j`, by the specification's four steps (for a
 *  well-formed line, simply its number of parameters). */
function detParamCount(line: string, j: ReadonlySet<string>): number {
  let at = -1;
  for (let i = 0; i < line.length; i++) {
    if (line[i] === ';' || line[i] === ':') {
      at = i;
      break;
    }
  }
  if (at < 0 || line[at] === ':') return 0;
  let last = at;
  let resume = at;
  let count = 0;
  for (;;) {
    const e = line.indexOf('=', resume + 1);
    if (e < 0) return count;
    count++;
    if (e <= last + 1) return count;
    const quoted = line[e + 1] === '"';
    let end = -1;
    if (quoted) {
      end = line.indexOf('"', e + 2);
      if (end < 0) return count;
      if (j.has(line.slice(last + 1, e).toLowerCase())) {
        while (line.startsWith('","', end)) {
          end = line.indexOf('"', end + 3);
          if (end < 0) return count;
        }
      }
    }
    let t = quoted ? end : e + 1;
    while (t < line.length && line[t] !== ';' && line[t] !== ':') t++;
    if (t >= line.length || line[t] === ':') return count;
    last = t;
    resume = quoted ? end : t;
  }
}
/** D9: one logical line is over the cap under either set of joined names. */
export function detOverCap(line: string): boolean {
  return detParamCount(line, DET_J1) > DET_PARAMETER_CAP || detParamCount(line, DET_J2) > DET_PARAMETER_CAP;
}
/** The logical lines of a body: split at LF, a final empty piece dropped, one trailing CR removed from each physical line,
 *  a line that begins with a space or a tab joined to the one before without that character; `bad` when an empty line,
 *  or a continuation line first, occurs (unparseable). `folds[i]`: line i's real folds, the offsets at which each
 *  appended piece began (an empty piece shares the next one's offset). */
function detLogicalLines(body: string): { lines: string[]; folds: number[][]; bad: boolean } {
  const physical = body.split('\n');
  if (physical.length > 1 && physical[physical.length - 1] === '') physical.pop();
  const out: string[] = [];
  const folds: number[][] = [];
  let bad = false;
  for (const raw of physical) {
    const l = raw.endsWith('\r') ? raw.slice(0, -1) : raw;
    if (l === '') bad = true;
    else if (l[0] === ' ' || l[0] === '\t') {
      if (out.length === 0) bad = true;
      else {
        folds[out.length - 1]!.push(out[out.length - 1]!.length);
        out[out.length - 1] += l.slice(1);
      }
    } else {
      out.push(l);
      folds.push([]);
    }
  }
  return { lines: out, folds, bad };
}

/** A participant line's parameters by the RFC 5545 grammar, from `at` (the ';' or ':' after the name): null when they
 *  break it (D5: a name outside [A-Za-z0-9_-] or empty, a missing '=', an unterminated or misplaced quote, a parameter
 *  given twice, a PARTSTAT with more than one value, anything but ':' after the last one); else every parameter (lower-
 *  case name to its values) and the value after the ':'. */
function detParams(line: string, at: number): { params: Map<string, string[]>; value: string } | null {
  const params = new Map<string, string[]>();
  let i = at;
  while (line[i] === ';') {
    i++;
    const start = i;
    while (i < line.length && /[A-Za-z0-9_-]/.test(line[i]!)) i++;
    if (i === start || line[i] !== '=') return null;
    const name = line.slice(start, i).toLowerCase();
    if (params.has(name)) return null;
    i++;
    const values: string[] = [];
    for (;;) {
      if (line[i] === '"') {
        const end = line.indexOf('"', i + 1);
        if (end < 0) return null;
        values.push(line.slice(i + 1, end));
        i = end + 1;
      } else {
        const s = i;
        while (i < line.length && !'";:,'.includes(line[i]!)) i++;
        values.push(line.slice(s, i));
      }
      if (line[i] !== ',') break;
      i++;
    }
    if (name === 'partstat' && values.length !== 1) return null;
    params.set(name, values);
  }
  if (line[i] !== ':') return null;
  return { params, value: line.slice(i + 1) };
}
/** A backslash escape as a TEXT value spells one: a backslash before a backslash, ';', ',', 'n' or 'N'. */
const detEscape = (s: string): boolean => /\\[\\;,nN]/.test(s);

/** D8: an ACTION value that reads EMAIL (trimmed as JavaScript trims, then ASCII only and in any ASCII case). */
const detEmailAction = (v: string): boolean => /^[\x00-\x7f]*$/.test(v.trim()) && v.trim().toUpperCase() === 'EMAIL';

/**
 * The strict shape an outgoing event body holds, by the specification (the old body as the wire carried it; `ctx` gives
 * the tool and an overwrite's snapshot body): its logical lines (detLogicalLines). Then, per logical line and over the
 * component tree its BEGIN and END lines open and close (component names compared in ASCII lower case):
 *  D2 an empty line or a continuation line first; the line has no ';' or ':'; or the text before the first one is empty
 *     or holds a character outside [A-Za-z0-9_.-];
 *  D9 the line is over the parameter cap (detOverCap);
 *  D10 a hidden BEGIN; D1 a hidden participant line that carries an address (detHiddenLine, on the line and on its fold
 *     reading F(L), detFoldReading: a hidden BEGIN or participant rebuilt from pieces by a reader that splits at a hidden
 *     break and then unfolds);
 *  D3 the name holds a '.' and its last segment is ATTENDEE or ORGANIZER;
 *  D4 its last segment is BEGIN or END and the name has a group prefix, or a ';' comes before the ':', or the component
 *     name after the ':' is not [A-Za-z0-9_-]+, or an END names another component than the innermost open one;
 *  D5 an ATTENDEE or ORGANIZER line whose parameters break the grammar (detParams);
 *  D6 on such a line a backslash escape in its PARTSTAT, or in its value when its VALUE parameter is TEXT;
 *  D7 an ATTENDEE or ORGANIZER line in a component named VEVENT that is not a direct child of the VCALENDAR;
 *  D8 an ACTION line (group prefix or not) directly in an open VALARM, at any depth, whose value reads EMAIL: any EMAIL
 *     alarm left in the body the old code wrote (its stripping reads only an alarm's first ungrouped ACTION, and skips
 *     the alarm after each one it removes);
 *  D9S a response (ctx.tool respond) whose snapshot body has a logical line over the cap (the response's own body
 *     holding none of the shapes above).
 * The shape returned: the first of STRICT_SHAPES found (the inspector's order); null when the body holds none.
 */
export function detectStrictShape(body: string, ctx?: DetectContext): Detected | null {
  const { lines: logical, folds, bad } = detLogicalLines(body);
  const found = new Set<StrictShape>();
  if (bad) found.add('D2');
  const stack: string[] = [];
  for (const [li, line] of logical.entries()) {
    if (detOverCap(line)) found.add('D9');
    const hidden = detHiddenLine(line, folds[li]!);
    if (hidden !== null) found.add(hidden);
    const semi = line.indexOf(';');
    const colon = line.indexOf(':');
    const end = semi < 0 ? colon : colon < 0 ? semi : Math.min(semi, colon);
    if (end < 0) {
      found.add('D2');
      continue;
    }
    const name = line.slice(0, end);
    if (name === '' || !/^[A-Za-z0-9_.-]+$/.test(name)) {
      found.add('D2');
      continue;
    }
    const lower = name.toLowerCase();
    const base = lower.slice(lower.lastIndexOf('.') + 1);
    const grouped = lower !== base;
    if (base === 'begin' || base === 'end') {
      const comp = colon < 0 ? '' : line.slice(colon + 1);
      if (grouped || line[end] === ';' || !/^[A-Za-z0-9_-]+$/.test(comp)) found.add('D4');
      const cname = comp.toLowerCase();
      if (base === 'begin') stack.push(cname);
      else {
        if (stack.length === 0 || stack[stack.length - 1] !== cname) found.add('D4');
        stack.pop();
      }
      continue;
    }
    if (base === 'attendee' || base === 'organizer') {
      if (grouped) {
        found.add('D3');
        continue;
      }
      const p = detParams(line, end);
      if (p === null) found.add('D5');
      else {
        const partstat = p.params.get('partstat')?.[0];
        const valueType = p.params.get('value')?.[0];
        if ((partstat !== undefined && detEscape(partstat)) || (valueType !== undefined && valueType.toLowerCase() === 'text' && detEscape(p.value))) found.add('D6');
      }
      if (stack.length > 2 && stack[stack.length - 1] === 'vevent') found.add('D7');
      continue;
    }
    if (base === 'action' && stack[stack.length - 1] === 'valarm' && detEmailAction(colon < 0 ? '' : line.slice(colon + 1))) found.add('D8');
  }
  if (ctx?.tool === 'respond' && ctx.snapshot !== null && detLogicalLines(ctx.snapshot).lines.some(detOverCap)) found.add('D9S');
  for (const s of STRICT_SHAPES) if (found.has(s)) return { shape: s, rule: SHAPE_RULE[s] };
  return null;
}

/** What judging one old run found: requests judged, the refusals (at:route:code:rule), event bodies inspected, and the
 *  findings of the two readings of every body: an inspector refusal the detector does not explain (a DEFECT), a detector
 *  hit the inspector does not refuse (a DEFECT of one of them), and the explained refusals by shape. */
export interface JudgeSummary {
  readonly judged: number; readonly refused: readonly string[]; readonly inspected: number;
  readonly unexplained: readonly string[]; readonly unrefused: readonly string[]; readonly explained: readonly StrictShape[];
}

/**
 * Judges every request the old side sent with the enforcing path's own code, and stores each verdict on the request
 * (RecordedRequest.verdict, what REQUEST_JUDGE answers): the route checker on the request (checkerVerdict); for a write that
 * passes it, the product's handles (handleVerdict: the snapshot binding, the If-Match rule, the backed-up mark, the
 * inspector, the transport, and every redirect hop the old side followed); and the real inspector on every event body
 * the old side sent (inspectorVerdict). Run after BOTH sides ran, so nothing it does can reach a recorded run.
 */
export async function judgeOldSide(old: Rec, detector: Detector = detectStrictShape): Promise<JudgeSummary> {
  const chk = calendarChecker(old.context.hostname);
  const refused: string[] = [];
  const unexplained: string[] = [];
  const unrefused: string[] = [];
  const explained: StrictShape[] = [];
  let inspected = 0;
  for (const q of old.requests) {
    const r = connectorRequestOf(q);
    let v: JudgeVerdict = r === null ? Object.freeze({ refused: true as const, at: 'request' as const, route: null, code: 'route_refused', rule: 'request_malformed' })
      : checkerVerdict(chk, r);
    const earlier = old.requests.slice(0, q.index);
    if (r !== null && !v.refused && (r.route === 'event-create' || r.route === 'event-put' || r.route === 'event-delete')) v = await handleVerdict(chk, r, q, earlier, old.context);
    if (r !== null && q.method === 'PUT' && q.body !== undefined) {
      inspected++;
      // Two readings of the body the wire carried: the real inspector (with the product's inputs) and the independent
      // detector. They must agree: a refusal the detector does not explain, or a detector hit the inspector does not
      // refuse, is a finding (a defect), whatever the comparison of the two sides finds.
      const rule = inspectorVerdict(chk, r, q, earlier, old.context);
      const snap = r.route === 'event-put' ? snapshotGetOf(q, earlier) : null;
      const detected = detector(WIRE_DECODER.decode(enc.encode(q.body)), { tool: old.context.tool, snapshot: snap?.answer?.body ?? null });
      q.inspection = Object.freeze({ rule, detected });
      if (rule !== null && (detected === null || detected.rule !== rule)) {
        unexplained.push(`E#${q.index} ${r.route} refused by the inspector (${rule}); the detector finds ${detected === null ? 'no strict shape' : `${detected.shape} (${detected.rule})`}`);
      } else if (rule === null && detected !== null) {
        unrefused.push(`E#${q.index} ${r.route}: the detector finds ${detected.shape} (${detected.rule}); the inspector approves`);
      } else if (rule !== null && detected !== null) explained.push(detected.shape);
    }
    q.verdict = v;
    if (v.refused) refused.push(`${v.at}:${v.route ?? '-'}:${v.code}:${v.rule}`);
  }
  return { judged: old.requests.length, refused, inspected, unexplained, unrefused, explained };
}

/**
 * THE SEAM for the real request checker: the verdict judgeOldSide stored on the request, computed with the product's own
 * code (the calendar call's compiled checker and option, its handles and their hop re-check, the real inspector), never a
 * model of it written in this file. A request not judged is not refused, so nothing unjudged can be declared.
 */
export const REQUEST_JUDGE: RequestJudge = (req) => req.verdict ?? NOT_REFUSED;

/** A comparison's verdict: no difference, a declared class with the shape it was admitted under, or unclassified. */
export type Verdict = { readonly kind: 'equal' } | { readonly kind: 'declared'; readonly id: DeclaredId; readonly shape: string }
  /** D6b stage 2, the TOOL side only (VITE_DIFF_SIDE=tool): a class of the tool layer's own (toolStage2Class), counted apart. */
  | { readonly kind: 'tool'; readonly id: ToolClassId; readonly shape: string }
  | { readonly kind: 'unclassified'; readonly fields: readonly RecField[] };
/** The tool side's declared classes (toolStage2Class). */
export type ToolClassId = 'D-SCHEMA' | 'D-SCHEMA(id)' | 'D-SCHEMA(order)' | 'D-UNLISTED';
/** A classifier of one comparison: the case, both runs and, where compareCase made one, the control run of the old side
 *  (the same world with the breaker closed or the failing storage call gone; refusedBeforeBreaker). */
export type Classifier = (c: CaseSpec, old: Rec, neu: Rec, control?: Rec | null, evidence?: FixEvidence | null) => Verdict;
/** D6b stage 2: what compareCase ran for a stage-2 class whose trigger the INPUT shows (stage2Class): the new side once more
 *  in the same world with a short, mismatching etag (D-ETAG512). */
export interface FixEvidence { readonly shortEtag: Rec | null; readonly toolCalls: readonly ToolSideCall[] }

const lines = (s: string): string[] => (s === '' ? [] : s.split('\n'));
const sameRequest = (a: RecordedRequest, b: RecordedRequest): boolean => a.method === b.method && a.url === b.url && a.body === b.body
  && a.timeoutMs === b.timeoutMs && a.maxResponseBytes === b.maxResponseBytes && JSON.stringify(a.headers) === JSON.stringify(b.headers)
  && JSON.stringify(a.hops) === JSON.stringify(b.hops);

/** The draws field (Rec.draws): the random draws by kind and the retry waits. */
function drawsText(d: { readonly uuid: number; readonly random: number; readonly bytes: number }, waits: readonly number[]): string {
  return `uuid=${d.uuid} random=${d.random} bytes=${d.bytes} waits=${waits.join(',')}`;
}
/** The old side's draws field before its timeline position `cut`: what a run that stopped there drew. */
function drawsBefore(old: Rec, cut: number): string {
  const d = { uuid: 0, random: 0, bytes: 0 };
  const waits: number[] = [];
  for (const e of old.events.slice(0, cut)) {
    if (e === 'D uuid') d.uuid++;
    else if (e === 'D random') d.random++;
    else if (e.startsWith('D bytes ')) d.bytes += Number(e.slice('D bytes '.length));
    else if (e.startsWith('T wait ')) waits.push(Number(e.slice('T wait '.length)));
  }
  return drawsText(d, waits);
}

/**
 * THE AFTER-STATE RULE of every declared shape. The new side stopped at the old side's timeline position `cut` and did
 * nothing after it, so its after-state must be the world as the old side had it there; the old side went on. So every
 * after-state line must be equal, except (a) the lines of each storage table that one of the old side's storage calls
 * from the cut on changed (observed per call at the world, Rec.stateWrites), (b) the resource lines of every path that
 * an old-side PUT or DELETE wire request from the cut on addressed (as sent, and with '%40' read as '@', as a server that
 * spells '@' both ways stores it), and (c) the clock line when the old side waited after the cut.
 */
export function afterStateExplained(old: Rec, neu: Rec, cut: number): boolean {
  const tables = new Set<string>();
  const paths = new Set<string>();
  let waited = false;
  const wireLine = new Map<string, string>();
  for (const l of lines(old.wire)) if (l.startsWith('W#')) wireLine.set(l.slice(0, l.indexOf(' ')), l);
  for (const e of old.events.slice(Math.max(0, cut))) {
    if (/^S#\d+$/.test(e)) for (const t of old.stateWrites[Number(e.slice(2))] ?? []) tables.add(t);
    else if (e.startsWith('T wait ')) waited = true;
    else if (/^W#\d+$/.test(e)) {
      const m = /^W#\d+ (PUT|DELETE) (\S+) /.exec(wireLine.get(e) ?? '');
      if (m !== null) {
        const p = new URL(m[2]!).pathname;
        paths.add(p);
        paths.add(p.replace(/%40/g, '@'));
      }
    }
  }
  const kept = (l: string): boolean => {
    const t = tableOfLine(l);
    if (t === 'resource') return !paths.has(l.slice(2, l.indexOf(' ', 2)));
    if (t === 'clock') return !waited;
    return !tables.has(t);
  };
  return lines(old.after).filter(kept).join('\n') === lines(neu.after).filter(kept).join('\n');
}

/**
 * The rules the route checker refuses the three legacy request spellings with (C§23.7, R2, R4, R5: path_noncanonical_escape
 * and path_percent_invalid, path_double_encoding, header_value_non_ascii; header_value_control for a C1 character of R5's
 * range). The step keeps those spellings working (C§23.7: settled under decision 41 and the step's no-change rule, with no
 * separate owner decision), so a refusal under one of these rules is the declared class ONLY under a combination of a
 * documented GUARD of those spellings (legacyPathRule's R2 a-e and R4 a-e, headerValueRule's C1 range): the refused
 * request's form (formOf) must be the guard that an independent reading of the request (guardRuleOf, or the C1 test)
 * names, and that guard's rule must be the judge's. Any other refusal under one of these rules is a defect.
 */
export const LEGACY_SPELLING_RULES: ReadonlySet<string> = new Set(['path_noncanonical_escape', 'path_percent_invalid', 'path_double_encoding',
  'header_value_non_ascii', 'header_value_control']);

/** The lines of `s` before the first one that starts with `stop` (all of them when none does). */
function linesBefore(s: string, stop: string): string[] {
  const ls = lines(s);
  const i = ls.findIndex((l) => l.startsWith(stop));
  return i < 0 ? ls : ls.slice(0, i);
}

/** The index of the first old request the new side did not send unchanged (every recorded field and every hop). */
function firstUnsent(old: Rec, neu: Rec): number {
  let k = 0;
  while (k < old.requests.length && k < neu.requests.length && sameRequest(old.requests[k]!, neu.requests[k]!)) k++;
  return k;
}

/**
 * Where the old side's request `k` begins on its timeline: at the start of the DAV client's exchange when request `k` is the
 * exchange's first and the ONLY event between that start and its egress entry is a storage call checkCircuitFor (the
 * circuit check the old client makes before its first request, belonging to that request); otherwise at the egress entry.
 * The enforcing path refuses a request before its client is reached, so it makes no circuit call for it (C§23.7: a refused
 * request never leaves and the circuit is not consulted). No other event is ever excused.
 */
function requestStart(old: Rec, k: number): number {
  const q = old.requests[k]!;
  const entry = old.events.indexOf(`E#${k}`);
  if (entry < 0 || q.exchangeAt < 0 || q.exchangeAt >= entry || old.requests.findIndex((x) => x.exchange === q.exchange) !== k) return entry;
  const window = old.events.slice(q.exchangeAt, entry);
  if (window.length !== 1 || !/^S#\d+$/.test(window[0]!)) return entry;
  return lines(old.state).some((l) => l.startsWith(`${window[0]!} checkCircuitFor(`)) ? q.exchangeAt : entry;
}

/**
 * True when the new side is exactly the old side before old timeline position `cut`, then exactly `e.tail`: its events are
 * the old prefix and the tail; its storage calls are the old side's before the old side's first one from the cut on (none
 * after the cut); its egress lines, wire lines and log lines are exactly `e.egress`, `e.wire` and `e.logs`; its outcome is
 * EXACTLY `e.outcome` (code, detail, message, the tool payload and the rendered error: a literal of EXPECTED_OUTCOMES); its
 * draws are the old side's before the cut; and its after-state is the old side's as the after-state rule allows
 * (afterStateExplained).
 */
function endsExactly(old: Rec, neu: Rec, cut: number, e: {
  readonly tail: readonly string[]; readonly outcome: string; readonly egress: readonly string[]; readonly wire: readonly string[]; readonly logs: readonly string[];
}): boolean {
  if (cut < 0 || neu.events.join(' ') !== [...old.events.slice(0, cut), ...e.tail].join(' ')) return false;
  if (neu.outcome !== e.outcome) return false;
  const firstState = old.events.slice(cut).find((x) => x.startsWith('S#'));
  if (neu.state !== (firstState === undefined ? old.state : linesBefore(old.state, `${firstState} `).join('\n'))) return false;
  if (neu.egress !== e.egress.join('\n') || neu.wire !== e.wire.join('\n') || neu.logLines.join('\n') !== e.logs.join('\n')) return false;
  return neu.draws === drawsBefore(old, cut) && afterStateExplained(old, neu, cut);
}

/** The refusal line the connector handles write for a verdict (logRefusal in src/gateway/handles.ts), byte for byte. */
const refusalLine = (v: { readonly route: string | null; readonly code: string; readonly rule: string }): string => JSON.stringify({
  level: 'warn', event: 'upstream', cid: CID, ...(v.route !== null ? { route: v.route } : {}), code: v.code, reason: v.rule,
});

/** A refusal the declared refusal shapes may admit: refused by the route checker itself (route_refused or host_refused),
 *  never under the request ceiling's rule (that one is D-CAL-CEILING's alone). A rule of the legacy spellings is admitted
 *  here and then only by a guard's combination (combinationOf, formOf). */
function admissibleRefusal(v: JudgeVerdict): v is Extract<JudgeVerdict, { refused: true }> {
  return v.refused && v.at === 'request' && (v.code === 'route_refused' || v.code === 'host_refused') && v.rule !== 'requests_capped';
}
/** The number of log lines on the old side's timeline before position `cut`. */
const linesBeforeCut = (old: Rec, cut: number): number => old.events.slice(0, Math.max(0, cut)).filter((x) => x.startsWith('L#')).length;
/** The storage call indexes among timeline events. */
const stateCallsIn = (events: readonly string[]): number[] => events.filter((e) => /^S#\d+$/.test(e)).map((e) => Number(e.slice(2)));

/**
 * D-CAL-REFUSED, a refused REQUEST (shapes i, ii and iv): the judge refuses (admissibleRefusal) the first old request `k`
 * the new side did not send; the new side sent every earlier request unchanged and nothing from it on; its path came from
 * a source (pathSource) and the combination is on the closed list; the new side is the old side up to that request's start
 * (requestStart), then ends with exactly the one refusal line naming that route, code and rule and exactly the internal
 * error with that reason, and its after-state is the old side's as the after-state rule allows. The breaker check that
 * requestStart excuses must be read-only (the base combination), or it is the combination with 'breaker-reset-deferred'
 * (it changed only the breaker's row: the old client reset a breaker opened under an older credential; the new side,
 * which never reached its client, left it).
 */
export function refusedRequest(old: Rec, neu: Rec, judge: RequestJudge): string | null {
  const k = firstUnsent(old, neu);
  if (k >= old.requests.length || neu.requests.length !== k) return null;
  const q = old.requests[k]!;
  const v = judge(q);
  if (!admissibleRefusal(v)) return null;
  const source = pathSource(old, k, v);
  if (source === null) return null;
  const cut = requestStart(old, k);
  const entry = old.events.indexOf(`E#${k}`);
  const written = stateCallsIn(old.events.slice(Math.max(0, cut), entry)).flatMap((i) => old.stateWrites[i] ?? []);
  if (written.some((t) => t !== 'circuit')) return null;
  const combo = combinationOf(source, v.route, v.rule, written.length > 0 ? 'breaker-reset-deferred' : 'none', formOf(q, v.rule));
  if (combo === null) return null;
  const nL = linesBeforeCut(old, cut);
  return endsExactly(old, neu, cut, {
    tail: [`L#${nL}`, 'END'], outcome: expectedOutcome('internal', v.code),
    egress: linesBefore(old.egress, `E#${k} `), wire: linesBefore(old.wire, `W#${q.wireAt} `),
    logs: [...old.logLines.slice(0, nL), refusalLine(v)],
  }) ? combo.id : null;
}

/** The error the egress raises for a redirect hop the handle's hook refused (src/core/egress.ts), as the recorder writes it. */
const REDIRECT_REJECTED = canon(new BridgeError('upstream_unavailable', { reason: 'redirect_rejected' }));

/**
 * D-CAL-REFUSED, a write's redirect HOP (shape iii): the old side sent request `k` and followed its redirect to hop `j` (in
 * RecordedRequest.hops); the judge's own hop verdict (the product's hop re-check over the old side's recorded request)
 * refuses exactly hop `j` (rule redirect_refused); the new side sent every earlier request unchanged and request `k` itself
 * with exactly the hops before `j`, nothing after, and is the old side up to that hop's wire request, then ends: request
 * `k`'s egress answer is exactly the redirect-rejected error, then exactly the one refusal line, the outcome exactly
 * upstream_unavailable{redirect_rejected}, and the after-state as the rule allows (the old side's write at the hop).
 */
export function refusedHop(old: Rec, neu: Rec, judge: RequestJudge): string | null {
  const k = firstUnsent(old, neu);
  if (k >= old.requests.length || neu.requests.length !== k + 1) return null;
  const a = old.requests[k]!;
  const v = judge(a);
  if (!v.refused || v.at !== 'hop' || v.code !== 'upstream_unavailable' || v.rule !== 'redirect_refused' || v.hop === undefined) return null;
  const j = v.hop;
  if (j < 1 || j >= a.hops.length || !sameRequest({ ...a, hops: a.hops.slice(0, j) }, neu.requests[k]!)) return null;
  const combo = combinationOf('redirect-hop', v.route, v.rule, 'none', null);
  if (combo === null) return null;
  const cut = old.events.indexOf(`W#${a.wireAt + j}`);
  const nL = linesBeforeCut(old, cut);
  return endsExactly(old, neu, cut, {
    tail: [`e#${k}!`, `L#${nL}`, 'END'], outcome: expectedOutcome('upstream_unavailable', 'redirect_rejected'),
    egress: [...linesBefore(old.egress, `e#${k} `), `e#${k} -> throws ${REDIRECT_REJECTED}`], wire: linesBefore(old.wire, `W#${a.wireAt + j} `),
    logs: [...old.logLines.slice(0, nL), refusalLine(v)],
  }) ? combo.id : null;
}

/**
 * D-CAL-REFUSED before a BREAKER that answered first (shapes i and ii, combinations 'breaker-open' and
 * 'breaker-check-failed'): a consequence of refusing before the transport. The old side never sent its request: its
 * client's breaker check (one storage call, checkCircuitFor, before the client's first request) answered first, with the
 * breaker open (circuit_open) or failing (the bare internal error or internal{state_method_missing}); the new side,
 * which refuses before its client is reached, never asked the breaker. The request is the CONTROL run's (the old side in
 * the same world with the breaker closed, or without the failing storage call: compareCase): its old side is the old
 * run's up to the start of that request's exchange, and the judge refuses that request (admissibleRefusal) under a listed
 * combination. Then: the old run's events from that start on are exactly the breaker check and the end (the check changed
 * no table), its outcome exactly circuit_open, or for a failed check exactly one of the two errors; the new side is the old
 * run up to that start, then exactly the one refusal line and exactly the internal error, with the same after-state.
 */
export function refusedBeforeBreaker(old: Rec, neu: Rec, control: Rec | null, judge: RequestJudge): string | null {
  if (control === null) return null;
  const k = old.requests.length;
  if (firstUnsent(old, neu) !== k || neu.requests.length !== k || control.requests.length <= k) return null;
  for (let i = 0; i < k; i++) if (!sameRequest(old.requests[i]!, control.requests[i]!)) return null;
  const x = control.requests[k]!;
  const cut = x.exchangeAt;
  if (cut < 0 || control.requests.findIndex((q) => q.exchange === x.exchange) !== k) return null;
  if (old.events.slice(0, cut).join(' ') !== control.events.slice(0, cut).join(' ')) return null;
  const tail = old.events.slice(cut);
  if (tail.length !== 2 || !/^S#\d+$/.test(tail[0]!) || tail[1] !== 'END') return null;
  const n = Number(tail[0]!.slice(2));
  if (!lines(old.state).some((l) => l.startsWith(`S#${n} checkCircuitFor(`)) || (old.stateWrites[n] ?? []).length > 0) return null;
  const failed = lines(old.state).some((l) => l.startsWith(`s#${n} <- `));
  const breaker = !failed && old.outcome === expectedOutcome('circuit_open', null) ? 'breaker-open'
    : failed && (old.outcome === expectedOutcome('internal', null) || old.outcome === expectedOutcome('internal', 'state_method_missing')) ? 'breaker-check-failed' : null;
  if (breaker === null) return null;
  const v = judge(x);
  if (!admissibleRefusal(v)) return null;
  const source = pathSource(control, k, v);
  const combo = source === null ? null : combinationOf(source, v.route, v.rule, breaker, formOf(x, v.rule));
  if (combo === null) return null;
  const nL = linesBeforeCut(old, cut);
  return endsExactly(old, neu, cut, {
    tail: [`L#${nL}`, 'END'], outcome: expectedOutcome('internal', v.code), egress: lines(old.egress), wire: lines(old.wire),
    logs: [...old.logLines.slice(0, nL), refusalLine(v)],
  }) ? combo.id : null;
}

/**
 * D-CAL-REFUSED after the call's DEADLINE passed (shapes i and ii, sub-shape 'deadline-passed'): the order of two checks.
 * The old DAV client tests the deadline (Date.now() >= deadlineAt, or the call's signal aborted) at the very start of
 * each exchange, before its breaker check and before any request; the enforcing path checks the request first (h.http
 * step 1) and the deadline only at step 8, after every check passed. So when the deadline has passed and the next
 * request is one the checker refuses, the old side answered upstream_unavailable{deadline} without a trace and the new
 * side internal{route_refused} with its refusal line. Independent conditions (none read from the new side): the old run
 * recorded that the deadline passed (Rec.deadlinePassedAt: the budget was 0 at the start, the deadline fault moved the
 * clock past it, the aborted fault aborted the signal, or a retry wait moved the clock past it) at or before the start
 * of the exchange the CONTROL run (the old side in the same world without that: compareCase) began for request `k`; the
 * old run is the control run up to that start, its events from there are exactly the end, its outcome exactly
 * upstream_unavailable{deadline}; the judge refuses the control run's request `k` (admissibleRefusal) under a listed
 * combination; and the new side is the old side up to that start, then exactly the one refusal line and the error.
 */
export function refusedAfterDeadline(old: Rec, neu: Rec, control: Rec | null, judge: RequestJudge): string | null {
  if (control === null || old.deadlinePassedAt < 0) return null;
  const k = old.requests.length;
  if (firstUnsent(old, neu) !== k || neu.requests.length !== k || control.requests.length <= k) return null;
  for (let i = 0; i < k; i++) if (!sameRequest(old.requests[i]!, control.requests[i]!)) return null;
  const x = control.requests[k]!;
  const cut = x.exchangeAt;
  if (cut < 0 || old.deadlinePassedAt > cut || control.requests.findIndex((q) => q.exchange === x.exchange) !== k) return null;
  if (old.events.slice(0, cut).join(' ') !== control.events.slice(0, cut).join(' ') || old.events.slice(cut).join(' ') !== 'END') return null;
  if (old.outcome !== expectedOutcome('upstream_unavailable', 'deadline')) return null;
  const v = judge(x);
  if (!admissibleRefusal(v)) return null;
  const source = pathSource(control, k, v);
  const combo = source === null ? null : combinationOf(source, v.route, v.rule, 'deadline-passed', formOf(x, v.rule));
  if (combo === null) return null;
  const nL = linesBeforeCut(old, cut);
  return endsExactly(old, neu, cut, {
    tail: [`L#${nL}`, 'END'], outcome: expectedOutcome('internal', v.code), egress: lines(old.egress), wire: lines(old.wire),
    logs: [...old.logLines.slice(0, nL), refusalLine(v)],
  }) ? combo.id : null;
}

/** Where the path of a refused request came from (D-CAL-REFUSED's shapes): (i) the home the old side had cached, (ii) an
 *  id the client passed, (iv) the home listing the server answered earlier in the same call; (iii) a write's redirect hop;
 *  and, for a refused If-Match header, the entity tag the server answered on the call's snapshot GET ('server-etag'). */
export type PathSource = 'cached-home' | 'client-id' | 'server-listing' | 'redirect-hop' | 'server-etag';
/** What the old side's breaker or deadline did around a refused first request (D-CAL-REFUSED's sub-shapes). */
export type BreakerSub = 'none' | 'breaker-open' | 'breaker-check-failed' | 'breaker-reset-deferred' | 'deadline-passed';

/** The text of each `<...href>` of a multistatus answer, XML-unescaped, as a path (an absolute href by its path). */
function hrefPaths(xml: string): string[] {
  const out: string[] = [];
  for (const m of xml.matchAll(/<(?:[A-Za-z][\w.-]*:)?href>([^<]*)<\/(?:[A-Za-z][\w.-]*:)?href>/g)) {
    const href = m[1]!.trim().replace(/&#(\d+);/g, (_x, d: string) => String.fromCodePoint(Number(d)))
      .replace(/&#x([0-9A-Fa-f]+);/g, (_x, h: string) => String.fromCodePoint(parseInt(h, 16)))
      .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&');
    out.push(href.startsWith('/') ? href : (/^https:\/\/[^/]+(\/.*)$/.exec(href)?.[1] ?? href));
  }
  return out;
}

// ---------------------------------------------------------------------------------------------------------------------
// The independent reading of a refused request's FORM: which name shape, or which documented guard of the legacy
// spellings, a refusal is about. Written from the doc comments of legacyPathRule and headerValueRule
// (src/gateway/routes.ts) and the route declaration's item and collection patterns, never by calling them; a refusal is
// admitted only when this reading and the judge's rule agree (combinationOf).

/** The documented guards of the legacy spellings: R2 a-e (a stray byte, rule path_percent_invalid), R4 a-e (an escaped
 *  '%', rule path_double_encoding), and R5's C1 range (a C1 control character in an If-Match value, rule
 *  header_value_control). */
export type GuardRule = 'R2a' | 'R2b' | 'R2c' | 'R2d' | 'R2e' | 'R4a' | 'R4b' | 'R4c' | 'R4d' | 'R4e' | 'R5c1';
const GUARD_RULE_OF: Readonly<Record<string, readonly string[]>> = Object.freeze({
  path_percent_invalid: ['R2a', 'R2b', 'R2c', 'R2d', 'R2e'], path_double_encoding: ['R4a', 'R4b', 'R4c', 'R4d', 'R4e'], header_value_control: ['R5c1'],
});
/** The closed list of dot-like code points ('.', fullwidth, small, one-dot, two-dot leader, ellipsis, ideographic stops). */
const GUARD_DOTS: ReadonlySet<number> = new Set([0x2e, 0xff0e, 0xfe52, 0x2024, 0x2025, 0x2026, 0x3002, 0xff61]);
/** A segment a normalizing server reads as a dot segment: before any ';', only dot-like code points and spaces, at least
 *  one dot-like code point. */
function guardDotLike(s: string): boolean {
  let dots = 0;
  for (const c of s) {
    const v = c.codePointAt(0)!;
    if (v === 0x3b) break;
    if (GUARD_DOTS.has(v)) dots++;
    else if (v !== 0x20) return false;
  }
  return dots > 0;
}
/** The length of the shortest-form UTF-8 sequence at bytes[i], or 0 when none begins there. */
function guardSeq(b: readonly number[], i: number): number {
  const b0 = b[i]!;
  if (b0 < 0x80) return 1;
  const n = b0 >= 0xc2 && b0 <= 0xdf ? 2 : b0 >= 0xe0 && b0 <= 0xef ? 3 : b0 >= 0xf0 && b0 <= 0xf4 ? 4 : 0;
  if (n === 0 || i + n > b.length) return 0;
  const lo = b0 === 0xe0 ? 0xa0 : b0 === 0xf0 ? 0x90 : 0x80;
  const hi = b0 === 0xed ? 0x9f : b0 === 0xf4 ? 0x8f : 0xbf;
  for (let k = 1; k < n; k++) if (b[i + k]! < (k === 1 ? lo : 0x80) || b[i + k]! > (k === 1 ? hi : 0xbf)) return 0;
  return n;
}
/** The length a lead byte announces (C2-DF 2, E0-EF 3, F0-F4 4; any other byte 1). */
const guardAnnounced = (x: number): number => (x >= 0xf0 && x <= 0xf4 ? 4 : x >= 0xe0 && x <= 0xef ? 3 : x >= 0xc2 && x <= 0xdf ? 2 : 1);
/** Bytes read with every stray byte dropped (`announced`: with the bytes it announces too). */
function guardRead(b: readonly number[], announced: boolean): string {
  const valid: number[] = [];
  for (let i = 0; i < b.length;) {
    const n = guardSeq(b, i);
    if (n === 0) {
      i += announced ? guardAnnounced(b[i]!) : 1;
      continue;
    }
    for (let k = 0; k < n; k++) valid.push(b[i + k]!);
    i += n;
  }
  return new TextDecoder().decode(new Uint8Array(valid));
}
const guardHex = (x: number | undefined): number => (x === undefined ? -1 : x >= 0x30 && x <= 0x39 ? x - 0x30 : x >= 0x41 && x <= 0x46 ? x - 0x37
  : x >= 0x61 && x <= 0x66 ? x - 0x57 : -1);
/** Empty or spaces only before any ';'. */
const guardBlankHead = (s: string): boolean => s.split(';')[0]!.split(' ').join('') === '';

/**
 * The documented guard of the legacy path spellings that refuses `pathname` (an ASCII pathname whose every '%' starts an
 * escape), read from legacyPathRule's doc comment; null when none does. On the bytes the pathname names:
 *  R2 at a stray byte (one that begins no valid UTF-8 sequence): a, it is C0, C1 or F5-FF; b, E0 then 80-9F, or F0 then
 *  80-8F; c, the code point a length-trusting decoder computes from it (the lead's low bits and the low six bits of each
 *  announced byte) is '.', '/' or '\'; then, per segment holding a stray byte: d, with the strays dropped, empty or
 *  spaces only before any ';', or dot-like; e, with the strays and their announced bytes dropped, dot-like (also any
 *  segment of the whole path read so);
 *  R4 at each '%' byte (an escaped '%'): b, then 'u' or 'U'; a, then two hex digits naming a character outside printable
 *  ASCII or one of '/', '.', '\', '%'; c, otherwise when the next byte is a stray, or it is a hex digit and the one after
 *  it a stray; d, otherwise when the bytes after it, decoded again, begin with 'u'/'U' or with two hex digits; then e, a
 *  segment holding a '%', decoded again (each escape the a-rule accepts its byte), with strays dropped empty or spaces
 *  only before ';' or dot-like, or with strays and announced bytes dropped dot-like; and e across segments, when the path
 *  holds a '%' and a stray byte: the whole path decoded again, read with strays and announced bytes dropped, split at
 *  '/', with a dot-like segment (`/123/calendars/%F1%2541/a..%3Bx.ics` reads `..;x.ics`).
 */
export function guardRuleOf(pathname: string): GuardRule | null {
  const b: number[] = [];
  for (let i = 0; i < pathname.length; i++) {
    if (pathname[i] === '%') {
      b.push(parseInt(pathname.slice(i + 1, i + 3), 16));
      i += 2;
    } else b.push(pathname.charCodeAt(i));
  }
  // R2, in byte order: a segment's d and e when it ends, a stray's a, b and c where it stands.
  let segStart = 0;
  let strayInSegment = false;
  let stray = false;
  for (let i = 0; i <= b.length;) {
    if (i === b.length || b[i] === 0x2f) {
      if (strayInSegment) {
        const seg = b.slice(segStart, i);
        const stripped = guardRead(seg, false);
        if (guardBlankHead(stripped) || guardDotLike(stripped)) return 'R2d';
        if (guardDotLike(guardRead(seg, true))) return 'R2e';
      }
      segStart = i + 1;
      strayInSegment = false;
      i++;
      continue;
    }
    const len = guardSeq(b, i);
    if (len > 0) {
      i += len;
      continue;
    }
    const x = b[i]!;
    const next = b[i + 1];
    if (x === 0xc0 || x === 0xc1 || x >= 0xf5) return 'R2a';
    if ((x === 0xe0 && next !== undefined && next >= 0x80 && next <= 0x9f) || (x === 0xf0 && next !== undefined && next >= 0x80 && next <= 0x8f)) return 'R2b';
    // c: the length-trusting decoder's code point (it reads the announced bytes whatever they are, a '/' included).
    const n = guardAnnounced(x);
    if (n > 1 && i + n <= b.length) {
      let cp = n === 2 ? x & 0x1f : n === 3 ? x & 0x0f : x & 0x07;
      for (let k = 1; k < n; k++) cp = cp * 64 + (b[i + k]! & 0x3f);
      if (cp === 0x2e || cp === 0x2f || cp === 0x5c) return 'R2c';
    }
    strayInSegment = true;
    stray = true;
    i++;
  }
  if (stray && guardRead(b, true).split('/').some(guardDotLike)) return 'R2e';
  const again = (j: number): readonly [number, number] => {
    const hi = b[j] === 0x25 ? guardHex(b[j + 1]) : -1;
    const lo = hi >= 0 ? guardHex(b[j + 2]) : -1;
    return lo >= 0 ? [hi * 16 + lo, j + 3] : [b[j]!, j + 1];
  };
  for (let i = 0; i < b.length; i++) {
    if (b[i] !== 0x25) continue;
    const c1 = b[i + 1];
    if (c1 === 0x75 || c1 === 0x55) return 'R4b';
    const hi = guardHex(c1);
    const lo = guardHex(b[i + 2]);
    if (hi >= 0 && lo >= 0) {
      const v = hi * 16 + lo;
      if (v < 0x20 || v > 0x7e || v === 0x2f || v === 0x2e || v === 0x5c || v === 0x25) return 'R4a';
    } else if ((c1 !== undefined && guardSeq(b, i + 1) === 0) || (hi >= 0 && b[i + 2] !== undefined && guardSeq(b, i + 2) === 0)) {
      return 'R4c';
    } else if (i + 1 < b.length) {
      const [first, next] = again(i + 1);
      if (first === 0x75 || first === 0x55) return 'R4d';
      if (guardHex(first) >= 0 && next < b.length && guardHex(again(next)[0]) >= 0) return 'R4d';
    }
  }
  for (let s = 0; s < b.length;) {
    let e = s;
    while (e < b.length && b[e] !== 0x2f) e++;
    if (b.slice(s, e).includes(0x25)) {
      const twice: number[] = [];
      for (let j = s; j < e;) {
        const [c, next] = again(j);
        twice.push(c);
        j = next;
      }
      const stripped = guardRead(twice, false);
      if (guardBlankHead(stripped) || guardDotLike(stripped) || guardDotLike(guardRead(twice, true))) return 'R4e';
    }
    s = e + 1;
  }
  // e across segments: when the path holds an escaped '%' and a stray byte, its whole second decoding (an escape never
  // spans a '/'), read with each stray byte and the bytes it announces dropped, may not have a dot-like segment (an empty
  // or spaces-only one is not refused here).
  if (stray && b.includes(0x25)) {
    const twice: number[] = [];
    for (let j = 0; j < b.length;) {
      const [c, next] = again(j);
      twice.push(c);
      j = next;
    }
    if (guardRead(twice, true).split('/').some(guardDotLike)) return 'R4e';
  }
  return null;
}

/** The FORM of a refused request (what a combination is about), read from the request alone: for a header rule, 'c1-etag'
 *  when its If-Match value holds a C1 control character (U+0080-U+009F); for a guard's rule, the guard (guardRuleOf); for
 *  path_encoded_control, 'encoded-control' when the path holds an escape of a control character; for path_unmatched, by
 *  the path's segments: 'other-home' (not under /<n>/calendars/), 'dot-calendar' (the calendar segment starts with '.'),
 *  'nested' (a collection inside a calendar, or an item one level deeper), 'dot-item' (the item starts with '.'). Null
 *  for anything else. */
export function formOf(q: RecordedRequest, rule: string): string | null {
  const path = /^https:\/\/[^/]+(\/[^?]*)/.exec(q.url)?.[1] ?? '';
  if (rule.startsWith('header_')) {
    const v = q.headers.find(([k]) => k.toLowerCase() === 'if-match')?.[1] ?? '';
    return rule === 'header_value_control' && /[\x80-\x9f]/.test(v) && !/[\x00-\x08\x0a-\x1f\x7f]/.test(v) ? 'c1-etag' : null;
  }
  const guards = GUARD_RULE_OF[rule];
  if (guards !== undefined) {
    const g = guardRuleOf(path);
    return g !== null && guards.includes(g) ? g : null;
  }
  if (rule === 'path_encoded_control') return /%(?:[01][0-9A-Fa-f]|7[Ff])/.test(path) ? 'encoded-control' : null;
  if (rule !== 'path_unmatched') return null;
  if (!path.startsWith(HOME)) return 'other-home';
  const parts = path.slice(HOME.length).split('/');
  if (parts[0]!.startsWith('.')) return 'dot-calendar';
  if (parts.length > 2 && parts.slice(1).some((p) => p !== '')) return 'nested';
  if (parts.length === 2 && parts[1]!.startsWith('.')) return 'dot-item';
  return null;
}

/**
 * Where the old side's request `k` (refused by verdict `v`) took its path from, in this order: a redirect hop (the
 * verdict is the hop re-check's); the CACHED HOME (it is the call's first request and its URL is the listing URL of the
 * home the run's cache held); the SERVER'S LISTING (its path is an href of a home listing the server answered, 207, earlier
 * in this call); a CLIENT ID (its path is the path of an id in the tool input, or an event id's calendar). For a refused
 * header (a rule header_*), the SERVER'S ETAG when the request's If-Match value is exactly the entity tag the server
 * answered on this call's snapshot GET of the same URL. Null for any other source: no declared shape then.
 */
function pathSource(old: Rec, k: number, v: JudgeVerdict): PathSource | null {
  if (v.refused && v.at === 'hop') return 'redirect-hop';
  const q = old.requests[k]!;
  if (v.refused && v.rule.startsWith('header_')) {
    const ifMatch = q.headers.find(([h]) => h.toLowerCase() === 'if-match')?.[1];
    const get = snapshotGetOf(q, old.requests.slice(0, k));
    return ifMatch !== undefined && get?.answer?.etag === ifMatch ? 'server-etag' : null;
  }
  const path = /^https:\/\/[^/]+(\/.*)$/.exec(q.url)?.[1] ?? '';
  if (k === 0 && old.origin.cachedHomeUrl !== null && q.url === old.origin.cachedHomeUrl) return 'cached-home';
  const listed = old.requests.slice(0, k).filter((x) => routeOf(x.method, x.url, x.headers, x.body) === 'home-list' && x.answer?.status === 207)
    .flatMap((x) => hrefPaths(x.answer!.body));
  if (listed.includes(path)) return 'server-listing';
  if (old.origin.clientPaths.includes(path)) return 'client-id';
  return null;
}

/** One admitted combination of D-CAL-REFUSED: its id, its shape (i to v), the path's source, the route and rule the
 *  product refuses with, the refused request's FORM (formOf; '-' for a redirect hop), what the old side's breaker or
 *  deadline did, and one sentence for the class's reason text. */
export interface RefusedCombination {
  readonly id: string; readonly shape: 'i' | 'ii' | 'iii' | 'iv' | 'v'; readonly source: PathSource; readonly route: string; readonly rule: string;
  readonly form: string; readonly breaker: BreakerSub; readonly sentence: string;
}
/** A combination; its id is `shape:route:rule`, then `:form` when `named` (the combinations added after the first
 *  declaration name their form; the earlier ids are kept), then `:breaker` unless none. */
const combo = (shape: RefusedCombination['shape'], source: PathSource, route: string, rule: string, form: string, breaker: BreakerSub, sentence: string,
  named = false): RefusedCombination => Object.freeze({
  id: `${shape}:${route}:${rule}${named ? `:${form}` : ''}${breaker === 'none' ? '' : `:${breaker}`}`, shape, source, route, rule, form, breaker, sentence,
});
/** The names a guard combination's sentence gives as its example, and what the guard is about. */
const GUARD_EXAMPLES: Readonly<Record<string, string>> = Object.freeze({
  R2a: 'a stray byte C0, C1 or F5-FF (x%C0y.ics)', R2b: 'an overlong lead E0 80-9F or F0 80-8F (x%E0%80y.ics)',
  R2c: 'a stray lead whose length-trusting decoding is \'.\', \'/\' or \'\\\' (a%E0@.ics)', R2d: 'a segment that is empty, spaces or dot-like once its stray bytes are dropped (%20%E9)',
  R2e: 'a segment that is dot-like once its stray bytes and the bytes they announce are dropped (%C2a..)',
  R4a: 'an escaped \'%\' before two hex digits naming \'/\', \'.\', \'\\\', \'%\', a control or a non-ASCII byte (x%252Fy.ics)',
  R4b: 'an escaped \'%\' before \'u\' or \'U\' (x%25u002e.ics)', R4c: 'an escaped \'%\' before a stray byte (x%25%E9.ics)',
  R4d: 'an escaped \'%\' whose followers, decoded again, begin an escape (x%25%2541B.ics, x%254%2542.ics, x%25%2575.ics)',
  R4e: 'a segment holding an escaped \'%\' that decoded twice is dot-like, or empty or spaces before \';\' (%2520..), or a path with an '
    + 'escaped \'%\' and a stray byte whose whole second decoding, the stray bytes dropped with the bytes they announce, has a dot-like '
    + 'segment (/<n>/calendars/%F1%2541/a..%3Bx.ics reads ..;x.ics)',
});
/** A guard combination: a name only that guard refuses, with its source and route. */
const guardCombo = (shape: 'ii' | 'iv', source: PathSource, route: string, guard: GuardRule, what: string): RefusedCombination => {
  const rule = guard.startsWith('R2') ? 'path_percent_invalid' : 'path_double_encoding';
  return combo(shape, source, route, rule, guard, 'none', `(${shape}) ${what} holds ${GUARD_EXAMPLES[guard]!}, which legacyPathRule's guard `
    + `${guard.slice(0, 2)} ${guard.slice(2)} refuses: the old code sent the ${route} request; the new path refuses it, internal{route_refused}, log rule ${rule}.`, true);
};
/**
 * THE CLOSED LIST of D-CAL-REFUSED: every (path source, route, rule, form, breaker) combination the class admits, each
 * counted and pinned apart in both budgets. A refusal under any other combination is unclassified.
 */
export const REFUSED_COMBINATIONS: readonly RefusedCombination[] = Object.freeze([
  combo('i', 'cached-home', 'home-list', 'path_unmatched', 'other-home', 'none', '(i) The home cached from an earlier call has another path shape (/<n>/oldcalendars/): '
    + 'the old code listed it, got 404, dropped the entry and discovered the home again; the new path refuses that listing, the call\'s first '
    + 'request, so the call fails with internal{route_refused}, and since it never drops the entry, so does every call that reads it until '
    + 'the entry expires.'),
  combo('i', 'cached-home', 'home-list', 'path_unmatched', 'other-home', 'breaker-open', '(i) As above with the breaker open: the old code answered circuit_open '
    + 'from its breaker check before that listing; the new path, which refuses before its client is reached, answers internal{route_refused}.'),
  combo('i', 'cached-home', 'home-list', 'path_unmatched', 'other-home', 'breaker-check-failed', '(i) As above with the breaker check failing: the old code '
    + 'answered the internal error of that storage failure; the new path answers internal{route_refused}.'),
  combo('i', 'cached-home', 'home-list', 'path_unmatched', 'other-home', 'breaker-reset-deferred', '(i) As above with a breaker opened under an older '
    + 'credential: the old code\'s check reset it before the listing; the new path leaves it open until the next call that reaches the transport resets it.'),
  combo('ii', 'client-id', 'calendar-probe', 'path_unmatched', 'nested', 'none', '(ii) A client id names a calendar nested inside another (an event id '
    + 'of /<n>/calendars/home/sub/x.ics): the old code probed /<n>/calendars/home/sub/ and answered not_found; the new path refuses the probe, '
    + 'internal{route_refused}.'),
  combo('ii', 'client-id', 'calendar-probe', 'path_unmatched', 'nested', 'breaker-open', '(ii) As above with the breaker open and the probe the call\'s '
    + 'first request: the old code answered circuit_open, the new path internal{route_refused}.'),
  combo('ii', 'client-id', 'calendar-probe', 'path_unmatched', 'nested', 'breaker-check-failed', '(ii) As above with the breaker check failing: the old '
    + 'code answered the internal error of that storage failure, the new path internal{route_refused}.'),
  combo('ii', 'client-id', 'calendar-probe', 'path_unmatched', 'nested', 'breaker-reset-deferred', '(ii) As above with a breaker opened under an older '
    + 'credential: the old code reset it and probed, the new path leaves it until the next call that reaches the transport.'),
  combo('ii', 'client-id', 'event-get', 'path_unmatched', 'dot-item', 'none', '(ii) A client id names an event whose file name starts with a dot '
    + '(.hidden.ics): the old code read it; the new path refuses the read, internal{route_refused}.'),
  combo('ii', 'client-id', 'event-get', 'path_encoded_control', 'encoded-control', 'none', '(ii) A client id names an event whose name holds an encoded control '
    + 'character (a%09b.ics): the old code read it (and an update wrote it); the new path refuses the read, internal{route_refused}.'),
  combo('iii', 'redirect-hop', 'event-create', 'redirect_refused', '-', 'none', '(iii) The server redirected a create to another path, another '
    + 'owner (another calendar), another account\'s home or the contacts host: the old code followed and sent the write there; the new path '
    + 'refuses the hop before sending it, upstream_unavailable{redirect_rejected} (a redirect to the same resource respelled, to another '
    + 'partition or to the entry host is followed on both sides, and one to a foreign host is refused on both by the egress).'),
  combo('iii', 'redirect-hop', 'event-put', 'redirect_refused', '-', 'none', '(iii) The same for an update, a response or the deletion of one '
    + 'occurrence (a PUT over the event read).'),
  combo('iii', 'redirect-hop', 'event-delete', 'redirect_refused', '-', 'none', '(iii) The same for the deletion of a whole event.'),
  combo('iv', 'server-listing', 'events-query', 'path_unmatched', 'dot-calendar', 'none', '(iv) The server lists a calendar whose name starts with a dot '
    + '(/<n>/calendars/.shadow/): the old code queried it with the others; the new path refuses that query (log rule path_unmatched), so the '
    + 'WHOLE listing of events fails with internal{route_refused}.', true),
  combo('iv', 'server-listing', 'events-query', 'path_encoded_control', 'encoded-control', 'none', '(iv) The server lists a calendar whose name holds an encoded '
    + 'control character: the same, the whole listing of events fails.'),
  combo('iv', 'server-listing', 'calendar-probe', 'path_unmatched', 'dot-calendar', 'none', '(iv) Such a dot-named calendar is the default one a create '
    + 'without a calendar id picks from the listing: the old code probed it and created the event there; the new path refuses the probe (log '
    + 'rule path_unmatched) and the create fails with internal{route_refused}.', true),
  combo('ii', 'client-id', 'calendar-probe', 'path_unmatched', 'dot-calendar', 'none', '(ii) A client id names such a dot-named calendar, or an event '
    + 'in one (ids calendar_list_calendars hands out for it): the old code probed the calendar and went on (read, created, updated, deleted or '
    + 'responded there); the new path refuses the probe (log rule path_unmatched), internal{route_refused}.', true),
  combo('i', 'cached-home', 'home-list', 'path_unmatched', 'other-home', 'deadline-passed', '(i) As the first (i) sentence, with the call\'s deadline '
    + 'already passed (or its signal aborted) at that listing: the old client\'s deadline test, which comes first, answered '
    + 'upstream_unavailable{deadline}; the new path\'s request check, which comes before its deadline test, answers internal{route_refused} '
    + '(log rule path_unmatched).'),
  combo('ii', 'client-id', 'calendar-probe', 'path_unmatched', 'nested', 'deadline-passed', '(ii) As the nested-calendar sentence, with the call\'s '
    + 'deadline already passed (or its signal aborted) at that probe: the old code answered upstream_unavailable{deadline}, the new path '
    + 'internal{route_refused} (log rule path_unmatched).'),
  combo('v', 'server-etag', 'event-put', 'header_value_control', 'c1-etag', 'none', '(v) The server\'s entity tag of the event holds a C1 control '
    + 'character (U+0080-U+009F) and the client passes it back: the old code read the event, charged the quota, took the backup and sent the '
    + 'PUT with that If-Match; the new path takes the same quota and backup, then refuses the PUT (log rule header_value_control, which the '
    + 'legacy Latin-1 If-Match spelling keeps refusing for C1), internal{route_refused}.', true),
  ...(['R2a', 'R2b', 'R2c', 'R4a', 'R4b', 'R4c', 'R4d'] as const).map((g) => guardCombo('ii', 'client-id', 'event-get', g,
    'A client id names an event whose file name (as the server listed it, so calendar_list_events lists it on both sides)')),
  guardCombo('ii', 'client-id', 'event-get', 'R4e', 'A client id names an event whose path, its calendar name and file name read together, '
    + '(the calendar\'s probe passes)'),
  ...(['R2d', 'R2e', 'R4e'] as const).map((g) => guardCombo('ii', 'client-id', 'calendar-probe', g,
    'A client id names a calendar, or an event in a calendar, whose name')),
  ...(['R2d', 'R2e', 'R4e'] as const).map((g) => guardCombo('iv', 'server-listing', 'events-query', g,
    'The server lists a calendar whose name (so the WHOLE listing of events fails)')),
]);
function combinationOf(source: PathSource, route: string | null, rule: string, breaker: BreakerSub, form: string | null): RefusedCombination | null {
  return REFUSED_COMBINATIONS.find((x) => x.source === source && x.route === route && x.rule === rule && x.breaker === breaker
    && (x.form === '-' || x.form === form)) ?? null;
}

/**
 * D-CAL-INSPECTED: an event body the old side wrote that the participants inspector refuses, in one of the eight shapes
 * it keeps stricter than the old code. Admitted only when ALL hold: the old side completed the write (its PUT, the first
 * old request the new side did not send, was answered 2xx); the new side sent every earlier request unchanged and made no
 * write request; the judge's run of the product's own handles refuses that write at the inspector (at 'handle') with the
 * rule and code the inspector's refusal produces (unparseable or forbidden_field: internal{inspector_refused};
 * participant_mismatch: gate_refused{participant_mismatch}); the real inspector run alone on the body refuses with that
 * rule; the independent detector finds a strict shape whose rule is that rule; and the new side is the old side up to that
 * write's egress entry (storage calls, requests, wire, log lines, draws: the reading, the gate's decision, the quota charge
 * and, for an update, a response or a deletion of one occurrence, the backup were all made by both), then exactly the one
 * refusal line and exactly that error, with the after-state rule (only the event's stored body and ETag differ, and for a
 * create the resource the old side created). The shape counted is the detector's.
 */
/** The old outcomes (error codes) a server's non-2xx answer to the old write may map to, for D-CAL-INSPECTED's sub-shape
 *  `Dn:old-write-refused:<code>` (a closed list: any other old outcome is unclassified). */
export const OLD_WRITE_REFUSED_CODES: readonly string[] = ['conflict', 'not_found', 'readonly_calendar', 'too_large', 'upstream_unavailable'];
export function inspectedRefusal(old: Rec, neu: Rec, judge: RequestJudge): string | null {
  const k = firstUnsent(old, neu);
  if (k >= old.requests.length || neu.requests.length !== k) return null;
  const q = old.requests[k]!;
  if (q.method !== 'PUT' || q.answer === null) return null;
  const completed = q.answer.status >= 200 && q.answer.status <= 299;
  // The sub-shape `Dn:old-write-refused:<old code>`: the server ANSWERED the old write non-2xx with a real response (one
  // wire request, no redirect, the last request of the old run and the only one of its exchange: no transport fault,
  // breaker, deadline or retry); the old outcome is that error (its code recorded in the key), and the after-state is
  // IDENTICAL on both sides (the server refused the write, so nothing changed).
  let refusedBy: string | null = null;
  if (!completed) {
    if (q.answer.status < 400 || q.hops.length !== 1 || k !== old.requests.length - 1 || old.requests.some((x) => x !== q && x.exchange === q.exchange)) return null;
    const code = /^tool \{"error":\{.*?"code":"([a-z_]+)"/m.exec(old.outcome)?.[1];
    if (code === undefined || !OLD_WRITE_REFUSED_CODES.includes(code) || old.after !== neu.after) return null;
    refusedBy = code;
  }
  const ins = q.inspection;
  if (ins === undefined || ins.rule === null || ins.detected === null || ins.detected.rule !== ins.rule) return null;
  const v = judge(q);
  const code = ins.rule === 'participant_mismatch' ? 'gate_refused' : 'inspector_refused';
  if (!v.refused || v.at !== 'handle' || v.rule !== ins.rule || v.code !== code) return null;
  const cut = requestStart(old, k);
  const nL = linesBeforeCut(old, cut);
  return endsExactly(old, neu, cut, {
    tail: [`L#${nL}`, 'END'], outcome: code === 'gate_refused' ? expectedOutcome('gate_refused', 'participant_mismatch') : expectedOutcome('internal', 'inspector_refused'),
    egress: linesBefore(old.egress, `E#${k} `), wire: linesBefore(old.wire, `W#${q.wireAt} `),
    logs: [...old.logLines.slice(0, nL), refusalLine(v)],
  }) ? (refusedBy === null ? ins.detected.shape : `${ins.detected.shape}:old-write-refused:${refusedBy}`) : null;
}

/**
 * D-CAL-CEILING: the old side made more logical requests in one call than the per-call ceiling (REQUESTS_PER_CALL) in a
 * listing of events; the new side sent every request before the first one over it unchanged and that one not, and is the
 * old side up to it, then exactly the one refusal line {route: events-query, code: route_refused, reason: requests_capped}
 * and exactly internal{route_refused}, with the after-state rule. Any other appearance of the ceiling's rule is
 * unclassified (the other classes never admit it).
 */
export function overCeiling(old: Rec, neu: Rec): string | null {
  const ids = [...new Set(old.requests.map((q) => q.exchange).filter((x) => x > 0))];
  if (ids.length <= REQUESTS_PER_CALL || old.context.tool !== 'list_events') return null;
  const k = old.requests.findIndex((q) => q.exchange === ids[REQUESTS_PER_CALL]);
  if (k < 0 || firstUnsent(old, neu) !== k || neu.requests.length !== k) return null;
  const q = old.requests[k]!;
  const route = routeOf(q.method, q.url, q.headers, q.body);
  if (route !== 'events-query') return null;
  const cut = requestStart(old, k);
  const nL = linesBeforeCut(old, cut);
  return endsExactly(old, neu, cut, {
    tail: [`L#${nL}`, 'END'], outcome: expectedOutcome('internal', 'route_refused'),
    egress: linesBefore(old.egress, `E#${k} `), wire: linesBefore(old.wire, `W#${q.wireAt} `),
    logs: [...old.logLines.slice(0, nL), refusalLine({ route, code: 'route_refused', rule: 'requests_capped' })],
  }) ? 'events-query:requests_capped' : null;
}

/** The real classifier: no difference, a declared class with its shape, or unclassified (which fails a budget). */
export function classify(old: Rec, neu: Rec, judge: RequestJudge | null = REQUEST_JUDGE, control: Rec | null = null): Verdict {
  const fields = REC_FIELDS.filter((f) => old[f] !== neu[f]);
  if (fields.length === 0) return { kind: 'equal' };
  if (judge !== null) {
    const r = refusedRequest(old, neu, judge) ?? refusedHop(old, neu, judge) ?? refusedBeforeBreaker(old, neu, control, judge)
      ?? refusedAfterDeadline(old, neu, control, judge);
    if (r !== null) return { kind: 'declared', id: 'D-CAL-REFUSED', shape: r };
    const s = inspectedRefusal(old, neu, judge);
    if (s !== null) return { kind: 'declared', id: 'D-CAL-INSPECTED', shape: s };
  }
  const t = overCeiling(old, neu);
  if (t !== null) return { kind: 'declared', id: 'D-CAL-CEILING', shape: t };
  return { kind: 'unclassified', fields };
}
/** The real classifier. The stage-2 classes are tried only in compareCase's final pass (`evidence` given), after the
 *  control run, so a comparison the classes above explain with a control run is never taken by them. */
export const realClassifier: Classifier = (c, old, neu, control, evidence) => {
  const v = classify(old, neu, REQUEST_JUDGE, control ?? null);
  return v.kind === 'unclassified' && evidence !== undefined && evidence !== null ? stage2Class(c, old, neu, evidence) ?? v : v;
};

/** The write tools that take an etag (D-ETAG512). */
export const ETAG_TOOLS: ReadonlySet<Tool> = new Set<Tool>(['update_event', 'delete_event', 'respond']);
/** D-ETAG512's trigger, from the input alone. */
export const etagTrigger = (c: CaseSpec): boolean => ETAG_TOOLS.has(c.tool) && etagWidened(inputOf(c).etag);
/** The input of the D-ETAG512 control run: the case with a short etag no server hands out. */
export const shortEtagCase = (c: CaseSpec): CaseSpec => ({ ...c, input: JSON.stringify({ ...inputOf(c), etag: SHORT_NONMATCHING_ETAG }) });
const INVALID_ETAG = `err ${canon(new BridgeError('invalid_input', { field: 'etag' }))}`;

/**
 * D6b stage 2's classes (header): D-ETAG512 and D-FIX-HOME, each recognised from the input or the world by its trigger,
 * tried only where every class above left the comparison unclassified. Null: not one of them.
 */
export function stage2Class(c: CaseSpec, old: Rec, neu: Rec, evidence: FixEvidence | null): Verdict | null {
  const v = fixClass(c, old, neu, evidence);
  // The tool side's own classes come last, so the two fixes' counts are the same on both sides.
  if (v !== null || !TOOL_SIDE || evidence === null || evidence === undefined) return v;
  return toolStage2Class(c, old, neu, evidence.toolCalls);
}
function fixClass(c: CaseSpec, old: Rec, neu: Rec, evidence: FixEvidence | null): Verdict | null {
  if (etagTrigger(c)) {
    if (!old.outcome.startsWith(`${INVALID_ETAG}\n`) || old.state !== '' || old.egress !== '' || old.wire !== '') return null;
    if (neu.requests.some((q) => q.method === 'PUT' || q.method === 'DELETE')) return null;
    if (lines(neu.state).some((l) => /^S#\d+ putBackup\(/.test(l))) return null;
    const ctl = evidence?.shortEtag ?? null;
    if (ctl === null || REC_FIELDS.some((f) => neu[f] !== ctl[f])) return null;
    return { kind: 'declared', id: 'D-ETAG512', shape: `${c.tool}:etag_widened` };
  }
  if (c.state.cache === 'stale-shape' && old.origin.cachedHomeUrl !== null) {
    const home = old.origin.cachedHomeUrl;
    if (neu.requests.some((q) => q.url.startsWith(home) || q.hops.some((h) => h.startsWith(home)))) return null;
    return { kind: 'declared', id: 'D-FIX-HOME', shape: `${c.tool}:cached-home-rediscovered` };
  }
  return scopesClass(c, old, neu);
}

// ----- D-SCOPES: per-scope daily caps (an independent reading of the case's configuration; the contacts harness's class) -----

/** The env variable of each action's account-scope cap (src/core/config.ts names, read here independently). */
const SCOPE_ENV: Readonly<Record<string, { readonly variable: string; readonly max: number }>> = Object.freeze({
  'calendar-writes': { variable: 'LIMIT_CALENDAR_WRITES_PER_DAY', max: 1000 }, deletes: { variable: 'LIMIT_DELETES_PER_DAY', max: 100 },
});
/** The account-scope cap: absent or blank → none; a whole number up to the variable's maximum → that; anything else → 0. */
function envCapOf(c: CaseSpec, action: string): number | null {
  const e = SCOPE_ENV[action];
  const v = e === undefined ? undefined : c.env[e.variable];
  if (e === undefined || v === undefined || v.trim() === '') return null;
  return /^\d+$/.test(v.trim()) && Number(v.trim()) <= e.max ? Number(v.trim()) : 0;
}
/** A tag cap of the declared configuration on the tag the synthesized iCloud account carries (`personal`); null when the
 *  world runs in synthesized mode (no declared configuration) or the tag caps nothing. */
function tagCapOf(c: CaseSpec, action: string): number | null {
  const d = c.declared as { version?: unknown; tags?: Record<string, { policy?: { dailyCaps?: Record<string, unknown> } }> } | null;
  if (d === null || typeof d !== 'object' || d.version !== 1) return null;
  const v = d.tags?.personal?.policy?.dailyCaps?.[action];
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : null;
}
/** D-SCOPES's trigger, from the WORLD: the items the charge of `action` must name when two scopes cap it (the tag's key with
 *  its cap, then the account's own key with its cap), or null (one scope or none: today's single call). */
export function scopeItems(c: CaseSpec, action: string): { readonly key: string; readonly limit: number }[] | null {
  if (c.declared === null) return null;
  const t = tagCapOf(c, action);
  const a = envCapOf(c, action);
  return t === null || a === null ? null : [{ key: `${action}@t:personal`, limit: t }, { key: action, limit: a }];
}
/** The actions an operation charges (a deletion: its own cap first, then the write cap). */
const chargedActions = (c: CaseSpec): readonly string[] => (c.tool === 'delete_event' ? ['deletes', 'calendar-writes']
  : c.tool === 'create_event' || c.tool === 'update_event' || c.tool === 'respond' ? ['calendar-writes'] : []);
/** `"limit":<n>` in the outcome text, also JSON-escaped once (the rendered error holds the tool payload as a string). */
const LIMIT_RE = /("limit":|\\"limit\\":)\d+/g;
/**
 * D-SCOPES (strict): every recorded field equal except (a) each multi-scope charge, where the old consumeQuota(bare key, n,
 * min cap) is exactly one consumeQuotas over scopeItems in that order with amount n; (b) the after-state rows of exactly
 * those quota keys; (c) the outcome in one of two forms decided by a replay of the per-key counts from the world's starting
 * rows (a tag key starts at zero): both refuse with daily_cap_reached and differ only in `limit`, the cap of the first item
 * the replay refuses; or the old side refuses and the new side proceeds where the replay refuses no item (sub-shape
 * old-refused-new-allowed: the new side's records then extend the old side's). Null: not this class.
 */
export function scopesClass(c: CaseSpec, old: Rec, neu: Rec): Verdict | null {
  const multi = chargedActions(c).filter((a) => scopeItems(c, a) !== null);
  if (multi.length === 0) return null;
  const startUsed = (key: string): number => c.state.quotas.find(([k]) => k === key)?.[1] ?? 0;
  const ol = lines(old.state);
  const nl = lines(neu.state);
  let replaced = 0;
  let firstNewRefusal: number | null = null;
  let oldRefused = false;
  for (let i = 0; i < ol.length; i++) {
    const o = ol[i]!;
    const n = nl[i];
    const m = /^S#(\d+) consumeQuota\(\["([a-z-]+)",(\d+),(\d+),"utc-day"\]\)$/.exec(o);
    if (m !== null && multi.includes(m[2]!)) {
      const items = scopeItems(c, m[2]!)!;
      const amount = Number(m[3]);
      const want = `S#${m[1]} consumeQuotas(${JSON.stringify([items.map((x) => ({ key: x.key, amount, limit: x.limit }))])})`;
      if (n !== want || Number(m[4]) !== Math.min(...items.map((x) => x.limit))) return null;
      replaced++;
      const used = (k: string): number => (k === m[2] ? startUsed(k) : 0);
      const refusing = items.find((x) => used(x.key) + amount > x.limit);
      if (refusing !== undefined && firstNewRefusal === null) firstNewRefusal = refusing.limit;
      if (startUsed(m[2]!) + amount > Number(m[4])) oldRefused = true;
      continue;
    }
    if (o !== n) return null;
  }
  if (replaced === 0) return null;
  const sameBut = (f: RecField): boolean => old[f] === neu[f];
  if (old.outcome === neu.outcome || (oldRefused && firstNewRefusal !== null)) {
    if (nl.length !== ol.length || !(['egress', 'wire', 'logs', 'draws', 'timeline'] as const).every(sameBut)) return null;
    const keys = new Set(multi.flatMap((a) => scopeItems(c, a)!.map((x) => x.key)));
    const quotaRow = (l: string): boolean => { const k = /^Q "([^"]*)"/.exec(l)?.[1]; return k !== undefined && [...keys].some((x) => k === x || k.startsWith(`${x}\\u0000`)); };
    const oa = lines(old.after).filter((l) => !quotaRow(l));
    const na = lines(neu.after).filter((l) => !quotaRow(l));
    if (oa.join('\n') !== na.join('\n')) return null;
    if (old.outcome === neu.outcome) return { kind: 'declared', id: 'D-SCOPES', shape: `${multi.join('+')}:per-scope` };
    if (!old.outcome.includes('"code":"daily_cap_reached"') || old.outcome.replace(LIMIT_RE, `$1${firstNewRefusal}`) !== neu.outcome) return null;
    return { kind: 'declared', id: 'D-SCOPES', shape: `${multi.join('+')}:refusal-limit` };
  }
  // The old side refused, the new side proceeds: the replay must refuse no item, and the new records extend the old ones.
  if (!oldRefused || firstNewRefusal !== null || !old.outcome.includes('"code":"daily_cap_reached"')) return null;
  if (!neu.egress.startsWith(old.egress) || !neu.wire.startsWith(old.wire)) return null;
  return { kind: 'declared', id: 'D-SCOPES', shape: `${multi.join('+')}:old-refused-new-allowed` };
}

/** A record with no storage call, request, wire byte or log line. */
const noEffectRec = (r: Rec): boolean => r.state === '' && r.egress === '' && r.wire === '' && r.logs === '' && r.requests.length === 0;
/**
 * D6b stage 2, the tool side's classes, each recognised from the INPUT (the lifted call the tool side recorded) and checked
 * strictly:
 *  - D-SCHEMA: the case made exactly ONE tool-side call and the tool's schema refused its lifted input (route 'schema'; an
 *    input no client can send that the service took as it is); the new side's error is invalid_input naming a field of that
 *    input; it has no effect at all (no storage call, request, wire byte or log line) and reads no clock (its timeline is
 *    END alone). The old side did whatever it did (served, refused later, or read the clock before refusing).
 *  - D-SCHEMA(id): the case made exactly ONE call, through the core ('core'), and the tool layer's id decoding (before any
 *    effect) refused a DECLARED ID FIELD of the lifted input; the new side has no effect and the old side refused with the
 *    SAME error after only reading (no request, no storage write, the same after-state): the refusal moved earlier.
 */
export function toolStage2Class(c: CaseSpec, old: Rec, neu: Rec, calls: readonly ToolSideCall[]): Verdict | null {
  const first = neu.outcome.split('\n')[0]!;
  if (!first.startsWith('err ') || !noEffectRec(neu) || neu.timeline !== 'END') return null;
  // A broken declared config: no binding is visible, so the tool is not listed and the core's step 1 answers bare disabled
  // before anything else (the old services read, or refused a write at its policy).
  if (first === BARE_DISABLED && calls.length === 1 && brokenDeclared(c)) return { kind: 'tool', id: 'D-UNLISTED', shape: c.tool };
  if (schemaRefusal(calls, first) !== null) return { kind: 'tool', id: 'D-SCHEMA', shape: c.tool };
  // The write's binding is read-only (or its op off): the core's step 1 answers disabled{reason} before its schema runs, where
  // the old service validated the input first (invalid_input) and consulted the policy after.
  if (/^err BridgeError:\{"code":"disabled","detail":\{"reason":"(?:read_only|op_disabled)"\}/.test(first) && calls.length === 1 && calls[0]!.route === 'schema'
    && old.outcome.startsWith('err BridgeError:{"code":"invalid_input"')) return { kind: 'tool', id: 'D-SCHEMA(order)', shape: c.tool };
  // (a malformed id: the error names the field alone, no reason such as a cross-account reference)
  if (idRefusal(calls, first) !== null && /"detail":\{"field":"[^"]+"\}/.test(first) && discoveryOnly(old) && sansDiscoveryCache(old.after) === sansDiscoveryCache(neu.after)) {
    return { kind: 'tool', id: 'D-SCHEMA(id)', shape: c.tool };
  }
  return null;
}
/** The old side did nothing but find the home: read-only requests, and of storage only the discovery cache, the circuit
 *  breaker's check and note (no quota, backup, audit or idempotency row). */
const READ_METHODS: ReadonlySet<string> = new Set(['PROPFIND', 'REPORT', 'GET', 'HEAD', 'OPTIONS']);
// (a storage fault the old side met shows as its own line, `s#N <- kind`)
const DISCOVERY_STATE = /^S#\d+ (?:cacheGet|checkCircuitFor|noteAuthFor)\(|^S#\d+ (?:cachePut|cacheDelete)\(\["dav:caldav"|^s#\d+ <- [a-z-]+$/;
const discoveryOnly = (r: Rec): boolean => r.requests.every((q) => READ_METHODS.has(q.method)) && lines(r.state).every((l) => DISCOVERY_STATE.test(l));
/** The after-state without what finding the home changes: the discovery cache, the breaker and account-health rows
 *  (checkCircuitFor, noteAuthFor) and the clock (the retries' waits). The event rows and everything else stay. */
const sansDiscoveryCache = (after: string): string => lines(after)
  .filter((l) => !l.startsWith('C dav:caldav=') && !l.startsWith('K ') && !l.startsWith('KA ') && !l.startsWith('clock=')).join('\n');
/** The declared config of the world is the generator's invalid model (version 2: no binding is visible). */
const brokenDeclared = (c: CaseSpec): boolean => JSON.stringify(c.declared) === JSON.stringify(DECLARED_VARIANTS.find(([l]) => l === 'broken')![1]);
const BARE_DISABLED = `err ${canon(new BridgeError('disabled'))}`;

/** Every shape each class admits: D-CAL-REFUSED's closed combinations, D-CAL-INSPECTED's eight shapes, the ceiling's one;
 *  D6b stage 2: D-ETAG512 per write tool, D-FIX-HOME per tool. */
export const DECLARED_SHAPES: Readonly<Record<DeclaredId, readonly string[]>> = Object.freeze({
  'D-CAL-REFUSED': REFUSED_COMBINATIONS.map((x) => x.id),
  'D-CAL-INSPECTED': [...STRICT_SHAPES, ...STRICT_SHAPES.flatMap((s) => OLD_WRITE_REFUSED_CODES.map((c) => `${s}:old-write-refused:${c}`))],
  'D-CAL-CEILING': ['events-query:requests_capped'],
  'D-ETAG512': [...ETAG_TOOLS].map((t) => `${t}:etag_widened`),
  'D-FIX-HOME': TOOLS.map((t) => `${t}:cached-home-rediscovered`),
  'D-SCOPES': ['calendar-writes', 'deletes', 'deletes+calendar-writes'].flatMap((a) => ['per-scope', 'refusal-limit', 'old-refused-new-allowed'].map((f) => `${a}:${f}`)),
});

/** The declared classes, each with its reason (every shape in one sentence) and its DEFAULT count. */
export const DECLARED_CLASSES: readonly DeclaredClass[] = Object.freeze([
  Object.freeze({
    // D6b: 83 -> 70, the 13 of (i) moved to D-FIX-HOME.
    id: 'D-CAL-REFUSED' as const, pinned: 70,
    reason: 'The old code sent a request, or followed a write\'s redirect to a hop, that the new path refuses with the request checker '
      + 'enforcing. Judged ONLY by the product\'s own code on the old side\'s recorded request (REQUEST_JUDGE: the calendar call\'s '
      + 'compiled checker with its option, and its connector handles with the hop re-check), never by a model of it; a refusal under the '
      + 'ceiling\'s rule is never this class, and one under a rule of the three legacy spellings (LEGACY_SPELLING_RULES) only as a '
      + 'documented guard of those spellings that an independent reading of the request names (guardRuleOf, the C1 test). Every '
      + 'admitted refusal is classified by a CLOSED combination of where the path (or the header value) came from (the cached home, a '
      + 'client id, the server\'s own listing in this call, a redirect hop, the server\'s entity tag), the route, the rule, the refused '
      + 'request\'s form (formOf, read from the request alone: another home, a nested calendar, a dot-named calendar or item, an encoded '
      + 'control character, a guard, a C1 entity tag) and what the old side\'s breaker or deadline did, each pinned apart; any other '
      + 'combination is unclassified. The new side must be the old side up to the refused request\'s start (its egress entry; or the '
      + 'start of the old client\'s exchange when the only event between is that first request\'s breaker check; for a hop, the old '
      + 'side\'s wire request of the hop), then exactly the one refusal line and exactly the error (internal{route_refused} or '
      + 'internal{host_refused}; for a hop the egress answer redirect_rejected and upstream_unavailable{redirect_rejected}), with the '
      + 'old side\'s draws before the cut and the after-state rule (afterStateExplained). The breaker and deadline sub-shapes are '
      + 'consequences of refusing before the transport (a breaker sub-shape, or a deadline that had passed, is judged on a CONTROL run '
      + `of the old side without the breaker or the passed deadline). ${REFUSED_COMBINATIONS.map((x) => `[${x.id}] ${x.sentence}`).join(' ')}`,
  }),
  Object.freeze({
    // D6b D-FIX-ALARM: 162 -> 150 (D8 13 -> 4, D8:old-write-refused:conflict 3 -> 0).
    id: 'D-CAL-INSPECTED' as const, pinned: 150,
    reason: 'The participants inspector refuses an event body the old code wrote (it wrote it and the server stored it), in one of the '
      + 'shapes it keeps stricter than the old code (a deliberate security difference): D1 a hidden line break (U+000D, U+000B, U+000C, '
      + 'U+001C-U+001E, U+0085, U+2028, U+2029) followed by an ORGANIZER or ATTENDEE line that carries an address (an \'@\', or '
      + 'mailto:, urn:, http:, https:, tel:, sip:, sips: anywhere up to the next hidden break, inside words too; a \'/\' after blanks '
      + 'and opening marks; a hidden break, \'@\' or mailto: in its parameters; the letter i also as U+0130 or U+0131), so a display '
      + 'name with a hidden break and `Attendee: x` on a line whose own value is an allowed mailto: address is refused; D10 a hidden '
      + 'BEGIN followed by \':\' or \';\', whatever comes after (`begin: the meeting at ten`; a hidden END stays text). D1 and D10 are '
      + 'read on the line and on its FOLD READING (every run of blanks that holds a hidden break followed by a space or tab, or that '
      + 'a real fold touches, removed whole; a hidden line also starting where such a run with a hidden break stood, and that seam '
      + 'counting as a hidden break in the parameters), so a BEGIN or ATTENDEE rebuilt from pieces by a reader that splits at a '
      + 'hidden break and then unfolds (`ATT` U+2028 SP `ENDEE:mailto:...`) is refused; D9 a line over 100 parameters '
      + '(an update, a response or the deletion of one occurrence of an event holding such a line; the whole event\'s deletion has no '
      + 'body and a read is unaffected); D9S a response over an event holding a line over 100 parameters with one name repeated, which '
      + 'ical.js collapses when it writes the response, so the response\'s own body is under the cap and its snapshot over it; D2 a '
      + 'property name that is empty or holds a character outside [A-Za-z0-9_.-]; D3 an ATTENDEE or ORGANIZER with a group prefix; D4 a '
      + 'BEGIN or END with a group prefix or parameters, or naming a component outside [A-Za-z0-9_-] (or an END naming another '
      + 'component: ical.js rewrites that one, so no written body holds it); D5 participant parameters outside the RFC 5545 grammar '
      + '(written bodies reach it by a parameter name outside [A-Za-z0-9_-]; ical.js rewrites a duplicated parameter, a two-valued '
      + 'PARTSTAT and a stray quote); D6 a backslash escape in a VALUE=TEXT participant\'s value (one in a PARTSTAT ical.js rewrites); '
      + 'D7 an ORGANIZER or ATTENDEE in a VEVENT that is not a direct child of the VCALENDAR; D8 an EMAIL alarm left in the body the old '
      + 'code wrote (its stripping, the shared stripEmailAlarms, reads only an alarm\'s first ungrouped ACTION and skips the alarm right '
      + 'after each one it removes: a later EMAIL action, a grouped one, or the second of two adjacent EMAIL alarms; EMAIL alarms '
      + 'separated by another alarm are all stripped). D1 to D6, D9 and D10 are internal{inspector_refused} with log rule unparseable, '
      + 'D7 gate_refused{participant_mismatch} with rule participant_mismatch, D8 internal{inspector_refused} with rule forbidden_field, '
      + 'D9S internal{inspector_refused} with rule body_mismatch. Sub-shape Dn:old-write-refused:<old code>: the old code sent a body '
      + 'in shape Dn and the server refused the write with a real non-2xx answer (one attempt, no redirect, the call\'s last request; '
      + 'e.g. 412 -> conflict, the old code in the key); the new path refuses the body before sending, with Dn\'s error and log rule, '
      + 'and the after-state is identical on both sides; a caller\'s retry with a fresh entity tag would be refused by the inspector '
      + 'anyway, so the difference is only which refusal is seen first. Otherwise admitted ONLY when the old side completed the write; the judge\'s run of the product\'s handles '
      + 'refuses it at the inspector with that rule; the real inspector alone refuses the body with that rule; the independent detector '
      + '(detectStrictShape) finds the shape; and the new side is the old side up to the write (the reading, the gate decision, the '
      + 'quota charge and the backup made by both), then exactly the one refusal line and exactly the error. Only the event\'s stored '
      + 'body and ETag differ afterwards (for a create, the resource the old side created). Counted by the detector\'s shape.',
  }),
  Object.freeze({
    id: 'D-CAL-CEILING' as const, pinned: 1,
    reason: 'More logical requests in one call than the per-call ceiling (REQUESTS_PER_CALL): a listing of events over a home of more '
      + 'than 996 event calendars (four discovery requests and one query per calendar). The old side made every query and answered; '
      + 'the new side sends every request before the first one over the ceiling unchanged, then refuses that one: exactly the one '
      + 'refusal line {route events-query, code route_refused, reason requests_capped} and exactly internal{route_refused}, with the '
      + 'after-state rule. Any other appearance of the rule requests_capped is unclassified.',
  }),
  Object.freeze({
    id: 'D-ETAG512' as const, pinned: 13,
    reason: 'D6b widened the etag argument from 256 to 512 characters (plan section 2, calendar_update_event, calendar_delete_event, '
      + 'calendar_respond). Recognised from the INPUT alone: an etag of 257 to 512 characters without a control character. The old '
      + 'side answers exactly invalid_input{etag} with no storage call, egress or wire request; the new side proceeds as for any '
      + 'other etag that names no version: it sends no PUT or DELETE and takes no backup, and its records equal, field for field, '
      + 'those of the new side in the same world with a short etag no server hands out (stage2Class). A write in such a case is a '
      + 'defect, not a member of the class.',
  }),
  Object.freeze({
    id: 'D-FIX-HOME' as const, pinned: 13,
    reason: 'D6b D-FIX-HOME (src/protocols/dav/connector-io.ts withHomeVia): a cached home the route checker refuses (the world\'s '
      + 'cache holds a home of another path shape, \'stale-shape\') is dropped and the home discovered once, as the old code did '
      + 'after the server\'s 404; before the fix the new path answered internal{route_refused} (D-CAL-REFUSED (i)). Recognised from '
      + 'the world; the new side never sends a request under that home. Sound by the revert-and-count method: with the fix\'s '
      + 'hunk reverted every such comparison is D-CAL-REFUSED (i) and none is unclassified; with it, every difference of these '
      + 'comparisons is here and no other comparison changes.',
  }),
  Object.freeze({
    id: 'D-SCOPES' as const, pinned: 0,
    reason: 'D6b multi-scope quotas (the same class as the contacts comparison\'s): in a world whose declared configuration caps an '
      + 'action on the tag AND whose environment caps it on the account, the new side charges one consumeQuotas over both scopes '
      + '(tag key, then account key) where the old side called consumeQuota with the collapsed minimum. Recognised from the WORLD '
      + '(an independent reading of the configuration); strict: every other record equal, the outcome equal or differing only in the '
      + '`limit` of the first scope a replay of the counts refuses, or old-refused-new-allowed where the replay refuses no item. '
      + 'None occurs in the DEFAULT budget (the random seeds of the FULL budget reach it).',
  }),
]);
// =====================================================================================================================
// Statistics and the comparison

/** The most logical requests each tool may make in one call, as read from the old code (fan-out keys of fanOutKey). */
export const PLAN_FAN_OUT: Readonly<Record<string, number>> = Object.freeze({
  list_calendars: 4, 'list_events:discovery': 4, get_event: 4, 'create_event:calendarId': 5, 'create_event:default': 7,
  update_event: 6, 'delete_event:this': 6, respond: 6, 'delete_event:all': 5,
});

/** What one budget saw: comparisons per tool and shape, the old side's outcomes, successes, errors and log events, the
 *  faults that fired, the declared and unclassified differences, and the fan-out of the old side's calls. */
export class Stats {
  comparisons = 0;
  readonly perTool = new Map<string, number>();
  readonly perSub = new Map<string, number>();
  readonly outcomes = new Map<string, number>();
  readonly successes = new Map<string, number>();
  readonly errors = new Map<string, number>();
  readonly logEvents = new Map<string, number>();
  readonly fired = new Map<string, number>();
  readonly declared = new Map<string, number>();
  /** Every declared difference by `class/shape` (the verdict's shape: a closed combination, a strict shape, the ceiling). */
  readonly declaredShapes = new Map<string, number>();
  /** The tool side's classes (toolStage2Class) by `class:tool`; empty on the facade side. */
  readonly toolClasses = new Map<string, number>();
  /** Every declared comparison: its case, faults and `class/shape` (where each pin comes from). */
  readonly declaredCases: string[] = [];
  readonly unclassified: string[] = [];
  /** Comparisons for which a control run of the old side was made (refusedBeforeBreaker's evidence). */
  controlRuns = 0;
  /** Per fan-out key: the most logical requests one old-side call made, and a traced example (case, faults, routes). */
  readonly fanOut = new Map<string, { max: number; example: string }>();
  /** Per fan-out key: the most logical requests one new-side (facade) call made. */
  readonly fanOutNew = new Map<string, number>();
  /** list_events calls with more than 4 non-query requests, or more query requests than the world has calendars. */
  listEventsOverBound = 0;
  maxInFlight = 0;
  /** The judge (judgeOldSide): old requests judged, its refusals by at:route:code:rule, event bodies the old side sent and
   *  the real inspector and the independent detector read, the refusals they agree on by shape, the findings where they
   *  disagree (an inspector refusal the detector does not explain; a detector hit the inspector does not refuse: each a
   *  defect, must stay empty), and requests the new side sent unchanged that the judge refuses (a judge that is not the
   *  enforcing path; must stay empty). */
  judged = 0;
  readonly judgedRefusals = new Map<string, number>();
  inspected = 0;
  readonly explainedShapes = new Map<string, number>();
  readonly inspectorUnexplained: string[] = [];
  readonly detectorUnrefused: string[] = [];
  readonly judgeContradictions: string[] = [];
  /** Per scenario (by name), the verdict of its fault-free comparison ('equal', 'unclassified' or `class/shape`) and
   *  whether the old side succeeded: the direct assertions of the realistic matrix and the guard scenarios read it. */
  readonly scenarioVerdicts = new Map<string, { readonly verdict: string; readonly oldOk: boolean; readonly oldError: string | null }>();
  /** When an array, every comparison appends its two whole records as text, separated by U+0000 (the determinism test). */
  digests: string[] | null = null;

  add(m: Map<string, number>, k: string, n = 1): void { m.set(k, (m.get(k) ?? 0) + n); }
  mergeFrom(o: Stats): void {
    this.comparisons += o.comparisons;
    for (const [mine, theirs] of [[this.perTool, o.perTool], [this.perSub, o.perSub], [this.outcomes, o.outcomes], [this.successes, o.successes],
      [this.errors, o.errors], [this.logEvents, o.logEvents], [this.fired, o.fired], [this.declared, o.declared], [this.declaredShapes, o.declaredShapes], [this.toolClasses, o.toolClasses],
      [this.judgedRefusals, o.judgedRefusals], [this.explainedShapes, o.explainedShapes]] as const) {
      for (const [k, v] of theirs) this.add(mine, k, v);
    }
    this.unclassified.push(...o.unclassified);
    this.declaredCases.push(...o.declaredCases);
    this.controlRuns += o.controlRuns;
    this.judged += o.judged;
    this.inspected += o.inspected;
    this.inspectorUnexplained.push(...o.inspectorUnexplained);
    this.detectorUnrefused.push(...o.detectorUnrefused);
    this.judgeContradictions.push(...o.judgeContradictions);
    for (const [k, v] of o.fanOut) if ((this.fanOut.get(k)?.max ?? -1) < v.max) this.fanOut.set(k, v);
    for (const [k, v] of o.fanOutNew) if ((this.fanOutNew.get(k) ?? -1) < v) this.fanOutNew.set(k, v);
    this.listEventsOverBound += o.listEventsOverBound;
    this.maxInFlight = Math.max(this.maxInFlight, o.maxInFlight);
  }
  /** The sum of the counts whose key starts with `prefix`. */
  count(m: ReadonlyMap<string, number>, prefix: string): number {
    let n = 0;
    for (const [k, v] of m) if (k.startsWith(prefix)) n += v;
    return n;
  }
}

const inputOf = (c: CaseSpec): Record<string, unknown> => (c.input === '' ? {} : JSON.parse(c.input) as Record<string, unknown>);

/** The fan-out key of a case: the tool, with the create target and the delete scope told apart. */
export function fanOutKey(c: CaseSpec): string {
  const i = inputOf(c);
  if (c.tool === 'create_event') return i.calendarId === undefined ? 'create_event:default' : 'create_event:calendarId';
  if (c.tool === 'delete_event') return `delete_event:${i.scope === 'this' || i.scope === 'all' ? i.scope : 'other'}`;
  return c.tool;
}

/** A coarse class of an outcome, for the coverage statistics: `<tool>:ok:<shape>` or `<tool>:<code>{reason}[field]`. */
export function outcomeClass(c: CaseSpec, a: Rec): string {
  const json = /^json (.*)$/m.exec(a.outcome)?.[1];
  if (!a.outcome.startsWith('ok ') || json === undefined) {
    const tool = /^tool (.*)$/m.exec(a.outcome)?.[1];
    if (tool === undefined) return `${c.tool}:err`;
    const e = (JSON.parse(tool) as { error: { code: string; reason?: string; field?: string } }).error;
    return `${c.tool}:${e.code}${e.reason === undefined ? '' : `{${e.reason}}`}${e.field === undefined ? '' : `[${e.field}]`}`;
  }
  const v = JSON.parse(json) as Record<string, any>;
  const i = inputOf(c);
  switch (c.tool) {
    case 'list_calendars': return `list_calendars:ok:${(v as unknown as unknown[]).length === 0 ? 'none' : (v as unknown as { isDefault: boolean }[]).some((x) => x.isDefault) ? 'default' : 'no-default'}`;
    case 'list_events': return `list_events:ok:${(v.items as unknown[]).length === 0 ? 'empty' : 'items'}:${v.nextCursor === null ? 'end' : 'next'}${v.skipped === undefined ? '' : ':skipped'}`;
    case 'get_event': return `get_event:ok:${v.recurrenceId === null ? 'master' : 'instance'}`;
    case 'create_event': return `create_event:ok:${String(v.gate.decision)}:etag=${v.etag === null ? 'null' : 'set'}`;
    case 'update_event': return `update_event:ok:${String(i.scope)}:${String(v.gate.decision)}:etag=${v.etag === null ? 'null' : 'set'}`;
    case 'delete_event': return `delete_event:ok:${String(i.scope)}`;
    default: return `respond:ok:${i.recurrenceId === undefined ? 'series' : 'instance'}:${String(v.gate.decision)}`;
  }
}

/** The success keys of a comparison, from the OLD side's outcome class: none for a failure; else `ok:<tool>` and its shape. */
export function successKeys(c: CaseSpec, cls: string): string[] {
  if (!cls.startsWith(`${c.tool}:ok`)) return [];
  const i = inputOf(c);
  const keys = [`ok:${c.tool}`];
  if (c.tool === 'create_event') keys.push(`ok:create_event:${i.calendarId === undefined ? 'default' : 'calendarId'}`, `ok:create_event:gate:${cls.split(':')[2]}`);
  else if (c.tool === 'update_event' || c.tool === 'delete_event') keys.push(`ok:${c.tool}:${String(i.scope)}`);
  else if (c.tool === 'respond') keys.push(`ok:respond:${i.recurrenceId === undefined ? 'series' : 'instance'}`);
  else if (c.tool === 'list_events' && cls.includes(':items')) keys.push('ok:list_events:items');
  else if (c.tool === 'get_event' && cls.endsWith(':instance')) keys.push('ok:get_event:instance');
  return keys;
}

function firstDiff(a: string, b: string): string {
  let i = 0;
  while (i < a.length && i < b.length && a[i] === b[i]) i++;
  return `@${i}: old ...${JSON.stringify(a.slice(Math.max(0, i - 160), i + 240))} | new ...${JSON.stringify(b.slice(Math.max(0, i - 160), i + 240))}`;
}
/** An unclassified difference as one line: the case, the faults, every differing field, and where the first one differs. */
export function describeDiff(c: CaseSpec, faults: Faults, old: Rec, neu: Rec, fields: readonly RecField[]): string {
  return `${c.label} faults=${faultLabel(faults)} differs in ${fields.join(',')}; ${fields[0]!}: ${firstDiff(old[fields[0]!], neu[fields[0]!]).slice(0, 1200)}`;
}
/** A whole record as text: every compared field and the metadata (the determinism test compares these byte for byte). */
export function recordText(r: Rec): string {
  return [...REC_FIELDS.map((f) => `${f}=${r[f]}`), `meta=${r.wireN} ${r.stateN} ${r.exchanges} ${r.routes.join(',')} ${r.maxInFlight} ${r.fired ?? '-'}`].join('\n');
}

/** A comparison's options: another classifier, a faulty new side, another detector for the judge (the teeth only). */
export interface CompareOptions { readonly classifier?: Classifier; readonly adapter?: Adapter | null; readonly detector?: Detector }

/**
 * The control run of a comparison, or null: when the old side's client answered from its breaker check before its first
 * request (the breaker open, or the storage call failing) and the new side sent nothing the old side did not, the old
 * side in the same world with the breaker closed (an open breaker) or without the failing storage call: it shows the
 * request the old side was about to send (refusedBeforeBreaker). Made only then; never compared itself.
 */
async function controlRun(c: CaseSpec, faults: Faults, old: Rec, neu: Rec): Promise<Rec | null> {
  const n = old.requests.length;
  if (firstUnsent(old, neu) !== n || neu.requests.length !== n) return null;
  // The deadline passed (refusedAfterDeadline): the same world with the budget not spent at the start, and without the
  // deadline or aborted fault (each answers its request as the server did, then passes the deadline).
  if (old.deadlinePassedAt >= 0 && old.outcome === expectedOutcome('upstream_unavailable', 'deadline')) {
    const timeFault = faults.dav !== null && (faults.dav.kind === 'deadline' || faults.dav.kind === 'aborted');
    if (c.budgetMs > 0 && !timeFault) return null;
    const control = await runOnce('old', c.budgetMs > 0 ? c : { ...c, budgetMs: 120_007 }, timeFault ? { dav: null, state: faults.state } : faults);
    await judgeOldSide(control);
    return control;
  }
  const failing = faults.state !== null && lines(old.state).some((l) => l.startsWith(`S#${faults.state!.at} checkCircuitFor(`));
  if (c.state.circuit !== 'open' && !failing) return null;
  const control = await runOnce('old', c.state.circuit === 'open' ? { ...c, state: { ...c.state, circuit: 'closed' } } : c,
    failing ? { dav: faults.dav, state: null } : faults);
  await judgeOldSide(control);
  return control;
}

/** One comparison: the old side's run, the new side's run, the judge, the classifier's verdict; the statistics recorded. */
export async function compareCase(c: CaseSpec, faults: Faults, stats: Stats, o: CompareOptions = {}): Promise<{ old: Rec; neu: Rec; verdict: Verdict }> {
  const old = await runOnce('old', c, faults);
  if (TOOL_SIDE) resetToolSideCalls();
  const neu = await runOnce('new', c, faults, o.adapter ?? null);
  const toolCalls = TOOL_SIDE ? toolSideCalls() : [];
  // The judge, after both runs: every old request through the enforcing path's own code, every old event body through the
  // real inspector and the independent detector; a request the new side sent unchanged is one the enforcing path
  // accepted, so the judge must accept it.
  const judged = await judgeOldSide(old, o.detector);
  stats.judged += judged.judged;
  for (const x of judged.refused) stats.add(stats.judgedRefusals, x);
  stats.inspected += judged.inspected;
  for (const x of judged.explained) stats.add(stats.explainedShapes, x);
  for (const x of judged.unexplained) stats.inspectorUnexplained.push(`${c.label} faults=${faultLabel(faults)} ${x}`);
  for (const x of judged.unrefused) stats.detectorUnrefused.push(`${c.label} faults=${faultLabel(faults)} ${x}`);
  for (let k = 0; k < old.requests.length && k < neu.requests.length && sameRequest(old.requests[k]!, neu.requests[k]!); k++) {
    const v = old.requests[k]!.verdict;
    if (v !== undefined && v.refused) stats.judgeContradictions.push(`${c.label} faults=${faultLabel(faults)} E#${k} sent unchanged by the new side, judged ${v.at}:${v.route ?? '-'}:${v.code}:${v.rule}`);
  }
  const classifier = o.classifier ?? realClassifier;
  let verdict = classifier(c, old, neu, null);
  let control: Rec | null = null;
  if (verdict.kind === 'unclassified') {
    control = await controlRun(c, faults, old, neu);
    if (control !== null) {
      stats.controlRuns++;
      verdict = classifier(c, old, neu, control);
    }
  }
  // D6b stage 2, the final pass: the stage-2 classes, with D-ETAG512's evidence (the new side once more with a short
  // mismatching etag, made only where the input shows the trigger).
  if (verdict.kind === 'unclassified') {
    const shortEtag = etagTrigger(c) ? await runOnce('new', shortEtagCase(c), faults, o.adapter ?? null) : null;
    verdict = classifier(c, old, neu, control, { shortEtag, toolCalls });
  }
  stats.comparisons++;
  stats.add(stats.perTool, c.tool);
  stats.add(stats.perSub, `${c.tool}/${c.sub}`);
  const cls = outcomeClass(c, old);
  stats.add(stats.outcomes, cls);
  for (const k of successKeys(c, cls)) stats.add(stats.successes, k);
  const code = /^tool \{"error":\{.*?"code":"([a-z_]+)"/m.exec(old.outcome)?.[1];
  if (code !== undefined) stats.add(stats.errors, `err:${code}`);
  const evs = new Set<string>();
  for (const line of old.logLines) {
    const m = /^\{"level":"(\w+)","event":"(\w+)"/.exec(line);
    if (m !== null) evs.add(`${m[1]}:${m[2]}:${/"reason":"([^"]+)"/.exec(line)?.[1] ?? '-'}`);
  }
  for (const ev of evs) stats.add(stats.logEvents, ev);
  if (old.fired !== null) stats.add(stats.fired, old.fired);
  const example = (n: number): string => `${n} in ${c.label} faults=${faultLabel(faults)}: ${old.routes.join(' > ')}`;
  const note = (key: string, n: number): void => { if ((stats.fanOut.get(key)?.max ?? -1) < n) stats.fanOut.set(key, { max: n, example: example(n) }); };
  const noteNew = (key: string, n: number): void => { if ((stats.fanOutNew.get(key) ?? -1) < n) stats.fanOutNew.set(key, n); };
  if (c.tool === 'list_events') {
    const queries = old.routes.filter((x) => x === 'events-query').length;
    note('list_events:discovery', old.routes.length - queries);
    note('list_events:queries', queries);
    if (old.routes.length - queries > 4 || queries > c.dav.calendars.length) stats.listEventsOverBound++;
    const newQueries = neu.routes.filter((x) => x === 'events-query').length;
    noteNew('list_events:discovery', neu.routes.length - newQueries);
    noteNew('list_events:queries', newQueries);
    if (neu.routes.length - newQueries > 4 || newQueries > c.dav.calendars.length) stats.listEventsOverBound++;
  } else {
    note(fanOutKey(c), old.exchanges);
    noteNew(fanOutKey(c), neu.exchanges);
  }
  stats.maxInFlight = Math.max(stats.maxInFlight, old.maxInFlight, neu.maxInFlight);
  stats.digests?.push(`${recordText(old)}\u0000${recordText(neu)}`);
  if (verdict.kind === 'declared') {
    stats.add(stats.declared, verdict.id);
    stats.add(stats.declaredShapes, `${verdict.id}/${verdict.shape}`);
    stats.declaredCases.push(`${c.label} faults=${faultLabel(faults)} -> ${verdict.id}/${verdict.shape}`);
  } else if (verdict.kind === 'tool') {
    stats.add(stats.toolClasses, `${verdict.id}:${verdict.shape}`);
    stats.declaredCases.push(`${c.label} faults=${faultLabel(faults)} -> ${verdict.id}/${verdict.shape}`);
  } else if (verdict.kind === 'unclassified') {
    stats.unclassified.push(describeDiff(c, faults, old, neu, verdict.fields));
  }
  return { old, neu, verdict };
}

/** A case: its fault-free comparison, then its variants, each at its position modulo the old side's count. */
export async function runCase(c: CaseSpec, stats: Stats, o: CompareOptions = {}): Promise<void> {
  const { old } = await compareCase(c, NO_FAULTS, stats, o);
  for (const v of c.variants) {
    const n = v.target === 'dav' ? old.wireN : old.stateN;
    const at = n === 0 ? 0 : v.raw % n;
    await compareCase(c, v.target === 'dav' ? { dav: { at, kind: v.kind as DavFaultKind }, state: null }
      : { dav: null, state: { at, kind: v.kind as StateFaultKind } }, stats, o);
  }
}

/** The first `cases` random cases of one seed and chunk (FULL runs FULL_CASES_PER_CHUNK of each of its chunks). */
export async function runRandomChunk(seed: number, chunk: number, cases: number, stats: Stats, o: CompareOptions = {}): Promise<void> {
  const r = rng(seed * 7919 + chunk);
  for (let i = 0; i < cases; i++) await runCase(await genCase(r, chunk * FULL_CASES_PER_CHUNK + i), stats, o);
}
/** The DEFAULT budget's random cases of one seed: the first DEFAULT_CASES_PER_SEED cases of its FULL chunks, in order. */
export async function runDefaultSeed(seed: number, stats: Stats): Promise<void> {
  for (let chunk = 0, left = DEFAULT_CASES_PER_SEED; left > 0; chunk++, left -= FULL_CASES_PER_CHUNK) {
    await runRandomChunk(seed, chunk, Math.min(left, FULL_CASES_PER_CHUNK), stats);
  }
}
/** The size of a run of random cases, from the generator alone (no service runs): comparisons in all and per tool. */
export async function plannedSize(seed: number, chunks: number, casesPerChunkLast: number): Promise<{ comparisons: number; perTool: Record<string, number> }> {
  const perTool: Record<string, number> = {};
  let comparisons = 0;
  for (let chunk = 0; chunk < chunks; chunk++) {
    const r = rng(seed * 7919 + chunk);
    const n = chunk === chunks - 1 ? casesPerChunkLast : FULL_CASES_PER_CHUNK;
    for (let i = 0; i < n; i++) {
      const c = await genCase(r, chunk * FULL_CASES_PER_CHUNK + i);
      comparisons += 1 + c.variants.length;
      perTool[c.tool] = (perTool[c.tool] ?? 0) + 1 + c.variants.length;
    }
  }
  return { comparisons, perTool };
}
// =====================================================================================================================
// The generator: worlds, configurations, state, inputs and fault variants, all drawn from one seeded stream

const SHARED_PROPS = '{http://calendarserver.org/ns/}';
const CAL_TEMPLATES: readonly ((r: Rng, i: number) => CalSpec)[] = [
  (_r, i) => ({ seg: i === 0 ? 'home' : `cal${i}`, displayname: i === 0 ? 'Home' : `Calendar ${i}`, order: i, color: '#1BADF8' }),
  (_r, i) => ({ seg: `work${i}`, displayname: 'Work', order: 2, color: '#FF2968FF' }),
  (_r, i) => ({ seg: `family${i}`, displayname: 'Family', order: 0, sharing: { sharedOwner: true, inviteUsers: ['spouse@example.net'] } }),
  (_r, i) => ({ seg: `friend${i}`, displayname: 'From a friend', order: 3, sharing: { shared: true } }),
  (_r, i) => ({ seg: `public${i}`, displayname: 'Public', order: 4, sharing: { publishUrl: 'webcal://p42-caldav.icloud.com/published/2/abc' } }),
  (_r, i) => ({ seg: `prepub${i}`, displayname: 'Pre-published', order: 1, sharing: { prePublishUrl: 'webcal://p42-caldav.icloud.com/published/2/x' } }),
  (_r, i) => ({ seg: `holidays${i}`, displayname: 'Holidays', order: 6, readOnly: true, sharing: { source: 'https://example.net/holidays.ics' } }),
  (_r, i) => ({ seg: `readonly${i}`, displayname: 'Read only', order: 7, readOnly: true }),
  (_r, i) => ({ seg: `tasks${i}`, displayname: 'Reminders', components: ['VTODO'] }),
  (_r, i) => ({ seg: `anycomp${i}`, displayname: 'No component set', components: null, order: 5 }),
  (_r, i) => ({ seg: `inbox${i}`, displayname: 'Inbox', types: ['{urn:ietf:params:xml:ns:caldav}schedule-inbox'] }),
  (_r, i) => ({ seg: `notification${i}`, types: [`${SHARED_PROPS}notification`] }),
  (_r, i) => ({ seg: `plain${i}`, kind: 'plain', displayname: 'Not a calendar' }),
  (_r, i) => ({ seg: `noname${i}`, order: 1 }),
  (r, i) => ({ seg: `odd${i}`, displayname: r.pick([`${ch(0x1f4c5)} Termine ${ch(0xe4)}`, 'N'.repeat(300), `  padded  `]), color: r.pick(['red', '#12345', '#ABCDEF']), order: r.pick([-3, 1, 1234567890]) }),
  (r, i) => ({ seg: r.pick([`team${i}@example.com`, `caf%C3%A9${i}`, `x%7Ey${i}`, `caf%E9${i}`, `100%25${i}`]), displayname: 'Odd path', order: 8 }),
  (_r, i) => ({ seg: `long${i}${'p'.repeat(1_000)}`, displayname: 'Long path', order: 9 }),
];
/** Name characters beyond letters and digits that calendar servers and clients put in collection and resource names. */
export const NAME_CHARS: readonly string[] = ['-', '_', '~', '+', '=', ',', ':', '@', '!'];
/** Each one percent-escaped, as a server may spell it (upper-case hex here; a draw may lower-case it). */
export const NAME_ESCAPES: Readonly<Record<string, string>> = Object.freeze({
  '-': '%2D', _: '%5F', '~': '%7E', '+': '%2B', '=': '%3D', ',': '%2C', ':': '%3A', '@': '%40', '!': '%21',
});
/** Names with a literal percent sign (an escaped '%') in the forms ordinary names take; `n` goes before the sign, so the
 *  sign is never followed by two hexadecimal digits. */
const PERCENT_NAMES: readonly ((n: number) => string)[] = [(n) => `${n}x100%25`, (n) => `50%25off${n}`, (n) => `pct%25-${n}`, (n) => `abc${n}%2540google.com`];

/**
 * A collection or resource name (without its `.ics`) as servers and clients spell them: an upper-case UUID (Apple's
 * calendars and events), a lower-case one (other clients), a name with one of NAME_CHARS as such or percent-escaped in
 * upper- or lower-case hex, mixed case, a literal percent sign (PERCENT_NAMES), a Google-style address. `n` keeps the
 * names of one home distinct. Drawn from `x` alone.
 */
export function realisticName(x: Rng, n: number): string {
  const k = x.next();
  if (k < 0.3) return uuidOf(x).toUpperCase();
  if (k < 0.42) return uuidOf(x);
  const c = x.pick(NAME_CHARS);
  if (k < 0.57) return `Cal${c}${n}`;
  if (k < 0.72) {
    const e = NAME_ESCAPES[c]!;
    return `cal${x.chance(0.3) ? e.toLowerCase() : e}${n}`;
  }
  if (k < 0.8) return x.pick([`Work-Calendar_${n}`, `MyCal${n}`, `Team.Plan${n}`]);
  if (k < 0.9) return x.pick(PERCENT_NAMES)(n);
  return `${x.pick(['abc', 'Team', 'x'])}${n}@google.com`;
}

/**
 * The realistic layer of a random home, drawn from a FORK of the case's stream (so the base stream, and with it every
 * tool, input, fault variant and budget size, is unchanged): about a third of the collections and a quarter of the
 * resources renamed as servers name them (realisticName), and in about one home in 33 a dozen more calendars, in one in
 * 100 thirty to forty-eight more (a quarter of them with one readable event). The added events carry no generator
 * metadata, so they never enter the pools the base stream picks ids from (poolsOf): a pick's draws stay the same.
 */
function realisticHome(r: Rng, g: { dav: DavSpec; meta: GenEvent[] }): { dav: DavSpec; meta: GenEvent[] } {
  const x = r.fork(0x3a1e);
  // A rename is kept only where every id it touches stays formable or not exactly as before (a path over 1,050 bytes has
  // none), so no pool the base stream picks from gains or loses an entry.
  const formable = (cal: CalSpec, name: string | null): boolean => idOf(name === null ? 'k1' : 'e1', `${calPath(cal)}${name ?? ''}`) !== null;
  const calendars = g.dav.calendars.map((c, i) => {
    if (!x.chance(0.33)) return c;
    const renamed = { ...c, seg: realisticName(x, i) };
    const same = formable(c, null) === formable(renamed, null)
      && g.dav.resources.every((res) => res.cal !== i || formable(c, res.name) === formable(renamed, res.name));
    return same ? renamed : c;
  });
  const resources = g.dav.resources.map((res, j) => {
    if (!x.chance(0.25)) return res;
    const name = `${realisticName(x, 100 + j)}${x.chance(0.9) ? '.ics' : '.ICS'}`;
    const cal = calendars[res.cal]!;
    return formable(cal, res.name) === formable(cal, name) ? { ...res, name } : res;
  });
  const k = x.next();
  const extra = k < 0.03 ? 12 : k < 0.04 ? x.int(30, 48) : 0;
  for (let i = 0; i < extra; i++) {
    const at = calendars.length;
    calendars.push({ seg: realisticName(x, at), displayname: `Calendar ${at}`, order: at, color: '#1BADF8' });
    if (x.chance(0.25)) {
      const uid = uuidOf(x).toUpperCase();
      resources.push({ cal: at, name: `${uid}.ics`, ics: genEvent(x, uid, CLEAN_KINDS).ics });
    }
  }
  return { dav: { ...g.dav, calendars, resources }, meta: g.meta };
}

const HOSTS = ['p42-caldav.icloud.com', 'p42-caldav.icloud.com', 'p7-caldav.icloud.com', 'p123-caldav.icloud.com', 'caldav.icloud.com'] as const;
const DISCOVERY: readonly DiscoveryShape[] = ['root-redirect', 'relative-home', 'principal-elsewhere', 'principal-missing', 'home-missing',
  'home-foreign', 'home-contacts', 'home-no-slash'];

/** A random calendar home: 1 to 5 collections from CAL_TEMPLATES (the first usually a writable 'Home'), 0 to 6 resources
 *  each, then the realistic layer (realisticHome: names as servers spell them, sometimes dozens of calendars). */
export function genDav(r: Rng): { dav: DavSpec; meta: GenEvent[] } {
  return realisticHome(r, genTemplateDav(r));
}
function genTemplateDav(r: Rng): { dav: DavSpec; meta: GenEvent[] } {
  const n = r.int(1, 5);
  const calendars: CalSpec[] = [];
  for (let i = 0; i < n; i++) {
    const t = i === 0 && r.chance(0.8) ? CAL_TEMPLATES[0]! : r.chance(0.04) ? CAL_TEMPLATES[CAL_TEMPLATES.length - 1]! : r.pick(CAL_TEMPLATES.slice(0, -1));
    calendars.push(t(r, i));
  }
  const resources: ResSpec[] = [];
  const meta: GenEvent[] = [];
  for (let ci = 0; ci < calendars.length; ci++) {
    if (calendars[ci]!.kind === 'plain') continue;
    for (let k = r.int(0, 6); k > 0; k--) {
      const uid = r.chance(0.7) ? uuidOf(r).toUpperCase() : `EV-${r.int(1, 99_999)}`;
      const ev = genEvent(r, uid);
      const name = r.chance(0.9) ? `${uid}.ics` : r.pick([`${uid}.ICS`, `with@at-${k}.ics`, `x%7Ey-${k}.ics`, `caf%E9-${k}.ics`, `pct%25-${k}.ics`, `no-extension-${k}`]);
      resources.push({ cal: ci, name, ics: ev.ics });
      meta.push(ev);
    }
  }
  return {
    dav: {
      host: r.pick(HOSTS), discovery: r.chance(0.9) ? 'standard' : r.pick(DISCOVERY), calendars, resources,
      etagStyle: r.pick(['strong', 'strong', 'weak-get', 'weak-get', 'weak-all', 'weak-only'] as const),
      omitPutEtag: r.chance(0.2), badPassword: r.chance(0.02), pct40: r.chance(0.08),
      oddHrefs: r.chance(0.1) ? r.int(0, calendars.length - 1) : null,
    },
    meta,
  };
}

/** Declared gateway configs: tag policies (read-only, draft-only, caps, an allowlist) and an invalid model. */
export const DECLARED_VARIANTS: readonly (readonly [string, unknown])[] = [
  ['readonly', { version: 1, tags: { personal: { policy: { readOnly: true } }, work: {} }, accounts: [] }],
  ['draftonly', { version: 1, tags: { personal: { policy: { draftOnly: true } }, work: {} }, accounts: [] }],
  ['tagcaps', { version: 1, tags: { personal: { policy: { dailyCaps: { 'calendar-writes': 1, deletes: 1 } } }, work: {} }, accounts: [] }],
  ['tagallow', { version: 1, tags: { personal: { policy: { outboundAllowlist: [FRIEND] } }, work: {} }, accounts: [] }],
  ['broken', { version: 2 }],
];

function genEnv(r: Rng, d: DavSpec): { env: Record<string, string>; declared: unknown; label: string } {
  const env: Record<string, string> = {};
  const labels: string[] = [];
  const set = (k: string, v: string): void => { env[k] = v; labels.push(`${k}=${v.length > 24 ? `${v.slice(0, 20)}...` : v}`); };
  if (r.chance(0.03)) set('CAP_CALENDAR_READ', 'false');
  if (r.chance(0.04)) set('CAP_CALENDAR_WRITE', 'false');
  if (r.chance(0.02)) set('DAV_USERNAME', '');
  const a = r.next();
  if (a < 0.08) set('OUTBOUND_ALLOWLIST', '');
  else if (a < 0.16) set('OUTBOUND_ALLOWLIST', FRIEND);
  else if (a < 0.2) set('OUTBOUND_ALLOWLIST', 'not-an-address');
  else if (a < 0.3) set('OUTBOUND_ALLOWLIST', `${OWNER},${FRIEND},${STRANGER}`);
  const w = r.next();
  if (w < 0.25) set('LIMIT_CALENDAR_WRITES_PER_DAY', String(r.int(0, 3)));
  else if (w < 0.28) set('LIMIT_CALENDAR_WRITES_PER_DAY', r.pick(['', 'lots']));
  else if (w < 0.33) set('LIMIT_CALENDAR_WRITES_PER_DAY', '1000');
  const dl = r.next();
  if (dl < 0.28) set('LIMIT_DELETES_PER_DAY', String(r.int(0, 2)));
  else if (dl < 0.31) set('LIMIT_DELETES_PER_DAY', 'x');
  if (r.chance(0.12)) {
    const shared = d.calendars.filter((c) => c.sharing !== undefined || c.readOnly === true);
    set('CALENDAR_WRITE_SHARED', shared.length > 0 && r.chance(0.85) ? shared.map((c) => encodePathId('k1', calPath(c))).join(',') : 'garbage');
  }
  const tz = r.next();
  if (tz < 0.25) set('OWNER_TIMEZONE', 'Europe/Berlin');
  else if (tz < 0.4) set('OWNER_TIMEZONE', 'America/New_York');
  else if (tz < 0.5) set('OWNER_TIMEZONE', r.pick(['Asia/Kolkata', 'Australia/Lord_Howe', 'Pacific/Chatham', 'Pacific/Kiritimati']));
  else if (tz < 0.52) set('OWNER_TIMEZONE', 'Mars/Olympus');
  const m = r.next();
  if (m < 0.05) set('MAIL_ADDRESS', 'Owner@iCloud.COM');
  else if (m < 0.1) set('MAIL_ADDRESS', OWNER_ME);
  else if (m < 0.14) set('MAIL_ADDRESS', '');
  let declared: unknown = null;
  if (r.chance(0.08)) {
    const [l, v] = r.pick(DECLARED_VARIANTS);
    declared = v;
    labels.push(`declared=${l}`);
  }
  return { env, declared, label: labels.join(',') };
}

function genState(r: Rng, env: Record<string, string>, write: boolean): StateSpec {
  const x = r.next();
  const cache: CacheKind = x < 0.35 ? 'absent' : x < 0.73 ? 'valid' : x < 0.78 ? 'other-partition' : x < 0.85 ? 'stale' : x < 0.88 ? 'expired'
    : r.pick(['json', 'version', 'origin', 'home-path', 'collection', 'principal'] as const);
  const quotas: [string, number][] = [];
  for (const [v, key] of [['LIMIT_CALENDAR_WRITES_PER_DAY', 'calendar-writes'], ['LIMIT_DELETES_PER_DAY', 'deletes']] as const) {
    const cap = Number(env[v]);
    if (write && env[v] !== undefined && Number.isInteger(cap) && r.chance(0.6)) quotas.push([key, Math.max(0, cap - r.int(0, 2))]);
    else if (r.chance(0.1)) quotas.push([key, r.int(1, 5)]);
  }
  const k = r.next();
  return { cache, quotas, backups: r.chance(0.03) ? 'full' : 'empty', circuit: k < 0.94 ? 'closed' : k < 0.97 ? 'open' : k < 0.985 ? 'open-other' : 'two-failures' };
}
/** An id, or null where the old code cannot form one (a path over 1,050 bytes). */
function idOf(kind: 'k1' | 'e1', path: string): string | null {
  try {
    return encodePathId(kind, path);
  } catch {
    return null;
  }
}
interface PoolEvent {
  readonly id: string; readonly etag: string; readonly rids: readonly string[]; readonly goodRids: readonly string[];
  readonly invite: boolean; readonly cal: number; readonly kind: string;
}
interface Pools { readonly cals: readonly string[]; readonly events: readonly PoolEvent[] }
function poolsOf(d: DavSpec, meta: readonly GenEvent[]): Pools {
  const cals = d.calendars.map((c) => idOf('k1', calPath(c))).filter((x): x is string => x !== null);
  const events = d.resources.flatMap((res, j): PoolEvent[] => {
    const id = idOf('e1', `${calPath(d.calendars[res.cal]!)}${res.name}`);
    // A resource without metadata (realisticHome's added events) is in the world but in no pool.
    const m = meta[j];
    return id === null || m === undefined ? [] : [{ id, etag: `"e${j + 1}"`, rids: m.rids, goodRids: m.goodRids, invite: m.invite, cal: res.cal, kind: m.kind }];
  });
  return { cals, events };
}
const BAD_CAL_IDS: readonly unknown[] = ['k1.gICA', encodePathId('k1', '/999/calendars/home/'), encodePathId('k1', `${HOME}missing/`),
  encodePathId('k1', `${HOME}home`), encodePathId('k1', HOME), 'k1.not*valid'];
const BAD_EVENT_IDS: readonly unknown[] = ['e1.gICA', encodePathId('e1', `${HOME}home/missing.ics`), encodePathId('e1', `${HOME}nocal/x.ics`),
  encodePathId('e1', '/999/calendars/home/x.ics'), encodePathId('e1', `${HOME}home/x.txt`), encodePathId('e1', `${HOME}x.ics`),
  encodePathId('e1', `${HOME}home/sub/x.ics`), 'e1.not*valid', null];

function pickCal(r: Rng, p: Pools): unknown {
  return p.cals.length > 0 && r.chance(0.85) ? r.pick(p.cals) : r.pick(BAD_CAL_IDS);
}
function pickEvent(r: Rng, p: Pools, preferInvite = false): { id: unknown; etag: string; rids: readonly string[] } {
  const inv = p.events.filter((e) => e.invite);
  const pool = preferInvite && inv.length > 0 && r.chance(0.7) ? inv : p.events;
  if (pool.length > 0 && r.chance(0.88)) return r.pick(pool);
  return { id: r.pick(BAD_EVENT_IDS), etag: '"e1"', rids: [] };
}
function etagFor(r: Rng, e: { etag: string }): string {
  const x = r.next();
  if (x < 0.66) return e.etag;
  if (x < 0.76) return `W/${e.etag}`;
  if (x < 0.84) return '"e999"';
  if (x < 0.87) return '*';
  if (x < 0.9) return ` ${e.etag} `;
  if (x < 0.92) return `${e.etag}\r\n`;
  if (x < 0.94) return 'x'.repeat(300);
  if (x < 0.96) return '';
  return `"caf${ch(0xe9)}-1"`;
}
function ridFor(r: Rng, e: { rids: readonly string[] }): string | undefined {
  const x = r.next();
  if (x < 0.6 && e.rids.length > 0) return r.pick(e.rids);
  if (x < 0.75) return '2026-11-17T03:04:05Z';
  if (x < 0.85) return ridDate(dayAt(r.int(-3, 20)));
  if (x < 0.9) return r.pick(['2026-13-01T00:00:00Z', 'tomorrow', '2026-02-30']);
  return undefined;
}
const isoUtc = (ms: number): string => `${new Date(ms).toISOString().slice(0, 19)}Z`;
const isoLocal = (ms: number): string => new Date(ms).toISOString().slice(0, 16);
/** An EventTimeIn near `ms`, in every form the schema allows, and a few the service must refuse. */
function timeIn(r: Rng, ms: number, allDay: boolean | null = null): unknown {
  if (allDay === true) return { date: ridDate(ms) };
  const x = r.next();
  if (allDay === null && x < 0.15) return { date: ridDate(ms) };
  if (x < 0.5) return { dateTime: r.chance(0.8) ? isoUtc(ms) : `${isoLocal(ms)}Z` };
  if (x < 0.65) return { dateTime: isoLocal(ms) };
  if (x < 0.8) return { dateTime: isoLocal(ms), timeZone: r.pick(['Europe/Berlin', 'America/New_York', 'UTC', 'Asia/Kolkata', 'Etc/GMT+5']) };
  if (x < 0.88) return { dateTime: `${isoLocal(ms)}:00${r.pick(['+02:00', '-05:00', '+05:30'])}` };
  if (x < 0.92) return { dateTime: isoLocal(ms), timeZone: 'Mars/Olympus' };
  if (x < 0.95) return r.pick([{ date: '2026-02-30' }, { dateTime: '2026-11-20T25:00' }, { dateTime: '1969-12-31T23:00:00Z' }]);
  return { date: ridDate(ms), dateTime: isoUtc(ms) };
}

function genFields(r: Rng, full: boolean): Record<string, unknown> {
  // From a fork (the base stream is untouched): typed text sometimes carries a hidden break and harmless words (the
  // builders drop C0 and C1 controls, so only U+2028 and U+2029 reach a body).
  const x = r.fork(0x1b2e);
  const typed = (s: string): string => withHiddenBreak(x, s, 0.1, HIDDEN_BREAKS);
  const f: Record<string, unknown> = {};
  if (full || r.chance(0.35)) {
    const s = r.next();
    f.summary = s < 0.7 ? typed(r.pick(['Lunch', 'Team sync', 'Call with Ann'])) : s < 0.8 ? `${ch(0x1f37d)} D${ch(0xee)}ner ${ch(0x202e)}x${ch(0x200b)}` : s < 0.85 ? 'S'.repeat(500)
      : s < 0.9 ? 'S'.repeat(501) : s < 0.95 ? '   ' : `Lone ${ch(0xd800)} surrogate`;
  }
  if (r.chance(full ? 0.15 : 0.15)) f.location = r.chance(0.85) ? typed(r.pick(['Room 4', `Caf${ch(0xe9)}`, 'L'.repeat(500)])) : full ? 'L'.repeat(501) : null;
  if (r.chance(0.15)) f.description = r.chance(0.85) ? typed(r.pick(['Agenda:\n1. a\n2. b', 'd'.repeat(20_000), `Tab\tand bell${ch(0x7)}`])) : full ? 'd'.repeat(20_001) : null;
  // From a third fork: sometimes typed notes carry a phrase of hidden folds (U+2028 and U+2029 survive the builders; SP).
  const yf = r.fork(0x1b31);
  if (typeof f.description === 'string' && f.description.length < 19_000 && yf.chance(0.15)) f.description += foldPhrase(yf, [0x2028, 0x2029], [' ']);
  if (r.chance(full ? 0.2 : 0.1)) {
    f.rrule = r.chance(0.7) ? r.pick(['FREQ=WEEKLY;BYDAY=MO;COUNT=10', 'FREQ=DAILY;UNTIL=20261231', 'FREQ=MONTHLY;BYDAY=-1FR', 'FREQ=YEARLY', 'RRULE:FREQ=WEEKLY'])
      : r.pick(['FREQ=SECONDLY', 'FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30', 'FREQ=WEEKLY;BYDAY=1MO', 'garbage', 'FREQ=DAILY;INTERVAL=7;BYDAY=TU', ...(full ? [] : [null, null])]);
  }
  if (r.chance(0.25)) {
    const pool = [{ email: FRIEND, name: typed('Friend') }, { email: STRANGER }, { email: OWNER }, { email: 'Friend@Example.ORG' }, { email: 'not-an-address' }];
    f.attendees = r.chance(0.03) ? Array.from({ length: 51 }, (_, i) => ({ email: `a${i}@example.org` })) : pool.filter(() => r.chance(0.4));
  }
  if (r.chance(0.15)) f.alarmsMinutesBefore = r.pick([[15], [0, 60, 1440], [40_321], [1, 2, 3, 4]]);
  if (r.chance(0.1)) f.transparency = r.pick(['transparent', 'opaque', 'sometimes']);
  return f;
}
/** A tool input of every shape the tool's schema allows (and a few only the service refuses), over the world's ids. */
async function genInput(r: Rng, tool: Tool, p: Pools): Promise<{ sub: string; input: unknown }> {
  switch (tool) {
    case 'list_calendars': return { sub: '-', input: {} };
    case 'list_events': {
      const from = r.chance(0.12) ? r.pick([Date.UTC(2026, 9, 24, 22), Date.UTC(2026, 2, 28, 12), Date.UTC(2026, 10, 1, 4)]) : dayAt(r.int(-40, 40)) + r.int(0, 23) * 3_600_000;
      const days = r.pick([1, 1, 2, 7, 7, 14, 31, 31, 93, 94, 0, -1]);
      const allDay = r.chance(0.4);
      const q: Record<string, unknown> = { start: timeIn(r, from, allDay ? true : r.chance(0.9) ? false : null), end: timeIn(r, from + days * DAY_MS, allDay ? true : false) };
      if (r.chance(0.2)) q.calendarIds = r.chance(0.03) ? Array.from({ length: 21 }, () => pickCal(r, p)) : Array.from({ length: r.int(1, 3) }, () => pickCal(r, p));
      if (r.chance(0.15)) q.text = r.pick(['sync', 'GYM', '', 'x'.repeat(201), `bell${ch(0x7)} ring`]);
      q.limit = r.chance(0.95) ? r.pick([1, 2, 5, 50, 200]) : r.pick([0, 201, 1.5]);
      const c = r.next();
      if (c < 0.1) q.cursor = encodeCursor({ k: 'cal', q: await queryHash({ start: q.start, end: q.end, calendarIds: q.calendarIds ?? null, text: q.text ?? null }), o: Number(q.limit) > 0 ? Number(q.limit) : 1 });
      else if (c < 0.13) q.cursor = encodeCursor({ k: 'cal', q: await queryHash({ start: q.start, end: q.end, calendarIds: null, text: 'other' }), o: 2 });
      else if (c < 0.15) q.cursor = 'p1.e30';
      return { sub: `${q.calendarIds === undefined ? 'all' : 'ids'}${q.cursor === undefined ? '' : '+cursor'}`, input: q };
    }
    case 'get_event': {
      const e = pickEvent(r, p);
      const rid = r.chance(0.35) ? ridFor(r, e) : undefined;
      return { sub: rid === undefined ? 'master' : 'instance', input: rid === undefined ? { eventId: e.id } : { eventId: e.id, recurrenceId: rid } };
    }
    case 'create_event': {
      const f = genFields(r, true);
      const allDay = r.chance(0.25);
      const s = dayAt(r.int(-5, 40)) + (allDay ? 0 : r.int(6, 20) * 3_600_000);
      f.start = timeIn(r, s, allDay ? true : false);
      f.end = timeIn(r, allDay ? s + r.int(1, 3) * DAY_MS : r.chance(0.9) ? s + 3_600_000 : s - 3_600_000, allDay ? true : r.chance(0.97) ? false : true);
      const given = r.chance(0.6);
      const input = given ? { calendarId: pickCal(r, p), ...f } : f;
      return { sub: given ? 'calendarId' : 'default', input };
    }
    case 'update_event': {
      const e = pickEvent(r, p);
      const sc = r.next();
      const scope = sc < 0.55 ? 'all' : sc < 0.95 ? 'this' : 'some';
      const rid = scope === 'this' && r.chance(0.85) ? ridFor(r, e) : scope === 'all' && r.chance(0.05) ? ridFor(r, e) : undefined;
      let changes: Record<string, unknown> = r.chance(0.03) ? {} : genFields(r, false);
      if (Object.keys(changes).length === 0 && r.chance(0.9)) changes = { summary: 'Renamed' };
      if (r.chance(0.3)) {
        const s = dayAt(r.int(-5, 30)) + r.int(6, 20) * 3_600_000;
        if (r.chance(0.7)) changes.start = timeIn(r, s);
        if (r.chance(0.5)) changes.end = timeIn(r, s + r.pick([3_600_000, -3_600_000, DAY_MS]));
      }
      const input: Record<string, unknown> = { eventId: e.id, etag: etagFor(r, e) };
      if (rid !== undefined) input.recurrenceId = rid;
      input.scope = scope;
      input.changes = changes;
      return { sub: scope, input };
    }
    case 'delete_event': {
      const e = pickEvent(r, p);
      const sc = r.next();
      const scope = sc < 0.55 ? 'all' : sc < 0.95 ? 'this' : 'nope';
      const rid = scope === 'this' && r.chance(0.85) ? ridFor(r, e) : undefined;
      const input: Record<string, unknown> = { eventId: e.id, etag: etagFor(r, e) };
      if (rid !== undefined) input.recurrenceId = rid;
      input.scope = scope;
      return { sub: scope, input };
    }
    default: {
      const e = pickEvent(r, p, true);
      const rid = r.chance(0.25) ? ridFor(r, e) : undefined;
      const input: Record<string, unknown> = { eventId: e.id, etag: etagFor(r, e) };
      if (rid !== undefined) input.recurrenceId = rid;
      input.response = r.chance(0.97) ? r.pick(['accepted', 'declined', 'tentative']) : 'maybe';
      return { sub: rid === undefined ? 'series' : 'instance', input };
    }
  }
}

/** The fault variants of a case: none (70%), one or two at random positions, or six at consecutive positions. */
function genVariants(r: Rng): Variant[] {
  const x = r.next();
  const n = x < 0.7 ? 0 : x < 0.94 ? 1 : x < 0.98 ? 2 : 6;
  const out: Variant[] = [];
  for (let i = 0; i < n; i++) {
    if (r.chance(0.82)) out.push({ target: 'dav', kind: r.pick(RANDOM_DAV_FAULTS), raw: n === 6 ? i : r.int(0, 7) });
    else out.push({ target: 'state', kind: r.pick(STATE_FAULTS), raw: r.int(0, 7) });
  }
  return out;
}

/** A clean home for the success-focused half of the generator: a writable default 'Home' first, a few other collections,
 *  readable events of the CLEAN_KINDS with at least one invitation in 'Home', and no quirks but the realistic layer
 *  (realisticHome). */
function genCleanDav(r: Rng): { dav: DavSpec; meta: GenEvent[] } {
  return realisticHome(r, genCleanTemplateDav(r));
}
function genCleanTemplateDav(r: Rng): { dav: DavSpec; meta: GenEvent[] } {
  const calendars: CalSpec[] = [CAL_TEMPLATES[0]!(r, 0)];
  for (let i = 1, n = r.int(0, 3); i <= n; i++) calendars.push(r.pick([CAL_TEMPLATES[1]!, CAL_TEMPLATES[2]!, CAL_TEMPLATES[6]!, CAL_TEMPLATES[8]!, CAL_TEMPLATES[13]!])(r, i));
  const resources: ResSpec[] = [];
  const meta: GenEvent[] = [];
  for (let ci = 0; ci < calendars.length; ci++) {
    const n = ci === 0 ? r.int(2, 6) : r.int(0, 3);
    for (let k = 0; k < n; k++) {
      const uid = uuidOf(r).toUpperCase();
      const ev = genEvent(r, uid, ci === 0 && k === 0 ? ['invite'] : CLEAN_KINDS);
      resources.push({ cal: ci, name: `${uid}.ics`, ics: ev.ics });
      meta.push(ev);
    }
  }
  return {
    dav: { host: r.pick(HOSTS), discovery: 'standard', calendars, resources, etagStyle: r.pick(['strong', 'strong', 'weak-get', 'weak-all'] as const),
      omitPutEtag: r.chance(0.25), badPassword: false, pct40: false, oddHrefs: null },
    meta,
  };
}

/** An input that should succeed on a clean home (it may still meet a fault variant, a cap or a policy). */
async function genGoodInput(r: Rng, tool: Tool, p: Pools): Promise<{ sub: string; input: unknown }> {
  const home = p.events.filter((e) => e.cal === 0);
  const pickHome = (pred: (e: PoolEvent) => boolean = () => true): PoolEvent | undefined => {
    const c = home.filter(pred);
    return c.length > 0 ? r.pick(c) : home.length > 0 ? r.pick(home) : p.events[0];
  };
  const tag = (e: PoolEvent): string => (r.chance(0.9) ? e.etag : `W/${e.etag}`);
  const when = dayAt(r.int(1, 30)) + r.int(7, 19) * 3_600_000;
  switch (tool) {
    case 'list_calendars': return { sub: '-', input: {} };
    case 'list_events': {
      const from = dayAt(r.int(-10, 10));
      const days = r.pick([1, 7, 14, 31]);
      const dates = r.chance(0.5);
      const q: Record<string, unknown> = dates ? { start: { date: ridDate(from) }, end: { date: ridDate(from + days * DAY_MS) } }
        : { start: { dateTime: isoUtc(from) }, end: { dateTime: isoUtc(from + days * DAY_MS) } };
      if (r.chance(0.2) && p.cals.length > 0) q.calendarIds = [p.cals[0]!];
      if (r.chance(0.05)) q.text = 'Moved';
      q.limit = r.pick([5, 50, 200]);
      if (r.chance(0.1)) q.cursor = encodeCursor({ k: 'cal', q: await queryHash({ start: q.start, end: q.end, calendarIds: q.calendarIds ?? null, text: q.text ?? null }), o: Number(q.limit) });
      return { sub: `${q.calendarIds === undefined ? 'all' : 'ids'}${q.cursor === undefined ? '' : '+cursor'}`, input: q };
    }
    case 'get_event': {
      const e = pickHome();
      if (e === undefined) return { sub: 'master', input: { eventId: BAD_EVENT_IDS[1] } };
      const rid = e.goodRids.length > 0 && r.chance(0.4) ? r.pick(e.goodRids) : undefined;
      return { sub: rid === undefined ? 'master' : 'instance', input: rid === undefined ? { eventId: e.id } : { eventId: e.id, recurrenceId: rid } };
    }
    case 'create_event': {
      const x = r.fork(0x1b2f);
      const allDay = r.chance(0.2);
      const f: Record<string, unknown> = { summary: withHiddenBreak(x, r.pick(['Lunch', 'Team sync', 'Dentist']), 0.1, HIDDEN_BREAKS),
        start: allDay ? { date: ridDate(when) } : r.chance(0.5) ? { dateTime: isoUtc(when) } : { dateTime: isoLocal(when), timeZone: 'Europe/Berlin' },
        end: allDay ? { date: ridDate(when + DAY_MS) } : { dateTime: isoUtc(when + 3_600_000) } };
      if (!allDay && f.start !== undefined && (f.start as { timeZone?: string }).timeZone !== undefined) f.end = { dateTime: isoLocal(when + 3_600_000), timeZone: 'Europe/Berlin' };
      if (r.chance(0.2)) f.attendees = r.pick([[{ email: FRIEND, name: 'Friend' }], [{ email: FRIEND }, { email: STRANGER }], [{ email: OWNER }]]);
      if (r.chance(0.15)) f.alarmsMinutesBefore = [15];
      if (r.chance(0.15)) f.rrule = r.pick(['FREQ=WEEKLY;COUNT=5', 'FREQ=DAILY;COUNT=3']);
      if (r.chance(0.1)) f.location = 'Room 4';
      const given = r.chance(0.5);
      return { sub: given ? 'calendarId' : 'default', input: given ? { calendarId: p.cals[0], ...f } : f };
    }
    case 'update_event': {
      const scopeThis = r.chance(0.45);
      const e = pickHome((x) => (scopeThis ? x.goodRids.length > 0 : !x.invite) && x.kind !== 'invite');
      if (e === undefined) return { sub: 'all', input: { eventId: BAD_EVENT_IDS[1], etag: '"e1"', scope: 'all', changes: { summary: 'x' } } };
      const picked = r.pick<Record<string, unknown>>([{ summary: 'Renamed' }, { location: 'Room 5' }, { location: null }, { description: 'Notes' },
        { alarmsMinutesBefore: [10] }, { transparency: 'transparent' }, ...(scopeThis ? [{ summary: 'One-off' }]
          : [{ rrule: null }, { attendees: [{ email: FRIEND }] }, { start: { dateTime: isoUtc(when) }, end: { dateTime: isoUtc(when + 1_800_000) } }])]);
      // From a fork: a typed text change sometimes carries a hidden break and harmless words.
      const x = r.fork(0x1b30);
      const changes = Object.fromEntries(Object.entries(picked).map(([k, v]) => [k, typeof v === 'string' && k !== 'transparency' ? withHiddenBreak(x, v, 0.1, HIDDEN_BREAKS) : v]));
      const input: Record<string, unknown> = { eventId: e.id, etag: tag(e) };
      if (scopeThis && e.goodRids.length > 0) input.recurrenceId = r.pick(e.goodRids);
      input.scope = scopeThis ? 'this' : 'all';
      input.changes = changes;
      return { sub: String(input.scope), input };
    }
    case 'delete_event': {
      const scopeThis = r.chance(0.4);
      const e = pickHome((x) => (scopeThis ? x.goodRids.length > 0 : x.kind !== 'invite'));
      if (e === undefined) return { sub: 'all', input: { eventId: BAD_EVENT_IDS[1], etag: '"e1"', scope: 'all' } };
      const input: Record<string, unknown> = { eventId: e.id, etag: tag(e) };
      if (scopeThis && e.goodRids.length > 0) input.recurrenceId = r.pick(e.goodRids);
      input.scope = scopeThis && input.recurrenceId !== undefined ? 'this' : 'all';
      return { sub: String(input.scope), input };
    }
    default: {
      const e = pickHome((x) => x.invite);
      if (e === undefined) return { sub: 'series', input: { eventId: BAD_EVENT_IDS[1], etag: '"e1"', response: 'accepted' } };
      const input: Record<string, unknown> = { eventId: e.id, etag: tag(e) };
      if (e.goodRids.length > 0 && r.chance(0.35)) input.recurrenceId = r.pick(e.goodRids);
      input.response = r.pick(['accepted', 'declined', 'tentative']);
      return { sub: input.recurrenceId === undefined ? 'series' : 'instance', input };
    }
  }
}

/** One random case (the generator of every budget; the size of a run depends on the seeds and this function only). */
export async function genCase(r: Rng, index: number): Promise<CaseSpec> {
  const focused = r.chance(0.5);
  const { dav, meta } = focused ? genCleanDav(r) : genDav(r);
  const t = r.next();
  const tool: Tool = t < 0.08 ? 'list_calendars' : t < 0.3 ? 'list_events' : t < 0.44 ? 'get_event' : t < 0.62 ? 'create_event'
    : t < 0.79 ? 'update_event' : t < 0.91 ? 'delete_event' : 'respond';
  const write = tool !== 'list_calendars' && tool !== 'list_events' && tool !== 'get_event';
  const g = genEnv(r, dav);
  const { env, declared, label } = focused && r.chance(0.8) ? { env: {}, declared: null, label: 'clean' } : g;
  const s = genState(r, env, write);
  const state: StateSpec = focused && r.chance(0.8) ? { cache: r.chance(0.5) ? 'valid' : 'absent', quotas: [], backups: 'empty', circuit: 'closed' } : s;
  const pools = poolsOf(dav, meta);
  const { sub, input } = focused ? await genGoodInput(r, tool, pools) : await genInput(r, tool, pools);
  const off = r.next();
  const clockOffsetMs = off < 0.75 ? 0 : off < 0.8 ? Date.UTC(2026, 10, 16, 23, 59, 59, 500) - T0 : off < 0.85 ? Date.UTC(2026, 9, 25, 0, 59, 58) - T0
    : off < 0.9 ? Date.UTC(2026, 2, 29, 0, 59, 58) - T0 : r.int(-30, 30) * DAY_MS + r.int(0, 86_399) * 1_000;
  const b = r.next();
  const budgetMs = b < 0.92 ? 120_007 : b < 0.95 ? 0 : b < 0.98 ? 4_000 : 20_000;
  const randSeed = r.int(1, 0x7fffffff);
  const variants = genVariants(r);
  return {
    label: `#${index} ${tool}/${sub}${focused ? ' focused' : ''} cache=${state.cache}${label === '' ? '' : ` [${label}]`}`,
    tool, sub, env, declared, dav, state, clockOffsetMs, budgetMs, randSeed, input: JSON.stringify(input), variants,
  };
}
// =====================================================================================================================
// Coverage scenarios: fixed cases that make every path of the old service occur in every DEFAULT run

const invitationLines = (self: string): string[] => [`ORGANIZER;CN=Friend:mailto:${FRIEND}`, `ATTENDEE;CN=Friend;PARTSTAT=ACCEPTED:mailto:${FRIEND}`,
  `ATTENDEE;CN=Owner;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:${self}`];
/** A weekly invitation from an allowlisted organizer, six instances from 2026-11-17 18:00 UTC, the second one moved. */
const RECURRING_INVITE = vcal([
  vevent(['UID:RINV-1', 'DTSTAMP:20261101T080000Z', 'DTSTART:20261117T180000Z', 'DTEND:20261117T190000Z', 'RRULE:FREQ=WEEKLY;COUNT=6',
    'SUMMARY:Book club', ...invitationLines(OWNER)]),
  vevent(['UID:RINV-1', 'DTSTAMP:20261101T080000Z', 'RECURRENCE-ID:20261124T180000Z', 'DTSTART:20261124T190000Z', 'DTEND:20261124T200000Z',
    'SUMMARY:Book club (late)', ...invitationLines(OWNER)]),
]);
/** The scenario home's resources: [calendar segment, file name, body]; their ETags are "e1", "e2", ... in this order. */
const SC_RES: readonly (readonly [string, string, string])[] = [
  ['home', 'plain.ics', PLAIN],
  ['home', 'weekly.ics', WEEKLY_DST],
  ['home', 'invite.ics', APPLE_INVITATION],
  ['home', 'foreign-invite.ics', FOREIGN_INVITATION],
  ['home', 'override-extra.ics', OVERRIDE_EXTRA_ATTENDEE],
  ['home', 'foreign-attendee.ics', FOREIGN_ATTENDEE],
  ['home', 'email-alarm.ics', PLAIN_WITH_EMAIL_ALARM],
  ['home', 'daily.ics', DAILY_TEN_YEARS],
  ['home', 'allday.ics', ALL_DAY_MULTI],
  ['home', 'nozone.ics', TZID_NO_VTIMEZONE],
  ['home', 'hostile.ics', HOSTILE_VTIMEZONE],
  ['home', 'broken.ics', 'BEGIN:VCALENDAR\r\nthis is not ical'],
  ['home', 'rejected.ics', vcal([vevent(['UID:REJ-1', 'DTSTAMP:20261101T080000Z', 'DTSTART:20261103T100000Z', 'DTEND:20261103T110000Z',
    'RRULE:FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30', 'SUMMARY:Never'])])],
  ['home', 'recurring-invite.ics', RECURRING_INVITE],
  ['home', 'not-invited.ics', vcal([vevent(['UID:NOTINV-1', 'DTSTAMP:20261101T080000Z', 'DTSTART:20261119T100000Z', 'DTEND:20261119T110000Z',
    'SUMMARY:Others only', `ORGANIZER:mailto:${FRIEND}`, `ATTENDEE;PARTSTAT=ACCEPTED:mailto:${FRIEND}`])])],
  ['home', 'organizer-self.ics', vcal([vevent(['UID:ORGSELF-1', 'DTSTAMP:20261101T080000Z', 'DTSTART:20261120T100000Z', 'DTEND:20261120T110000Z',
    'SUMMARY:Mine', `ORGANIZER:mailto:${OWNER}`, `ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:${FRIEND}`])])],
  ['family', 'mixed.ics', FLOATING_AND_UTC],
  ['holidays', 'holiday.ics', vcal([vevent(['UID:HOL-1', 'DTSTAMP:20261101T080000Z', 'DTSTART;VALUE=DATE:20261126', 'SUMMARY:Holiday'])])],
  ['home', 'organizer-only.ics', vcal([vevent(['UID:ORGONLY-1', 'DTSTAMP:20261101T080000Z', 'DTSTART:20261121T100000Z', 'DTEND:20261121T110000Z',
    'SUMMARY:Announced', `ORGANIZER:mailto:${STRANGER}`])])],
];
const SC_CALS: readonly CalSpec[] = [
  { seg: 'home', displayname: 'Home', order: 1, color: '#1BADF8' },
  { seg: 'family', displayname: 'Family', order: 0, sharing: { sharedOwner: true, inviteUsers: ['spouse@example.net'] } },
  { seg: 'holidays', displayname: 'Holidays', order: 6, readOnly: true, sharing: { source: 'https://example.net/holidays.ics' } },
  { seg: 'readonly', displayname: 'Read only', order: 7, readOnly: true },
  { seg: 'tasks', displayname: 'Reminders', components: ['VTODO'] },
  { seg: 'inbox', displayname: 'Inbox', types: ['{urn:ietf:params:xml:ns:caldav}schedule-inbox'] },
];
const ZONES40 = ['America/New_York', 'America/Chicago', 'America/Denver', 'America/Los_Angeles', 'America/Anchorage', 'America/Phoenix',
  'America/Toronto', 'America/Vancouver', 'America/Mexico_City', 'America/Sao_Paulo', 'America/Argentina/Buenos_Aires', 'America/Bogota',
  'America/Lima', 'America/Santiago', 'America/Halifax', 'America/St_Johns', 'Europe/London', 'Europe/Paris', 'Europe/Madrid', 'Europe/Rome',
  'Europe/Athens', 'Europe/Helsinki', 'Europe/Moscow', 'Europe/Istanbul', 'Europe/Lisbon', 'Europe/Dublin', 'Africa/Cairo',
  'Africa/Johannesburg', 'Africa/Lagos', 'Africa/Nairobi', 'Asia/Dubai', 'Asia/Karachi', 'Asia/Kolkata', 'Asia/Dhaka', 'Asia/Bangkok',
  'Asia/Shanghai', 'Asia/Tokyo', 'Asia/Seoul', 'Australia/Sydney', 'Pacific/Auckland'] as const;

export interface ScWorld {
  readonly omitPutEtag?: boolean; readonly etagStyle?: FakeEtagStyle; readonly discovery?: DiscoveryShape; readonly badPassword?: boolean;
  readonly pct40?: boolean; readonly odd?: boolean; readonly onlyShared?: boolean;
  /** One extra feature: an original over the backup limit, 40 sixty-year daily series, a secondly series, 40 distinct
   *  zones over five resources, an event path over 1,050 bytes, a calendar whose segment has an '@', or a calendar and
   *  events whose paths carry escapes a checker may call non-canonical ('%E9' outside UTF-8, '%7E', '%25'). */
  readonly extra?: 'huge' | 'hog' | 'secondly' | 'zones' | 'long-path' | 'team' | 'escapes';
  /** More collections, after the others (a writable calendar unless the spec says otherwise). */
  readonly cals?: readonly CalSpec[];
  /** More resources, after the others: [calendar segment, file name, body]; a segment no collection has yet becomes a
   *  writable calendar named after it. */
  readonly add?: readonly (readonly [string, string, string])[];
  /** That many more empty writable calendars, named by upper-case UUIDs drawn from a fixed stream. */
  readonly manyCalendars?: number;
}
/** The scenario home (SC_CALS, SC_RES) with the options applied. */
export function scDav(o: ScWorld = {}): DavSpec {
  const calendars: CalSpec[] = o.onlyShared === true ? [SC_CALS[1]!, SC_CALS[2]!] : [...SC_CALS];
  const idx = (seg: string): number => calendars.findIndex((c) => c.seg === seg);
  const resources: ResSpec[] = SC_RES.filter(([seg]) => idx(seg) >= 0).map(([seg, name, ics]) => ({ cal: idx(seg), name, ics }));
  for (const c of o.cals ?? []) calendars.push(c);
  for (const [seg, name, ics] of o.add ?? []) {
    if (idx(seg) < 0) calendars.push({ seg, displayname: `Calendar ${calendars.length}`, order: calendars.length });
    resources.push({ cal: idx(seg), name, ics });
  }
  if (o.manyCalendars !== undefined) {
    const x = rng(0xca1e0de5);
    for (let i = 0; i < o.manyCalendars; i++) calendars.push({ seg: uuidOf(x).toUpperCase(), displayname: `Calendar ${i}`, order: 10 + i });
  }
  switch (o.extra) {
    case 'huge':
      resources.push({ cal: 0, name: 'huge.ics', ics: PLAIN.replace('SUMMARY:Gym', `SUMMARY:Gym\r\nDESCRIPTION:${'x'.repeat(1_000_001)}`) });
      break;
    case 'hog':
      for (let i = 0; i < 40; i++) resources.push({ cal: 0, name: `hog${i}.ics`, ics: DAILY_TEN_YEARS.replace('UID:DAILY-10Y', `UID:HOG-${i}`).replace(/20161101T07/g, '19661101T07') });
      break;
    case 'secondly':
      resources.push({ cal: 0, name: 'secondly.ics', ics: vcal([vevent(['UID:SEC-1', 'DTSTAMP:20261101T080000Z', 'DTSTART:20150101T000000Z', 'RRULE:FREQ=SECONDLY', 'SUMMARY:Every second'])]) });
      break;
    case 'zones':
      for (let i = 0; i < 5; i++) {
        resources.push({ cal: 0, name: `zones${i}.ics`, ics: vcal(ZONES40.slice(i * 8, i * 8 + 8).map((z, j) => vevent([`UID:Z-${i}-${j}`, 'DTSTAMP:20261101T080000Z',
          `DTSTART;TZID=${z}:20261117T120000`, `DTEND;TZID=${z}:20261117T130000`, `SUMMARY:Zone ${z}`]))) });
      }
      break;
    case 'long-path':
      calendars.push({ seg: `long${'p'.repeat(1_000)}`, displayname: 'Long path', order: 9 });
      resources.push({ cal: calendars.length - 1, name: `${'N'.repeat(60)}.ics`, ics: PLAIN.replace('PLAIN-2', 'LONG-1') });
      break;
    case 'team':
      calendars.push({ seg: 'team@example.com', displayname: 'Team', order: 2 });
      resources.push({ cal: calendars.length - 1, name: 'standup.ics', ics: PLAIN.replace('PLAIN-2', 'TEAM-1') });
      break;
    case 'escapes':
      calendars.push({ seg: 'caf%E9', displayname: 'Escapes', order: 2 });
      resources.push({ cal: calendars.length - 1, name: 'x%7Ey.ics', ics: PLAIN.replace('PLAIN-2', 'ESC-1') },
        { cal: calendars.length - 1, name: 'pct%25.ics', ics: PLAIN.replace('PLAIN-2', 'ESC-2') });
      break;
    default: break;
  }
  return { host: 'p42-caldav.icloud.com', discovery: o.discovery ?? 'standard', calendars, resources, etagStyle: o.etagStyle ?? 'strong',
    omitPutEtag: o.omitPutEtag ?? false, badPassword: o.badPassword ?? false, pct40: o.pct40 ?? false, oddHrefs: o.odd === true ? 0 : null };
}
/** A scenario event id, its ETag in the full scenario home, and a scenario calendar id. */
export const sid = (name: string, seg = 'home'): string => encodePathId('e1', `${HOME}${seg}/${name}`);
export const stag = (name: string): string => `"e${SC_RES.findIndex(([, n]) => n === name) + 1}"`;
export const scal = (seg: string): string => encodePathId('k1', `${HOME}${seg}/`);
/** The ETag of resource `name` in calendar `seg` of the scenario world `o` (FakeDav numbers them in storing order). */
export function scEtag(o: ScWorld, name: string, seg = 'home'): string {
  const d = scDav(o);
  const i = d.resources.findIndex((r) => r.name === name && d.calendars[r.cal]!.seg === seg);
  if (i < 0) throw new Error(`no scenario resource ${seg}/${name}`);
  return `"e${i + 1}"`;
}

/** A fixed case, and the fault variants to run besides its fault-free run (placed on the old side's run). */
export interface Scenario { readonly c: CaseSpec; readonly faults: (base: Rec) => Faults[] }
export interface ScenarioOptions {
  readonly world?: ScWorld; readonly env?: Record<string, string>; readonly declared?: unknown; readonly state?: Partial<StateSpec>;
  readonly clockOffsetMs?: number; readonly budgetMs?: number; readonly mutate?: boolean; readonly faults?: (base: Rec) => Faults[];
}
export function scenario(name: string, tool: Tool, input: unknown, o: ScenarioOptions = {}): Scenario {
  return {
    c: {
      label: `scenario ${name}`, tool, sub: `scenario:${name}`, env: o.env ?? {}, declared: o.declared ?? null, dav: scDav(o.world),
      state: { cache: 'absent', quotas: [], backups: 'empty', circuit: 'closed', ...o.state }, clockOffsetMs: o.clockOffsetMs ?? 0,
      budgetMs: o.budgetMs ?? 120_007, randSeed: 0x5ca1ab1e, input: JSON.stringify(input), variants: [], ...(o.mutate === true ? { mutate: true } : {}),
    },
    faults: o.faults ?? (() => []),
  };
}

const SWEEP_KINDS: readonly DavFaultKind[] = ['503', 'network', 'deadline'];
/** Every DAV fault kind at the last request, three kinds at every earlier request, every state fault at every state call. */
export function sweep(base: Rec): Faults[] {
  const out: Faults[] = [];
  const last = base.wireN - 1;
  if (last >= 0) for (const kind of DAV_FAULTS) out.push({ dav: { at: last, kind }, state: null });
  for (let at = 0; at < last; at++) for (const kind of SWEEP_KINDS) out.push({ dav: { at, kind }, state: null });
  for (let at = 0; at < base.stateN; at++) for (const kind of STATE_FAULTS) out.push({ dav: null, state: { at, kind } });
  return out;
}
/** One DAV fault at the first old-side request of `route`. */
export const atRoute = (route: string, ...kinds: DavFaultKind[]) => (base: Rec): Faults[] => {
  const q = base.requests.find((x) => routeOf(x.method, x.url, x.headers, x.body) === route);
  return q === undefined ? [] : kinds.map((kind) => ({ dav: { at: q.wireAt, kind }, state: null }));
};
/** One state fault at the first old-side call of `method`. */
export const atState = (method: string, ...kinds: StateFaultKind[]) => (base: Rec): Faults[] => {
  const i = lines(base.state).filter((l) => l.startsWith('S#')).findIndex((l) => l.slice(l.indexOf(' ') + 1).startsWith(`${method}(`));
  return i < 0 ? [] : kinds.map((kind) => ({ dav: null, state: { at: i, kind } }));
};
const declaredVariant = (label: string): unknown => DECLARED_VARIANTS.find(([l]) => l === label)![1];
const BERLIN = { OWNER_TIMEZONE: 'Europe/Berlin' };
const HOT: Partial<StateSpec> = { cache: 'valid' };

/**
 * The coverage scenarios of the DEFAULT budget: every path of the old service the random cases might miss, each fan-out
 * maximum, and a fault sweep (sweep) of every tool: discovery from a cold, valid, stale, expired or corrupted cache and
 * through every discovery shape; the circuit; listings with filters, paging, the expansion budget, the iteration cap, the
 * zone caps, an over-long path, odd and '%40' hrefs; reads of masters, instances, moved, excluded and unsafe instances;
 * creates into the default and given calendars and every refusal; updates of both scopes with every edit form, every
 * gate, the etag checks and the backup's failures; deletes of both scopes with both caps; responds to series and instances;
 * then the realistic shapes (realismScenarios, all equal), one scenario per strict shape of the participants inspector
 * (strictShapeScenarios), and every refusal combination, breaker sub-shape, redirect control and the request ceiling
 * (refusalScenarios).
 */
export async function coverageScenarios(): Promise<Scenario[]> {
  const week = { start: { date: '2026-11-16' }, end: { date: '2026-11-23' }, limit: 200 };
  const page2 = encodeCursor({ k: 'cal', q: await queryHash({ start: week.start, end: week.end, calendarIds: null, text: null }), o: 2 });
  const otherQuery = encodeCursor({ k: 'cal', q: await queryHash({ start: week.start, end: week.end, calendarIds: null, text: 'other' }), o: 2 });
  const create = (o: Record<string, unknown> = {}): Record<string, unknown> => ({ summary: 'Lunch', start: { dateTime: '2026-11-20T12:00:00Z' },
    end: { dateTime: '2026-11-20T13:00:00Z' }, ...o });
  const upd = (name: string, changes: Record<string, unknown>, o: Record<string, unknown> = {}): Record<string, unknown> => ({ eventId: sid(name),
    etag: stag(name), scope: 'all', changes, ...o });
  const del = (name: string, o: Record<string, unknown> = {}): Record<string, unknown> => ({ eventId: sid(name), etag: stag(name), scope: 'all', ...o });
  const resp = (name: string, response = 'accepted', o: Record<string, unknown> = {}): Record<string, unknown> => ({ eventId: sid(name), etag: stag(name), response, ...o });
  return [
    // list_calendars
    scenario('list-cold', 'list_calendars', {}, { faults: sweep }),
    scenario('list-cached', 'list_calendars', {}, { state: HOT }),
    scenario('list-stale-cache', 'list_calendars', {}, { state: { cache: 'stale' }, faults: atRoute('home-list', '404', '503', 'network') }),
    // A cached home of another path shape (D-CAL-REFUSED, first shape): the enforcing path refuses its listing at once (no
    // circuit call, no drop of the entry, no discovery); the old code got 404 there, dropped the entry and discovered again.
    scenario('list-stale-other-shape', 'list_calendars', {}, { state: { cache: 'stale-shape' }, faults: atRoute('home-list', '404', '503', 'network') }),
    ...(['other-partition', 'expired', 'json', 'version', 'origin', 'home-path', 'collection', 'principal'] as const)
      .map((k) => scenario(`list-cache-${k}`, 'list_calendars', {}, { state: { cache: k } })),
    ...DISCOVERY.map((d) => scenario(`list-discovery-${d}`, 'list_calendars', {}, { world: { discovery: d } })),
    scenario('list-bad-password', 'list_calendars', {}, { world: { badPassword: true } }),
    scenario('list-circuit-opens', 'list_calendars', {}, { world: { badPassword: true }, state: { circuit: 'two-failures' } }),
    scenario('list-circuit-open', 'list_calendars', {}, { state: { circuit: 'open' } }),
    scenario('list-circuit-other-password', 'list_calendars', {}, { state: { circuit: 'open-other' } }),
    scenario('list-read-off', 'list_calendars', {}, { env: { CAP_CALENDAR_READ: 'false' } }),
    scenario('list-no-dav-user', 'list_calendars', {}, { env: { DAV_USERNAME: '' } }),
    scenario('list-pct40', 'list_calendars', {}, { world: { pct40: true, extra: 'team' } }),
    scenario('list-deadline-at-start', 'list_calendars', {}, { budgetMs: 0 }),
    // list_events
    scenario('events-week-cold', 'list_events', week, { faults: sweep }),
    scenario('events-week-stale', 'list_events', week, { state: { cache: 'stale' } }),
    scenario('events-stale-other-shape', 'list_events', week, { state: { cache: 'stale-shape' } }),
    scenario('events-week-berlin', 'list_events', week, { env: BERLIN, state: HOT }),
    scenario('events-dst-window', 'list_events', { start: { dateTime: '2026-10-24T00:00' }, end: { dateTime: '2026-10-27T00:00' }, limit: 50 }, { env: BERLIN, state: HOT }),
    scenario('events-home-only', 'list_events', { ...week, calendarIds: [scal('home')] }, { state: HOT }),
    scenario('events-unknown-calendar', 'list_events', { ...week, calendarIds: [scal('home'), scal('missing')] }, { state: HOT }),
    scenario('events-text', 'list_events', { ...week, text: 'sync' }, { env: BERLIN, state: HOT }),
    scenario('events-page-1', 'list_events', { ...week, limit: 2 }, { state: HOT }),
    scenario('events-page-2', 'list_events', { ...week, limit: 2, cursor: page2 }, { state: HOT }),
    scenario('events-other-cursor', 'list_events', { ...week, limit: 2, cursor: otherQuery }, { state: HOT }),
    scenario('events-range-too-long', 'list_events', { start: { date: '2026-11-01' }, end: { date: '2027-02-03' }, limit: 5 }),
    scenario('events-listing-budget', 'list_events', week, { world: { extra: 'hog' }, state: HOT }),
    scenario('events-expansion-limit', 'list_events', week, { world: { extra: 'secondly' }, state: HOT }),
    scenario('events-zone-cap', 'list_events', week, { world: { extra: 'zones' }, state: HOT }),
    scenario('events-long-path', 'list_events', week, { world: { extra: 'long-path' }, state: HOT }),
    scenario('events-odd-hrefs', 'list_events', week, { world: { odd: true }, state: HOT }),
    scenario('events-pct40', 'list_events', week, { world: { pct40: true, extra: 'team' }, state: HOT }),
    scenario('events-query-faults', 'list_events', week, { state: HOT, faults: atRoute('events-query', '404', '403', 'oversized', 'truncated', 'redirect-path') }),
    // get_event
    scenario('get-plain-cold', 'get_event', { eventId: sid('plain.ics') }, { faults: sweep }),
    scenario('get-weekly-master', 'get_event', { eventId: sid('weekly.ics') }, { env: BERLIN, state: HOT }),
    scenario('get-weekly-instance', 'get_event', { eventId: sid('weekly.ics'), recurrenceId: '2026-10-21T07:00:00Z' }, { env: BERLIN, state: HOT }),
    scenario('get-weekly-moved', 'get_event', { eventId: sid('weekly.ics'), recurrenceId: '2026-11-04T08:00:00Z' }, { env: BERLIN, state: HOT }),
    scenario('get-weekly-excluded', 'get_event', { eventId: sid('weekly.ics'), recurrenceId: '2026-11-11T08:00:00Z' }, { env: BERLIN, state: HOT }),
    scenario('get-bad-rid', 'get_event', { eventId: sid('weekly.ics'), recurrenceId: '2026-13-01T00:00:00Z' }, { state: HOT }),
    scenario('get-unsafe-rule-instance', 'get_event', { eventId: sid('rejected.ics'), recurrenceId: '2026-11-03T10:00:00Z' }, { state: HOT }),
    scenario('get-missing', 'get_event', { eventId: sid('missing.ics') }, { state: HOT }),
    scenario('get-missing-calendar', 'get_event', { eventId: sid('x.ics', 'nocal') }, { state: HOT }),
    scenario('get-outside-home', 'get_event', { eventId: encodePathId('e1', '/999/calendars/home/x.ics') }, { state: HOT }),
    // A client id naming a nested path (D-CAL-REFUSED, second shape, at the call's first request): the old code probes the
    // nested collection and answers not_found; the enforcing path refuses the probe.
    scenario('get-nested-id', 'get_event', { eventId: sid('x.ics', 'home/sub') }, { state: HOT }),
    scenario('get-in-inbox', 'get_event', { eventId: sid('x.ics', 'inbox') }, { state: HOT }),
    scenario('get-broken', 'get_event', { eventId: sid('broken.ics') }, { state: HOT }),
    scenario('get-hostile-zone', 'get_event', { eventId: sid('hostile.ics') }, { state: HOT }),
    scenario('get-pct40', 'get_event', { eventId: sid('standup.ics', 'team@example.com') }, { world: { pct40: true, extra: 'team' }, state: HOT }),
    scenario('get-weak-etag', 'get_event', { eventId: sid('plain.ics') }, { world: { etagStyle: 'weak-get' }, state: HOT }),
    scenario('get-unsafe-rule-master', 'get_event', { eventId: sid('rejected.ics') }, { state: HOT }),
    scenario('get-escapes', 'get_event', { eventId: sid('x%7Ey.ics', 'caf%E9') }, { world: { extra: 'escapes' }, state: HOT }),
    scenario('events-escapes', 'list_events', week, { world: { extra: 'escapes' }, state: HOT }),
    scenario('update-escapes', 'update_event', { eventId: sid('pct%25.ics', 'caf%E9'), etag: `"e${SC_RES.length + 2}"`, scope: 'all', changes: { summary: 'Escaped' } },
      { world: { extra: 'escapes', omitPutEtag: true }, state: HOT }),
    scenario('create-participant-mismatch', 'create_event', { summary: 'Lunch', start: { dateTime: '2026-11-20T12:00:00Z' }, end: { dateTime: '2026-11-20T13:00:00Z' } },
      { state: HOT, mutate: true }),
    scenario('update-participant-mismatch', 'update_event', upd('plain.ics', { summary: 'x' }), { state: HOT, mutate: true }),
    // create_event
    scenario('create-default-cold', 'create_event', create(), { world: { omitPutEtag: true }, faults: sweep }),
    scenario('create-default-stale', 'create_event', create(), { world: { omitPutEtag: true }, state: { cache: 'stale' } }),
    scenario('create-default-stale-other-shape', 'create_event', create(), { world: { omitPutEtag: true }, state: { cache: 'stale-shape' } }),
    scenario('create-in-home-cold', 'create_event', create({ calendarId: scal('home') }), { world: { omitPutEtag: true }, faults: sweep }),
    scenario('create-etag-lookup-fails', 'create_event', create({ calendarId: scal('home') }), { world: { omitPutEtag: true }, state: HOT,
      faults: atRoute('event-etag', '404', '503', 'network', 'malformed') }),
    scenario('create-readonly', 'create_event', create({ calendarId: scal('readonly') }), { state: HOT }),
    scenario('create-shared', 'create_event', create({ calendarId: scal('family') }), { state: HOT }),
    scenario('create-shared-allowed', 'create_event', create({ calendarId: scal('family') }), { state: HOT, env: { CALENDAR_WRITE_SHARED: scal('family') } }),
    scenario('create-in-tasks', 'create_event', create({ calendarId: scal('tasks') }), { state: HOT }),
    scenario('create-no-default', 'create_event', create(), { world: { onlyShared: true }, state: HOT }),
    scenario('create-attendee-allowed', 'create_event', create({ attendees: [{ email: FRIEND, name: 'Friend' }] }), { state: HOT }),
    scenario('create-attendee-stripped', 'create_event', create({ attendees: [{ email: FRIEND }, { email: STRANGER }] }), { state: HOT }),
    scenario('create-no-organizer', 'create_event', create({ attendees: [{ email: FRIEND }] }), { state: HOT, env: { MAIL_ADDRESS: '' } }),
    scenario('create-draft-only', 'create_event', create({ attendees: [{ email: FRIEND }] }), { state: HOT, declared: declaredVariant('draftonly') }),
    scenario('create-read-only-policy', 'create_event', create(), { state: HOT, declared: declaredVariant('readonly') }),
    scenario('create-policy-broken', 'create_event', create(), { state: HOT, declared: declaredVariant('broken') }),
    scenario('create-write-off', 'create_event', create(), { env: { CAP_CALENDAR_WRITE: 'false' } }),
    scenario('create-cap-reached', 'create_event', create(), { state: { ...HOT, quotas: [['calendar-writes', 1]] }, env: { LIMIT_CALENDAR_WRITES_PER_DAY: '1' } }),
    scenario('create-cap-invalid', 'create_event', create(), { state: HOT, env: { LIMIT_CALENDAR_WRITES_PER_DAY: 'lots' } }),
    scenario('create-count-fails', 'create_event', create(), { state: HOT, faults: atState('countQuota', 'error', 'missing') }),
    scenario('create-consume-fails', 'create_event', create(), { state: HOT, env: { LIMIT_CALENDAR_WRITES_PER_DAY: '100' },
      faults: atState('consumeQuota', 'error', 'missing', 'type') }),
    scenario('create-put-faults', 'create_event', create({ calendarId: scal('home') }), { state: HOT,
      faults: atRoute('event-create', '412', 'busy-then-412', 'network-after', '403', '413', 'redirect-partition', 'redirect-path', 'latin1-etag', 'weak-etag') }),
    scenario('create-zoned-series', 'create_event', create({ start: { dateTime: '2026-11-20T09:00', timeZone: 'Europe/Berlin' },
      end: { dateTime: '2026-11-20T10:00', timeZone: 'Europe/Berlin' }, rrule: 'FREQ=WEEKLY;BYDAY=FR;COUNT=4', alarmsMinutesBefore: [10, 60],
      transparency: 'transparent', location: 'Room 4', description: 'Notes' }), { state: HOT }),
    scenario('create-all-day', 'create_event', create({ start: { date: '2026-11-25' }, end: { date: '2026-11-27' } }), { state: HOT }),
    scenario('create-unsafe-rule', 'create_event', create({ rrule: 'FREQ=DAILY;INTERVAL=7;BYDAY=TU' }), { state: HOT }),
    // update_event
    scenario('update-plain-cold', 'update_event', upd('plain.ics', { summary: 'Gym (late)' }), { world: { omitPutEtag: true }, faults: sweep }),
    scenario('update-weekly-this', 'update_event', upd('weekly.ics', { start: { dateTime: '2026-10-21T11:00', timeZone: 'Europe/Berlin' } },
      { scope: 'this', recurrenceId: '2026-10-21T07:00:00Z' }), { env: BERLIN, state: HOT }),
    scenario('update-weekly-override', 'update_event', upd('weekly.ics', { summary: 'Moved again' }, { scope: 'this', recurrenceId: '2026-11-04T08:00:00Z' }), { env: BERLIN, state: HOT }),
    scenario('update-weekly-this-rrule', 'update_event', upd('weekly.ics', { rrule: 'FREQ=DAILY' }, { scope: 'this', recurrenceId: '2026-10-21T07:00:00Z' }), { state: HOT }),
    scenario('update-weekly-stop-repeating', 'update_event', upd('weekly.ics', { rrule: null }), { env: BERLIN, state: HOT }),
    scenario('update-plain-new-rule', 'update_event', upd('plain.ics', { rrule: 'FREQ=WEEKLY;COUNT=3' }), { state: HOT }),
    scenario('update-weekly-move-series', 'update_event', upd('weekly.ics', { start: { dateTime: '2026-10-08T09:00', timeZone: 'Europe/Berlin' } }), { env: BERLIN, state: HOT }),
    scenario('update-attendees-allowed', 'update_event', upd('plain.ics', { attendees: [{ email: FRIEND }] }), { state: HOT }),
    scenario('update-attendees-stripped', 'update_event', upd('plain.ics', { attendees: [{ email: STRANGER }] }), { state: HOT }),
    scenario('update-foreign-attendee', 'update_event', upd('foreign-attendee.ics', { summary: 'x' }), { state: HOT }),
    scenario('update-override-extra', 'update_event', upd('override-extra.ics', { summary: 'x' }), { state: HOT }),
    scenario('update-email-alarm', 'update_event', upd('email-alarm.ics', { summary: 'Dentist (moved)' }), { state: HOT }),
    scenario('update-shared', 'update_event', { eventId: sid('mixed.ics', 'family'), etag: stag('mixed.ics'), scope: 'all', changes: { summary: 'x' } }, { state: HOT }),
    scenario('update-readonly', 'update_event', { eventId: sid('holiday.ics', 'holidays'), etag: stag('holiday.ics'), scope: 'all', changes: { summary: 'x' } }, { state: HOT }),
    scenario('update-stale-etag', 'update_event', upd('plain.ics', { summary: 'x' }, { etag: '"stale"' }), { state: HOT }),
    scenario('update-weak-etag', 'update_event', upd('plain.ics', { summary: 'x' }, { etag: `W/${stag('plain.ics')}` }), { world: { etagStyle: 'weak-get' }, state: HOT }),
    scenario('update-wildcard-etag', 'update_event', upd('plain.ics', { summary: 'x' }, { etag: '*' }), { state: HOT }),
    scenario('update-get-etag-forms', 'update_event', upd('plain.ics', { summary: 'x' }), { state: HOT, faults: atRoute('event-get', 'no-etag', 'weak-etag', 'truncated') }),
    scenario('update-latin1-etag', 'update_event', upd('plain.ics', { summary: 'x' }, { etag: `"caf${ch(0xe9)}-1"` }), { state: HOT, faults: atRoute('event-get', 'latin1-etag') }),
    scenario('update-backup-fails', 'update_event', upd('plain.ics', { summary: 'x' }), { state: HOT, faults: atState('putBackup', 'error', 'missing') }),
    scenario('update-backup-full', 'update_event', upd('plain.ics', { summary: 'x' }), { state: { ...HOT, backups: 'full' } }),
    scenario('update-backup-too-large', 'update_event', { eventId: sid('huge.ics'), etag: `"e${SC_RES.length + 1}"`, scope: 'all', changes: { summary: 'x' } },
      { world: { extra: 'huge' }, state: HOT }),
    scenario('update-put-faults', 'update_event', upd('plain.ics', { summary: 'x' }), { state: HOT,
      faults: atRoute('event-put', '412', 'network-after', 'timeout', '503-ra', '403', 'redirect-partition', 'redirect-contacts') }),
    scenario('update-cap-zero', 'update_event', upd('plain.ics', { summary: 'x' }), { state: HOT, env: { LIMIT_CALENDAR_WRITES_PER_DAY: '0' } }),
    scenario('update-multiple-uids', 'update_event', upd('nozone.ics', { summary: 'x' }), { state: HOT }),
    // delete_event
    scenario('delete-plain-cold', 'delete_event', del('plain.ics'), { faults: sweep }),
    scenario('delete-weekly-this-cold', 'delete_event', del('weekly.ics', { scope: 'this', recurrenceId: '2026-10-21T07:00:00Z' }), { world: { omitPutEtag: true }, env: BERLIN }),
    scenario('delete-this-not-recurring', 'delete_event', del('plain.ics', { scope: 'this', recurrenceId: '2026-11-17T17:00:00Z' }), { state: HOT }),
    scenario('delete-this-without-rid', 'delete_event', del('plain.ics', { scope: 'this' }), { state: HOT }),
    scenario('delete-deletes-cap', 'delete_event', del('plain.ics'), { state: { ...HOT, quotas: [['deletes', 1]] }, env: { LIMIT_DELETES_PER_DAY: '1' } }),
    scenario('delete-writes-cap-after-deletes', 'delete_event', del('plain.ics'), { state: { ...HOT, quotas: [['calendar-writes', 2]] },
      env: { LIMIT_DELETES_PER_DAY: '5', LIMIT_CALENDAR_WRITES_PER_DAY: '2' } }),
    scenario('delete-backup-fails', 'delete_event', del('plain.ics'), { state: HOT, faults: atState('putBackup', 'error') }),
    scenario('delete-faults', 'delete_event', del('plain.ics'), { state: HOT, faults: atRoute('event-delete', '412', '404', 'network-after', '403', 'timeout') }),
    scenario('delete-foreign-attendee', 'delete_event', del('foreign-attendee.ics'), { state: HOT }),
    scenario('delete-override-extra-this', 'delete_event', del('override-extra.ics', { scope: 'this', recurrenceId: '2026-11-16T10:00:00Z' }), { state: HOT }),
    // respond
    scenario('respond-cold', 'respond', resp('invite.ics'), { world: { omitPutEtag: true }, faults: sweep }),
    scenario('respond-instance', 'respond', resp('recurring-invite.ics', 'declined', { recurrenceId: '2026-11-17T18:00:00Z' }), { state: HOT }),
    scenario('respond-moved-instance', 'respond', resp('recurring-invite.ics', 'tentative', { recurrenceId: '2026-11-24T18:00:00Z' }), { state: HOT }),
    scenario('respond-series', 'respond', resp('recurring-invite.ics', 'accepted'), { state: HOT }),
    scenario('respond-not-invited', 'respond', resp('not-invited.ics'), { state: HOT }),
    scenario('respond-organizer-self', 'respond', resp('organizer-self.ics'), { state: HOT }),
    scenario('respond-foreign', 'respond', resp('foreign-invite.ics'), { state: HOT }),
    scenario('respond-organizer-only', 'respond', resp('organizer-only.ics'), { state: HOT }),
    scenario('respond-draft-only', 'respond', resp('invite.ics'), { state: HOT, declared: declaredVariant('draftonly') }),
    scenario('respond-allowlist-empty', 'respond', resp('invite.ics'), { state: HOT, env: { OUTBOUND_ALLOWLIST: '' } }),
    scenario('respond-bad-response', 'respond', resp('invite.ics', 'maybe'), { state: HOT }),
    ...realismScenarios(),
    ...strictShapeScenarios(),
    ...refusalScenarios(),
    // D6b: the etag bound at its edges, per write tool: 256 (equal: both read the event, then conflict), 257 and 512
    // (D-ETAG512: the old code refuses the argument), 513 (equal: both refuse it).
    ...[256, 257, 512, 513].flatMap((n) => [
      scenario(`etag-len-${n}-update`, 'update_event', upd('plain.ics', { summary: 'x' }, { etag: 'x'.repeat(n) }), { state: HOT }),
      scenario(`etag-len-${n}-delete`, 'delete_event', del('plain.ics', { etag: 'x'.repeat(n) }), { state: HOT }),
      scenario(`etag-len-${n}-respond`, 'respond', resp('invite.ics', 'accepted', { etag: 'x'.repeat(n) }), { state: HOT }),
    ]),
  ];
}

// ---------------------------------------------------------------------------------------------------------------------
// Scenarios of realistic shapes, of the inspector's strict shapes, of every refusal combination, of redirects and of the
// request ceiling (part of coverageScenarios)

/** A weekly invitation to the owner from the allowlisted organizer (eight occurrences from 2026-11-02 10:00 UTC; the
 *  organizer is also an attendee); text after its summary, description, location or the organizer-attendee's display
 *  name; that attendee's line replaced; `extra` lines at the end of the event. */
export function invitationWith(uid: string, o: { summary?: string; description?: string; location?: string; cn?: string; friendLine?: string;
  extra?: readonly string[] } = {}): string {
  return vcal([vevent([`UID:${uid}`, 'DTSTAMP:20261101T080000Z', 'DTSTART:20261102T100000Z', 'DTEND:20261102T110000Z', 'RRULE:FREQ=WEEKLY;COUNT=8',
    `SUMMARY:Weekly${o.summary ?? ''}`, ...(o.description === undefined ? [] : [`DESCRIPTION:Agenda${o.description}`]),
    ...(o.location === undefined ? [] : [`LOCATION:Room 4${o.location}`]), `ORGANIZER;CN=Friend:mailto:${FRIEND}`,
    o.friendLine ?? `ATTENDEE;CN=${o.cn === undefined ? 'Friend' : `"Friend${o.cn}"`};PARTSTAT=ACCEPTED:mailto:${FRIEND}`,
    `ATTENDEE;CN=Owner;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:${OWNER}`, ...(o.extra ?? [])])]);
}
/** The writes over a stored event `name` in calendar `seg` of world `w`: its summary updated, a response to the series, its
 *  occurrence of 2026-11-16 deleted. */
function storedWrites(label: string, w: ScWorld, name: string, which: readonly ('update' | 'respond' | 'delete-one')[] = ['update', 'respond', 'delete-one'],
  seg = 'home'): Scenario[] {
  const eventId = sid(name, seg);
  const etag = scEtag(w, name, seg);
  return which.map((x) => (x === 'update' ? scenario(`${label}-update`, 'update_event', { eventId, etag, scope: 'all', changes: { summary: 'Moved' } }, { world: w, state: HOT })
    : x === 'respond' ? scenario(`${label}-respond`, 'respond', { eventId, etag, response: 'accepted' }, { world: w, state: HOT })
      : scenario(`${label}-delete-one`, 'delete_event', { eventId, etag, scope: 'this', recurrenceId: '2026-11-16T10:00:00Z' }, { world: w, state: HOT })));
}
const STRANGER_LINE = `ATTENDEE:mailto:${STRANGER}`;
/**
 * The eight shapes the participants inspector keeps stricter than the old code, each as an event the old code writes
 * (stored, then written through an update of the summary, a response and the deletion of one occurrence; D1 also typed):
 * [label, the stored event's extra, the writes]. Forms that ical.js normalizes when the old code serializes the event
 * (an END that names another component, a duplicated parameter, a two-valued PARTSTAT, a stray quote, a backslash in a
 * PARTSTAT) never reach a written body, so they are not here (test/unit/categories/calendar/inspect.test.ts reads them).
 */
const STRICT_STORED: readonly (readonly [string, Parameters<typeof invitationWith>[1], readonly ('update' | 'respond' | 'delete-one')[]])[] = [
  ['d1-cr-description', { description: `${ch(0x0d)}${STRANGER_LINE}` }, ['update', 'respond', 'delete-one']],
  // The update replaces the summary, and with it the hidden line: that write is equal on both sides.
  ['d1-ls-summary', { summary: `${ch(0x2028)}ORGANIZER:mailto:${STRANGER}` }, ['update', 'respond', 'delete-one']],
  ['d1-nel-display-name', { cn: `${ch(0x85)}${STRANGER_LINE}` }, ['update']],
  ['d2-non-ascii-name', { extra: [`X-CAF${ch(0xc9)}:1`] }, ['update', 'respond', 'delete-one']],
  ['d2-space-in-name', { extra: ['X-A B:1'] }, ['update']],
  ['d2-empty-name', { extra: [':x'] }, ['update']],
  ['d3-grouped-attendee', { extra: [`ITEM1.${STRANGER_LINE}`] }, ['update', 'respond', 'delete-one']],
  ['d4-begin-parameters', { extra: ['BEGIN;X=1:VALARM', 'ACTION:DISPLAY', 'TRIGGER:-PT5M', 'END;X=1:VALARM'] }, ['update', 'respond', 'delete-one']],
  ['d4-grouped-begin', { extra: ['A.BEGIN:VALARM', 'A.END:VALARM'] }, ['update']],
  ['d4-component-name', { extra: [`BEGIN:X-CAF${ch(0xc9)}`, 'X-NOTE:1', `END:X-CAF${ch(0xc9)}`] }, ['update']],
  ['d5-parameter-name', { friendLine: `ATTENDEE;CN=Friend;X.Y=1;PARTSTAT=ACCEPTED:mailto:${FRIEND}` }, ['update', 'respond', 'delete-one']],
  ['d6-text-value-escape', { friendLine: `ATTENDEE;VALUE=TEXT;PARTSTAT=ACCEPTED:mailto:${FRIEND}\\n` }, ['update', 'respond', 'delete-one']],
  ['d7-nested-vevent', { extra: ['BEGIN:X-WRAP', 'BEGIN:VEVENT', 'UID:NESTED-1', STRANGER_LINE, 'END:VEVENT', 'END:X-WRAP'] }, ['update', 'respond', 'delete-one']],
  ['d8-later-email-action', { extra: ['BEGIN:VALARM', 'ACTION:DISPLAY', 'ACTION:EMAIL', 'TRIGGER:-PT15M', 'DESCRIPTION:Reminder', 'END:VALARM'] }, ['update', 'respond', 'delete-one']],
  ['d8-grouped-email-action', { extra: ['BEGIN:VALARM', 'X.ACTION:EMAIL', 'ACTION:DISPLAY', 'TRIGGER:-PT15M', 'DESCRIPTION:Reminder', 'END:VALARM'] }, ['update']],
  // D8 generalised: the old stripping skips the alarm after each one it removes, so of two or three adjacent EMAIL alarms
  // one stays in the body it writes.
  ['d8-two-adjacent-email-alarms', { extra: [...EMAIL_ALARM_NO_RECIPIENT, ...EMAIL_ALARM_NO_RECIPIENT] }, ['update', 'respond', 'delete-one']],
  ['d8-three-adjacent-email-alarms', { extra: [...EMAIL_ALARM_NO_RECIPIENT, ...EMAIL_ALARM_NO_RECIPIENT, ...EMAIL_ALARM_NO_RECIPIENT] }, ['update']],
  // D10: a hidden BEGIN, whatever follows it.
  ['d10-begin-text', { description: `${ch(0x2028)}begin: the meeting at ten` }, ['update', 'respond', 'delete-one']],
  ['d10-begin-valarm-vt', { description: `${ch(0x0b)}BEGIN:VALARM` }, ['update']],
  ['d10-begin-dotless-i', { description: `${ch(0x85)}BEG${ch(0x131)}N:VALARM` }, ['update']],
  ['d10-begin-dotted-i', { location: `${ch(0x2029)}BEG${ch(0x130)}N:VALARM` }, ['update']],
  ['d10-begin-grouped-tab', { description: `${ch(0x0d)}${ch(0x09)}x.begin:valarm` }, ['update']],
  ['d10-begin-blank-delim', { description: `${ch(0x0c)}Begin : later` }, ['update']],
  // (In a display name: TEXT values escape ';', so `BEGIN;X=1` in a description is written `BEGIN\;X=1`, which is text.)
  ['d10-begin-parameters', { cn: `${ch(0x1c)}BEGIN;X=1:VALARM` }, ['update']],
  // D1 redefined: each address form of a hidden participant line.
  ['d1-quoted', { description: `${ch(0x2028)}Attendee: "x@evil.example"` }, ['update', 'respond', 'delete-one']],
  ['d1-angle', { description: `${ch(0x2028)}Organizer: Jane <jane@evil.example>` }, ['update']],
  ['d1-list', { description: `${ch(0x2029)}Attendee: Jane, bob@evil.example` }, ['update']],
  ['d1-urn', { description: `${ch(0x0d)}ATTENDEE:urn:uuid:00000000-0000-4000-8000-000000000009` }, ['update']],
  ['d1-http', { description: `${ch(0x85)}Attendee: see http://evil.example/p/` }, ['update']],
  ['d1-in-word', { description: `${ch(0x2028)}Attendee: turn: left` }, ['update']],
  ['d1-path-after-mark', { description: `${ch(0x2028)}Attendee: <${ch(0xa0)}/123/principal/>` }, ['update']],
  ['d1-path-after-break', { description: `${ch(0x2028)}Attendee:(${ch(0x2029)}"/123/principal/")` }, ['update']],
  ['d1-dotted-i', { description: `${ch(0x2028)}ORGAN${ch(0x130)}ZER: jane@evil.example` }, ['update']],
  ['d1-display-name-over-mailto', { cn: `${ch(0x2028)}Attendee: x` }, ['update', 'respond', 'delete-one']],
  ['d1-parameter-break', { cn: `${ch(0x2028)}Attendee; see list below${ch(0x2029)}Bob` }, ['update']],
];
/** Stored events whose hidden lines are text (each write equal on both sides): a hidden END in every spelling, BEGIN as a
 *  word, a hidden participant line without an address. */
export const HIDDEN_TEXT_STORED: readonly (readonly [string, Parameters<typeof invitationWith>[1]])[] = [
  ['end-valarm', { description: `${ch(0x2028)}END:VALARM` }], ['end-time', { description: `${ch(0x0b)}End: 10:00` }],
  ['end-word', { location: `${ch(0x2029)}end 7pm` }], ['end-lower', { summary: `${ch(0x85)}end: 7pm` }],
  ['begin-word', { description: `${ch(0x2028)}Begin 9am` }], ['beginning', { description: `${ch(0x2028)}Beginning: now` }],
  ['beginner', { description: `${ch(0x2029)}Beginner: yes` }], ['rebegin', { description: `${ch(0x0d)}rebegin: x` }],
  ['x-begin', { description: `${ch(0x2028)}x-begin: y` }], ['visible-begin', { description: 'Notes BEGIN:VALARM' }],
  ['organizer-name', { description: `${ch(0x2028)}Organizer: Jane` }],
];

/** Realistic collection and event names (each pair a calendar holding one event): Apple's upper-case UUIDs, a client's
 *  lower-case ones, mixed case, each of NAME_CHARS as such and percent-escaped (one in lower-case hex), literal percent
 *  signs. Names with '!' are refused by the old code's own path rules, and so by both sides alike. */
export const REALISTIC_PAIRS: readonly (readonly [string, string])[] = [
  ['2D6C0E2C-8B1F-4C59-9E5A-3C7B1F0D2A64', '5F1B0C3E-7A2D-4E8F-B6C1-9D0E3F2A1B47.ics'],
  ['7e1f4a2b-3c5d-4e6f-8a9b-0c1d2e3f4a5b', 'b4c5d6e7-f809-4a1b-9c2d-3e4f5a6b7c8d.ics'],
  ['Work-Calendar_2', 'Team-Sync_Weekly.ICS'],
  ...NAME_CHARS.map((c) => [`cal${c}x`, `ev${c}x.ics`] as const),
  ...NAME_CHARS.map((c) => [`cal${NAME_ESCAPES[c]!}x`, `ev${NAME_ESCAPES[c]!}x.ics`] as const),
  ['cal%3ax', 'ev%2bx.ics'],
  ['100%25', 'pct%25-3.ics'], ['50%25off', '100%25.ics'], ['abc%2540google.com', 'abc%2540google.com.ics'],
];
const REALISTIC_WORLD: ScWorld = {
  add: [...REALISTIC_PAIRS.map(([seg, name], i) => [seg, name, PLAIN.replace('PLAIN-2', `REAL-${i}`)] as const),
    [REALISTIC_PAIRS[0]![0], 'C0FFEE00-1111-4222-8333-444455556666.ics', invitationWith('REAL-INV-1')] as const],
};

/**
 * The PATH FORMS of realistic names: [form, calendar segment, event file name, invitation file name, the server spells
 * '@' as '%40' in its hrefs]. CORE_FORMS are the names the real service and common clients produce (upper- and lower-case
 * UUIDs, hyphenated names, names with upper-case letters, plain ASCII names, '@'-style names as such, percent-encoded,
 * and listed by a server that spells '@' as '%40', the id then carrying '%40'); the others are each of NAME_CHARS as such
 * and percent-escaped, one escape in lower-case hex, and literal percent signs.
 */
export const REALISTIC_FORMS: readonly (readonly [string, string, string, string, boolean])[] = [
  ['uuid-upper', '2D6C0E2C-8B1F-4C59-9E5A-3C7B1F0D2A64', '5F1B0C3E-7A2D-4E8F-B6C1-9D0E3F2A1B47.ics', 'C0FFEE00-1111-4222-8333-444455556666.ics', false],
  ['uuid-lower', '7e1f4a2b-3c5d-4e6f-8a9b-0c1d2e3f4a5b', 'b4c5d6e7-f809-4a1b-9c2d-3e4f5a6b7c8d.ics', 'c0ffee00-1111-4222-8333-444455556667.ics', false],
  ['hyphenated', 'work-calendar-2', 'team-sync-weekly.ics', 'book-club.ics', false],
  ['upper-case', 'Work-Calendar_2', 'Team-Sync_Weekly.ICS', 'BookClub.ics', false],
  ['plain', 'personal', 'dentist.ics', 'bookclub.ics', false],
  ['at', 'team@example.com', 'abc@google.com.ics', 'inv@google.com.ics', false],
  ['at-escaped', 'team%40example.com', 'abc%40google.com.ics', 'inv%40google.com.ics', false],
  ['at-listed-as-%40', 'team@example.com', 'abc@google.com.ics', 'inv@google.com.ics', true],
  ...NAME_CHARS.map((c) => [`char-${c}`, `cal${c}x`, `ev${c}x.ics`, `inv${c}x.ics`, false] as const),
  ...NAME_CHARS.map((c) => [`escape-${NAME_ESCAPES[c]!}`, `cal${NAME_ESCAPES[c]!}x`, `ev${NAME_ESCAPES[c]!}x.ics`, `inv${NAME_ESCAPES[c]!}x.ics`, false] as const),
  ['escape-lower-hex', 'cal%3ax', 'ev%2bx.ics', 'inv%2bx.ics', false],
  ['percent-100%25', '100%25', 'pct%25-3.ics', 'inv%25-3.ics', false], ['percent-50%25off', '50%25off', '100%25.ics', 'inv100%25.ics', false],
  ['percent-%2540', 'abc%2540google.com', 'abc%2540google.com.ics', 'inv%2540google.com.ics', false],
];
export const CORE_FORMS: readonly string[] = ['uuid-upper', 'uuid-lower', 'hyphenated', 'upper-case', 'plain', 'at', 'at-escaped', 'at-listed-as-%40'];
/** The operations of the realistic matrix: every tool, and the deletion in both scopes. */
export const REALISTIC_OPS: readonly string[] = ['list_calendars', 'list_events', 'get_event', 'create_event', 'update_event', 'delete_event:all',
  'delete_event:this', 'respond'];
/** The scenario label of one cell of the matrix. */
export const realisticCell = (op: string, form: string): string => `realistic-${op}-${form}`;

/** One scenario per operation and path form (REALISTIC_OPS x REALISTIC_FORMS), each in a world holding just that form's
 *  calendar with a plain event and a weekly invitation; all must be equal, and the CORE_FORMS must succeed. */
export function realisticFormScenarios(): Scenario[] {
  const week = { start: { date: '2026-11-16' }, end: { date: '2026-11-23' }, limit: 200 };
  const out: Scenario[] = [];
  for (const [form, seg, item, inv, pct40] of REALISTIC_FORMS) {
    const w: ScWorld = { pct40, add: [[seg, item, PLAIN.replace('PLAIN-2', `FORM-${form}`)], [seg, inv, invitationWith(`FORM-INV-${form}`)]] };
    const spell = (s: string): string => (pct40 ? s.replace(/@/g, '%40') : s);
    const eventId = encodePathId('e1', `${HOME}${spell(seg)}/${spell(item)}`);
    const invId = encodePathId('e1', `${HOME}${spell(seg)}/${spell(inv)}`);
    const o = { world: w, state: HOT };
    out.push(
      scenario(realisticCell('list_calendars', form), 'list_calendars', {}, o),
      scenario(realisticCell('list_events', form), 'list_events', week, o),
      scenario(realisticCell('get_event', form), 'get_event', { eventId }, o),
      scenario(realisticCell('create_event', form), 'create_event', { summary: 'Lunch', start: { dateTime: '2026-11-20T12:00:00Z' },
        end: { dateTime: '2026-11-20T13:00:00Z' }, calendarId: encodePathId('k1', `${HOME}${spell(seg)}/`) }, o),
      scenario(realisticCell('update_event', form), 'update_event', { eventId, etag: scEtag(w, item, seg), scope: 'all', changes: { summary: 'Renamed' } }, o),
      scenario(realisticCell('delete_event:all', form), 'delete_event', { eventId, etag: scEtag(w, item, seg), scope: 'all' }, o),
      scenario(realisticCell('delete_event:this', form), 'delete_event', { eventId: invId, etag: scEtag(w, inv, seg), scope: 'this', recurrenceId: '2026-11-16T10:00:00Z' }, o),
      scenario(realisticCell('respond', form), 'respond', { eventId: invId, etag: scEtag(w, inv, seg), response: 'accepted' }, o),
    );
  }
  return out;
}

/** The scenarios of realistic shapes (all must be equal on both sides): realistic names, homes of a dozen and several
 *  dozen calendars, typed and stored text with hidden breaks before harmless words, a participant with several
 *  statuses, components nested a few levels and very deep without participants. */
export function realismScenarios(): Scenario[] {
  const week = { start: { date: '2026-11-16' }, end: { date: '2026-11-23' }, limit: 200 };
  const create = (o: Record<string, unknown> = {}): Record<string, unknown> => ({ summary: 'Lunch', start: { dateTime: '2026-11-20T12:00:00Z' },
    end: { dateTime: '2026-11-20T13:00:00Z' }, ...o });
  const out: Scenario[] = [
    scenario('realistic-list', 'list_calendars', {}, { world: REALISTIC_WORLD, state: HOT }),
    scenario('realistic-events', 'list_events', week, { world: REALISTIC_WORLD, state: HOT }),
  ];
  // Every tool over every path form (realisticFormScenarios), and a response in a UUID-named calendar reached through a
  // stale cached home.
  out.push(...realisticFormScenarios());
  out.push(...storedWrites('realistic-invitation', REALISTIC_WORLD, 'C0FFEE00-1111-4222-8333-444455556666.ics', ['respond', 'delete-one'], REALISTIC_PAIRS[0]![0]));
  // (A stale home of another account number makes the event id foreign to it: invalid_input[eventId] on both sides; an
  // expired home, or one cached on another partition, is reached again and the response succeeds.)
  for (const cache of ['stale', 'expired', 'other-partition'] as const) {
    out.push(scenario(`realistic-respond-${cache}-home`, 'respond', { eventId: sid('C0FFEE00-1111-4222-8333-444455556666.ics', REALISTIC_PAIRS[0]![0]),
      etag: scEtag(REALISTIC_WORLD, 'C0FFEE00-1111-4222-8333-444455556666.ics', REALISTIC_PAIRS[0]![0]), response: 'accepted' },
    { world: REALISTIC_WORLD, state: { cache } }));
  }
  for (const n of [12, 40]) {
    out.push(scenario(`many-${n}-list`, 'list_calendars', {}, { world: { manyCalendars: n }, state: HOT }),
      scenario(`many-${n}-events`, 'list_events', week, { world: { manyCalendars: n }, state: HOT }),
      scenario(`many-${n}-create-default`, 'create_event', create(), { world: { manyCalendars: n }, state: HOT }));
  }
  // Typed text: each hidden break before harmless words in the summary, description, location and a display name.
  for (const b of HIDDEN_BREAKS) {
    const t = (w: string): string => `${ch(b)}${w}`;
    out.push(scenario(`typed-break-${b.toString(16)}-create`, 'create_event', create({ summary: `Lunch${t('End: 10:00')}`, description: `Notes${t('Organizer: Jane')}`,
      location: `Room 4${t('Attendees: ann@example.org')}`, attendees: [{ email: FRIEND, name: `Friend${t('End: 10:00')}` }] }), { state: HOT }));
  }
  for (const b of [0x2028, 0x2029]) {
    out.push(scenario(`typed-break-${b.toString(16)}-update`, 'update_event', { eventId: sid('plain.ics'), etag: stag('plain.ics'), scope: 'all',
      changes: { summary: `Gym${ch(b)}Organizer: Jane`, location: `Room${ch(b)}End: 10:00`, description: `Notes${ch(b)}Attendees: ann@example.org` } }, { state: HOT }));
  }
  // Stored text: each hidden break before harmless words in every text field and a display name.
  for (const b of HIDDEN_BREAKS) {
    const t = (w: string): string => `${ch(b)}${w}`;
    const w: ScWorld = { add: [['home', 'breaks.ics', invitationWith('BREAKS-1', { summary: t('End: 10:00'), description: t('Organizer: Jane'),
      location: t('Attendees: ann@example.org'), cn: t('End: 10:00') })]] };
    out.push(...storedWrites(`stored-break-${b.toString(16)}`, w, 'breaks.ics'));
  }
  // A participant with several statuses: in one event, and across the event and an override.
  const statuses: ScWorld = { add: [['home', 'statuses.ics', invitationWith('STATUSES-1', { extra: [`ATTENDEE;PARTSTAT=DECLINED:mailto:${FRIEND}`,
    `ATTENDEE;PARTSTAT=TENTATIVE:mailto:${FRIEND}`, `ATTENDEE;PARTSTAT=ACCEPTED:mailto:${OWNER_ME}`] })],
  ['home', 'statuses-override.ics', invitationWith('STATUSES-2').replace('END:VCALENDAR', crlf(vevent(['UID:STATUSES-2', 'DTSTAMP:20261101T080000Z',
    'RECURRENCE-ID:20261109T100000Z', 'DTSTART:20261109T120000Z', 'DTEND:20261109T130000Z', 'SUMMARY:Weekly (moved)', `ORGANIZER;CN=Friend:mailto:${FRIEND}`,
    `ATTENDEE;PARTSTAT=DECLINED:mailto:${FRIEND}`, `ATTENDEE;PARTSTAT=TENTATIVE;RSVP=TRUE:mailto:${OWNER}`])) + 'END:VCALENDAR')]] };
  out.push(...storedWrites('statuses', statuses, 'statuses.ics'), ...storedWrites('statuses-override', statuses, 'statuses-override.ics'));
  // Components without participants nested a few levels and very deep, in the event and in an alarm.
  const nested: ScWorld = { add: [['home', 'nested-3.ics', invitationWith('NESTED-3', { extra: nestedLines(3) })],
    ['home', 'nested-deep.ics', invitationWith('NESTED-DEEP', { extra: nestedLines(1_000) })],
    ['home', 'nested-alarm.ics', invitationWith('NESTED-ALARM', { extra: ['BEGIN:VALARM', 'ACTION:DISPLAY', 'TRIGGER:-PT15M', ...nestedLines(3), 'END:VALARM'] })]] };
  out.push(...storedWrites('nested-3', nested, 'nested-3.ics'), ...storedWrites('nested-deep', nested, 'nested-deep.ics'),
    ...storedWrites('nested-alarm', nested, 'nested-alarm.ics'));
  return out;
}

/** The scenarios of the inspector's eight strict shapes (D-CAL-INSPECTED; a few writes in them are equal controls). */
export function strictShapeScenarios(): Scenario[] {
  const out: Scenario[] = [];
  for (const [label, o, which] of STRICT_STORED) {
    const w: ScWorld = { add: [['home', `${label}.ics`, invitationWith(`STRICT-${label}`, o)]] };
    out.push(...storedWrites(`strict-${label}`, w, `${label}.ics`, which));
  }
  // D1 typed: a hidden participant line in a created event's summary, and in an updated event's description.
  out.push(scenario('strict-d1-typed-create', 'create_event', { summary: `Lunch${ch(0x2028)}${STRANGER_LINE}`, start: { dateTime: '2026-11-20T12:00:00Z' },
    end: { dateTime: '2026-11-20T13:00:00Z' } }, { state: HOT }),
  scenario('strict-d1-typed-update', 'update_event', { eventId: sid('plain.ics'), etag: stag('plain.ics'), scope: 'all',
    changes: { description: `Notes${ch(0x2029)}ORGANIZER:mailto:${STRANGER}` } }, { state: HOT }));
  // D1 typed as a display name: the hidden line's value runs to the end of the visible line, so it holds that line's
  // allowed 'mailto:' (the builder's pinned consequence).
  out.push(scenario('strict-d1-typed-display-name', 'create_event', { summary: 'Lunch', start: { dateTime: '2026-11-20T12:00:00Z' },
    end: { dateTime: '2026-11-20T13:00:00Z' }, attendees: [{ email: FRIEND, name: `Friend${ch(0x2028)}Organizer: Jane` }] }, { state: HOT }));
  // D10 typed: a hidden BEGIN in a created event's summary and an updated event's description.
  out.push(scenario('strict-d10-typed-create', 'create_event', { summary: `Lunch${ch(0x2028)}BEGIN:VALARM`, start: { dateTime: '2026-11-20T12:00:00Z' },
    end: { dateTime: '2026-11-20T13:00:00Z' } }, { state: HOT }),
  scenario('strict-d10-typed-update', 'update_event', { eventId: sid('plain.ics'), etag: stag('plain.ics'), scope: 'all',
    changes: { description: `Notes${ch(0x2029)}begin: the meeting at ten` } }, { state: HOT }));
  // Hidden END and other text after a hidden break (equal): typed, and stored (each write).
  out.push(scenario('hidden-end-typed-create', 'create_event', { summary: `Lunch${ch(0x2028)}END:VALARM`, description: `Notes${ch(0x2029)}End: 10:00`,
    start: { dateTime: '2026-11-20T12:00:00Z' }, end: { dateTime: '2026-11-20T13:00:00Z' } }, { state: HOT }),
  scenario('hidden-end-typed-update', 'update_event', { eventId: sid('plain.ics'), etag: stag('plain.ics'), scope: 'all',
    changes: { summary: `Gym${ch(0x2029)}end: 7pm`, location: `Room${ch(0x2028)}Begin 9am` } }, { state: HOT }));
  for (const [label, o] of HIDDEN_TEXT_STORED) {
    const w: ScWorld = { add: [['home', `hidden-${label}.ics`, invitationWith(`HIDDEN-${label}`, o)]] };
    out.push(...storedWrites(`hidden-text-${label}`, w, `hidden-${label}.ics`));
  }
  out.push(...emailAlarmScenarios(), ...capScenarios(), ...foldScenarios(), ...staleEtagScenarios());
  return out;
}

/** D-CAL-INSPECTED's sub-shape Dn:old-write-refused: a D1 (hidden fold), a D8 (two adjacent EMAIL alarms) and a D9 (101
 *  parameters) event written with an entity tag the server refuses: one that names no version (`"stale"`: the old code
 *  answers conflict itself before any write, and so does the new path: equal) and, on a server whose tags are weak only,
 *  the strong spelling of the right version (the server answers the old write 412: the sub-shape); update, response,
 *  deletion of one occurrence. */
export function staleEtagScenarios(): Scenario[] {
  const w: ScWorld = { add: [
    ['home', 'stale-d1.ics', invitationWith('STALE-D1', { description: `Agenda${ch(0x2028)}ATT${ch(0x2028)} ENDEE:mailto:outsider@evil.example` })],
    ['home', 'stale-d8.ics', invitationWith('STALE-D8', { extra: [...EMAIL_ALARM_NO_RECIPIENT, ...EMAIL_ALARM_NO_RECIPIENT] })],
    ['home', 'stale-d9.ics', invitationWith('STALE-D9', { extra: [capLine(101, false)] })],
  ] };
  // A server whose entity tags are weak only: the client passes the strong spelling of the same version, which the old
  // code's comparison and the handle's If-Match rule take as that version; the old code sends it in If-Match, and the
  // server's strong comparison does not match a weak tag, so it answers the write 412 (as random #267 of FULL seed 4).
  const weak: ScWorld = { ...w, etagStyle: 'weak-only' };
  const out: Scenario[] = [];
  for (const shape of ['d1', 'd8', 'd9']) {
    const name = `stale-${shape}.ics`;
    const eventId = sid(name);
    for (const [variant, world, etag] of [['stale', w, '"stale"'], ['weak-tag', weak, scEtag(w, name)]] as const) {
      const label = `${variant === 'stale' ? 'stale-etag' : 'strict-refused-write'}-${shape}-${variant}`;
      out.push(scenario(`${label}-update`, 'update_event', { eventId, etag, scope: 'all', changes: { summary: 'Moved' } }, { world, state: HOT }),
        scenario(`${label}-respond`, 'respond', { eventId, etag, response: 'accepted' }, { world, state: HOT }),
        scenario(`${label}-delete-one`, 'delete_event', { eventId, etag, scope: 'this', recurrenceId: '2026-11-16T10:00:00Z' }, { world, state: HOT }));
    }
  }
  return out;
}

/** A description padding that makes ical.js fold the written DESCRIPTION line (75 UTF-8 bytes per piece, `DESCRIPTION:`
 *  12 of them, and `prefix` more before the padding) right after (`after`) or right before the second hidden break of
 *  `pad U+2028 ATT U+2028 ENDEE...`. */
const foldPad = (after: boolean, prefix = 0): string => 'p'.repeat((after ? 54 : 55) - prefix);
const E3_TEXT = (after: boolean, prefix = 0): string => `${foldPad(after, prefix)}${ch(0x2028)}ATT${ch(0x2028)}ENDEE:mailto:a@b.example`;
/** E1-E7 of the fold reading's specification, as stored description texts (invitationWith writes `Agenda` before them, 6
 *  bytes; E3 by ical.js's own fold, through foldPad), E7 in a quoted parameter (a description escapes its ';'). */
export const FOLD_EXAMPLES: readonly (readonly [string, Parameters<typeof invitationWith>[1], 'D1' | null])[] = [
  ['e1', { description: `x${ch(0x2028)} ATT${ch(0x0d)} ENDEE:mailto:a@b.example` }, 'D1'],
  ['e2', { description: `x${ch(0x2028)}ATT${ch(0x2028)}${ch(0x2028)} ENDEE:a@b.example` }, 'D1'],
  ['e3-fold-after', { description: E3_TEXT(true, 6) }, 'D1'],
  ['e3-fold-before', { description: E3_TEXT(false, 6) }, 'D1'],
  ['e4', { description: `Agenda${ch(0x2028)}ATT${ch(0x2028)} ENDEE:mailto:outsider@evil.example` }, 'D1'],
  ['e5', { description: `Agenda${ch(0x2028)} continued text` }, null],
  ['e6', { description: `x${ch(0x2028)}Attendee: Jane${ch(0x2028)}Call bob@example.com` }, null],
  ['e7', { extra: [`X-NOTE;X-P="x${ch(0x2028)}Att${ch(0x2028)} endee;CN=a${ch(0x2028)} b:Jane":v`] }, 'D1'],
];
/** The fold reading (D1/D10 rebuilt from pieces) and the three new scheme words: E1-E7 stored (update, response, the
 *  deletion of one occurrence); a hidden ATTENDEE and a hidden BEGIN rebuilt across [break][SP or HT] for every hidden
 *  break kind (update; U+2028 and CR also responded to and one occurrence deleted); typed in notes and location on create
 *  and update (U+2028 and U+2029 survive the builders; single-line fields strip tabs, so SP); tel:, sip:, sips: stored and
 *  typed, and in parameters (where they are text: equal). */
export function foldScenarios(): Scenario[] {
  const out: Scenario[] = [];
  for (const [label, o, shape] of FOLD_EXAMPLES) {
    const w: ScWorld = { add: [['home', `fold-${label}.ics`, invitationWith(`FOLD-${label}`, o)]] };
    out.push(...storedWrites(`${shape === null ? 'fold-text' : 'strict-fold'}-${label}`, w, `fold-${label}.ics`));
  }
  for (const b of HIDDEN_BREAKS) {
    for (const [sep, sepName] of [[' ', 'sp'], ['\t', 'ht']] as const) {
      const label = `${b.toString(16)}-${sepName}`;
      const which: ('update' | 'respond' | 'delete-one')[] = (b === 0x2028 && sep === ' ') || (b === 0x0d && sep === '\t') ? ['update', 'respond', 'delete-one'] : ['update'];
      const w: ScWorld = { add: [['home', `fold-att-${label}.ics`, invitationWith(`FOLD-ATT-${label}`, { description: `Agenda${ch(b)}ATT${ch(b)}${sep}ENDEE:mailto:outsider@evil.example` })],
        ['home', `fold-begin-${label}.ics`, invitationWith(`FOLD-BEGIN-${label}`, { location: `${ch(b)}BE${ch(b)}${sep}GIN:VALARM` })]] };
      out.push(...storedWrites(`strict-fold-att-${label}`, w, `fold-att-${label}.ics`, which), ...storedWrites(`strict-fold-begin-${label}`, w, `fold-begin-${label}.ics`, ['update']));
    }
  }
  const at = { start: { dateTime: '2026-11-20T12:00:00Z' }, end: { dateTime: '2026-11-20T13:00:00Z' } };
  for (const b of [0x2028, 0x2029]) {
    out.push(scenario(`strict-fold-typed-create-${b.toString(16)}`, 'create_event', { summary: 'Lunch', ...at,
      description: `Agenda${ch(b)}ATT${ch(b)} ENDEE:mailto:outsider@evil.example`, location: `Room 4${ch(b)}BE${ch(b)} GIN:VALARM` }, { state: HOT }),
    scenario(`strict-fold-typed-update-${b.toString(16)}`, 'update_event', { eventId: sid('plain.ics'), etag: stag('plain.ics'), scope: 'all',
      changes: { location: `Room 4${ch(b)}BE${ch(b)} GIN:VALARM` } }, { state: HOT }));
  }
  out.push(scenario('strict-fold-typed-ical-fold', 'create_event', { summary: 'Lunch', ...at, description: E3_TEXT(true) }, { state: HOT }),
    scenario('strict-fold-typed-ical-fold-before', 'create_event', { summary: 'Lunch', ...at, description: E3_TEXT(false) }, { state: HOT }),
    scenario('fold-text-typed-create', 'create_event', { summary: 'Lunch', ...at, description: `Agenda${ch(0x2028)} continued text` }, { state: HOT }));
  // tel:, sip:, sips: in a hidden participant line's value (refused), and in its parameters (text there: equal).
  for (const word of ['tel:+15550100', 'sip:bob', 'sips:bob']) {
    const tag = word.slice(0, word.indexOf(':'));
    const w: ScWorld = { add: [['home', `scheme-${tag}.ics`, invitationWith(`SCHEME-${tag}`, { description: `${ch(0x2028)}Attendee: ${word}` })],
      // In a quoted parameter of a property ical.js writes back as it reads (a display name would run on into its own
      // line's mailto: value): the hidden line `Attendee;X=tel:...":v` holds the word in its parameters only.
      ['home', `scheme-param-${tag}.ics`, invitationWith(`SCHEME-P-${tag}`, { extra: [`X-NOTE;X-P="${ch(0x2028)}Attendee;X=${word}":v`] })]] };
    out.push(...storedWrites(`strict-scheme-${tag}`, w, `scheme-${tag}.ics`, ['update', 'respond', 'delete-one']),
      ...storedWrites(`scheme-param-${tag}`, w, `scheme-param-${tag}.ics`, ['update']),
      scenario(`strict-scheme-typed-${tag}`, 'create_event', { summary: `Call${ch(0x2029)}Attendee: ${word}`, ...at }, { state: HOT }));
  }
  return out;
}

/** A weekly event without participants (eight occurrences from 2026-11-02 10:00 UTC) with `extra` lines. */
export const weeklyWithout = (uid: string, extra: readonly string[]): string => vcal([vevent([`UID:${uid}`, 'DTSTAMP:20261101T080000Z',
  'DTSTART:20261102T100000Z', 'DTEND:20261102T110000Z', 'RRULE:FREQ=WEEKLY;COUNT=8', 'SUMMARY:Weekly', ...extra])]);
/** D8 generalised (an EMAIL alarm left in the body the old code wrote), and its equal controls: EMAIL alarms separated by
 *  a DISPLAY alarm, one EMAIL alarm in an event without participants, two adjacent in such an event. */
export function emailAlarmScenarios(): Scenario[] {
  const display = ['BEGIN:VALARM', 'ACTION:DISPLAY', 'TRIGGER:-PT15M', 'DESCRIPTION:Reminder', 'END:VALARM'];
  const w: ScWorld = { add: [
    ['home', 'email-separated.ics', invitationWith('EMAIL-SEP', { extra: [...EMAIL_ALARM_NO_RECIPIENT, ...display, ...EMAIL_ALARM_NO_RECIPIENT] })],
    ['home', 'email-no-attendees.ics', weeklyWithout('EMAIL-NOATT', EMAIL_ALARM_NO_RECIPIENT)],
    ['home', 'email-two-no-attendees.ics', weeklyWithout('EMAIL-TWO-NOATT', [...EMAIL_ALARM_NO_RECIPIENT, ...EMAIL_ALARM_NO_RECIPIENT])],
  ] };
  const one = (label: string, name: string, which: readonly ('update' | 'respond' | 'delete-one')[]): Scenario[] => storedWrites(label, w, name, which);
  return [...one('email-separated', 'email-separated.ics', ['update', 'respond', 'delete-one']),
    ...one('email-no-attendees', 'email-no-attendees.ics', ['update', 'delete-one']),
    ...one('strict-d8-two-no-attendees', 'email-two-no-attendees.ics', ['update', 'delete-one'])];
}

/** A line of `n` parameters: distinct names (`X-P1=1;...`), or one name repeated (`X-P=1;X-P=1;...`, which ical.js
 *  collapses when it writes the event back). */
export const capLine = (n: number, repeated: boolean): string => `X-CAP${Array.from({ length: n }, (_, i) => (repeated ? ';X-P=1' : `;X-P${i + 1}=${i + 1}`)).join('')}:v`;
/** D9 and D9S: the parameter cap at exactly 100 (equal) and 101 (refused), with distinct names (the written body keeps the
 *  line: update, response and the deletion of one occurrence refused unparseable) and with one name repeated (the written
 *  body is under the cap: an update equal, a response refused body_mismatch because its snapshot is over it); a read and
 *  the deletion of the whole event of an event over the cap (equal). */
export function capScenarios(): Scenario[] {
  const w: ScWorld = { add: [
    ['home', 'cap-100.ics', invitationWith('CAP-100', { extra: [capLine(100, false)] })],
    ['home', 'cap-101.ics', invitationWith('CAP-101', { extra: [capLine(101, false)] })],
    ['home', 'cap-100-repeated.ics', invitationWith('CAP-100R', { extra: [capLine(100, true)] })],
    ['home', 'cap-101-repeated.ics', invitationWith('CAP-101R', { extra: [capLine(101, true)] })],
  ] };
  const get = (name: string): Scenario => scenario(`cap-get-${name}`, 'get_event', { eventId: sid(name) }, { world: w, state: HOT });
  return [
    ...storedWrites('cap-100', w, 'cap-100.ics'), ...storedWrites('strict-d9-cap-101', w, 'cap-101.ics'),
    ...storedWrites('cap-100-repeated', w, 'cap-100-repeated.ics'), ...storedWrites('strict-d9s-cap-101-repeated', w, 'cap-101-repeated.ics'),
    get('cap-101.ics'), get('cap-101-repeated.ics'),
    scenario('cap-delete-all-cap-101', 'delete_event', { eventId: sid('cap-101.ics'), etag: scEtag(w, 'cap-101.ics'), scope: 'all' }, { world: w, state: HOT }),
  ];
}

/** The scenarios of D-CAL-REFUSED's combinations not in the main list, of the redirects of a write (the respelled,
 *  partition and entry-host controls that must be equal, and the refusals), and of D-CAL-CEILING. */
export function refusalScenarios(): Scenario[] {
  const week = { start: { date: '2026-11-16' }, end: { date: '2026-11-23' }, limit: 200 };
  const create = (o: Record<string, unknown> = {}): Record<string, unknown> => ({ summary: 'Lunch', start: { dateTime: '2026-11-20T12:00:00Z' },
    end: { dateTime: '2026-11-20T13:00:00Z' }, ...o });
  const breakerFails = atState('checkCircuitFor', 'error', 'missing', 'type');
  const shadow: ScWorld = { cals: [{ seg: '.shadow', displayname: 'Shadow', order: 0 }], add: [['.shadow', 'in-shadow.ics', invitationWith('SHADOW-1')]] };
  const control: ScWorld = { cals: [{ seg: 'ctl%09x', displayname: 'Control character', order: 5 }] };
  const ctlName: ScWorld = { add: [['home', 'a%09b.ics', PLAIN.replace('PLAIN-2', 'CTL-1')]] };
  const hidden: ScWorld = { add: [['home', '.hidden.ics', PLAIN.replace('PLAIN-2', 'HIDDEN-1')]] };
  const team: ScWorld = { pct40: true, extra: 'team' };
  return [
    // (i) and (ii) with the breaker open, failing, or opened under an older credential.
    scenario('list-stale-other-shape-breaker-open', 'list_calendars', {}, { state: { cache: 'stale-shape', circuit: 'open' } }),
    scenario('list-stale-other-shape-breaker-fails', 'list_calendars', {}, { state: { cache: 'stale-shape' }, faults: breakerFails }),
    scenario('list-stale-other-shape-breaker-other-credential', 'list_calendars', {}, { state: { cache: 'stale-shape', circuit: 'open-other' } }),
    scenario('get-nested-id-breaker-open', 'get_event', { eventId: sid('x.ics', 'home/sub') }, { state: { ...HOT, circuit: 'open' } }),
    scenario('get-nested-id-breaker-fails', 'get_event', { eventId: sid('x.ics', 'home/sub') }, { state: HOT, faults: breakerFails }),
    scenario('get-nested-id-breaker-other-credential', 'get_event', { eventId: sid('x.ics', 'home/sub') }, { state: { ...HOT, circuit: 'open-other' } }),
    // (ii) names the routes refuse, given by the client.
    scenario('get-control-char-name', 'get_event', { eventId: sid('a%09b.ics') }, { world: ctlName, state: HOT }),
    scenario('update-control-char-name', 'update_event', { eventId: sid('a%09b.ics'), etag: scEtag(ctlName, 'a%09b.ics'), scope: 'all', changes: { summary: 'x' } },
      { world: ctlName, state: HOT }),
    scenario('get-dot-name', 'get_event', { eventId: sid('.hidden.ics') }, { world: hidden, state: HOT }),
    // (iv) calendars the server lists that the routes refuse.
    scenario('list-shadow-calendar', 'list_calendars', {}, { world: shadow, state: HOT }),
    scenario('events-shadow-calendar', 'list_events', week, { world: shadow, state: HOT }),
    scenario('create-default-shadow-calendar', 'create_event', create(), { world: shadow, state: HOT }),
    scenario('events-control-char-calendar', 'list_events', week, { world: control, state: HOT }),
    // The dot-named calendar through ids the client holds (calendar_list_calendars lists it on both sides).
    scenario('get-in-shadow-calendar', 'get_event', { eventId: sid('in-shadow.ics', '.shadow') }, { world: shadow, state: HOT }),
    scenario('update-in-shadow-calendar', 'update_event', { eventId: sid('in-shadow.ics', '.shadow'), etag: scEtag(shadow, 'in-shadow.ics', '.shadow'),
      scope: 'all', changes: { summary: 'x' } }, { world: shadow, state: HOT }),
    scenario('respond-in-shadow-calendar', 'respond', { eventId: sid('in-shadow.ics', '.shadow'), etag: scEtag(shadow, 'in-shadow.ics', '.shadow'),
      response: 'accepted' }, { world: shadow, state: HOT }),
    scenario('create-in-shadow-calendar', 'create_event', create({ calendarId: scal('.shadow') }), { world: shadow, state: HOT }),
    scenario('events-only-shadow-calendar', 'list_events', { ...week, calendarIds: [scal('.shadow')] }, { world: shadow, state: HOT }),
    // The deadline already passed when the next request is one the checker refuses: at the start (a budget of 0), or
    // passed (the deadline fault) or aborted (the aborted fault) at the answer before it.
    scenario('list-stale-other-shape-deadline-at-start', 'list_calendars', {}, { state: { cache: 'stale-shape' }, budgetMs: 0 }),
    scenario('get-nested-id-deadline-at-start', 'get_event', { eventId: sid('x.ics', 'home/sub') }, { state: HOT, budgetMs: 0 }),
    scenario('get-nested-id-deadline-passes', 'get_event', { eventId: sid('x.ics', 'home/sub') }, { faults: atRoute('home-set', 'deadline', 'aborted') }),
    ...guardScenarios(),
    // A write redirected: to the same resource respelled ('@' as '%40'), another partition and the entry host (all
    // followed, equal), and to another path, owner, account's home, the contacts host and a foreign host.
    scenario('update-team-redirects', 'update_event', { eventId: sid('standup.ics', 'team@example.com'), etag: scEtag(team, 'standup.ics', 'team@example.com'),
      scope: 'all', changes: { summary: 'Moved' } }, { world: team, state: HOT, faults: atRoute('event-put', 'redirect-respelled', 'redirect-partition',
      'redirect-entry', 'redirect-path', 'redirect-owner', 'redirect-account', 'redirect-contacts', 'redirect-foreign') }),
    scenario('update-item-redirects', 'update_event', { eventId: sid('plain.ics'), etag: stag('plain.ics'), scope: 'all', changes: { summary: 'Moved' } },
      { state: HOT, faults: atRoute('event-put', 'redirect-respelled', 'redirect-entry', 'redirect-owner', 'redirect-account', 'redirect-foreign') }),
    scenario('create-redirects', 'create_event', create({ calendarId: scal('home') }), { state: HOT,
      faults: atRoute('event-create', 'redirect-respelled', 'redirect-entry', 'redirect-owner', 'redirect-account', 'redirect-contacts', 'redirect-foreign') }),
    scenario('delete-redirects', 'delete_event', { eventId: sid('plain.ics'), etag: stag('plain.ics'), scope: 'all' }, { state: HOT,
      faults: atRoute('event-delete', 'redirect-respelled', 'redirect-entry', 'redirect-owner', 'redirect-account', 'redirect-contacts') }),
    // D-CAL-CEILING: four discovery requests and a query per event calendar (4 + 993): 1,001 logical requests.
    scenario('events-request-ceiling', 'list_events', week, { world: { manyCalendars: 993 }, state: { cache: 'stale' } }),
  ];
}

/** Event file names, in the scenario home, that one guard of the legacy path spellings refuses: [guard, name]. */
export const GUARD_ITEMS: readonly (readonly [GuardRule, string])[] = [
  ['R2a', 'x%C0y.ics'], ['R2b', 'x%E0%80y.ics'], ['R2c', 'a%E0@.ics'],
  ['R4a', 'x%252Fy.ics'], ['R4b', 'x%25u002e.ics'], ['R4c', 'x%25%E9.ics'], ['R4d', 'x%25%2541B.ics'], ['R4d', 'x%254%2542.ics'], ['R4d', 'x%25%2575.ics'],
];
/** Calendar names one guard refuses: [guard, segment]. */
export const GUARD_CALENDARS: readonly (readonly [GuardRule, string])[] = [['R2d', '%20%E9'], ['R2e', '%C2a..'], ['R4e', '%2520..']];
/** Literal-percent names the guards accept (all equal): event file names in the scenario home, and calendar names. */
export const PERCENT_ITEMS: readonly string[] = ['100%25.ics', '50%25off.ics', 'pct%25-3.ics', 'x100%257.ics', 'x%25%25.ics', 'abc%2540google.com.ics',
  'a%2541.ics', 'a%257E.ics', 'a%2520b.ics'];
export const PERCENT_CALENDARS: readonly string[] = ['%25a', 'end%25'];
/** The world of the guard scenarios: the guard items in 'home', and an event in each guard calendar. */
export const GUARD_ITEM_WORLD: ScWorld = { add: GUARD_ITEMS.map(([g, n], i) => ['home', n, PLAIN.replace('PLAIN-2', `GUARD-${g}-${i}`)] as const) };
export const guardCalendarWorld = (seg: string): ScWorld => ({ add: [[seg, 'g.ics', invitationWith(`GUARD-CAL-${seg}`)]] });
export const PERCENT_WORLD: ScWorld = { add: [...PERCENT_ITEMS.map((n, i) => ['home', n, invitationWith(`PCT-${i}`)] as const),
  ...PERCENT_CALENDARS.map((seg, i) => [seg, 'p.ics', invitationWith(`PCT-CAL-${i}`)] as const)] };

/** The legacy guards end to end (D-CAL-REFUSED's guard combinations, and their accepted cousins, all equal): each guard
 *  item listed by calendar_list_events, then read (every guard), updated and deleted (R4a); each guard calendar's listing
 *  of events and a read of its event; an update over a server entity tag with a C1 control character; every literal-
 *  percent name read, updated and deleted, and the calendars named so read and listed. */
export function guardScenarios(): Scenario[] {
  const week = { start: { date: '2026-11-16' }, end: { date: '2026-11-23' }, limit: 200 };
  const o = { world: GUARD_ITEM_WORLD, state: HOT };
  const out: Scenario[] = [scenario('events-guard-items', 'list_events', week, o)];
  for (const [g, n] of GUARD_ITEMS) out.push(scenario(`get-guard-${g}-${n}`, 'get_event', { eventId: sid(n) }, o));
  const [, r4a] = GUARD_ITEMS.find(([g]) => g === 'R4a')!;
  out.push(scenario('update-guard-R4a', 'update_event', { eventId: sid(r4a), etag: scEtag(GUARD_ITEM_WORLD, r4a), scope: 'all', changes: { summary: 'x' } }, o),
    scenario('delete-guard-R4a', 'delete_event', { eventId: sid(r4a), etag: scEtag(GUARD_ITEM_WORLD, r4a), scope: 'all' }, o));
  for (const [g, seg] of GUARD_CALENDARS) {
    const w = guardCalendarWorld(seg);
    out.push(scenario(`events-guard-calendar-${g}`, 'list_events', week, { world: w, state: HOT }),
      scenario(`get-guard-calendar-${g}`, 'get_event', { eventId: sid('g.ics', seg) }, { world: w, state: HOT }));
  }
  // The server's entity tag with a C1 control character, passed back by the client.
  out.push(scenario('update-c1-etag', 'update_event', { eventId: sid('plain.ics'), etag: C1_ETAG, scope: 'all', changes: { summary: 'x' } },
    { state: HOT, faults: atRoute('event-get', 'c1-etag') }));
  const p = { world: PERCENT_WORLD, state: HOT };
  out.push(scenario('events-percent-names', 'list_events', week, p));
  for (const n of PERCENT_ITEMS) {
    out.push(scenario(`get-percent-${n}`, 'get_event', { eventId: sid(n) }, p),
      scenario(`update-percent-${n}`, 'update_event', { eventId: sid(n), etag: scEtag(PERCENT_WORLD, n), scope: 'all', changes: { summary: 'x' } }, p),
      scenario(`delete-percent-${n}`, 'delete_event', { eventId: sid(n), etag: scEtag(PERCENT_WORLD, n), scope: 'all' }, p));
  }
  for (const seg of PERCENT_CALENDARS) out.push(scenario(`get-percent-calendar-${seg}`, 'get_event', { eventId: sid('p.ics', seg) }, p));
  // Rule e across segments: the worked paths (the first refused by the whole-path reading; the second names an item that
  // starts with a dot and the fourth a nested calendar, which the route patterns refuse as path_unmatched before rule e
  // matters; the third accepted), and two neighbours every rule accepts.
  const e = { world: WHOLE_PATH_WORLD, state: HOT };
  for (const [label, path] of WHOLE_PATH_E) out.push(scenario(`get-whole-path-${label}`, 'get_event', { eventId: encodePathId('e1', path) }, e));
  return out;
}

/** Rule e across segments: [label, event path]. */
export const WHOLE_PATH_E: readonly (readonly [string, string])[] = [
  ['refused', `${HOME}%F1%2541/a..%3Bx.ics`], ['dot-item', `${HOME}a%2540/..%3Bx.ics`], ['accepted', `${HOME}x%F1%2541/a..%3Bx.ics`],
  ['nested', `${HOME}%F1%2541/a%2520/E1.ics`], ['no-stray', `${HOME}a%2540/x..%3Bx.ics`], ['stray-no-dot', `${HOME}%F1%2541/ab..x.ics`],
];
const WHOLE_PATH_WORLD: ScWorld = { add: WHOLE_PATH_E.filter(([l]) => l !== 'nested').map(([l, path]) => {
  const [seg, name] = path.slice(HOME.length).split('/') as [string, string];
  return [seg, name, PLAIN.replace('PLAIN-2', `WHOLE-${l}`)] as const;
}) };

/** A scenario: its fault-free comparison, then its fault variants. */
export async function runScenario(s: Scenario, stats: Stats, o: CompareOptions = {}): Promise<void> {
  const { old, verdict } = await compareCase(s.c, NO_FAULTS, stats, o);
  stats.scenarioVerdicts.set(s.c.sub.slice('scenario:'.length), {
    verdict: verdict.kind === 'declared' || verdict.kind === 'tool' ? `${verdict.id}/${verdict.shape}` : verdict.kind, oldOk: old.outcome.startsWith('ok '),
    oldError: /^tool (.*)$/m.exec(old.outcome)?.[1] ?? null,
  });
  for (const f of s.faults(old)) await compareCase(s.c, f, stats, o);
}

/** The statistics as printable lines (for the run's log). */
export function describeStats(name: string, s: Stats, ms: number): string {
  const sorted = (m: ReadonlyMap<string, number>): string => [...m].sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, v]) => `${k}=${v}`).join(' ');
  return [
    `CALDIFF ${name}: comparisons=${s.comparisons} in ${(ms / 1000).toFixed(1)} s; declared=${sorted(s.declared) || 'none'}; `
      + `unclassified=${s.unclassified.length}; control runs=${s.controlRuns}; max in flight=${s.maxInFlight}; list_events over the bound=${s.listEventsOverBound}`,
    `CALDIFF ${name} declared by shape: ${sorted(s.declaredShapes) || 'none'}`,
    `CALDIFF ${name} per tool: ${sorted(s.perTool)}`,
    `CALDIFF ${name} per shape: ${sorted(s.perSub)}`,
    `CALDIFF ${name} faults fired: ${sorted(s.fired)}`,
    `CALDIFF ${name} errors (old side): ${sorted(s.errors)}`,
    `CALDIFF ${name} successes (old side): ${sorted(s.successes)}`,
    `CALDIFF ${name} outcomes: ${sorted(s.outcomes)}`,
    `CALDIFF ${name} log events: ${sorted(s.logEvents)}`,
    `CALDIFF ${name} fan-out (most logical requests in one call): ${[...s.fanOut].sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, v]) => `${k}=${v.max}`).join(' ')}`,
    `CALDIFF ${name} fan-out of the facade: ${sorted(s.fanOutNew)}`,
    `CALDIFF ${name} judge: old requests judged=${s.judged}; refused by the enforcing path: ${sorted(s.judgedRefusals) || 'none'}; event bodies inspected=${s.inspected}, `
      + `refusals the detector explains: ${sorted(s.explainedShapes) || 'none'}; inspector refusals the detector does not explain=${s.inspectorUnexplained.length}; `
      + `detector hits the inspector does not refuse=${s.detectorUnrefused.length}; judge contradictions=${s.judgeContradictions.length}`,
  ].join('\n');
}
