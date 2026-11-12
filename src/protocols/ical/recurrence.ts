// Local recurrence expansion with ical.js (DESIGN §9.7 "Parsing", "Expansion", D-4). No server-side <c:expand>.
// No Workers-runtime imports. Every parse + expansion of one resource runs synchronously inside `withZones`, which
// resets ical.js's global TimezoneService and registers only that resource's zones, so a hostile VTIMEZONE in one
// resource can never influence another resource (or a concurrent request in the same isolate).
//
// D-1: no recurrence rule taken from a resource reaches ical.js's iterator unless rrule-safety.ts has bounded its work
// (ical.js loops without bound inside ONE next() call for rules that never or rarely match). A series whose rule is
// unsafe is not expanded: listings show its master once (when it overlaps the window) flagged `unexpanded` and report
// it through `onSkip`; instance lookups refuse with unsupported{reason:'recurrence_unsafe'}. Accepted series are walked
// with ical.js's RecurIterator directly (not RecurExpansion), so every next() call is counted and stopped before it
// could exceed the series' or the request's work budget; EXDATEs are applied here, by exact membership.
// VTIMEZONE observances are checked the same way, and each resource may resolve only a few zones through Intl (P-1).
import ICAL from 'ical.js';
import { isValidTimeZone } from '../../core/config';
import { BridgeError } from '../../core/errors';
import { LIMITS } from '../../core/limits';
import {
  freshAnalysisCount, normalizeRecur, planRule, recurData, timezoneRuleCost, RRULE_CALL_COST, RRULE_LISTING_BUDGET,
  RRULE_WALK_BUDGET, type RulePlan, type UnsafeReason, type WallTime,
} from './rrule-safety';
import { generateVtimezone, localToUtcMs, zoneOffsetMinutes } from './vtimezone';

const DAY_MS = 86_400_000;
const TIME_PROPS = ['dtstart', 'dtend', 'due', 'exdate', 'rdate', 'recurrence-id'] as const;
const MAX_FALLBACK_YEARS = 40;
/**
 * Iteration cap per series. A daily rule that began 60 years ago needs ~22,000 steps to reach today, so ordinary long-lived
 * rules must fit; a pathological rule (FREQ=SECONDLY/MINUTELY from years ago) stops here, is reported through
 * `onLimit` (the caller logs `expansion_limit`) and yields no instances for that series only. There is no wall-clock
 * deadline: Workers' clock does not advance during synchronous code, so the iteration count is the CPU bound.
 * rrule-safety.ts additionally bounds the work of every single next() call and of the whole walk (RRULE_WALK_BUDGET).
 */
const MAX_EXPANSION_ITERATIONS = LIMITS.expansionMaxIterations;
/** RDATE values, EXDATE values and overrides one series may carry (ical.js sorts them quadratically). */
const SERIES_RDATE_MAX = 1_000;
const SERIES_EXDATE_MAX = 2_000;
const SERIES_OVERRIDES_MAX = 1_000;
/** Work units charged to a request for each recurrence rule analysed afresh (one pass over ≤ 146,097 lattice points). */
const GUARD_ANALYSIS_COST = 5_000;
/** VTIMEZONE limits: observances per zone, RDATE values per zone, and the observance-expansion work per resource. */
const VTZ_OBSERVANCES_MAX = 100;
const VTZ_RDATES_MAX = 2_000;
const VTZ_COST_MAX = 400_000;
/** P-1: distinct zones resolved through Intl (no VTIMEZONE in the resource) per resource and per request. */
const ZONES_PER_RESOURCE_MAX = 8;
const ZONES_PER_REQUEST_MAX = 32;

/** Parses iCalendar text into a VCALENDAR component. Anything else → upstream_unavailable{reason:'ical_invalid'}. */
export function parseIcs(text: string): ICAL.Component {
  if (typeof text !== 'string' || text.length === 0) throw new BridgeError('upstream_unavailable', { reason: 'ical_invalid' });
  let root: ICAL.Component;
  try {
    const jcal = ICAL.parse(text) as unknown;
    if (!Array.isArray(jcal) || typeof jcal[0] !== 'string') throw new Error('not one component');
    root = new ICAL.Component(jcal as unknown[]);
  } catch {
    throw new BridgeError('upstream_unavailable', { reason: 'ical_invalid' });
  }
  if (root.name !== 'vcalendar') throw new BridgeError('upstream_unavailable', { reason: 'ical_invalid' });
  return root;
}

/** Wall-clock fields of an ical.js time (what its recurrence iterator works on). */
export function wallOf(t: ICAL.Time): WallTime {
  return { year: t.year, month: t.month, day: t.day, hour: t.hour, minute: t.minute, second: t.second, isDate: t.isDate };
}

/** Number of values of property `name` (read from the jCal, without decorating them). */
function valueCount(c: ICAL.Component, name: string): number {
  let n = 0;
  for (const p of c.getAllProperties(name)) n += Math.max(0, (p.jCal as unknown[]).length - 3);
  return n;
}

/**
 * Upper bound (units) on ical.js expanding this VTIMEZONE's observances up to `coverYear`, or null when it must not be
 * registered: too many observances or RDATEs, an observance RRULE outside the shapes real time zones use, or one the
 * guard cannot bound (ical.js iterates observance rules without any cap whenever a time in the zone is converted).
 */
function vtimezoneCost(vtz: ICAL.Component, coverYear: number): number | null {
  try {
    const tzid = vtz.getFirstPropertyValue('tzid');
    if (typeof tzid !== 'string' || tzid.length === 0 || tzid.length > 256) return null;
    const observances = vtz.getAllSubcomponents().filter((o) => o.name === 'standard' || o.name === 'daylight');
    if (observances.length > VTZ_OBSERVANCES_MAX) return null;
    let rdates = 0;
    let cost = 0;
    for (const obs of observances) {
      rdates += valueCount(obs, 'rdate');
      const rrules = obs.getAllProperties('rrule');
      if (rrules.length === 0) continue;
      if (rrules.length > 1) return null;
      const start = obs.getFirstPropertyValue('dtstart');
      if (!(start instanceof ICAL.Time)) return null;
      const c = timezoneRuleCost(rrules[0]!.getFirstValue(), wallOf(start), coverYear);
      if (!c.ok) return null;
      cost += c.cost;
    }
    if (rdates > VTZ_RDATES_MAX) return null;
    return cost + rdates * 2;
  } catch {
    return null;
  }
}

/** Every TZID parameter used by a time property of any VEVENT. */
function usedTzids(root: ICAL.Component): Set<string> {
  const out = new Set<string>();
  for (const ev of root.getAllSubcomponents('vevent')) {
    for (const name of TIME_PROPS) {
      for (const p of ev.getAllProperties(name)) {
        const tz = p.getParameter('tzid');
        if (typeof tz === 'string' && tz.length > 0) out.add(tz);
      }
    }
  }
  return out;
}

/** Per-request state for `withZones` (P-1): the distinct zones resolved through Intl so far. */
export interface ZoneBudget { readonly names: Set<string>; readonly max: number }

export function newZoneBudget(): ZoneBudget {
  return { names: new Set<string>(), max: ZONES_PER_REQUEST_MAX };
}

export interface ZoneOptions {
  /** Shared by every resource of one request. */
  zoneBudget?: ZoneBudget;
  /** Called with 'vtimezone_unsafe' or 'zone_cap' when a zone is not registered (its times become floating). */
  onZoneSkip?: (reason: string) => void;
}

/** ical.js keeps per-date weekday/week-number caches in unbounded module-level objects; they are emptied per resource. */
function resetIcalTimeCaches(): void {
  const T = ICAL.Time as unknown as { _dowCache: object; _wnCache: object };
  T._dowCache = {};
  T._wnCache = {};
}

/**
 * Runs `fn` synchronously with ical.js's TimezoneService holding exactly this resource's zones:
 * every (safe) VTIMEZONE is registered; a TZID without a VTIMEZONE that passes `isValidTimeZone` gets a zone
 * generated from Intl covering `years` (at most ZONES_PER_RESOURCE_MAX per resource and `zoneBudget.max` distinct
 * zones per request); any other TZID stays unresolved and its times are treated as floating in the owner's zone
 * (§9.7). Unsafe VTIMEZONEs are removed from the tree before any time is read.
 */
export function withZones<T>(root: ICAL.Component, window: { fromYear: number; toYear: number }, fn: () => T, opts: ZoneOptions = {}): T {
  // Generated fallback zones cover the earliest DTSTART of the resource (read raw, without hydrating any time)
  // through the window; at most MAX_FALLBACK_YEARS. The latest year any time of the resource names bounds how far
  // ical.js may have to expand a VTIMEZONE's observances.
  let fromYear = window.fromYear - 1;
  let maxYear = Math.max(window.toYear, new Date().getUTCFullYear());
  for (const ev of root.getAllSubcomponents('vevent')) {
    for (const name of TIME_PROPS) {
      for (const p of ev.getAllProperties(name)) {
        const values = (p.jCal as unknown[]).slice(3);
        for (const v of values) {
          const raw = Array.isArray(v) ? v[0] : v;   // a PERIOD value is [start, end|duration]
          const y = typeof raw === 'string' ? Number(raw.slice(0, 4)) : NaN;
          if (!Number.isInteger(y)) continue;
          if (name === 'dtstart' && y < fromYear) fromYear = y;
          if (y > maxYear) maxYear = y;
        }
      }
    }
  }
  const toYear = window.toYear + 1;
  // Quantised so that resources of one listing (and later listings) share generated zones in vtimezone.ts's cache.
  const qTo = Math.ceil(toYear / 5) * 5;
  const years = { fromYear: Math.max(Math.floor(fromYear / 10) * 10, qTo - MAX_FALLBACK_YEARS), toYear: qTo };
  const coverYear = Math.min(maxYear, 9999) + 50;
  ICAL.TimezoneService.reset();
  try {
    const defined = new Set<string>();
    let vtzCost = 0;
    for (const vtz of root.getAllSubcomponents('vtimezone')) {
      const cost = vtimezoneCost(vtz, coverYear);
      if (cost === null || vtzCost + cost > VTZ_COST_MAX) {
        root.removeSubcomponent(vtz);
        opts.onZoneSkip?.('vtimezone_unsafe');
        continue;
      }
      try {
        ICAL.TimezoneService.register(vtz);
        defined.add(vtz.getFirstPropertyValue('tzid') as string);
        vtzCost += cost;
      } catch {
        root.removeSubcomponent(vtz);
      }
    }
    let resolved = 0;
    for (const tz of usedTzids(root)) {
      if (defined.has(tz) || !isValidTimeZone(tz)) continue;
      const zb = opts.zoneBudget;
      if (resolved >= ZONES_PER_RESOURCE_MAX || (zb !== undefined && !zb.names.has(tz) && zb.names.size >= zb.max)) {
        opts.onZoneSkip?.('zone_cap');
        continue;   // stays unresolved → floating in the owner's zone
      }
      resolved++;
      zb?.names.add(tz);
      try {
        const vtz = generateVtimezone(tz, Date.UTC(years.fromYear, 0, 1), years);
        ICAL.TimezoneService.register(vtz);
      } catch {
        // stays unresolved → floating in the owner's zone
      }
    }
    return fn();
  } finally {
    ICAL.TimezoneService.reset();
    resetIcalTimeCaches();
  }
}

/** True when a time has no real zone (floating, or a TZID that could not be resolved). */
export function isFloating(t: ICAL.Time): boolean {
  const z = t.zone as ICAL.Timezone | undefined | null;
  return z === undefined || z === null || z === ICAL.Timezone.localTimezone || z.tzid === 'floating';
}

export function isUtc(t: ICAL.Time): boolean {
  return t.zone === ICAL.Timezone.utcTimezone || t.zone?.tzid === 'UTC';
}

/** The instant of an ical.js time. Dates and floating times are interpreted in `ownerTz`. */
export function toUtcMs(t: ICAL.Time, ownerTz: string): number {
  if (t.isDate) return localToUtcMs(ownerTz, { year: t.year, month: t.month, day: t.day, hour: 0, minute: 0, second: 0 });
  if (isUtc(t)) return t.toUnixTime() * 1000;
  if (isFloating(t)) return localToUtcMs(ownerTz, { year: t.year, month: t.month, day: t.day, hour: t.hour, minute: t.minute, second: t.second });
  return t.toUnixTime() * 1000;
}

const pad = (n: number, w = 2): string => String(Math.abs(Math.trunc(n))).padStart(w, '0');

export function formatDate(y: number, m: number, d: number): string {
  return `${pad(y, 4)}-${pad(m)}-${pad(d)}`;
}

/** 'YYYY-MM-DDTHH:MM:SSZ' for an instant. */
export function formatUtc(ms: number): string {
  const d = new Date(ms);
  return `${formatDate(d.getUTCFullYear(), d.getUTCMonth() + 1, d.getUTCDate())}T${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}Z`;
}

/** ISO local time with a numeric offset ('Z' for zero offset in UTC). */
export function formatWithOffset(ms: number, offsetMin: number, utc: boolean): string {
  if (utc) return formatUtc(ms);
  const d = new Date(ms + offsetMin * 60_000);
  const sign = offsetMin < 0 ? '-' : '+';
  const abs = Math.abs(offsetMin);
  return `${formatDate(d.getUTCFullYear(), d.getUTCMonth() + 1, d.getUTCDate())}T${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}${sign}${pad(Math.floor(abs / 60))}:${pad(abs % 60)}`;
}

/** The RecurrenceId form of an ORIGINAL instance start: a date for all-day, else UTC 'Z'. */
export function recurrenceIdOf(t: ICAL.Time, ownerTz: string): string {
  if (t.isDate) return formatDate(t.year, t.month, t.day);
  return formatUtc(toUtcMs(t, ownerTz));
}

export type TimeOut = { date: string } | { dateTime: string; timeZone: string | null };

function zoneLabel(t: ICAL.Time): string | null {
  const id = t.zone?.tzid;
  if (typeof id !== 'string' || id.length === 0 || id === 'floating') return null;
  if (isValidTimeZone(id)) return id;
  return id.slice(0, 100);
}

/** DTO form of a time (§9.7 "Output"). Floating times are shown in the owner's zone with `timeZone: null`. */
export function timeOut(t: ICAL.Time, ownerTz: string): TimeOut {
  if (t.isDate) return { date: formatDate(t.year, t.month, t.day) };
  const ms = toUtcMs(t, ownerTz);
  if (isUtc(t)) return { dateTime: formatUtc(ms), timeZone: 'UTC' };
  if (isFloating(t)) return { dateTime: formatWithOffset(ms, zoneOffsetMinutes(ownerTz, ms), false), timeZone: null };
  return { dateTime: formatWithOffset(ms, Math.round(t.utcOffset() / 60), false), timeZone: zoneLabel(t) };
}

export interface Occurrence {
  /** The VEVENT carrying this instance's properties: the override when one exists, else the master. */
  item: ICAL.Component;
  /** The series master (null for a standalone VEVENT or an orphan override). */
  master: ICAL.Component | null;
  uid: string;
  recurrenceId: string | null;
  /** The original start (for recurring instances) as an ical.js time in the master's zone. */
  originalStart: ICAL.Time | null;
  start: ICAL.Time;
  end: ICAL.Time;
  startMs: number;
  endMs: number;
  allDay: boolean;
  isRecurring: boolean;
  /** Set when this item belongs to a recurring series whose rule was not expanded (D-1): shown as stored. */
  unexpanded?: true;
}

function uidOf(c: ICAL.Component): string {
  const v = c.getFirstPropertyValue('uid');
  return typeof v === 'string' ? v : '';
}

function isCancelled(c: ICAL.Component): boolean {
  const v = c.getFirstPropertyValue('status');
  return typeof v === 'string' && v.toUpperCase() === 'CANCELLED';
}

/** Splits a VCALENDAR's VEVENTs into series by UID: one master (may be null) plus its overrides. */
export function series(root: ICAL.Component): { uid: string; master: ICAL.Component | null; overrides: ICAL.Component[] }[] {
  const map = new Map<string, { uid: string; master: ICAL.Component | null; overrides: ICAL.Component[] }>();
  for (const ev of root.getAllSubcomponents('vevent')) {
    const uid = uidOf(ev);
    const s = map.get(uid) ?? { uid, master: null, overrides: [] };
    if (ev.hasProperty('recurrence-id')) s.overrides.push(ev);
    else if (s.master === null) s.master = ev;
    map.set(uid, s);
    // A second master with the same UID is ignored (malformed resource).
  }
  return [...map.values()];
}

function eventTimes(e: ICAL.Event): { start: ICAL.Time; end: ICAL.Time } {
  const start = e.startDate;
  if (start === null || start === undefined) throw new BridgeError('upstream_unavailable', { reason: 'ical_invalid' });
  let end = e.endDate;
  if (end === null || end === undefined || end.compare(start) < 0) end = start.clone();
  return { start, end };
}

function msRange(start: ICAL.Time, end: ICAL.Time, ownerTz: string): { startMs: number; endMs: number } {
  const startMs = toUtcMs(start, ownerTz);
  let endMs = toUtcMs(end, ownerTz);
  if (start.isDate && endMs <= startMs) endMs = startMs + DAY_MS;
  if (endMs < startMs) endMs = startMs;
  return { startMs, endMs };
}

function overlaps(startMs: number, endMs: number, winStart: number, winEnd: number): boolean {
  if (endMs === startMs) return startMs >= winStart && startMs < winEnd;
  return startMs < winEnd && endMs > winStart;
}

/** Work budget shared by every recurring series of one request (units of rrule-safety.ts, ≈ µs of ical.js work). */
export interface ExpansionBudget { remaining: number }

export function newExpansionBudget(units: number = RRULE_LISTING_BUDGET): ExpansionBudget {
  return { remaining: units };
}

export interface ExpandOptions {
  ownerTz: string;
  /** Called once per series whose iteration hit the iteration cap or its work budget before reaching the window end. */
  onLimit?: () => void;
  /**
   * Called once per recurring series that is not expanded at all, with the reason: an unsafe rule (an rrule-safety
   * UnsafeReason), 'library_error' (ical.js threw for that series), or 'listing_budget' (the request's budget is spent).
   */
  onSkip?: (reason: string) => void;
  /** Work budget shared by the request (listings); omitted → only the per-series budget applies. */
  budget?: ExpansionBudget;
}

function single(ev: ICAL.Component, ownerTz: string, master: ICAL.Component | null): Occurrence {
  const e = new ICAL.Event(ev);
  const { start, end } = eventTimes(e);
  const rid = ev.hasProperty('recurrence-id') ? (ev.getFirstPropertyValue('recurrence-id') as ICAL.Time) : null;
  return {
    item: ev, master, uid: uidOf(ev), recurrenceId: rid === null ? null : recurrenceIdOf(rid, ownerTz), originalStart: rid,
    start, end, ...msRange(start, end, ownerTz), allDay: start.isDate, isRecurring: rid !== null,
  };
}

type SeriesCheck =
  | { ok: true; recur: ICAL.Recur | null; plan: RulePlan | null }
  | { ok: false; reason: UnsafeReason | 'library_error' };

/**
 * The D-1 gate for one recurring series: at most one RRULE, bounded RDATE/EXDATE/override counts, and a rule
 * rrule-safety.ts can bound from this DTSTART. On success, the normalised rule re-built for iteration.
 */
function checkSeries(master: ICAL.Component, overrides: readonly ICAL.Component[]): SeriesCheck {
  try {
    const rrules = master.getAllProperties('rrule');
    if (rrules.length > 1) return { ok: false, reason: 'rrule_multiple' };
    if (valueCount(master, 'rdate') > SERIES_RDATE_MAX || valueCount(master, 'exdate') > SERIES_EXDATE_MAX
      || overrides.length > SERIES_OVERRIDES_MAX) {
      return { ok: false, reason: 'series_too_large' };
    }
    if (rrules.length === 0) return { ok: true, recur: null, plan: null };
    const n = normalizeRecur(rrules[0]!.getFirstValue());
    if (!n.ok) return n;
    const start = new ICAL.Event(master).startDate;
    if (start === null || start === undefined) return { ok: false, reason: 'rrule_start' };
    const plan = planRule(n.rule, wallOf(start));
    if (!plan.ok) return plan;
    return { ok: true, recur: ICAL.Recur.fromData(recurData(n.rule) as Parameters<typeof ICAL.Recur.fromData>[0]), plan };
  } catch {
    return { ok: false, reason: 'library_error' };
  }
}

/** Whether a recurring master can be expanded (exported for the write path and DTO flags). */
export function seriesExpandable(master: ICAL.Component, overrides: readonly ICAL.Component[] = []): boolean {
  return checkSeries(master, overrides).ok;
}

const laterThan = (a: WallTime, b: WallTime): boolean =>
  (a.year - b.year || a.month - b.month || a.day - b.day || a.hour - b.hour || a.minute - b.minute || a.second - b.second) > 0;

const dateKey = (t: ICAL.Time): string => `${t.year}-${t.month}-${t.day}`;

type SeriesStatus = 'complete' | 'limit';

/**
 * Iterates one recurring series that passed `checkSeries`, calling `visit` for every non-excluded instance in order
 * (RRULE occurrences merged with RDATEs) until it returns 'stop'. Returns 'limit' when the iteration cap or the work
 * budget stopped it first. Before every RecurIterator.next() call the work so far (bounded by rrule-safety's plan from
 * the iterator's position) plus that call's bound must fit the budget. May throw what ical.js throws.
 */
function iterateSeries(master: ICAL.Component, overrides: ICAL.Component[], ownerTz: string,
  check: Extract<SeriesCheck, { ok: true }>, budget: ExpansionBudget | undefined,
  visit: (o: Occurrence) => 'continue' | 'stop'): SeriesStatus {
  const event = new ICAL.Event(master);
  for (const ov of overrides) {
    try {
      event.relateException(ov);
    } catch {
      // an override that ical.js cannot relate is ignored
    }
  }
  const dtstart = event.startDate;
  const exInstants = new Set<number>();
  const exDates = new Set<string>();
  for (const p of master.getAllProperties('exdate')) {
    for (const v of p.getValues()) {
      if (!(v instanceof ICAL.Time)) continue;
      if (v.isDate) exDates.add(dateKey(v));
      else exInstants.add(v.toUnixTime());
    }
  }
  // ical.js semantics: a DATE EXDATE removes the occurrence on that (local) date; otherwise instants must be equal.
  const excluded = (t: ICAL.Time): boolean => exInstants.has(t.toUnixTime()) || exDates.has(dateKey(t));
  const rdates: ICAL.Time[] = [];
  for (const p of master.getAllProperties('rdate')) {
    for (const v of p.getValues()) {
      const t = v instanceof ICAL.Period ? v.start : v;
      if (t instanceof ICAL.Time) rdates.push(t);
    }
  }
  rdates.sort((a, b) => a.compare(b));

  // Two bounds: ical.js stepping (constructor + walk + the next call) per series, and everything (stepping plus our
  // per-occurrence work) against the request's budget. Occurrences themselves stay capped by MAX_EXPANSION_ITERATIONS.
  const listingCap = budget?.remaining ?? Number.POSITIVE_INFINITY;
  const plan = check.plan;
  let calls = 0;
  let pos: WallTime = wallOf(dtstart);
  const walked = (): number => (plan === null ? 0 : plan.initCost + plan.walkCost(pos));
  const spent = (): number => walked() + calls * RRULE_CALL_COST;
  let it: ICAL.RecurIterator | null = null;
  const state = { starved: false };
  /** One RecurIterator.next() call (its result cloned), only if it fits the budgets; null when exhausted or refused. */
  const advance = (): ICAL.Time | null => {
    if (it === null || plan === null) return null;
    if (walked() + plan.perCall > RRULE_WALK_BUDGET || spent() + plan.perCall + RRULE_CALL_COST > listingCap) {
      state.starved = true;
      return null;
    }
    calls++;
    const n = it.next();
    if (n === null || n === undefined) {
      it = null;
      return null;
    }
    const c = n.clone();
    const w = wallOf(c);
    if (laterThan(w, pos)) pos = w;
    return c;
  };
  let pending: ICAL.Time | null = null;
  try {
    if (check.recur !== null && plan !== null) {
      if (plan.initCost + plan.perCall > RRULE_WALK_BUDGET || plan.initCost + plan.perCall + RRULE_CALL_COST > listingCap) return 'limit';
      it = check.recur.iterator(dtstart);
      pending = advance();
    }
    let ri = 0;
    for (let emitted = 0; emitted < MAX_EXPANSION_ITERATIONS; emitted++) {
      const rd = ri < rdates.length ? rdates[ri]! : null;
      let next: ICAL.Time;
      if (pending !== null && (rd === null || pending.compare(rd) <= 0)) {
        next = pending;
        if (rd !== null && next.compare(rd) === 0) ri++;   // an RDATE equal to a rule occurrence is that occurrence
        pending = advance();
      } else if (rd !== null && !state.starved && spent() + RRULE_CALL_COST <= listingCap) {
        next = rd.clone();
        ri++;
        calls++;
      } else {
        if (rd !== null) state.starved = true;
        return state.starved ? 'limit' : 'complete';
      }
      if (excluded(next)) continue;
      const details = event.getOccurrenceDetails(next);
      const item = details.item.component;
      const start = details.startDate;
      let end = details.endDate;
      if (end === null || end === undefined || end.compare(start) < 0) end = start.clone();
      const occ: Occurrence = {
        item, master, uid: uidOf(master), recurrenceId: recurrenceIdOf(next, ownerTz), originalStart: next,
        start, end, ...msRange(start, end, ownerTz), allDay: start.isDate, isRecurring: true,
      };
      if (visit(occ) === 'stop') return 'complete';
    }
    return 'limit';
  } finally {
    if (budget !== undefined) budget.remaining -= spent();
  }
}

/** A series that is not expanded: its master (and overrides) as stored, flagged, when they overlap the window. */
function pushUnexpanded(out: Occurrence[], master: ICAL.Component, overrides: readonly ICAL.Component[],
  winStartMs: number, winEndMs: number, ownerTz: string): void {
  const items = [master, ...overrides.slice(0, SERIES_OVERRIDES_MAX)];
  for (const ev of items) {
    try {
      if (isCancelled(ev)) continue;
      const occ = single(ev, ownerTz, ev === master ? null : master);
      if (!overlaps(occ.startMs, occ.endMs, winStartMs, winEndMs)) continue;
      out.push({ ...occ, master, isRecurring: true, unexpanded: true });
    } catch {
      // unreadable times: nothing to show
    }
  }
}

/**
 * All instances of all series in `root` overlapping [winStartMs, winEndMs). EXDATEs and STATUS:CANCELLED overrides
 * are skipped. A recurring series that cannot be expanded safely is reported through `onSkip` and contributes only
 * its stored components (flagged `unexpanded`); the other series are unaffected. Must run inside `withZones`.
 */
export function expandInWindow(root: ICAL.Component, winStartMs: number, winEndMs: number, o: ExpandOptions): Occurrence[] {
  const out: Occurrence[] = [];
  for (const s of series(root)) {
    const master = s.master;
    if (master === null || !new ICAL.Event(master).isRecurring()) {
      // Standalone event, or orphan overrides (an invitation to single instances), each shown on its own.
      const items = master === null ? s.overrides : [master];
      for (const ev of items) {
        if (isCancelled(ev)) continue;
        const occ = single(ev, o.ownerTz, master);
        if (overlaps(occ.startMs, occ.endMs, winStartMs, winEndMs)) out.push(occ);
      }
      continue;
    }
    if (o.budget !== undefined && o.budget.remaining <= 0) {
      o.onSkip?.('listing_budget');
      pushUnexpanded(out, master, s.overrides, winStartMs, winEndMs, o.ownerTz);
      continue;
    }
    const fresh = freshAnalysisCount();
    const check = checkSeries(master, s.overrides);
    if (o.budget !== undefined) o.budget.remaining -= (freshAnalysisCount() - fresh) * GUARD_ANALYSIS_COST;
    if (!check.ok) {
      o.onSkip?.(check.reason);
      pushUnexpanded(out, master, s.overrides, winStartMs, winEndMs, o.ownerTz);
      continue;
    }
    // Iterate until past the window end, and past the original start of any override moved into the window.
    let stopAfter = winEndMs;
    for (const ov of s.overrides) {
      try {
        const own = single(ov, o.ownerTz, master);
        if (!overlaps(own.startMs, own.endMs, winStartMs, winEndMs) || own.originalStart === null) continue;
        stopAfter = Math.max(stopAfter, toUtcMs(own.originalStart, o.ownerTz) + 1);
      } catch {
        // ignore malformed overrides
      }
    }
    const local: Occurrence[] = [];
    let status: SeriesStatus;
    try {
      status = iterateSeries(master, s.overrides, o.ownerTz, check, o.budget, (occ) => {
        const originalMs = toUtcMs(occ.originalStart!, o.ownerTz);
        if (originalMs >= stopAfter && occ.startMs >= winEndMs) return 'stop';
        if (!isCancelled(occ.item) && overlaps(occ.startMs, occ.endMs, winStartMs, winEndMs)) local.push(occ);
        return 'continue';
      });
    } catch {
      // ical.js threw for this series only (e.g. "Same occurrence found twice"): show it as stored.
      o.onSkip?.('library_error');
      pushUnexpanded(out, master, s.overrides, winStartMs, winEndMs, o.ownerTz);
      continue;
    }
    if (status === 'limit') o.onLimit?.();
    out.push(...local);
  }
  return out;
}

/**
 * The instance of the series in `root` whose RecurrenceId equals `rid` (an override with that RECURRENCE-ID,
 * or a generated occurrence), or null. Cancelled overrides and EXDATEs yield null. A series whose rule cannot be
 * expanded safely → unsupported{reason:'recurrence_unsafe'} (nothing is iterated). Must run inside `withZones`.
 */
export function findInstance(root: ICAL.Component, rid: string, ownerTz: string): Occurrence | null {
  const targetMs = parseRecurrenceIdMs(rid, ownerTz);
  for (const s of series(root)) {
    let override: ICAL.Component | null = null;
    for (const ov of s.overrides) {
      const r = ov.getFirstPropertyValue('recurrence-id') as ICAL.Time | null;
      if (r !== null && recurrenceIdOf(r, ownerTz) === rid) override = ov;
    }
    if (override !== null && isCancelled(override)) return null;
    const master = s.master;
    if (master === null || !new ICAL.Event(master).isRecurring()) {
      if (override !== null) return single(override, ownerTz, master);
      continue;
    }
    const check = checkSeries(master, s.overrides);
    if (!check.ok) throw new BridgeError('unsupported', { reason: 'recurrence_unsafe' });
    const box: { found: Occurrence | null } = { found: null };
    try {
      iterateSeries(master, s.overrides, ownerTz, check, undefined, (occ) => {
        if (occ.recurrenceId === rid) {
          box.found = occ;
          return 'stop';
        }
        return toUtcMs(occ.originalStart!, ownerTz) > targetMs ? 'stop' : 'continue';
      });
    } catch (e) {
      if (e instanceof BridgeError) throw e;
      throw new BridgeError('unsupported', { reason: 'recurrence_unsafe' });
    }
    if (box.found !== null) return isCancelled(box.found.item) ? null : box.found;
    // An override whose RECURRENCE-ID is not generated by the rule (e.g. an RDATE instance) is still addressable.
    if (override !== null) return single(override, ownerTz, master);
  }
  return null;
}

/**
 * The resource as a whole: the master's own DTSTART/DTEND (recurrenceId null, isRecurring per its RRULE/RDATE),
 * or — for a resource holding only overrides — the earliest-listed override. Never iterates; a recurring master
 * whose rule cannot be expanded safely is flagged `unexpanded`. Must run inside `withZones`.
 */
export function masterOccurrence(root: ICAL.Component, ownerTz: string): Occurrence {
  const all = series(root);
  const s = all.find((x) => x.master !== null) ?? all[0];
  if (s === undefined) throw new BridgeError('upstream_unavailable', { reason: 'ical_invalid' });
  if (s.master === null) {
    const ov = s.overrides[0];
    if (ov === undefined) throw new BridgeError('upstream_unavailable', { reason: 'ical_invalid' });
    return single(ov, ownerTz, null);
  }
  const occ = single(s.master, ownerTz, null);
  const recurring = new ICAL.Event(s.master).isRecurring();
  const unexpanded = recurring && !checkSeries(s.master, s.overrides).ok;
  return { ...occ, master: s.master, isRecurring: recurring, ...(unexpanded ? { unexpanded: true as const } : {}) };
}

/** RecurrenceId → instant (a date is midnight in the owner's zone). Invalid → invalid_input{field:'recurrenceId'}. */
export function parseRecurrenceIdMs(rid: string, ownerTz: string): number {
  const m = /^(\d{4})-(\d{2})-(\d{2})(?:T(\d{2}):(\d{2}):(\d{2})Z)?$/.exec(typeof rid === 'string' ? rid : '');
  const bad = (): never => { throw new BridgeError('invalid_input', { field: 'recurrenceId' }); };
  if (m === null) return bad();
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  const check = new Date(Date.UTC(y, mo - 1, d));
  if (check.getUTCFullYear() !== y || check.getUTCMonth() !== mo - 1 || check.getUTCDate() !== d) return bad();
  if (m[4] === undefined) return localToUtcMs(ownerTz, { year: y, month: mo, day: d, hour: 0, minute: 0, second: 0 });
  const [h, mi, s] = [Number(m[4]), Number(m[5]), Number(m[6])];
  if (h > 23 || mi > 59 || s > 59) return bad();
  return Date.UTC(y, mo - 1, d, h, mi, s);
}
