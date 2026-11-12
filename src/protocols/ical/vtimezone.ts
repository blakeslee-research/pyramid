// VTIMEZONE generation and Intl-based zone offsets (DESIGN §9.7 "Time zones", U-4).
// No Workers-runtime imports (the Node integration tests load this module). Pure apart from a bounded
// module-level cache of generated VTIMEZONE text, which depends only on the zone name and the year range.
import ICAL from 'ical.js';
import { isValidTimeZone } from '../../core/config';
import { BridgeError } from '../../core/errors';

/**
 * U-4: when true, local times with a zone are written as `DTSTART;TZID=<zone>` plus a generated VTIMEZONE.
 * Fallback (if iCloud rejects our VTIMEZONEs): set to false; non-recurring events are then written in UTC
 * (recurring events keep the TZID, which DST-correct recurrence needs).
 */
export const EMIT_TZID: boolean = true;

/** Years of coverage around the event start (§9.7: one year before to 20 years after). */
export const VTIMEZONE_YEARS_BEFORE = 1;
export const VTIMEZONE_YEARS_AFTER = 20;

const MIN_YEAR = 1900;
const MAX_YEAR = 2200;
const SCAN_STEP_MS = 7 * 86_400_000;   // transitions are found by a weekly scan, then bisection to the minute
const MINUTE_MS = 60_000;

/** Zone names that are written with `Z` instead of a TZID. */
const UTC_ZONES: ReadonlySet<string> = new Set([
  'UTC', 'Etc/UTC', 'GMT', 'Etc/GMT', 'Etc/GMT0', 'GMT0', 'Etc/GMT+0', 'Etc/GMT-0', 'GMT+0', 'GMT-0', 'Etc/UCT', 'UCT',
  'Etc/Universal', 'Universal', 'Etc/Zulu', 'Zulu', 'Etc/Greenwich', 'Greenwich',
]);

export function isUtcZone(tz: string): boolean {
  return UTC_ZONES.has(tz);
}

/** Intl formatters per zone (LRU; P-1: a full cache evicts its oldest entry instead of being emptied). */
export const FORMATTER_CACHE_MAX = 256;
/** Generated VTIMEZONE texts per (zone, year range) (LRU). */
export const GENERATED_ZONE_CACHE_MAX = 128;

/** Map-based LRU helpers: insertion order is recency order. */
function lruGet<K, V>(m: Map<K, V>, k: K): V | undefined {
  const v = m.get(k);
  if (v !== undefined) {
    m.delete(k);
    m.set(k, v);
  }
  return v;
}

function lruSet<K, V>(m: Map<K, V>, k: K, v: V, max: number): void {
  m.set(k, v);
  while (m.size > max) {
    const oldest = m.keys().next();
    if (oldest.done === true) break;
    m.delete(oldest.value);
  }
}

const formatters = new Map<string, Intl.DateTimeFormat>();

function formatter(tz: string): Intl.DateTimeFormat {
  let f = lruGet(formatters, tz);
  if (f === undefined) {
    if (!isValidTimeZone(tz)) throw new BridgeError('invalid_input', { field: 'timeZone' });
    f = new Intl.DateTimeFormat('en-US', {
      timeZone: tz, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit',
      hour: '2-digit', minute: '2-digit', second: '2-digit', era: 'short',
    });
    lruSet(formatters, tz, f, FORMATTER_CACHE_MAX);
  }
  return f;
}

export interface WallFields { year: number; month: number; day: number; hour: number; minute: number; second: number }

/** The wall-clock fields of `utcMs` in zone `tz` (Intl). */
export function wallFields(tz: string, utcMs: number): WallFields {
  const parts = formatter(tz).formatToParts(new Date(utcMs));
  const get = (t: string): number => {
    const p = parts.find((x) => x.type === t);
    return p === undefined ? NaN : Number(p.value);
  };
  const era = parts.find((x) => x.type === 'era')?.value ?? 'AD';
  let year = get('year');
  if (era === 'BC' || era === 'B') year = 1 - year;
  return { year, month: get('month'), day: get('day'), hour: get('hour') % 24, minute: get('minute'), second: get('second') };
}

function fieldsAsUtcMs(f: WallFields): number {
  const d = new Date(0);
  d.setUTCFullYear(f.year, f.month - 1, f.day);
  d.setUTCHours(f.hour, f.minute, f.second, 0);
  return d.getTime();
}

/** UTC offset of `tz` at the instant `utcMs`, in minutes east of UTC. Invalid zone → invalid_input{field:'timeZone'}. */
export function zoneOffsetMinutes(tz: string, utcMs: number): number {
  if (!Number.isFinite(utcMs)) throw new BridgeError('internal');
  const whole = Math.floor(utcMs / 1000) * 1000;
  const local = fieldsAsUtcMs(wallFields(tz, whole));
  return Math.round((local - whole) / MINUTE_MS);
}

/**
 * The instant at which the wall-clock time `f` occurs in `tz`. A time inside a DST gap is interpreted with the
 * offset in force before the gap (02:30 on a spring-forward day becomes 03:30 summer time); a time in an
 * overlap resolves to one of its two instants.
 */
export function localToUtcMs(tz: string, f: WallFields): number {
  const local = fieldsAsUtcMs(f);
  const o1 = zoneOffsetMinutes(tz, local);
  const guess1 = local - o1 * MINUTE_MS;
  const o2 = zoneOffsetMinutes(tz, guess1);
  if (o2 === o1) return guess1;
  const guess2 = local - o2 * MINUTE_MS;
  const o3 = zoneOffsetMinutes(tz, guess2);
  if (o3 === o2) return guess2;
  // A gap: neither offset reproduces the wall time; use the smaller (pre-gap) offset.
  return local - Math.min(o1, o2) * MINUTE_MS;
}

export interface Transition { atMs: number; fromMin: number; toMin: number }

/** Offset transitions of `tz` in [fromMs, toMs), found by a weekly scan and minute-precision bisection. */
export function findTransitions(tz: string, fromMs: number, toMs: number): Transition[] {
  const out: Transition[] = [];
  let prevMs = fromMs;
  let prev = zoneOffsetMinutes(tz, fromMs);
  for (let t = fromMs + SCAN_STEP_MS; prevMs < toMs; t += SCAN_STEP_MS) {
    const at = Math.min(t, toMs);
    const o = zoneOffsetMinutes(tz, at);
    if (o !== prev) {
      let lo = prevMs;   // offset `prev`
      let hi = at;       // offset ≠ prev
      while (hi - lo > MINUTE_MS) {
        const mid = Math.floor((lo + hi) / 2 / MINUTE_MS) * MINUTE_MS;
        if (mid <= lo || mid >= hi) break;
        if (zoneOffsetMinutes(tz, mid) === prev) lo = mid;
        else hi = mid;
      }
      const toMin = zoneOffsetMinutes(tz, hi);
      out.push({ atMs: hi, fromMin: prev, toMin });
      prev = toMin;
      // A second change inside the same step is picked up by re-scanning from `hi`.
      prevMs = hi;
      t = hi;
      continue;
    }
    prevMs = at;
  }
  return out;
}

function timeFromWall(f: WallFields): ICAL.Time {
  return ICAL.Time.fromData({ year: f.year, month: f.month, day: f.day, hour: f.hour, minute: f.minute, second: f.second, isDate: false });
}

function wallFromUtcMs(ms: number): WallFields {
  const d = new Date(ms);
  return { year: d.getUTCFullYear(), month: d.getUTCMonth() + 1, day: d.getUTCDate(), hour: d.getUTCHours(), minute: d.getUTCMinutes(), second: d.getUTCSeconds() };
}

function observance(kind: 'standard' | 'daylight', fromMin: number, toMin: number, startsMs: number[]): ICAL.Component {
  const c = new ICAL.Component(kind);
  // Observance times are local wall times in the offset in force before the change.
  const locals = startsMs.map((ms) => timeFromWall(wallFromUtcMs(ms + fromMin * MINUTE_MS)));
  c.addPropertyWithValue('dtstart', locals[0]!);
  // ical.js ignores DTSTART once an observance has RDATEs, so every onset (including the first) is an RDATE.
  if (startsMs.length > 1 || kind === 'daylight' || fromMin !== toMin) {
    for (const l of locals) c.addPropertyWithValue('rdate', l);
  }
  c.addPropertyWithValue('tzoffsetfrom', ICAL.UtcOffset.fromSeconds(fromMin * 60));
  c.addPropertyWithValue('tzoffsetto', ICAL.UtcOffset.fromSeconds(toMin * 60));
  return c;
}

const generated = new Map<string, string>();
let generations = 0;

/** Number of VTIMEZONEs generated from Intl (cache misses) since start-up (P-1 tests). */
export function zoneGenerationCount(): number {
  return generations;
}

/**
 * A VTIMEZONE for `tz` covering [startYear − 1, startYear + 20] (or an explicit year range), with explicit RDATE
 * onsets for every transition, plus an initial STANDARD observance at the start of the range. Throws
 * invalid_input{field:'timeZone'} for a zone that fails `isValidTimeZone`. Results are cached per (zone, range).
 */
export function generateVtimezone(tz: string, startUtcMs: number, range?: { fromYear: number; toYear: number }): ICAL.Component {
  if (!isValidTimeZone(tz)) throw new BridgeError('invalid_input', { field: 'timeZone' });
  if (!Number.isFinite(startUtcMs)) throw new BridgeError('internal');
  const startYear = new Date(startUtcMs).getUTCFullYear();
  const fromYear = Math.max(MIN_YEAR, Math.min(MAX_YEAR, range?.fromYear ?? startYear - VTIMEZONE_YEARS_BEFORE));
  const toYear = Math.max(fromYear, Math.min(MAX_YEAR, range?.toYear ?? startYear + VTIMEZONE_YEARS_AFTER));
  const key = `${tz}|${fromYear}|${toYear}`;
  const cached = lruGet(generated, key);
  if (cached !== undefined) return new ICAL.Component(ICAL.parse(cached) as unknown[]);
  generations++;

  const fromMs = Date.UTC(fromYear, 0, 1);
  const toMs = Date.UTC(toYear + 1, 0, 1);
  const vtz = new ICAL.Component('vtimezone');
  vtz.addPropertyWithValue('tzid', tz);
  const initial = zoneOffsetMinutes(tz, fromMs);
  vtz.addSubcomponent(observance('standard', initial, initial, [fromMs]));

  const groups = new Map<string, { kind: 'standard' | 'daylight'; fromMin: number; toMin: number; at: number[] }>();
  for (const tr of findTransitions(tz, fromMs, toMs)) {
    const kind = tr.toMin > tr.fromMin ? 'daylight' : 'standard';
    const k = `${kind}|${tr.fromMin}|${tr.toMin}`;
    const g = groups.get(k) ?? { kind, fromMin: tr.fromMin, toMin: tr.toMin, at: [] };
    g.at.push(tr.atMs);
    groups.set(k, g);
  }
  for (const g of groups.values()) vtz.addSubcomponent(observance(g.kind, g.fromMin, g.toMin, g.at));

  lruSet(generated, key, vtz.toString(), GENERATED_ZONE_CACHE_MAX);
  return vtz;
}
