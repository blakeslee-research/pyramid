// Recurrence-rule termination guard (review finding D-1). Pure arithmetic: no Workers-runtime import and no value
// import at all, so the Node integration tests (and an out-of-tree fuzz harness) can load it as is.
//
// WHY. ical.js 2.2.1's RecurIterator.next() loops internally until a candidate passes every BY-rule. For
// SECONDLY…WEEKLY that loop has no bound whatsoever; COUNT and UNTIL are only checked outside it. The YEARLY constructor
// searches up to the year 20000 for a year with any candidate day, and the MONTHLY constructor searches without any bound
// for a month holding a 5th/-5th weekday. Every step also adds entries to two unbounded module-level caches in
// ICAL.Time. A Worker cannot interrupt synchronous code and the pinned library must not be patched, so termination is
// decided HERE, before a rule reaches the iterator: a rule is iterated only if this module can bound the work of the
// iterator's constructor, of every single next() call, and of the walk from DTSTART to any position. Anything it cannot
// bound is unsafe (writes: invalid_input{field:'rrule'}; reads: the series is not expanded and is reported).
//
// HOW. The model mirrors what ical.js 2.2.1 actually evaluates, which differs from RFC 5545 in ways that matter:
//  - Lazy date normalisation makes increment_monthday's month-overflow branch dead code, so DAILY and WEEKLY walk a
//    plain day lattice (DTSTART + k·INTERVAL days, or weeks) and every BY-part except the time parts is a FILTER on it.
//  - DAILY filters BYDAY by exact string equality with 'MO'…'SU' (an entry with an ordinal or a sign never matches) and
//    BYMONTHDAY against the raw list (a negative value never matches); BYSETPOS is ignored by DAILY and WEEKLY.
//  - BYDAY ordinals are read with an unanchored one-digit regex ('20MO' is '0MO', '-15MO' is '5MO').
//  - Time.isLeapYear uses the Julian rule up to 1752 while weekdays always use Gregorian (Zeller) arithmetic, so the
//    calendar ical.js walks is only 400-year periodic from 1753 on; rules with day filters therefore need DTSTART ≥ 1753
//    (YEARLY, evaluated year by year with ical.js's own rules, and filter-free rules are exempt).
// For each accepted shape the 400-year Gregorian cycle (146,097 days, 20,871 weeks, 4,800 months, 400 years) is brute
// forced along the lattice the iterator actually visits from this DTSTART, giving the largest gap between occurrences.
// Costs are counted in "units" (about one BY-rule evaluation of the iterator, ≈1 µs); the bounds are deliberately
// generous upper bounds, validated by a fuzz campaign against ical.js's real work counters.
//
// The caller (recurrence.ts) never hands ical.js a rule this module rejected, iterates a re-built copy of the
// normalised rule (sorted, de-duplicated lists: RFC-equivalent and free of ical.js's list-order quirks), and stops a
// series before the next next() call could exceed its budget: work so far ≤ initCost + walkCost(position), and one
// more call ≤ perCall.

export type RuleFreq = 'SECONDLY' | 'MINUTELY' | 'HOURLY' | 'DAILY' | 'WEEKLY' | 'MONTHLY' | 'YEARLY';

/** Why a rule (or series) is not handed to ical.js. Logged as the `reason` of a skipped series. */
export type UnsafeReason =
  | 'rrule_malformed'      // a field ical.js would misread (wrong type, out of range, unknown key)
  | 'rrule_unsupported'    // a part or combination this guard does not model, or that ical.js rejects or ignores badly
  | 'rrule_too_large'      // INTERVAL, list lengths or time combinations over the caps
  | 'rrule_unsatisfiable'  // never produces an occurrence after DTSTART: ical.js would loop forever (or ~20,000 years)
  | 'rrule_sparse'         // occurrences too far apart: one next() call (or the constructor) would exceed its bound
  | 'rrule_start'          // DTSTART outside the years this model covers for the rule's shape
  | 'rrule_multiple'       // more than one RRULE property on one component
  | 'series_too_large';    // too many RDATE/EXDATE values or overrides on one series

export interface RuleRejection { ok: false; reason: UnsafeReason }

/** Wall-clock fields of an ical.js time (the iterator works on these, not on instants). */
export interface WallTime { year: number; month: number; day: number; hour: number; minute: number; second: number; isDate: boolean }

/** One BYDAY entry: the raw text plus what ical.js 2.2.1 reads from it. */
export interface ByDayEntry { readonly raw: string; readonly plain: boolean; readonly pos: number; readonly dow: number }

/** A rule reduced to what ical.js's iterator reads, validated, with sorted and de-duplicated lists. */
export interface NormalizedRule {
  readonly freq: RuleFreq;
  readonly interval: number;
  readonly count: number | null;
  /** The parsed UNTIL (an ICAL.Time), passed through untouched when the rule is re-built. */
  readonly until: unknown;
  readonly untilYear: number | null;
  /** Week start, ical.js numbering: 1 = SU … 7 = SA. */
  readonly wkst: number;
  readonly byday: readonly ByDayEntry[];
  readonly bymonthday: readonly number[];
  readonly bymonth: readonly number[];
  readonly byyearday: readonly number[];
  readonly byweekno: readonly number[];
  readonly bysetpos: readonly number[];
  readonly byhour: readonly number[];
  readonly byminute: readonly number[];
  readonly bysecond: readonly number[];
  /** Canonical text of everything the analysis depends on (COUNT and UNTIL excluded). */
  readonly key: string;
}

/** Work bounds for iterating one rule from one DTSTART. */
export interface RulePlan {
  ok: true;
  rule: NormalizedRule;
  /** Upper bound (units) on the work of constructing the iterator. */
  initCost: number;
  /** Upper bound (units) on the work of ONE RecurIterator.next() call (including its one-level self-recursion). */
  perCall: number;
  /** Upper bound (units) on the work of walking from DTSTART until the iterator's position is `pos` (init excluded). */
  walkCost(pos: WallTime): number;
  /** Largest gap between occurrences, in the lattice unit of FREQ (diagnostics and tests). */
  gap: number;
}

// ---------------------------------------------------------------------------------------------
// Limits (local; candidates for src/core/limits.ts)

/** Largest INTERVAL accepted on data read from the server (writes are capped at 365 by validateRrule). */
export const RRULE_INTERVAL_MAX = 10_000;
/** BYDAY entries per rule (seven weekdays; ordinals included). */
export const RRULE_BYDAY_MAX = 7;
/** BYSETPOS entries per rule. */
export const RRULE_BYSETPOS_MAX = 7;
/** BYYEARDAY entries per rule. */
export const RRULE_BYYEARDAY_MAX = 31;
/** Product of the BYHOUR, BYMINUTE and BYSECOND list lengths (candidates per day). */
export const RRULE_TIME_COMBINATIONS_MAX = 24;
/** Upper bound (units) on one next() call; a rule whose occurrences are sparser than this is not iterated. */
export const RRULE_PER_CALL_MAX = 60_000;
/** Upper bound (units) on constructing one iterator (the YEARLY and MONTHLY constructor searches). */
export const RRULE_INIT_MAX = 100_000;
/** Largest gap (visited months) of a MONTHLY rule; ical.js gives up after 336 (or throws after 48 with BYDAY+BYMONTHDAY). */
export const RRULE_MONTH_GAP_MAX = 120;
/** Largest gap (visited years) of a YEARLY rule; ical.js gives up after 28 empty years. */
export const RRULE_YEAR_GAP_MAX = 28;
/** Verdict cache entries (analyses keyed by normalised rule + DTSTART class). */
export const RRULE_VERDICT_CACHE_MAX = 512;

const FIRST_GREGORIAN_YEAR = 1753;   // ical.js: Julian leap years up to 1752
const MIN_YEAR = 1;
const MAX_YEAR = 9999;

// ---------------------------------------------------------------------------------------------
// Calendar arithmetic, mirroring ical.js 2.2.1 Time

const DIYPM: readonly (readonly number[])[] = [
  [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334, 365],
  [0, 31, 60, 91, 121, 152, 182, 213, 244, 274, 305, 335, 366],
];
const MONTH_DAYS = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

const mod = (a: number, n: number): number => ((a % n) + n) % n;

function gcd(a: number, b: number): number {
  let x = Math.abs(a);
  let y = Math.abs(b);
  while (y !== 0) [x, y] = [y, x % y];
  return x;
}

/** ical.js Time.isLeapYear: Julian rule up to 1752, Gregorian after. */
export function isLeapIcal(y: number): boolean {
  return y <= 1752 ? y % 4 === 0 : (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
}

function isLeapGregorian(y: number): boolean {
  return (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
}

export function daysInMonthIcal(m: number, y: number): number {
  return m === 2 ? (isLeapIcal(y) ? 29 : 28) : (MONTH_DAYS[m - 1] ?? 30);
}

/** ical.js Time#dayOfWeek() with the default week start (Zeller, Gregorian arithmetic): 1 = SU … 7 = SA. */
export function weekdayIcal(y: number, m: number, d: number): number {
  const mm = m < 3 ? m + 12 : m;
  const yy = m < 3 ? y - 1 : y;
  const h = d + yy + Math.trunc(((mm + 1) * 26) / 10) + Math.trunc(yy / 4) + Math.trunc(yy / 100) * 6 + Math.trunc(yy / 400);
  return ((h + 6) % 7) + 1;
}

/** Days since 1970-01-01 of a proleptic Gregorian date (Hinnant's days_from_civil). */
export function dayNumber(y: number, m: number, d: number): number {
  const yy = m <= 2 ? y - 1 : y;
  const era = Math.floor(yy / 400);
  const yoe = yy - era * 400;
  const mp = (m + 9) % 12;
  const doy = Math.floor((153 * mp + 2) / 5) + d - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  return era * 146_097 + doe - 719_468;
}

/** Weekday (1 = SU … 7 = SA) of a day number; equals weekdayIcal for every date from 1753 on. */
function weekdayOfDayNumber(n: number): number {
  return mod(n + 4, 7) + 1;   // 1970-01-01 was a Thursday (5)
}

/** ical.js Time.fromDayOfYear: a day of year (possibly outside the year) → [year, month, day]. */
function fromDayOfYear(doyIn: number, yearIn: number): [number, number, number] {
  let doy = doyIn;
  let y = yearIn;
  for (let guard = 0; guard < 64; guard++) {
    const leap = isLeapIcal(y) ? 1 : 0;
    if (doy < 1) {
      y--;
      doy += DIYPM[isLeapIcal(y) ? 1 : 0]![12]!;
      continue;
    }
    if (doy > DIYPM[leap]![12]!) {
      doy -= DIYPM[leap]![12]!;
      y++;
      continue;
    }
    for (let month = 11; month >= 0; month--) {
      const before = DIYPM[leap]![month]!;
      if (doy > before) return [y, month + 1, doy - before];
    }
  }
  return [y, 1, 1];   // unreachable for |doyIn| ≤ 400 (the only inputs used here)
}

/** ical.js Time#nthWeekDay for (y, m): the day of month of the pos-th `dow` (may fall outside the month). */
function nthWeekDayIcal(y: number, m: number, dow: number, pos: number): number {
  const dim = daysInMonthIcal(m, y);
  if (pos >= 0) {
    const p = pos !== 0 ? pos - 1 : 0;
    let offset = dow - weekdayIcal(y, m, 1);
    if (offset < 0) offset += 7;
    return 1 + offset + p * 7;
  }
  let w = weekdayIcal(y, m, dim) - dow;
  if (w < 0) w += 7;
  return dim - w + (pos + 1) * 7;
}

/** ical.js RecurIterator#is_day_in_byday for the date (y, m, d). */
function isDayInBydayIcal(entries: readonly ByDayEntry[], y: number, m: number, d: number): boolean {
  const thisDow = weekdayIcal(y, m, d);
  for (const e of entries) {
    if ((e.pos === 0 && e.dow === thisDow) || nthWeekDayIcal(y, m, e.dow, e.pos) === d) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------------------------
// The 400-year Gregorian cycle (valid for every date from 1753 on)

const CYCLE_DAYS = 146_097;
const CYCLE_WEEKS = 20_871;
const CYCLE_MONTHS = 4_800;
const CYCLE_YEARS = 400;
const BASE_YEAR = 2000;
const BASE_DAY = dayNumber(BASE_YEAR, 1, 1);

interface DayTable { month: Uint8Array; day: Uint8Array; wd: Uint8Array }
let dayTable: DayTable | null = null;

/** Month, day and weekday of every day of the cycle starting 2000-01-01 (built once, ~440 KB). */
function cycleDays(): DayTable {
  if (dayTable !== null) return dayTable;
  const month = new Uint8Array(CYCLE_DAYS);
  const day = new Uint8Array(CYCLE_DAYS);
  const wd = new Uint8Array(CYCLE_DAYS);
  let y = BASE_YEAR;
  let m = 1;
  let d = 1;
  let w = weekdayOfDayNumber(BASE_DAY);
  for (let i = 0; i < CYCLE_DAYS; i++) {
    month[i] = m;
    day[i] = d;
    wd[i] = w;
    w = w === 7 ? 1 : w + 1;
    if (++d > daysInMonthIcal(m, y)) {
      d = 1;
      if (++m > 12) {
        m = 1;
        y++;
      }
    }
  }
  dayTable = { month, day, wd };
  return dayTable;
}

// ---------------------------------------------------------------------------------------------
// Normalisation of an ical.js Recur (duck-typed: no value import of ical.js)

const FREQS: ReadonlySet<string> = new Set(['SECONDLY', 'MINUTELY', 'HOURLY', 'DAILY', 'WEEKLY', 'MONTHLY', 'YEARLY']);
/** Own properties of an ICAL.Recur built by ical.js 2.2.1 (anything else came from an unknown rule part). */
const RECUR_OWN_KEYS: ReadonlySet<string> = new Set(['wrappedJSObject', 'parts', 'interval', 'wkst', 'until', 'count', 'freq', 'icalclass', 'icaltype']);
const NUMERIC_PARTS: Readonly<Record<string, readonly [number, number]>> = {
  BYSECOND: [0, 60], BYMINUTE: [0, 59], BYHOUR: [0, 23], BYMONTHDAY: [-31, 31], BYYEARDAY: [-366, 366],
  BYWEEKNO: [-53, 53], BYMONTH: [1, 12], BYSETPOS: [-366, 366],
};
const VALID_BYDAY = /^([+-])?(5[0-3]|[1-4][0-9]|[1-9])?(SU|MO|TU|WE|TH|FR|SA)$/;
/** The (unanchored, one-digit) regex ical.js 2.2.1 RecurIterator#ruleDayOfWeek applies to a BYDAY entry. */
const ICAL_RULE_DAY = /([+-]?[0-9])?(MO|TU|WE|TH|FR|SA|SU)/;
const DOW: Readonly<Record<string, number>> = { SU: 1, MO: 2, TU: 3, WE: 4, TH: 5, FR: 6, SA: 7 };
const DOW_NAMES: readonly string[] = Object.freeze(['SU', 'MO', 'TU', 'WE', 'TH', 'FR', 'SA']);

function parseByDay(raw: string): ByDayEntry | null {
  if (!VALID_BYDAY.test(raw)) return null;
  const m = ICAL_RULE_DAY.exec(raw);
  if (m === null) return null;
  const dow = DOW[m[2]!];
  if (dow === undefined) return null;
  return { raw, plain: /^(SU|MO|TU|WE|TH|FR|SA)$/.test(raw), pos: Number.parseInt(m[1] ?? '0', 10), dow };
}

function isIntIn(v: unknown, lo: number, hi: number): v is number {
  return typeof v === 'number' && Number.isInteger(v) && v >= lo && v <= hi;
}

/**
 * Validates an ICAL.Recur (as decorated by ical.js from a parsed RRULE, or built by ICAL.Recur.fromString) and reduces
 * it to a NormalizedRule. Never throws.
 */
export function normalizeRecur(recur: unknown): { ok: true; rule: NormalizedRule } | RuleRejection {
  const bad = (reason: UnsafeReason): RuleRejection => ({ ok: false, reason });
  try {
    if (recur === null || typeof recur !== 'object') return bad('rrule_malformed');
    const r = recur as Record<string, unknown>;
    for (const k of Object.keys(r)) if (!RECUR_OWN_KEYS.has(k)) return bad('rrule_unsupported');
    const freq = r.freq;
    if (typeof freq !== 'string' || !FREQS.has(freq)) return bad('rrule_malformed');
    const interval = r.interval === undefined || r.interval === null ? 1 : r.interval;
    if (typeof interval !== 'number' || !Number.isInteger(interval) || interval < 1) return bad('rrule_malformed');
    if (interval > RRULE_INTERVAL_MAX) return bad('rrule_too_large');
    const count = r.count === undefined || r.count === null ? null : r.count;
    if (count !== null && !isIntIn(count, 0, Number.MAX_SAFE_INTEGER)) return bad('rrule_malformed');
    const until = r.until === undefined ? null : r.until;
    let untilYear: number | null = null;
    if (until !== null) {
      if (typeof until !== 'object') return bad('rrule_malformed');
      const y = (until as { year?: unknown }).year;
      if (!isIntIn(y, -1_000_000, 1_000_000)) return bad('rrule_malformed');
      untilYear = y;
    }
    const wkst = r.wkst === undefined || r.wkst === null ? 2 : r.wkst;
    if (!isIntIn(wkst, 1, 7)) return bad('rrule_malformed');
    const parts = r.parts;
    if (parts === null || typeof parts !== 'object') return bad('rrule_malformed');
    const lists: Record<string, number[]> = {};
    let byday: ByDayEntry[] = [];
    for (const [name, value] of Object.entries(parts as Record<string, unknown>)) {
      if (!Array.isArray(value) || value.length === 0) return bad('rrule_malformed');
      if (name === 'BYDAY') {
        const seen = new Map<string, ByDayEntry>();
        for (const v of value) {
          if (typeof v !== 'string') return bad('rrule_malformed');
          const e = parseByDay(v);
          if (e === null) return bad('rrule_malformed');
          // WEEKLY uses only the weekday of an entry; two entries on one weekday make ical.js throw
          // "Same occurrence found twice". Iterating the plain weekday once is exactly what ical.js means by them.
          if (freq === 'WEEKLY') {
            const name2 = DOW_NAMES[e.dow - 1]!;
            seen.set(name2, { raw: name2, plain: true, pos: 0, dow: e.dow });
            continue;
          }
          seen.set(v, e);
        }
        byday = [...seen.values()].sort((a, b) => mod(a.dow - wkst, 7) - mod(b.dow - wkst, 7) || a.pos - b.pos || (a.raw < b.raw ? -1 : 1));
        continue;
      }
      const range = NUMERIC_PARTS[name];
      if (range === undefined) return bad('rrule_unsupported');
      const nums = new Set<number>();
      for (const v of value) {
        if (!isIntIn(v, range[0], range[1])) return bad('rrule_malformed');
        nums.add(v);
      }
      lists[name] = [...nums].sort((a, b) => a - b);
    }
    const L = (n: string): number[] => lists[n] ?? [];
    const rule = {
      freq: freq as RuleFreq, interval, count, until, untilYear, wkst, byday,
      bymonthday: L('BYMONTHDAY'), bymonth: L('BYMONTH'), byyearday: L('BYYEARDAY'), byweekno: L('BYWEEKNO'),
      bysetpos: L('BYSETPOS'), byhour: L('BYHOUR'), byminute: L('BYMINUTE'), bysecond: L('BYSECOND'),
    };
    if (rule.byday.length > RRULE_BYDAY_MAX || rule.bysetpos.length > RRULE_BYSETPOS_MAX || rule.byyearday.length > RRULE_BYYEARDAY_MAX) {
      return bad('rrule_too_large');
    }
    if (combos(rule) > RRULE_TIME_COMBINATIONS_MAX) return bad('rrule_too_large');
    const key = [
      rule.freq, `I${interval}`, `W${wkst}`, `D${byday.map((e) => e.raw).join(',')}`, `MD${rule.bymonthday.join(',')}`,
      `M${rule.bymonth.join(',')}`, `YD${rule.byyearday.join(',')}`, `WN${rule.byweekno.join(',')}`, `SP${rule.bysetpos.join(',')}`,
      `H${rule.byhour.join(',')}`, `MI${rule.byminute.join(',')}`, `S${rule.bysecond.join(',')}`,
    ].join(';');
    return { ok: true, rule: { ...rule, key } };
  } catch {
    return bad('rrule_malformed');
  }
}

/** Candidates per day from the time parts (each list defaults to the DTSTART value). */
function combos(r: Pick<NormalizedRule, 'byhour' | 'byminute' | 'bysecond'>): number {
  return Math.max(1, r.byhour.length) * Math.max(1, r.byminute.length) * Math.max(1, r.bysecond.length);
}

/** The data to re-build the normalised rule with ICAL.Recur.fromData (lists sorted; UNTIL passed through). */
export function recurData(rule: NormalizedRule): Record<string, unknown> {
  const d: Record<string, unknown> = { freq: rule.freq, interval: rule.interval, wkst: rule.wkst };
  if (rule.count !== null) d.count = rule.count;
  if (rule.until !== null) d.until = rule.until;
  const put = (k: string, v: readonly (number | string)[]): void => {
    if (v.length > 0) d[k] = [...v];
  };
  put('byday', rule.byday.map((e) => e.raw));
  put('bymonthday', rule.bymonthday);
  put('bymonth', rule.bymonth);
  put('byyearday', rule.byyearday);
  put('byweekno', rule.byweekno);
  put('bysetpos', rule.bysetpos);
  put('byhour', rule.byhour);
  put('byminute', rule.byminute);
  put('bysecond', rule.bysecond);
  return d;
}

// ---------------------------------------------------------------------------------------------
// Shapes

const has = (a: readonly unknown[]): boolean => a.length > 0;

/**
 * Start-independent structural problems: parts this guard does not model, or that ical.js 2.2.1 rejects (its
 * constructor throws) or never evaluates sensibly. Null when the shape is modelled.
 */
export function shapeProblem(r: NormalizedRule): UnsafeReason | null {
  if (has(r.byweekno)) return 'rrule_unsupported';                       // WEEKLY jumps oddly, DAILY needs weekNumber, YEARLY branches unimplemented
  const time = has(r.byhour) || has(r.byminute) || has(r.bysecond);
  const day = has(r.byday) || has(r.bymonthday) || has(r.bymonth) || has(r.byyearday) || has(r.bysetpos);
  switch (r.freq) {
    case 'SECONDLY':
    case 'MINUTELY':
    case 'HOURLY': {
      // Only time parts finer than FREQ (they expand); anything else is a filter over seconds, minutes or hours.
      if (day) return 'rrule_unsupported';
      if (r.freq === 'SECONDLY' && time) return 'rrule_unsupported';
      if (r.freq === 'MINUTELY' && (has(r.byhour) || has(r.byminute))) return 'rrule_unsupported';
      if (r.freq === 'HOURLY' && has(r.byhour)) return 'rrule_unsupported';
      return null;
    }
    case 'DAILY':
      if (has(r.byyearday)) return 'rrule_unsupported';                    // ical.js throws
      return null;
    case 'WEEKLY':
      if (has(r.byyearday) || has(r.bymonthday)) return 'rrule_unsupported'; // ical.js throws
      return null;
    case 'MONTHLY':
      if (has(r.byyearday)) return 'rrule_unsupported';                    // ical.js throws
      if (r.byday.some((e) => Math.abs(e.pos) >= 6)) return 'rrule_unsupported'; // ical.js throws "Malformed values in BYDAY part"
      return null;
    case 'YEARLY':
      if (has(r.byyearday) && (has(r.bymonth) || has(r.bymonthday))) return 'rrule_unsupported'; // ical.js throws
      return null;
    default:
      return 'rrule_malformed';
  }
}

// ---------------------------------------------------------------------------------------------
// Cost units. One unit ≈ 1 µs of ical.js 2.2.1 work (warm, Node 22). Measured: one iteration of next()'s loop (next_*
// bookkeeping + check_contracting_rules) ≈ 4.9 µs; one increment_monthday iteration ≈ 0.16 µs; one BYDAY entry
// evaluated for one day ≈ 0.9 µs; one candidate of expand_year_days ≈ 1–4 µs. The constants round up.

const U_STEP = 6;      // one iteration of next()'s loop
const U_DAY = 0.25;    // one iteration of increment_monthday (INTERVAL days are added one at a time)
const U_SCAN = 1.5;    // one BYDAY entry evaluated for one day (is_day_in_byday / nthWeekDay / isNthWeekDay)
const U_YEAR = 12;     // fixed part of expand_year_days
const U_CAND = 4;      // one candidate day produced or filtered by expand_year_days (Time objects, sorting)

/** The unit weights above, for tests that compare ical.js's real work with a plan. */
export const RRULE_COST_UNITS = Object.freeze({ step: U_STEP, day: U_DAY, scan: U_SCAN, year: U_YEAR, candidate: U_CAND });

/** Our own work per occurrence (clone, exclusions, override lookup, time conversions), in units. */
export const RRULE_CALL_COST = 25;
/**
 * ical.js stepping work (units: constructor + the walk to the current position + one more call) one series may cost.
 * The number of occurrences stays capped separately (50,000 next() calls, unchanged), so a dense rule keeps that
 * floor: 50,000 daily steps are ≈ 312,500 units.
 */
export const RRULE_WALK_BUDGET = 400_000;
/** Work (units: stepping + RRULE_CALL_COST per occurrence) all recurring series of one listing may cost together. */
export const RRULE_LISTING_BUDGET = 4_000_000;

// ---------------------------------------------------------------------------------------------
// Analyses (cached)

type Analysis = { ok: true; gap: number; occ: number; init: number } | RuleRejection;

const cache = new Map<string, Analysis>();
let freshAnalyses = 0;

function cached(key: string, f: () => Analysis): Analysis {
  const hit = cache.get(key);
  if (hit !== undefined) {
    cache.delete(key);
    cache.set(key, hit);
    return hit;
  }
  freshAnalyses++;
  const v = f();
  cache.set(key, v);
  if (cache.size > RRULE_VERDICT_CACHE_MAX) {
    const oldest = cache.keys().next().value;
    if (oldest !== undefined) cache.delete(oldest);
  }
  return v;
}

/** Number of analyses computed (cache misses) since start-up; lets callers charge them to a budget. */
export function freshAnalysisCount(): number {
  return freshAnalyses;
}

/** Test mode (Vite/Vitest set `import.meta.env.MODE`; undefined in the wrangler bundle and under plain Node). */
function isTestMode(): boolean {
  return (import.meta as { env?: { MODE?: string } }).env?.MODE === 'test';
}

/** Test seam: forget cached analyses. A no-op outside test mode. */
export function __clearRuleCacheForTest(): void {
  if (!isTestMode()) return;
  cache.clear();
}

const ALL_WEEKDAYS = 0b1111_1110;   // bits 1..7
const ALL_MONTHDAYS = 0xffff_fffe;  // bits 1..31 (used with >>>)
const ALL_MONTHS = 0b1_1111_1111_1110;

function maskOf(values: readonly number[]): number {
  let m = 0;
  for (const v of values) m |= 1 << v;
  return m;
}

/** Largest gap (lattice steps, circular) between hits of a predicate along `period` steps; 0 when it never hits. */
function circularGap(period: number, hit: (k: number) => boolean): { gap: number; hits: number } {
  let first = -1;
  let last = -1;
  let gap = 0;
  let hits = 0;
  for (let k = 0; k < period; k++) {
    if (!hit(k)) continue;
    hits++;
    if (first < 0) first = k;
    else gap = Math.max(gap, k - last);
    last = k;
  }
  if (hits === 0) return { gap: 0, hits: 0 };
  return { gap: Math.max(gap, period - last + first), hits };
}

/** DAILY: filters over the day lattice DTSTART + k·INTERVAL (days). */
function analyseDaily(r: NormalizedRule, startDay: number): Analysis {
  const wd = has(r.byday) ? maskOf(r.byday.filter((e) => e.plain).map((e) => e.dow)) : ALL_WEEKDAYS;
  const md = has(r.bymonthday) ? maskOf(r.bymonthday.filter((v) => v > 0)) >>> 0 : ALL_MONTHDAYS;
  const mo = has(r.bymonth) ? maskOf(r.bymonth) : ALL_MONTHS;
  if (wd === 0 || md === 0) return { ok: false, reason: 'rrule_unsatisfiable' };
  if (wd === ALL_WEEKDAYS && md === ALL_MONTHDAYS && mo === ALL_MONTHS) return { ok: true, gap: 1, occ: 1, init: 0 };
  const g = gcd(r.interval, CYCLE_DAYS);
  const step = r.interval % CYCLE_DAYS;
  const start = mod(startDay - BASE_DAY, CYCLE_DAYS);
  const key = `D|${r.key}|${start % g}`;
  return cached(key, () => {
    const t = cycleDays();
    let idx = start % g;   // the gap is the same for every member of the residue class
    const res = circularGap(CYCLE_DAYS / g, () => {
      const i = idx;
      idx += step;
      if (idx >= CYCLE_DAYS) idx -= CYCLE_DAYS;
      return ((wd >> t.wd[i]!) & 1) === 1 && ((md >>> t.day[i]!) & 1) === 1 && ((mo >> t.month[i]!) & 1) === 1;
    });
    if (res.hits === 0) return { ok: false, reason: 'rrule_unsatisfiable' };
    return { ok: true, gap: res.gap, occ: 1, init: 0 };
  });
}

/** WEEKLY with BYMONTH: weeks W0 + k·INTERVAL; a week certainly matches when all 7 of its days are in BYMONTH months. */
function analyseWeekly(r: NormalizedRule, startDay: number): Analysis {
  if (!has(r.bymonth)) return { ok: true, gap: 1, occ: 1, init: 0 };
  const mo = maskOf(r.bymonth);
  const weekStart = startDay - mod(weekdayOfDayNumber(startDay) - r.wkst, 7);
  const g = gcd(r.interval, CYCLE_WEEKS);
  const step = (7 * r.interval) % CYCLE_DAYS;
  const start = mod(weekStart - BASE_DAY, CYCLE_DAYS);
  const cls = start % (7 * g);
  const key = `W|${r.key}|${cls}`;
  return cached(key, () => {
    const t = cycleDays();
    let idx = cls;
    const res = circularGap(CYCLE_WEEKS / g, () => {
      const i = idx;
      idx += step;
      if (idx >= CYCLE_DAYS) idx -= CYCLE_DAYS;
      for (let j = 0; j < 7; j++) {
        let p = i + j;
        if (p >= CYCLE_DAYS) p -= CYCLE_DAYS;
        if (((mo >> t.month[p]!) & 1) === 0) return false;
      }
      return true;
    });
    // No week entirely inside the months: the guard cannot prove termination (conservative).
    if (res.hits === 0) return { ok: false, reason: 'rrule_unsatisfiable' };
    return { ok: true, gap: res.gap, occ: 1, init: 0 };
  });
}

/** The ical.js normalisation of BYMONTHDAY for a month of `dim` days (normalizeByMonthDayRules). */
function normalizedMonthDays(values: readonly number[], dim: number): number[] {
  const out = new Set<number>();
  for (const v of values) {
    if (v === 0 || Math.abs(v) > dim) continue;
    out.add(v < 0 ? dim + v + 1 : v);
  }
  return [...out].sort((a, b) => a - b);
}

/** Occurrences ical.js produces in month (y, m) of a MONTHLY rule (steady state); 0 = an invalid month. */
function monthOccurrences(r: NormalizedRule, y: number, m: number, startDayOfMonth: number): number {
  const dim = daysInMonthIcal(m, y);
  const byday = has(r.byday);
  const bmd = has(r.bymonthday);
  if (byday && bmd) {
    // _byDayAndMonthDay: a normalised month day that is the pos-th weekday of some entry.
    let n = 0;
    for (const d of normalizedMonthDays(r.bymonthday, dim)) {
      const wd = weekdayIcal(y, m, d);
      if (r.byday.some((e) => (e.pos === 0 && e.dow === wd) || nthWeekDayIcal(y, m, e.dow, e.pos) === d)) n++;
    }
    return n;
  }
  if (byday) {
    const days: number[] = [];
    for (let d = 1; d <= dim; d++) if (isDayInBydayIcal(r.byday, y, m, d)) days.push(d);
    if (!has(r.bysetpos)) return days.length;
    const total = days.length;
    let n = 0;
    days.forEach((d, i) => {
      const k = i + 1;
      // A new month is entered at day 1 and day 1 is only checked against position 1 (next_month).
      if (d === 1 ? r.bysetpos.includes(1) : r.bysetpos.includes(k) || r.bysetpos.includes(k - total - 1)) n++;
    });
    return n;
  }
  if (bmd) return normalizedMonthDays(r.bymonthday, dim).length;
  return startDayOfMonth <= dim ? 1 : 0;
}

/** Whether ical.js's MONTHLY constructor finds a month where the pos-th weekday (|pos| = 5) exists. */
function fifthFits(y: number, m: number, e: ByDayEntry): boolean {
  const d = nthWeekDayIcal(y, m, e.dow, e.pos);
  return d >= 1 && d <= daysInMonthIcal(m, y);
}

/** MONTHLY: visited months (DTSTART month + k·INTERVAL, or every BYMONTH month of every year). */
function analyseMonthly(r: NormalizedRule, start: WallTime): Analysis {
  const months = has(r.bymonth) ? r.bymonth : null;
  const g = months === null ? gcd(r.interval, CYCLE_MONTHS) : 1;
  const mi0 = start.year * 12 + (start.month - 1);
  const cls = months === null ? mod(mi0 - BASE_YEAR * 12, CYCLE_MONTHS) : mod(start.year - BASE_YEAR, CYCLE_YEARS) * 12 + start.month - 1;
  const fifths = r.byday.filter((e) => Math.abs(e.pos) === 5);
  const plain = !has(r.byday) && !has(r.bymonthday);
  const key = `M|${r.key}|${cls}|${plain ? start.day : 0}`;
  return cached(key, () => {
    // Steady state: one full 400-year period of visits from the DTSTART month.
    const visits = months === null ? CYCLE_MONTHS / g : CYCLE_YEARS * months.length;
    const ym = (v: number): [number, number] => {
      if (months === null) {
        const mi = mi0 + v * r.interval;
        return [Math.floor(mi / 12), mod(mi, 12) + 1];
      }
      return [start.year + Math.floor(v / months.length), months[v % months.length]!];
    };
    const memo = new Map<string, number>();
    let maxOcc = 0;
    const res = circularGap(visits, (v) => {
      const [y, m] = ym(v);
      const k = `${daysInMonthIcal(m, y)}|${weekdayIcal(y, m, 1)}`;
      let n = memo.get(k);
      if (n === undefined) {
        n = monthOccurrences(r, y, m, start.day);
        memo.set(k, n);
      }
      if (n > maxOcc) maxOcc = n;
      return n > 0;
    });
    if (res.hits === 0) return { ok: false, reason: 'rrule_unsatisfiable' };
    const both = has(r.byday) && has(r.bymonthday);
    if (res.gap >= (both ? 48 : RRULE_MONTH_GAP_MAX)) return { ok: false, reason: 'rrule_sparse' };
    // Constructor: each ±5 entry searches (without bound) for a month holding that weekday.
    let init = 0;
    for (const e of fifths) {
      let found = -1;
      const limit = visits + (months === null ? 1 : months.length) + 1;
      for (let v = 0; v < limit; v++) {
        const [y, m] = v === 0 ? [start.year, start.month] : ym(v - 1);
        if (fifthFits(y, m, e)) {
          found = v;
          break;
        }
      }
      if (found < 0) return { ok: false, reason: 'rrule_unsatisfiable' };
      init += (found + (months === null ? 1 : months.length) + 2) * 8 * U_SCAN;
    }
    return { ok: true, gap: res.gap, occ: Math.max(1, maxOcc), init };
  });
}

/** Per-year result of ical.js expand_year_days (constructor semantics: raw BY lists). */
function yearCandidates(r: NormalizedRule, y: number, start: WallTime): number {
  const D = has(r.byday);
  const MD = has(r.bymonthday);
  const MO = has(r.bymonth);
  const YD = has(r.byyearday);
  const leap = isLeapIcal(y) ? 1 : 0;
  if (!D && !YD) {
    if (MO && MD) return r.bymonth.length * r.bymonthday.length;
    if (MO) return r.bymonth.length;
    if (MD) return r.bymonthday.length;
    return 1;
  }
  if (YD && !D) return r.byyearday.length;
  const byDayDoys = (): number[] => {
    const startDow = weekdayIcal(y, 1, 1);
    const endDow = weekdayIcal(y, 12, 31);
    const endYearDay = DIYPM[leap]![12]!;
    const out: number[] = [];
    for (const e of r.byday) {
      if (e.pos === 0) {
        for (let doy = ((e.dow + 7 - startDow) % 7) + 1; doy <= endYearDay; doy += 7) out.push(doy);
      } else if (e.pos > 0) {
        const first = e.dow >= startDow ? e.dow - startDow + 1 : e.dow - startDow + 8;
        out.push(first + (e.pos - 1) * 7);
      } else {
        const last = e.dow <= endDow ? endYearDay - endDow + e.dow : endYearDay - endDow + e.dow - 7;
        out.push(last - (-e.pos - 1) * 7);
      }
    }
    return out;
  };
  if (YD) {
    const expanded = new Set(byDayDoys());
    const diy = DIYPM[leap]![12]!;
    let n = 0;
    for (const v of r.byyearday) if (expanded.has(v < 0 ? v + diy + 1 : v)) n++;
    return n;
  }
  if (MD) {
    let n = 0;
    for (const doy of byDayDoys()) {
      const [, mm, dd] = fromDayOfYear(doy, y);
      if (r.bymonthday.includes(dd) && (!MO || r.bymonth.includes(mm))) n++;
    }
    return n;
  }
  if (!MO) return byDayDoys().length;
  // BYDAY + BYMONTH (+ BYSETPOS)
  let n = 0;
  for (const m of r.bymonth) {
    const dim = daysInMonthIcal(m, y);
    if (has(r.bysetpos)) {
      const days: number[] = [];
      for (let d = 1; d <= dim; d++) if (isDayInBydayIcal(r.byday, y, m, d)) days.push(d);
      for (let i = 0; i < days.length; i++) if (r.bysetpos.includes(i + 1) || r.bysetpos.includes(i - days.length)) n++;
      continue;
    }
    const firstDow = weekdayIcal(y, m, 1);
    const lastDow = weekdayIcal(y, m, dim);
    for (const e of r.byday) {
      const firstMatch = ((e.dow + 7 - firstDow) % 7) + 1;
      const lastMatch = dim - ((lastDow + 7 - e.dow) % 7);
      if (e.pos === 0) n += Math.floor((dim - firstMatch) / 7) + 1;
      else if (e.pos > 0) n += firstMatch + (e.pos - 1) * 7 <= dim ? 1 : 0;
      else n += lastMatch + (e.pos + 1) * 7 > 0 ? 1 : 0;
    }
  }
  void start;
  return n;
}

/** ical.js's per-year arithmetic depends only on these (weekday pattern, month lengths, neighbours' lengths). */
function yearTypeKey(y: number): string {
  return `${weekdayIcal(y, 1, 1)}${isLeapGregorian(y) ? 1 : 0}${isLeapIcal(y - 1) ? 1 : 0}${isLeapIcal(y) ? 1 : 0}${isLeapIcal(y + 1) ? 1 : 0}`;
}

/** YEARLY: years DTSTART.year + k·INTERVAL, evaluated with ical.js's own (Julian ≤ 1752) arithmetic. */
function analyseYearly(r: NormalizedRule, start: WallTime): Analysis {
  const g = gcd(r.interval, CYCLE_YEARS);
  const period = CYCLE_YEARS / g;
  const pre = start.year < FIRST_GREGORIAN_YEAR ? Math.ceil((FIRST_GREGORIAN_YEAR - start.year) / r.interval) : 0;
  const cls = pre > 0 ? `p${start.year}` : `${mod(start.year - BASE_YEAR, CYCLE_YEARS)}`;
  const key = `Y|${r.key}|${cls}`;
  return cached(key, () => {
    const memo = new Map<string, number>();
    const steps = pre + 2 * period + 1;
    let first = -1;
    let last = -1;
    let gap = 0;
    let maxOcc = 0;
    for (let k = 0; k < steps; k++) {
      const y = start.year + k * r.interval;
      const tk = yearTypeKey(y);
      let n = memo.get(tk);
      if (n === undefined) {
        n = yearCandidates(r, y, start);
        memo.set(tk, n);
      }
      if (n === 0) continue;
      if (n > maxOcc) maxOcc = n;
      if (first < 0) first = k;
      else gap = Math.max(gap, k - last);
      last = k;
    }
    if (first < 0) return { ok: false, reason: 'rrule_unsatisfiable' };
    if (gap === 0) gap = 1;
    if (gap > RRULE_YEAR_GAP_MAX || first > RRULE_YEAR_GAP_MAX) return { ok: false, reason: 'rrule_sparse' };
    return { ok: true, gap, occ: Math.max(1, maxOcc), init: first };
  });
}

// ---------------------------------------------------------------------------------------------
// Plans

function validStart(s: WallTime): boolean {
  return isIntIn(s.year, MIN_YEAR, MAX_YEAR) && isIntIn(s.month, 1, 12) && isIntIn(s.day, 1, daysInMonthIcal(s.month, s.year))
    && isIntIn(s.hour, 0, 23) && isIntIn(s.minute, 0, 59) && isIntIn(s.second, 0, 60) && typeof s.isDate === 'boolean';
}

function dayNumberOf(t: WallTime): number {
  return dayNumber(t.year, t.month, t.day);
}

/** Whether the rule filters days at all (as opposed to producing every lattice point). */
function hasDayFilter(r: NormalizedRule): boolean {
  switch (r.freq) {
    case 'DAILY': return has(r.byday) || has(r.bymonthday) || has(r.bymonth);
    case 'WEEKLY': return has(r.bymonth);
    case 'MONTHLY': return has(r.byday) || has(r.bymonthday);
    default: return false;
  }
}

/**
 * The work bounds for iterating `rule` from `start`, or why it must not be iterated. Cached per rule and DTSTART class;
 * the cost of a fresh analysis is bounded (one pass over at most 146,097 lattice points).
 */
export function planRule(rule: NormalizedRule, start: WallTime): RulePlan | RuleRejection {
  const bad = (reason: UnsafeReason): RuleRejection => ({ ok: false, reason });
  if (!validStart(start)) return bad('rrule_start');
  const shape = shapeProblem(rule);
  if (shape !== null) return bad(shape);
  const C = combos(rule);
  const timeParts = has(rule.byhour) || has(rule.byminute) || has(rule.bysecond);
  if (start.isDate && (timeParts || rule.freq === 'SECONDLY' || rule.freq === 'MINUTELY' || rule.freq === 'HOURLY')) return bad('rrule_unsupported');
  // Before 1753 ical.js's calendar is not the Gregorian cycle analysed here; only filter-free shapes are exempt
  // (YEARLY is evaluated year by year with ical.js's own arithmetic and needs no exemption).
  if (start.year < FIRST_GREGORIAN_YEAR && rule.freq !== 'YEARLY') {
    if (hasDayFilter(rule) || (rule.freq === 'MONTHLY' && start.day > 28)) return bad('rrule_start');
  }
  const I = rule.interval;
  const startDay = dayNumberOf(start);
  let plan: Omit<RulePlan, 'ok' | 'rule'>;
  switch (rule.freq) {
    case 'SECONDLY':
    case 'MINUTELY':
    case 'HOURLY': {
      const unit = rule.freq === 'SECONDLY' ? 1 : rule.freq === 'MINUTELY' ? 60 : 3600;
      const carryDays = Math.floor((I * unit) / 86_400) + 1;
      const stepCost = U_STEP * C + U_DAY * carryDays;
      const startSec = startDay * 86_400 + start.hour * 3600 + start.minute * 60 + start.second;
      plan = {
        initCost: 4 * U_STEP,
        perCall: 2 * (C + 1) * stepCost,
        walkCost: (p) => {
          const sec = dayNumberOf(p) * 86_400 + p.hour * 3600 + p.minute * 60 + p.second;
          return (Math.floor(Math.max(0, sec - startSec) / (unit * I)) + 2) * stepCost;
        },
        gap: 1,
      };
      break;
    }
    case 'DAILY': {
      const a = analyseDaily(rule, startDay);
      if (!a.ok) return a;
      const dayCost = U_STEP * C + U_DAY * I;
      plan = {
        initCost: 4 * U_STEP,
        perCall: 2 * (a.gap + 1) * dayCost + 2 * U_STEP * C,
        walkCost: (p) => (Math.floor(Math.max(0, dayNumberOf(p) - startDay) / I) + 2) * dayCost,
        gap: a.gap,
      };
      break;
    }
    case 'WEEKLY': {
      const a = analyseWeekly(rule, startDay);
      if (!a.ok) return a;
      const n = Math.max(1, rule.byday.length);
      // Each step may also skip BYDAY entries that fall into the previous year (next_weekday_by_week).
      const weekCost = (U_STEP * C + U_SCAN * n) * n + U_DAY * 7 * I;
      const weekStart = startDay - mod(weekdayOfDayNumber(startDay) - rule.wkst, 7);
      plan = {
        initCost: 4 * U_STEP + n,
        perCall: 2 * (a.gap + 1) * weekCost + 2 * U_STEP * C * n,
        walkCost: (p) => (Math.floor(Math.max(0, dayNumberOf(p) - weekStart + 7) / (7 * I)) + 2) * weekCost,
        gap: a.gap,
      };
      break;
    }
    case 'MONTHLY': {
      const a = analyseMonthly(rule, start);
      if (!a.ok) return a;
      const nD = rule.byday.length;
      const nMD = rule.bymonthday.length;
      const steps = (a.occ + 2) * C;   // steps that stay in one month: one per occurrence, one to leave, one spare
      // The first call may also walk the months of DTSTART's year that precede DTSTART: ical.js starts its BYMONTH
      // index at 0 whatever DTSTART's month is (or, without BYMONTH, the days of DTSTART's month before DTSTART).
      const transient = Math.max(1, rule.bymonth.length) * steps;
      let monthCost: number;
      let callCost: number;
      if (nD > 0 && nMD > 0) {
        // _byDayAndMonthDay scans up to 48 months per step (it throws after that).
        const scan = Math.min(48, a.gap + 1) * (nMD * (nD + 1) * U_SCAN + 4);
        monthCost = steps * (scan + U_STEP);
        callCost = 2 * (2 * C + transient) * (scan + U_STEP);
      } else if (nD > 0) {
        const count = has(rule.bysetpos) ? 31 * nD * U_SCAN : 0;
        const step = count + 31 * nD * U_SCAN + U_STEP + nD * U_SCAN;
        monthCost = 31 * nD * U_SCAN + steps * (count + U_STEP + nD * U_SCAN);
        callCost = 2 * ((a.gap + 2) * C + transient) * step;
      } else {
        const step = U_STEP + nMD + 2;
        monthCost = steps * step;
        callCost = 2 * ((a.gap + 2) * C + transient) * step;
      }
      const spanMonths = (p: WallTime): number => Math.max(0, (p.year - start.year) * 12 + (p.month - start.month));
      const byMonth = has(rule.bymonth);
      plan = {
        initCost: a.init + 48 * (nMD * (nD + 1) + 4) + 16 * U_STEP,
        perCall: callCost,
        walkCost: (p) => ((byMonth ? spanMonths(p) + 12 : Math.floor(spanMonths(p) / I)) + 2) * monthCost,
        gap: a.gap,
      };
      break;
    }
    case 'YEARLY': {
      const a = analyseYearly(rule, start);
      if (!a.ok) return a;
      const nD = rule.byday.length;
      const nMO = Math.max(1, rule.bymonth.length);
      const nMD = rule.bymonthday.length;
      // expand_year_days: candidates generated (a BYDAY entry expands to ≤ 53 days of the year, or to ≤ 5 per BYMONTH
      // month; BYSETPOS evaluates every BYDAY entry for every day of every BYMONTH month), then filters, then a sort.
      let candidates: number;
      if (nD === 0) candidates = nMO * Math.max(1, nMD) + rule.byyearday.length;
      else if (has(rule.bymonth) && !has(rule.bymonthday)) candidates = nMO * nD * 6;
      else candidates = 53 * nD * (has(rule.bymonthday) ? 2 : 1) + rule.byyearday.length;
      const setposScan = nD > 0 && has(rule.bymonth) && has(rule.bysetpos) && !has(rule.bymonthday) ? nMO * 31 * (nD + 1) * U_SCAN : 0;
      const yearCost = U_YEAR + U_CAND * candidates + setposScan + nMD + 4 * a.occ;
      const daysCost = a.occ * U_STEP * C;
      // Branches with BYMONTHDAY re-normalise it after every year, so emptiness can differ from the constructor's:
      // ical.js's own bound (28 empty years per call) applies.
      const emptyYears = has(rule.bymonthday) ? RRULE_YEAR_GAP_MAX : a.gap;
      plan = {
        initCost: (a.init + 5) * yearCost,
        perCall: 2 * (daysCost + (emptyYears + 1) * (yearCost + U_STEP * C)),
        walkCost: (p) => (Math.floor(Math.max(0, p.year - start.year) / I) + 2) * (yearCost + daysCost),
        gap: a.gap,
      };
      break;
    }
    default:
      return bad('rrule_malformed');
  }
  if (plan.perCall > RRULE_PER_CALL_MAX) return bad('rrule_sparse');
  if (plan.initCost > RRULE_INIT_MAX) return bad('rrule_sparse');
  return { ok: true, rule, ...plan };
}

/**
 * Start-independent satisfiability: false when NO DTSTART could ever give this rule an occurrence (e.g. "every
 * February 30th"), whatever INTERVAL does. Used to reject a rule before a start is known.
 */
export function everSatisfiable(rule: NormalizedRule): boolean {
  const one: NormalizedRule = { ...rule, interval: 1, key: `${rule.key}|any` };
  const probe: WallTime = { year: BASE_YEAR, month: 1, day: 1, hour: 0, minute: 0, second: 0, isDate: false };
  const p = planRule(one, probe);
  return p.ok || p.reason !== 'rrule_unsatisfiable';
}

// ---------------------------------------------------------------------------------------------
// VTIMEZONE observances

/** A BYHOUR, BYMINUTE or BYSECOND that only repeats the observance's own DTSTART (Lotus Notes writes them): it changes nothing. */
const repeats = (list: readonly number[], own: number): boolean => list.length === 0 || (list.length === 1 && list[0] === own);

/** Shapes real VTIMEZONEs use: YEARLY, INTERVAL 1, BYMONTH plus one BYDAY and/or a short BYMONTHDAY list, or none of the
 *  three (the DTSTART's own date every year); a time of day only when it is the DTSTART's. */
function timezoneShapeOk(r: NormalizedRule, start: WallTime): boolean {
  const day = r.bymonth.length === 0 ? r.byday.length === 0 && r.bymonthday.length === 0
    : r.bymonth.length <= 2 && r.byday.length <= 1 && r.bymonthday.length <= 7;
  return r.freq === 'YEARLY' && r.interval === 1 && day && !has(r.bysetpos) && !has(r.byyearday) && !has(r.byweekno)
    && repeats(r.byhour, start.hour) && repeats(r.byminute, start.minute) && repeats(r.bysecond, start.second);
}

/**
 * Upper bound (units) on ical.js expanding one VTIMEZONE observance RRULE from its DTSTART up to `coverYear` (ical.js
 * iterates observances without any cap whenever a time in that zone is converted), or why it must not be registered.
 */
export function timezoneRuleCost(recur: unknown, start: WallTime, coverYear: number): { ok: true; cost: number } | RuleRejection {
  const n = normalizeRecur(recur);
  if (!n.ok) return n;
  if (!timezoneShapeOk(n.rule, start)) return { ok: false, reason: 'rrule_unsupported' };
  const p = planRule(n.rule, start);
  if (!p.ok) return p;
  const endYear = Math.min(n.rule.untilYear ?? Number.POSITIVE_INFINITY, coverYear) + 1;
  let cost = p.initCost + p.perCall + p.walkCost({ year: Math.max(start.year, endYear), month: 1, day: 1, hour: 0, minute: 0, second: 0, isDate: false });
  if (n.rule.count !== null && n.rule.count > 0) cost = Math.min(cost, p.initCost + (n.rule.count + 1) * p.perCall);
  return { ok: true, cost };
}

/** For tests: the weekday names in ical.js numbering order. */
export const __DOW_NAMES_FOR_TEST: readonly string[] = DOW_NAMES;
