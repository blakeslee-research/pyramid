// D-1: the recurrence-rule guard (src/calendar/rrule-safety.ts) and the paths that rely on it.
//
// ical.js 2.2.1 loops without bound inside ONE RecurIterator.next() call when a rule's BY-parts never (or rarely)
// match, and its YEARLY/MONTHLY constructors search without a useful bound. Nothing in this file can hang because of
// that: every test that hands a rule to ical.js WITHOUT the guard does so under an operation sentinel (wrappers on
// RecurIterator's prototype that throw past a budget), and the property test runs accepted rules under the same
// sentinel, so a guard regression fails fast instead of stalling the run.
import ICAL from 'ical.js';
import { afterEach, describe, expect, it } from 'vitest';
import {
  dayNumber, daysInMonthIcal, everSatisfiable, isLeapIcal, normalizeRecur, planRule, recurData, RRULE_COST_UNITS, RRULE_INIT_MAX,
  RRULE_PER_CALL_MAX, shapeProblem, timezoneRuleCost, weekdayIcal, type NormalizedRule, type RulePlan, type WallTime,
} from '../../../src/protocols/ical/rrule-safety';
import {
  expandInWindow, findInstance, masterOccurrence, newExpansionBudget, newZoneBudget, parseIcs, wallOf, withZones, type Occurrence,
} from '../../../src/protocols/ical/recurrence';
import { validateRrule } from '../../../src/protocols/ical/ical-map';
import { zoneGenerationCount } from '../../../src/protocols/ical/vtimezone';
import { BridgeError } from '../../../src/core/errors';
import { CAL, calendarBed, rejectsWith } from '../../fixtures/dav/calendar/setup';
import { ACCEPTED_RULES, REJECTED_RULES, vcalendar, vevent, type CorpusRule } from '../../fixtures/ical/rrule-corpus';
import { PLAIN } from '../../fixtures/ical/events';

// ---------------------------------------------------------------------------------------------
// Helpers

/** Parses a rule exactly as the read path does: an RRULE property of a VEVENT inside parsed iCalendar text. */
function parsed(rule: string, dtstart: string): { recur: unknown; start: ICAL.Time } {
  const root = parseIcs(vcalendar(vevent(['UID:x', `DTSTART${/T/.test(dtstart) ? '' : ';VALUE=DATE'}:${dtstart}`, `RRULE:${rule}`])));
  const ev = root.getFirstSubcomponent('vevent')!;
  return { recur: ev.getFirstPropertyValue('rrule'), start: ev.getFirstPropertyValue('dtstart') as ICAL.Time };
}

function verdict(c: Pick<CorpusRule, 'rule' | 'dtstart'>): RulePlan | { ok: false; reason: string } {
  const { recur, start } = parsed(c.rule, c.dtstart);
  const n = normalizeRecur(recur);
  return n.ok ? planRule(n.rule, wallOf(start)) : n;
}

function rule(text: string): NormalizedRule {
  const n = normalizeRecur(ICAL.Recur.fromString(text));
  if (!n.ok) throw new Error(`not normalisable: ${text} (${n.reason})`);
  return n.rule;
}

type Proto = Record<string, (...a: unknown[]) => unknown>;
const proto = (ICAL as unknown as { RecurIterator: { prototype: Proto } }).RecurIterator.prototype;

/**
 * Counts ical.js's internal work and throws past `limit` (weighted with the guard's own unit weights), so a rule that
 * loops inside one call ends the test with an error instead of hanging it.
 */
function sentinel(limit: number) {
  const ops = { checks: 0, months: 0, years: 0, dayIncs: 0 };
  const weighted = (): number => ops.checks * RRULE_COST_UNITS.step + ops.dayIncs * RRULE_COST_UNITS.day + ops.years * RRULE_COST_UNITS.year + ops.months;
  const saved: [string, (...a: unknown[]) => unknown][] = [];
  const wrap = (name: string, count: (a: unknown[]) => void): void => {
    const orig = proto[name]!;
    saved.push([name, orig]);
    proto[name] = function wrapped(this: unknown, ...a: unknown[]): unknown {
      count(a);
      if (weighted() > limit) throw new Error('operation sentinel');
      return orig.apply(this, a);
    };
  };
  wrap('check_contracting_rules', () => { ops.checks++; });
  wrap('increment_month', () => { ops.months++; });
  wrap('expand_year_days', () => { ops.years++; });
  wrap('increment_monthday', (a) => { ops.dayIncs += Number(a[0]) || 0; });
  return {
    ops, weighted,
    reset(): void { ops.checks = 0; ops.months = 0; ops.years = 0; ops.dayIncs = 0; },
    restore(): void { for (const [name, orig] of saved) proto[name] = orig; },
  };
}
const isSentinel = (e: unknown): boolean => e instanceof Error && e.message === 'operation sentinel';

let active: ReturnType<typeof sentinel> | null = null;
afterEach(() => {
  active?.restore();
  active = null;
});

const W = (year: number, month: number, day: number, hour = 0, minute = 0, second = 0, isDate = false): WallTime => ({ year, month, day, hour, minute, second, isDate });

// ---------------------------------------------------------------------------------------------

describe('calendar arithmetic mirrors ical.js 2.2.1 exactly', () => {
  it('weekdays (Zeller), leap years (Julian up to 1752) and month lengths agree with ICAL.Time for 1600-2400', () => {
    const mismatches: string[] = [];
    for (let y = 1600; y <= 2400; y += 1) {
      if (isLeapIcal(y) !== ICAL.Time.isLeapYear(y)) mismatches.push(`leap ${y}`);
      for (let m = 1; m <= 12; m++) {
        if (daysInMonthIcal(m, y) !== ICAL.Time.daysInMonth(m, y)) mismatches.push(`dim ${y}-${m}`);
        for (const d of [1, 13, 28, daysInMonthIcal(m, y)]) {
          const t = ICAL.Time.fromData({ year: y, month: m, day: d, isDate: true });
          if (weekdayIcal(y, m, d) !== t.dayOfWeek()) mismatches.push(`wd ${y}-${m}-${d}`);
        }
      }
    }
    expect(mismatches).toEqual([]);
    expect(dayNumber(1970, 1, 1)).toBe(0);
    for (const [y, m, d] of [[2026, 11, 11], [2000, 2, 29], [1753, 1, 1], [2199, 12, 31]] as const) expect(dayNumber(y, m, d) * 86_400_000).toBe(Date.UTC(y, m - 1, d));
  });
});

describe('normalisation of a parsed RRULE', () => {
  it('sorts and de-duplicates lists, keeps UNTIL/COUNT, and gives equivalent rules one key', () => {
    const a = rule('FREQ=YEARLY;BYMONTH=6,3;BYMONTHDAY=15,1;BYDAY=FR,1MO');
    const b = rule('FREQ=YEARLY;BYDAY=1MO,FR;BYMONTHDAY=1,15;BYMONTH=3,6');
    expect(a.bymonth).toEqual([3, 6]);
    expect(a.bymonthday).toEqual([1, 15]);
    expect(a.key).toBe(b.key);
    expect(recurData(a)).toMatchObject({ freq: 'YEARLY', bymonth: [3, 6], bymonthday: [1, 15] });
    expect(rule('FREQ=DAILY;COUNT=7').count).toBe(7);
  });

  it('reads BYDAY the way ical.js does: one digit, sign lost for two-digit ordinals; WEEKLY uses the weekday only', () => {
    const y = rule('FREQ=YEARLY;BYDAY=20MO,-15FR,+3TU,-SU');
    expect(y.byday.map((e) => [e.raw, e.pos])).toEqual(expect.arrayContaining([['20MO', 0], ['-15FR', 5], ['+3TU', 3], ['-SU', 0]]));
    expect(y.byday.find((e) => e.raw === '-SU')!.plain).toBe(false);
    const w = rule('FREQ=WEEKLY;BYDAY=5SU,SU,+9SU,TU');
    expect(w.byday.map((e) => e.raw)).toEqual(['TU', 'SU']);   // one entry per weekday, in week order (WKST=MO)
  });

  it('rejects unknown parts, malformed values and lists over the caps', () => {
    const r = ICAL.Recur.fromString('FREQ=DAILY');
    expect(normalizeRecur({ ...r, rscale: 'CHINESE' })).toEqual({ ok: false, reason: 'rrule_unsupported' });
    expect(normalizeRecur(null)).toEqual({ ok: false, reason: 'rrule_malformed' });
    expect(normalizeRecur({ ...r, freq: 'FORTNIGHTLY' })).toEqual({ ok: false, reason: 'rrule_malformed' });
    expect(normalizeRecur({ ...r, parts: { BYMONTH: [] } })).toEqual({ ok: false, reason: 'rrule_malformed' });
    expect(normalizeRecur({ ...r, parts: { BYMONTH: [13] } })).toEqual({ ok: false, reason: 'rrule_malformed' });
    expect(normalizeRecur(ICAL.Recur.fromString('FREQ=DAILY;INTERVAL=10001'))).toEqual({ ok: false, reason: 'rrule_too_large' });
    expect(normalizeRecur(ICAL.Recur.fromString('FREQ=MONTHLY;BYDAY=1MO,2MO,3MO,4MO,1TU,2TU,3TU,4TU'))).toEqual({ ok: false, reason: 'rrule_too_large' });
    expect(normalizeRecur(ICAL.Recur.fromString('FREQ=DAILY;BYHOUR=1,2,3,4,5;BYMINUTE=0,10,20,30,40'))).toEqual({ ok: false, reason: 'rrule_too_large' });
  });
});

describe('verdicts for the corpus', () => {
  it.each(ACCEPTED_RULES.map((c) => [c.note, c] as const))('accepts %s', (_note, c) => {
    const v = verdict(c);
    expect(v.ok, `${c.rule} @${c.dtstart}: ${'reason' in v ? v.reason : ''}`).toBe(true);
    if (!v.ok) return;
    expect(v.perCall).toBeLessThanOrEqual(RRULE_PER_CALL_MAX);
    expect(v.initCost).toBeLessThanOrEqual(RRULE_INIT_MAX);
  });

  it.each(REJECTED_RULES.map((c) => [c.note, c] as const))('rejects %s', (_note, c) => {
    const v = verdict(c);
    expect(v.ok, `${c.rule} @${c.dtstart}`).toBe(false);
  });

  it('reports why: unsatisfiable, sparse, unsupported, too large, before 1753', () => {
    const reason = (r: string, d: string): string => { const v = verdict({ rule: r, dtstart: d }); return v.ok ? 'ok' : v.reason; };
    expect(reason('FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30', '20261103T100000Z')).toBe('rrule_unsatisfiable');
    expect(reason('FREQ=DAILY;INTERVAL=7;BYDAY=TU', '20261102T100000Z')).toBe('rrule_unsatisfiable');   // from a Monday
    expect(reason('FREQ=DAILY;INTERVAL=7;BYDAY=TU', '20261103T100000Z')).toBe('ok');                    // from a Tuesday
    expect(reason('FREQ=DAILY;BYMONTH=2;BYMONTHDAY=29;BYDAY=MO', '20260115T100000Z')).toBe('rrule_sparse');
    expect(reason('FREQ=WEEKLY;BYWEEKNO=20', '20260115T100000Z')).toBe('rrule_unsupported');
    expect(reason('FREQ=HOURLY;BYMONTH=2', '20260315T100000Z')).toBe('rrule_unsupported');
    expect(reason('FREQ=DAILY;BYDAY=MO', '17000101T100000Z')).toBe('rrule_start');   // Julian-era calendar in ical.js
    expect(reason('FREQ=DAILY', '17000101T100000Z')).toBe('ok');
    expect(reason('FREQ=MONTHLY;INTERVAL=48;BYDAY=5MO', '20250203T100000Z')).toBe('rrule_unsatisfiable');
    expect(reason('FREQ=MONTHLY;INTERVAL=48;BYDAY=5MO', '20240205T100000Z')).toBe('ok');   // leap Februaries
  });

  it('start-independent satisfiability (writes, before DTSTART is known)', () => {
    expect(everSatisfiable(rule('FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30'))).toBe(false);
    expect(everSatisfiable(rule('FREQ=YEARLY;BYMONTH=2;BYDAY=MO;BYSETPOS=10'))).toBe(false);
    expect(everSatisfiable(rule('FREQ=DAILY;INTERVAL=7;BYDAY=TU'))).toBe(true);   // satisfiable from a Tuesday
    expect(shapeProblem(rule('FREQ=WEEKLY;BYMONTHDAY=3'))).toBe('rrule_unsupported');
    expect(shapeProblem(rule('FREQ=MONTHLY;BYDAY=2TU'))).toBeNull();
  });
});

describe('witnesses: ical.js 2.2.1 really misbehaves on the rejected shapes (run WITHOUT the guard, under a sentinel)', () => {
  const witnessed = REJECTED_RULES.filter((c) => c.witness !== 'none');
  it.each(witnessed.map((c) => [`${c.witness}: ${c.note}`, c] as const))('%s', (_label, c) => {
    active = sentinel(120_000);
    const s = active;
    let tripped = false;
    try {
      const { recur, start } = parsed(c.rule, c.dtstart);
      const it = (recur as ICAL.Recur).iterator(start);
      for (let i = 0; i < 20; i++) if (!it.next()) break;
    } catch (e) {
      if (!isSentinel(e)) throw e;
      tripped = true;
    }
    // A loop or a constructor search hits the sentinel; a 'slow' rule spends thousands of steps in 20 calls.
    if (c.witness === 'slow') expect(tripped || s.weighted() > 20_000, `${c.rule}: ${s.weighted()}`).toBe(true);
    else expect(tripped, `${c.rule}: ${JSON.stringify(s.ops)}`).toBe(true);
  });
});

// ---------------------------------------------------------------------------------------------
// Property test

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const DAYS = ['MO', 'TU', 'WE', 'TH', 'FR', 'SA', 'SU'] as const;

/** Rule shapes across every FREQ and BY-part, with ordinary, sparse and contradictory values and odd starts. */
function generate(r: () => number): { rule: string; dtstart: string } {
  const pick = <T>(a: readonly T[]): T => a[Math.floor(r() * a.length)]!;
  const int = (lo: number, hi: number): number => lo + Math.floor(r() * (hi - lo + 1));
  const some = <T>(f: () => T, lo: number, hi: number): T[] => {
    const n = int(lo, hi);
    const s = new Set<T>();
    for (let i = 0; i < n * 4 && s.size < n; i++) s.add(f());
    return [...s];
  };
  const freq = r() < 0.15 ? pick(['SECONDLY', 'MINUTELY', 'HOURLY']) : pick(['DAILY', 'WEEKLY', 'MONTHLY', 'YEARLY']);
  const parts = [`FREQ=${freq}`];
  if (r() < 0.4) parts.push(`INTERVAL=${pick([1, 2, 3, 4, 5, 6, 7, 12, 14, 21, 28, 48, 52, 53, 100, 365, 400, 773, 4800])}`);
  const lim = r();
  if (lim < 0.15) parts.push(`COUNT=${pick([1, 3, 10, 1000])}`);
  else if (lim < 0.3) parts.push(`UNTIL=${pick(['20271231T235959Z', '21001231T000000Z', '19900101T000000Z', '20270101'])}`);
  if (r() < 0.15) parts.push(`WKST=${pick(DAYS)}`);
  if (r() < 0.35) parts.push(`BYMONTH=${some(() => (r() < 0.4 ? pick([2, 2, 4, 6, 9, 11]) : int(1, 12)), 1, 3).join(',')}`);
  if (r() < 0.35) parts.push(`BYMONTHDAY=${some(() => pick([29, 30, 31, -1, -29, -30, -31, 13, 1, 15, int(1, 28), -int(1, 28)]), 1, 3).join(',')}`);
  if (r() < 0.45) {
    parts.push(`BYDAY=${some(() => {
      const x = r();
      if (x < 0.55) return pick(DAYS);
      if (x < 0.85) return `${pick(['', '-'])}${int(1, 5)}${pick(DAYS)}`;
      return `${pick(['', '+', '-'])}${pick(['', '6', '9', '10', '20', '53'])}${pick(DAYS)}`;
    }, 1, 3).join(',')}`);
  }
  if (r() < 0.08) parts.push(`BYYEARDAY=${some(() => pick([1, 60, 100, 366, -1, -366, int(1, 365)]), 1, 2).join(',')}`);
  if (r() < 0.06) parts.push(`BYWEEKNO=${some(() => pick([1, 20, 52, 53, -1, -53]), 1, 2).join(',')}`);
  if (r() < 0.15) parts.push(`BYSETPOS=${some(() => pick([1, 2, 3, -1, -2, 4, 5, 6, 10, -10, 366]), 1, 2).join(',')}`);
  if (r() < 0.08) parts.push(`BYHOUR=${some(() => int(0, 23), 1, 3).join(',')}`);
  if (r() < 0.05) parts.push(`BYMINUTE=${some(() => int(0, 59), 1, 2).join(',')}`);
  if (r() < 0.03) parts.push(`BYSECOND=${some(() => int(0, 59), 1, 2).join(',')}`);
  const y = r() < 0.15 ? pick([1601, 1752, 1753, 1900, 1966]) : int(2000, 2027);
  const m = int(1, 12);
  const d = Math.min(pick([1, 13, 28, 29, 30, 31, int(1, 28)]), m === 2 ? 28 : new Date(Date.UTC(2001, m, 0)).getUTCDate());
  const p2 = (n: number): string => String(n).padStart(2, '0');
  const date = `${y}${p2(m)}${p2(d)}`;
  return { rule: parts.join(';'), dtstart: r() < 0.15 ? date : `${date}T${p2(int(0, 23))}${p2(pick([0, 0, 30, int(0, 59)]))}00Z` };
}

describe('property: every accepted rule expands with bounded work (fixed seed)', () => {
  it('3,000 generated rules: plan invariants hold and ical.js never exceeds a plan in the constructor or in a next() call', () => {
    const CASES = 3000;
    const CALLS = 6;
    const r = mulberry32(0x2026_1111);
    active = sentinel(400_000);   // per call; a guard regression trips this instead of hanging the run
    const s = active;
    const failures: string[] = [];
    const freqs = new Set<string>();
    let accepted = 0;
    let rejected = 0;
    for (let i = 0; i < CASES; i++) {
      const c = generate(r);
      let p: ReturnType<typeof verdict>;
      let start: ICAL.Time;
      try {
        start = parsed(c.rule, c.dtstart).start;
        p = verdict(c);
      } catch {
        continue;   // ical.js refuses to parse it at all (the whole resource would be skipped as ical_invalid)
      }
      if (!p.ok) {
        rejected++;
        continue;
      }
      accepted++;
      freqs.add(p.rule.freq);
      const tag = `${c.rule} @${c.dtstart}`;
      if (p.perCall > RRULE_PER_CALL_MAX || p.initCost > RRULE_INIT_MAX) failures.push(`plan over the caps: ${tag}`);
      if (p.walkCost(W(start.year + 5, 1, 1)) < p.walkCost(W(start.year + 1, 1, 1))) failures.push(`walk bound not monotone: ${tag}`);
      s.reset();
      let it: ICAL.RecurIterator;
      try {
        it = ICAL.Recur.fromData(recurData(p.rule) as Parameters<typeof ICAL.Recur.fromData>[0]).iterator(start);
      } catch (e) {
        if (isSentinel(e)) failures.push(`constructor ran away: ${tag}`);
        continue;   // a library error confined to this series (recurrence.ts skips the series)
      }
      if (s.weighted() > p.initCost + 50) failures.push(`constructor ${s.weighted()} > initCost ${p.initCost}: ${tag}`);
      for (let k = 0; k < CALLS; k++) {
        s.reset();
        let o: ICAL.Time | null;
        try {
          o = it.next();
        } catch (e) {
          if (isSentinel(e)) failures.push(`next() ran away: ${tag}`);
          break;
        }
        if (s.ops.checks * RRULE_COST_UNITS.step > p.perCall) failures.push(`${s.ops.checks} checks > perCall ${p.perCall}: ${tag}`);
        if (s.ops.dayIncs * RRULE_COST_UNITS.day > p.perCall) failures.push(`${s.ops.dayIncs} day increments > perCall ${p.perCall}: ${tag}`);
        if (o === null || o === undefined) break;
      }
    }
    expect(failures.slice(0, 10)).toEqual([]);
    expect(accepted).toBeGreaterThan(CASES * 0.3);
    expect(rejected).toBeGreaterThan(CASES * 0.1);
    expect([...freqs].sort()).toEqual(['DAILY', 'HOURLY', 'MINUTELY', 'MONTHLY', 'SECONDLY', 'WEEKLY', 'YEARLY']);
  }, 240_000);
});

// ---------------------------------------------------------------------------------------------
// VTIMEZONE observances

describe('VTIMEZONE observance rules', () => {
  it('accepts real observance rules with a bounded expansion cost and refuses hostile ones', () => {
    const outlook = timezoneRuleCost(ICAL.Recur.fromString('FREQ=YEARLY;BYDAY=-1SU;BYMONTH=10'), W(1601, 1, 1, 3), 2076);
    expect(outlook.ok).toBe(true);
    if (outlook.ok) expect(outlook.cost).toBeLessThan(100_000);
    const bounded = timezoneRuleCost(ICAL.Recur.fromString('FREQ=YEARLY;BYMONTH=4;BYDAY=1SU;UNTIL=20060402T070000Z'), W(1987, 4, 5, 2), 9999);
    expect(bounded.ok && bounded.cost < 2_000).toBe(true);
    for (const [text, start] of [
      ['FREQ=MONTHLY;INTERVAL=48;BYDAY=5MO', W(2025, 2, 3)],
      ['FREQ=YEARLY;BYDAY=MO;BYMONTHDAY=-1', W(1970, 1, 1)],
      ['FREQ=YEARLY;BYMONTH=2;BYDAY=MO;BYSETPOS=10', W(1970, 1, 1)],
      ['FREQ=SECONDLY', W(1970, 1, 1)],
      ['FREQ=YEARLY;INTERVAL=2;BYMONTH=10;BYDAY=-1SU', W(1970, 1, 1)],
    ] as const) {
      expect(timezoneRuleCost(ICAL.Recur.fromString(text), start, 2076).ok, text).toBe(false);
    }
  });

  function zoneIcs(tzid: string, observances: string[][], eventTzid = tzid): string {
    return vcalendar(
      ['BEGIN:VTIMEZONE', `TZID:${tzid}`, ...observances.flat(), 'END:VTIMEZONE'],
      vevent(['UID:z', `DTSTART;TZID=${eventTzid}:20261110T090000`, `DTEND;TZID=${eventTzid}:20261110T100000`, 'SUMMARY:x']),
    );
  }
  const standard = (rule: string, start = '19700101T030000'): string[] =>
    ['BEGIN:STANDARD', `DTSTART:${start}`, 'TZOFFSETFROM:+0200', 'TZOFFSETTO:+0100', `RRULE:${rule}`, 'END:STANDARD'];
  const daylight = (rule: string, start = '19700101T020000'): string[] =>
    ['BEGIN:DAYLIGHT', `DTSTART:${start}`, 'TZOFFSETFROM:+0100', 'TZOFFSETTO:+0200', `RRULE:${rule}`, 'END:DAYLIGHT'];

  function startOf(ics: string): { ms: number; skips: string[]; ms2: number } {
    const root = parseIcs(ics);
    const skips: string[] = [];
    const t0 = Date.now();
    const occ = withZones(root, { fromYear: 2026, toYear: 2026 },
      () => expandInWindow(root, Date.UTC(2026, 10, 1), Date.UTC(2026, 11, 1), { ownerTz: 'UTC' }), { onZoneSkip: (r) => skips.push(r) });
    return { ms: occ[0]!.startMs, skips, ms2: Date.now() - t0 };
  }

  it('keeps a Lotus Notes VTIMEZONE: a time of day that only repeats the DTSTART changes nothing', () => {
    const zone = (hour: number): string => zoneIcs('Eastern', [
      ['BEGIN:STANDARD', 'DTSTART:19501029T020000', 'TZOFFSETFROM:-0400', 'TZOFFSETTO:-0500', `RRULE:FREQ=YEARLY;BYMINUTE=0;BYHOUR=${hour};BYDAY=-1SU;BYMONTH=10`, 'END:STANDARD'],
      ['BEGIN:DAYLIGHT', 'DTSTART:19500402T020000', 'TZOFFSETFROM:-0500', 'TZOFFSETTO:-0400', 'RRULE:FREQ=YEARLY;BYMINUTE=0;BYHOUR=2;BYDAY=1SU;BYMONTH=4', 'END:DAYLIGHT'],
    ]);
    const kept = startOf(zone(2));
    expect(kept.skips).toEqual([]);
    expect(kept.ms).toBe(Date.UTC(2026, 10, 10, 14));   // 09:00 at -05:00, from the VTIMEZONE itself
    expect(startOf(zone(3)).skips).toEqual(['vtimezone_unsafe']);
  });

  it('a yearly observance with no BY part (the same date every year) is a real shape; one with days but no month is not', () => {
    expect(timezoneRuleCost(ICAL.Recur.fromString('FREQ=YEARLY'), W(1970, 1, 1), 2076).ok).toBe(true);
    expect(timezoneRuleCost(ICAL.Recur.fromString('FREQ=YEARLY;BYMONTHDAY=5'), W(1970, 1, 1), 2076).ok).toBe(false);
  });

  it('a hostile observance makes the VTIMEZONE unsafe: it is dropped and the zone comes from Intl (or the time floats)', () => {
    active = sentinel(2_000_000);
    const berlin = startOf(zoneIcs('Europe/Berlin', [standard('FREQ=MONTHLY;INTERVAL=48;BYDAY=5MO', '20250203T030000'), daylight('FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU')]));
    expect(berlin.skips).toEqual(['vtimezone_unsafe']);
    expect(berlin.ms).toBe(Date.UTC(2026, 10, 10, 8));   // 09:00 CET from Intl
    const custom = startOf(zoneIcs('Custom/Evil', [standard('FREQ=YEARLY;BYDAY=MO;BYMONTHDAY=-1')]));
    expect(custom.skips).toEqual(['vtimezone_unsafe']);
    expect(custom.ms).toBe(Date.UTC(2026, 10, 10, 9));   // floating in the owner zone (UTC here)
    expect(berlin.ms2 + custom.ms2).toBeLessThan(2_000);
  });

  it('keeps an Outlook-style VTIMEZONE (observances from 1601) and refuses one with hundreds of observances', () => {
    const outlook = startOf(zoneIcs('W. Europe Standard Time', [standard('FREQ=YEARLY;BYDAY=-1SU;BYMONTH=10', '16010101T030000'), daylight('FREQ=YEARLY;BYDAY=-1SU;BYMONTH=3', '16010101T020000')]));
    expect(outlook.skips).toEqual([]);
    expect(outlook.ms).toBe(Date.UTC(2026, 10, 10, 8));   // +01:00 from the VTIMEZONE itself
    const many = Array.from({ length: 150 }, (_, i) => standard('FREQ=YEARLY;BYDAY=-1SU;BYMONTH=10', `${1700 + i}0101T030000`));
    expect(startOf(zoneIcs('Many/Observances', many)).skips).toEqual(['vtimezone_unsafe']);
  });
});

// ---------------------------------------------------------------------------------------------
// Read paths

/** The review's hostile invitation (D-1): "every February 30th" plus RDATEs so iCloud returns it for many ranges. */
const HOSTILE = vevent([
  'UID:never-feb-30@evil.example', 'DTSTART:20261103T100000Z', 'DTEND:20261103T110000Z', 'RRULE:FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30',
  'RDATE:20261110T100000Z,20261117T100000Z,20261124T100000Z', 'SUMMARY:Quarterly sync', 'ORGANIZER:mailto:boss@evil.example',
  'ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:owner@icloud.com',
]);
const STANDUP = vevent(['UID:standup', 'DTSTART:20261102T080000Z', 'DTEND:20261102T081500Z', 'RRULE:FREQ=WEEKLY;BYDAY=MO', 'SUMMARY:Standup']);
const DENTIST = vevent(['UID:dentist', 'DTSTART:20261112T150000Z', 'DTEND:20261112T160000Z', 'SUMMARY:Dentist']);
const LUNCH = vcalendar(vevent(['UID:lunch', 'DTSTART:20261112T120000Z', 'DTEND:20261112T130000Z', 'SUMMARY:Lunch']));
const NOV = { start: { dateTime: '2026-11-01T00:00:00Z' }, end: { dateTime: '2026-12-01T00:00:00Z' }, limit: 200 };

describe('read paths never iterate an unsafe series and confine it to itself', () => {
  function expand(ics: string, o: { budget?: ReturnType<typeof newExpansionBudget> } = {}) {
    const root = parseIcs(ics);
    const skips: string[] = [];
    let limits = 0;
    const occ = withZones(root, { fromYear: 2026, toYear: 2026 }, () => expandInWindow(root, Date.UTC(2026, 10, 1), Date.UTC(2026, 11, 1), {
      ownerTz: 'UTC', onSkip: (r) => skips.push(r), onLimit: () => { limits++; }, ...(o.budget !== undefined ? { budget: o.budget } : {}),
    }));
    return { occ, skips, limits };
  }
  const summaries = (occ: Occurrence[]): string[] => occ.map((o) => String(o.item.getFirstPropertyValue('summary'))).sort();

  it('one hostile series next to normal series in the SAME resource: the others expand, the hostile master shows once, flagged', () => {
    active = sentinel(500_000);
    const t0 = Date.now();
    const { occ, skips } = expand(vcalendar(HOSTILE, STANDUP, DENTIST));
    expect(Date.now() - t0).toBeLessThan(2_000);
    expect(skips).toEqual(['rrule_unsatisfiable']);
    expect(summaries(occ)).toEqual(['Dentist', 'Quarterly sync', ...Array(5).fill('Standup')]);
    const hostile = occ.find((o) => o.uid === 'never-feb-30@evil.example')!;
    expect(hostile).toMatchObject({ unexpanded: true, isRecurring: true, recurrenceId: null, startMs: Date.UTC(2026, 10, 3, 10) });
    expect(occ.filter((o) => o.unexpanded === true)).toHaveLength(1);   // the RDATEs are not expanded either
    expect(active.ops.checks).toBeLessThan(1_000);
  });

  it('a library error in one series (ical.js throws) skips only that series', () => {
    const broken = vevent(['UID:broken', 'DTSTART;VALUE=DATE:19530225', 'RRULE:FREQ=MONTHLY;INTERVAL=14;BYMONTHDAY=30,20;BYDAY=TH,-4FR,SA', 'SUMMARY:Broken']);
    const { occ, skips } = expand(vcalendar(broken, STANDUP));
    expect(skips).toEqual(['library_error']);
    expect(summaries(occ)).toEqual(Array(5).fill('Standup'));
  });

  it('multiple RRULEs, or too many EXDATEs, make a series unexpandable', () => {
    const two = vevent(['UID:two', 'DTSTART:20261102T090000Z', 'RRULE:FREQ=DAILY', 'RRULE:FREQ=WEEKLY', 'SUMMARY:Two rules']);
    const exdates = Array.from({ length: 2_001 }, (_, i) => `EXDATE:${new Date(Date.UTC(2020, 0, 1) + i * 86_400_000).toISOString().replace(/[-:]/g, '').slice(0, 15)}Z`);
    const many = vevent(['UID:many', 'DTSTART:20200101T000000Z', 'RRULE:FREQ=DAILY', ...exdates, 'SUMMARY:Many']);
    const { occ, skips } = expand(vcalendar(two, many, DENTIST));
    expect(skips.sort()).toEqual(['rrule_multiple', 'series_too_large']);
    expect(summaries(occ)).toEqual(['Dentist', 'Two rules']);   // "Two rules" starts in the window: shown once, flagged
  });

  it('applies EXDATEs (DATE values remove that local day) and treats an RDATE equal to an occurrence as that occurrence', () => {
    const ev = vevent(['UID:d', 'DTSTART:20261102T090000Z', 'DTEND:20261102T093000Z', 'RRULE:FREQ=DAILY;COUNT=6', 'EXDATE;VALUE=DATE:20261104',
      'EXDATE:20261105T090000Z', 'RDATE:20261103T090000Z,20261120T090000Z', 'SUMMARY:d']);
    const { occ } = expand(vcalendar(ev));
    expect(occ.map((o) => o.recurrenceId)).toEqual(['2026-11-02T09:00:00Z', '2026-11-03T09:00:00Z', '2026-11-06T09:00:00Z', '2026-11-07T09:00:00Z', '2026-11-20T09:00:00Z']);
  });

  it('a request budget bounds the total work of many expensive series; later series are skipped and reported', () => {
    const hot = Array.from({ length: 6 }, (_, i) => vevent([`UID:hot${i}`, 'DTSTART:20150101T000000Z', 'RRULE:FREQ=SECONDLY', 'SUMMARY:hot']));
    const t0 = Date.now();
    const { occ, skips, limits } = expand(vcalendar(...hot, DENTIST), { budget: newExpansionBudget(300_000) });
    expect(Date.now() - t0).toBeLessThan(3_000);
    expect(summaries(occ)).toEqual(['Dentist']);
    expect(limits + skips.length).toBe(6);
    expect(skips.length).toBeGreaterThan(0);
    expect(new Set(skips)).toEqual(new Set(['listing_budget']));
  });

  it('instance lookup on an unsafe series is refused without iterating; the series itself is flagged', () => {
    active = sentinel(100_000);
    const root = parseIcs(vcalendar(HOSTILE));
    withZones(root, { fromYear: 2026, toYear: 2026 }, () => {
      expect(() => findInstance(root, '2026-11-10T10:00:00Z', 'UTC')).toThrowError(BridgeError);
      try { findInstance(root, '2026-11-10T10:00:00Z', 'UTC'); } catch (e) { expect((e as BridgeError).detail.reason).toBe('recurrence_unsafe'); }
      expect(masterOccurrence(root, 'UTC')).toMatchObject({ unexpanded: true, isRecurring: true });
    });
    expect(active.ops.checks).toBe(0);
  });

  it("empties ical.js's per-date caches after each resource", () => {
    expand(vcalendar(STANDUP));
    const T = ICAL.Time as unknown as { _dowCache: object; _wnCache: object };
    expect(Object.keys(T._dowCache)).toHaveLength(0);
    expect(Object.keys(T._wnCache)).toHaveLength(0);
  });
});

describe('the calendar service surfaces skipped series and keeps everything else (D-1b shape)', () => {
  it('lists the normal events of the hostile resource and of other resources, reports skipped: 1, and is fast', async () => {
    const bed = calendarBed();
    bed.seed(CAL.home, 'MIXED.ics', vcalendar(HOSTILE, STANDUP, DENTIST));
    bed.seed(CAL.home, 'LUNCH.ics', LUNCH);
    active = sentinel(500_000);
    const t0 = Date.now();
    const page = await bed.svc.listEvents(NOV);
    expect(Date.now() - t0).toBeLessThan(3_000);
    expect(page.skipped).toBe(1);
    expect(page.items.map((i) => i.summary.text).sort()).toEqual(['Dentist', 'Lunch', 'Quarterly sync', ...Array(5).fill('Standup')]);
    const hostile = page.items.find((i) => i.summary.text === 'Quarterly sync')!;
    expect(hostile).toMatchObject({ recurrenceUnexpanded: true, isRecurring: true, recurrenceId: null });
    expect(page.items.filter((i) => i.recurrenceUnexpanded === true)).toHaveLength(1);
    expect(bed.t.records().some((r) => r.event === 'upstream' && r.reason === 'series_skipped:rrule_unsatisfiable' && r.count === 1)).toBe(true);
    // A listing without unsafe series carries no `skipped`.
    const clean = await bed.svc.listEvents({ ...NOV, calendarIds: [bed.calId(CAL.family)] });
    expect('skipped' in clean).toBe(false);
  });

  it('getEvent flags the series; an instance of it is refused (unsupported/recurrence_unsafe)', async () => {
    const bed = calendarBed();
    const ev = bed.seed(CAL.home, 'HOSTILE.ics', vcalendar(HOSTILE));
    const d = await bed.svc.getEvent(ev.eventId);
    expect(d).toMatchObject({ recurrenceUnexpanded: true, isRecurring: true, rrule: 'FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30' });
    await rejectsWith(bed.svc.getEvent(ev.eventId, '2026-11-10T10:00:00Z'), 'unsupported', 'recurrence_unsafe');
  });
});

// ---------------------------------------------------------------------------------------------
// Write paths

describe('write paths refuse unsafe rules (invalid_input{field:rrule}, nothing written)', () => {
  const when = { start: { dateTime: '2026-11-03T10:00:00Z' }, end: { dateTime: '2026-11-03T11:00:00Z' } };   // a Tuesday
  const monday = { start: { dateTime: '2026-11-02T10:00:00Z' }, end: { dateTime: '2026-11-02T11:00:00Z' } };
  const invalidRrule = (f: () => unknown): boolean => {
    try {
      f();
    } catch (e) {
      return e instanceof BridgeError && e.code === 'invalid_input' && e.detail.field === 'rrule';
    }
    return false;
  };

  it('validateRrule refuses never-matching rules and rules ical.js would evaluate differently from what they say', () => {
    for (const bad of [
      'FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30', 'FREQ=DAILY;BYMONTH=4,6,9,11;BYMONTHDAY=31;COUNT=5', 'FREQ=YEARLY;BYMONTH=2;BYDAY=MO;BYSETPOS=10',
      'FREQ=MONTHLY;BYDAY=MO;BYSETPOS=6', 'FREQ=DAILY;BYDAY=1MO', 'FREQ=WEEKLY;BYDAY=2TU', 'FREQ=DAILY;BYMONTHDAY=-1', 'FREQ=DAILY;BYDAY=+MO',
      'FREQ=MONTHLY;BYDAY=6MO', 'FREQ=YEARLY;BYDAY=20MO', 'FREQ=DAILY;BYSETPOS=1', 'FREQ=MONTHLY;BYMONTHDAY=1,15;BYSETPOS=1',
    ]) {
      expect(invalidRrule(() => validateRrule(bad, false)), bad).toBe(true);
    }
    for (const good of ['FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1', 'FREQ=YEARLY;BYMONTH=11;BYDAY=4TH', 'FREQ=YEARLY;BYDAY=9MO',
      'FREQ=DAILY;INTERVAL=7;BYDAY=TU', 'FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=29', 'FREQ=MONTHLY;BYDAY=FR;BYMONTHDAY=13']) {
      expect(() => validateRrule(good, false), good).not.toThrow();
    }
  });

  it('create: INTERVAL can make a rule unsatisfiable from a given start (every 7 days on Tuesdays from a Monday)', async () => {
    const bed = calendarBed();
    await rejectsWith(bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'x', ...monday, rrule: 'FREQ=DAILY;INTERVAL=7;BYDAY=TU' }), 'invalid_input');
    // Sparse (Februaries with five Mondays are up to 40 years apart): refused once the start is known.
    await rejectsWith(bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'x', ...monday, rrule: 'FREQ=YEARLY;BYMONTH=2;BYDAY=5MO' }), 'invalid_input');
    expect(bed.writes()).toEqual([]);
    const ok = await bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'x', ...when, rrule: 'FREQ=DAILY;INTERVAL=7;BYDAY=TU' });
    expect(ok.etag).not.toBeNull();
  });

  it('update scope all: an unsafe new rule, or a start that makes the existing rule unsafe, is refused', async () => {
    const bed = calendarBed();
    const ev = bed.seed(CAL.home, 'plain.ics', PLAIN);
    await rejectsWith(bed.svc.updateEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'all', changes: { rrule: 'FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30' } }), 'invalid_input');
    await rejectsWith(bed.svc.updateEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'all', changes: { rrule: 'FREQ=DAILY;INTERVAL=14;BYDAY=WE' } }), 'invalid_input');   // PLAIN is on a Tuesday
    expect(bed.writes()).toEqual([]);
    expect(bed.t.state.quotaUsed('calendar-writes', 'utc-day')).toBe(0);
    const created = await bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'Tuesdays', ...when, rrule: 'FREQ=DAILY;INTERVAL=7;BYDAY=TU' });
    const writes = bed.writes().length;
    await rejectsWith(bed.svc.updateEvent({ eventId: created.eventId, etag: created.etag!, scope: 'all', changes: { ...monday } }), 'invalid_input');
    expect(bed.writes()).toHaveLength(writes);
  });

  it('an existing unsafe series can still be repaired (scope all) or deleted, but not edited per instance', async () => {
    const bed = calendarBed();
    const own = vcalendar(vevent(['UID:mine', 'DTSTART:20261103T100000Z', 'DTEND:20261103T110000Z', 'RRULE:FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30', 'SUMMARY:Mine']));
    const ev = bed.seed(CAL.home, 'mine.ics', own);
    await rejectsWith(bed.svc.updateEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'this', recurrenceId: '2026-11-03T10:00:00Z', changes: { summary: 'x' } }), 'unsupported', 'recurrence_unsafe');
    await rejectsWith(bed.svc.deleteEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'this', recurrenceId: '2026-11-03T10:00:00Z' }), 'unsupported', 'recurrence_unsafe');
    expect(bed.writes()).toEqual([]);
    const fixed = await bed.svc.updateEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'all', changes: { rrule: 'FREQ=WEEKLY' } });
    expect(bed.dav.getResource(ev.path)!.body).toContain('RRULE:FREQ=WEEKLY');
    const page = await bed.svc.listEvents(NOV);
    expect(page.items.filter((i) => i.summary.text === 'Mine')).toHaveLength(4);
    expect(page.skipped).toBeUndefined();
    await bed.svc.deleteEvent({ eventId: ev.eventId, etag: fixed.etag!, scope: 'all' });
    expect(bed.dav.getResource(ev.path)).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------------------------
// P-1: zones resolved through Intl

const ZONES = [
  'America/New_York', 'America/Chicago', 'America/Denver', 'America/Los_Angeles', 'America/Toronto', 'America/Vancouver',
  'America/Mexico_City', 'America/Sao_Paulo', 'America/Bogota', 'America/Lima', 'America/Santiago', 'America/Caracas',
  'America/Halifax', 'America/Anchorage', 'Pacific/Honolulu', 'Europe/London', 'Europe/Paris', 'Europe/Berlin', 'Europe/Madrid',
  'Europe/Rome', 'Europe/Amsterdam', 'Europe/Stockholm', 'Europe/Athens', 'Europe/Moscow', 'Europe/Istanbul', 'Africa/Cairo',
  'Africa/Johannesburg', 'Africa/Lagos', 'Africa/Nairobi', 'Asia/Dubai', 'Asia/Kolkata', 'Asia/Bangkok', 'Asia/Singapore',
  'Asia/Shanghai', 'Asia/Tokyo', 'Asia/Seoul', 'Australia/Sydney', 'Australia/Perth', 'Pacific/Auckland', 'Asia/Jakarta',
] as const;

/** One event naming many zones without VTIMEZONEs (DTSTART, DTEND and one EXDATE per further zone). */
function manyZones(zones: readonly string[], uid = 'zones'): string {
  const [a, b, ...rest] = zones;
  return vcalendar(vevent([`UID:${uid}`, `DTSTART;TZID=${a}:20261110T090000`, `DTEND;TZID=${b}:20261110T100000`,
    ...rest.map((z) => `EXDATE;TZID=${z}:20261111T090000`), 'SUMMARY:zones']));
}

describe('P-1: zones generated from Intl are capped per resource and per request, and cached', () => {
  it('a resource naming 40 distinct zones resolves at most 8 (the rest float) and a repeat listing regenerates none', () => {
    const run = (): { resolved: number; skips: number; generated: number; ms: number } => {
      const root = parseIcs(manyZones(ZONES));
      let skips = 0;
      const before = zoneGenerationCount();
      const t0 = Date.now();
      const resolved = withZones(root, { fromYear: 2026, toYear: 2026 }, () => ZONES.filter((z) => ICAL.TimezoneService.has(z)).length,
        { onZoneSkip: () => { skips++; } });
      return { resolved, skips, generated: zoneGenerationCount() - before, ms: Date.now() - t0 };
    };
    const first = run();
    expect(first.resolved).toBe(8);
    expect(first.skips).toBe(32);
    expect(first.generated).toBeLessThanOrEqual(8);
    const second = run();
    expect(second).toMatchObject({ resolved: 8, skips: 32, generated: 0 });
  });

  it('a request resolves at most 32 distinct zones across all its resources', () => {
    const budget = newZoneBudget();
    let skips = 0;
    let resolved = 0;
    for (let i = 0; i < 5; i++) {
      const zones = ZONES.slice(i * 8, i * 8 + 8);
      const root = parseIcs(manyZones(zones, `z${i}`));
      resolved += withZones(root, { fromYear: 2026, toYear: 2026 }, () => zones.filter((z) => ICAL.TimezoneService.has(z)).length,
        { zoneBudget: budget, onZoneSkip: () => { skips++; } });
    }
    expect(resolved).toBe(32);
    expect(skips).toBe(8);
    expect(budget.names.size).toBe(32);
  });
});
