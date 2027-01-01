// VEVENT ↔ DTO mapping, read-modify-write edits, parameter sanitizing and the participant assertion
// (DESIGN §6.9 rules 2–6, §9.7, SEC-20, SEC-28, SEC-43). No Workers-runtime imports.
//
// Security invariants kept here:
// - No raw ICS from the model is ever accepted: every value comes from typed fields and is set through ical.js.
// - Parameter values are set only through `prop.setParameter` and only after `sanitizeParam`; ical.js DQUOTE-wraps
//   values containing ',', ';' or ':' (asserted by unit tests for 2.2.1). TZIDs we introduce pass `isValidTimeZone`.
// - `assertParticipants` re-parses every body before it is PUT and requires the ORGANIZER/ATTENDEE address set over
//   all VEVENTs to equal the expected set computed from the gate decision and the ORIGINAL server data — never from
//   the generated text — and refuses any ORGANIZER/ATTENDEE outside a VEVENT's own properties.
// - Every write strips ACTION:EMAIL alarms; generated alarms are always ACTION:DISPLAY.
import ICAL from 'ical.js';
import { normalizeAddress } from '../../core/address';
import { isValidTimeZone, type Config } from '../../core/config';
import { sanitizeText, truncateChars, untrusted } from '../../core/content';
import { BridgeError } from '../../core/errors';
import { decideExistingParticipantsFor, decideNewAttendeesFor, decideRespondFor, type AttendeeGate, type GateView } from '../../core/gate';
import type { CalendarId, EventId } from '../../core/ids';
import type { EventDetail, EventFields, EventInstance, EventTimeIn, Participant, PartStat } from '../../core/services';
import { findInstance, formatDate, isFloating, isUtc, recurrenceIdOf, series, timeOut, toUtcMs, wallOf, type Occurrence } from './recurrence';
import { everSatisfiable, normalizeRecur, planRule, shapeProblem } from './rrule-safety';
import { EMIT_TZID, generateVtimezone, isUtcZone, localToUtcMs, wallFields, type WallFields } from './vtimezone';

export const PRODID = '-//icloud-mcp-bridge//EN';
const DAY_MS = 86_400_000;
const PARAM_MAX = 200;
const SUMMARY_MAX = 500;
const LOCATION_MAX = 500;
const DESCRIPTION_MAX = 20_000;
const ATTENDEES_MAX = 50;
const ALARMS_MAX = 3;
const ALARM_MINUTES_MAX = 40_320;
const MIN_YEAR = 1970;
const MAX_YEAR = 2199;

// ---------------------------------------------------------------------------------------------
// Sanitizing

const PARAM_STRIP_RE = /["\u0000-\u001f\u007f-\u009f]/g;
const LINE_CONTROLS_RE = /[\u0000-\u001f\u007f-\u009f]/g;
const TEXT_CONTROLS_RE = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g;

/** SEC-43: remove `"` and every C0/C1 control, trim, cap at 200 chars; empty → null (the parameter is omitted). */
export function sanitizeParam(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const cleaned = v.replace(PARAM_STRIP_RE, '').trim();
  const capped = truncateChars(cleaned, PARAM_MAX).text.trim();
  return capped.length === 0 ? null : capped;
}

/** A single-line TEXT value from the model: all controls removed; over `max` → invalid_input{field}. */
function lineValue(v: unknown, max: number, field: string): string {
  if (typeof v !== 'string') throw new BridgeError('invalid_input', { field });
  const s = v.replace(LINE_CONTROLS_RE, '');
  if (s.length > max) throw new BridgeError('invalid_input', { field });
  return s;
}

/** A multi-line TEXT value: CRLF/CR → LF, controls except LF and TAB removed. */
function textValue(v: unknown, max: number, field: string): string {
  if (typeof v !== 'string') throw new BridgeError('invalid_input', { field });
  const s = v.replace(/\r\n?/g, '\n').replace(TEXT_CONTROLS_RE, '');
  if (s.length > max) throw new BridgeError('invalid_input', { field });
  return s;
}

function paramString(p: ICAL.Property, name: string): string | null {
  const v = p.getParameter(name) as unknown;
  if (Array.isArray(v)) return typeof v[0] === 'string' ? v[0] : null;
  return typeof v === 'string' ? v : null;
}

// ---------------------------------------------------------------------------------------------
// Participants

/** The comparison key of an ORGANIZER/ATTENDEE value: the normalized address, else a marked raw form. */
export function participantKey(raw: unknown): string {
  const s = typeof raw === 'string' ? raw : '';
  return normalizeAddress(s) ?? `invalid:${s.trim().toLowerCase().slice(0, 254)}`;
}

function rawValue(p: ICAL.Property): string {
  const v = p.getFirstValue();
  return typeof v === 'string' ? v : String(v ?? '');
}

/** ORGANIZER and ATTENDEE keys of one VEVENT's own properties. */
function eventParticipantKeys(ev: ICAL.Component): Set<string> {
  const out = new Set<string>();
  for (const name of ['organizer', 'attendee']) for (const p of ev.getAllProperties(name)) out.add(participantKey(rawValue(p)));
  return out;
}

/** Raw ORGANIZER and ATTENDEE values across every VEVENT (master and overrides), for the §6.9 gates. */
export function collectParticipants(root: ICAL.Component): { organizers: string[]; attendees: string[] } {
  const organizers: string[] = [];
  const attendees: string[] = [];
  for (const ev of root.getAllSubcomponents('vevent')) {
    for (const p of ev.getAllProperties('organizer')) organizers.push(rawValue(p));
    for (const p of ev.getAllProperties('attendee')) attendees.push(rawValue(p));
  }
  return { organizers, attendees };
}

/** True when an ORGANIZER or ATTENDEE appears anywhere except as a direct property of a VEVENT. */
function hasStrayParticipants(c: ICAL.Component): boolean {
  if (c.name !== 'vevent' && (c.hasProperty('organizer') || c.hasProperty('attendee'))) return true;
  return c.getAllSubcomponents().some((s) => hasStrayParticipants(s));
}

const mismatch = (): BridgeError => new BridgeError('gate_refused', { reason: 'participant_mismatch' });

/**
 * SEC-43: re-parses `ics` and requires the set of ORGANIZER and ATTENDEE addresses over all VEVENTs to equal
 * `expected` (normalized lowercase addresses), with no participant property anywhere else.
 * Otherwise throws gate_refused{reason:'participant_mismatch'}; the caller must not PUT.
 */
export function assertParticipants(ics: string, expected: ReadonlySet<string>): void {
  let root: ICAL.Component;
  try {
    const jcal = ICAL.parse(ics) as unknown;
    if (!Array.isArray(jcal) || jcal[0] !== 'vcalendar') throw mismatch();
    root = new ICAL.Component(jcal as unknown[]);
  } catch {
    throw mismatch();
  }
  if (hasStrayParticipants(root)) throw mismatch();
  const found = new Set<string>();
  for (const ev of root.getAllSubcomponents('vevent')) for (const k of eventParticipantKeys(ev)) found.add(k);
  if (found.size !== expected.size) throw mismatch();
  for (const k of found) if (!expected.has(k)) throw mismatch();
}

/** Rule 3 over every VEVENT of the resource; refused → gate_refused{reason}. Returns the decision otherwise. */
export function existingParticipantsGate(root: ICAL.Component, view: GateView): AttendeeGate {
  const { organizers, attendees } = collectParticipants(root);
  const g = decideExistingParticipantsFor(view, organizers, attendees);
  if (g.decision === 'refused') throw new BridgeError('gate_refused', { reason: g.reason });
  return g;
}

/** Removes every VALARM with ACTION:EMAIL from every component (they would email their ATTENDEEs). */
export function stripEmailAlarms(c: ICAL.Component): number {
  let removed = 0;
  // D6b D-FIX-ALARM: getAllSubcomponents() returns ical.js's LIVE child array, so removing a child while iterating it skipped
  // the child right after each removed one (a second adjacent EMAIL alarm stayed in the body). Iterate over a copy.
  for (const sub of [...c.getAllSubcomponents()]) {
    if (sub.name === 'valarm') {
      const action = sub.getFirstPropertyValue('action');
      if (typeof action === 'string' && action.trim().toUpperCase() === 'EMAIL') {
        c.removeSubcomponent(sub);
        removed++;
        continue;
      }
    }
    removed += stripEmailAlarms(sub);
  }
  return removed;
}

// ---------------------------------------------------------------------------------------------
// Times

export type NormTime =
  | { kind: 'date'; year: number; month: number; day: number; ms: number }
  | { kind: 'utc'; ms: number }
  | { kind: 'zoned'; tz: string; wall: WallFields; ms: number };

const DATE_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
const DATETIME_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?(Z|[+-]\d{2}:\d{2})?$/;

function validDate(y: number, m: number, d: number): boolean {
  if (y < MIN_YEAR || y > MAX_YEAR || m < 1 || m > 12 || d < 1) return false;
  const t = new Date(Date.UTC(y, m - 1, d));
  return t.getUTCMonth() === m - 1 && t.getUTCDate() === d;
}

function wallFromMs(ms: number): WallFields {
  const d = new Date(ms);
  return { year: d.getUTCFullYear(), month: d.getUTCMonth() + 1, day: d.getUTCDate(), hour: d.getUTCHours(), minute: d.getUTCMinutes(), second: d.getUTCSeconds() };
}

/**
 * EventTimeIn → a normalized time. A date is all-day; a dateTime with Z/offset and no zone is UTC; a dateTime
 * with a zone (or, when local, the owner's zone) is zoned (UTC-like zones are written with Z). Invalid → invalid_input.
 */
export function parseTimeIn(t: EventTimeIn | undefined, ownerTz: string, field: string): NormTime {
  const bad = (f = field): never => { throw new BridgeError('invalid_input', { field: f }); };
  if (t === null || typeof t !== 'object') return bad();
  const o = t as Record<string, unknown>;
  if (typeof o.date === 'string' && o.dateTime === undefined) {
    const m = DATE_RE.exec(o.date);
    if (m === null) return bad();
    const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
    if (!validDate(y, mo, d)) return bad();
    return { kind: 'date', year: y, month: mo, day: d, ms: localToUtcMs(ownerTz, { year: y, month: mo, day: d, hour: 0, minute: 0, second: 0 }) };
  }
  if (typeof o.dateTime !== 'string' || o.date !== undefined) return bad();
  const m = DATETIME_RE.exec(o.dateTime);
  if (m === null) return bad();
  const f: WallFields = { year: Number(m[1]), month: Number(m[2]), day: Number(m[3]), hour: Number(m[4]), minute: Number(m[5]), second: m[6] === undefined ? 0 : Number(m[6]) };
  if (!validDate(f.year, f.month, f.day) || f.hour > 23 || f.minute > 59 || f.second > 59) return bad();
  let tz: string | null = null;
  if (o.timeZone !== undefined && o.timeZone !== null) {
    if (typeof o.timeZone !== 'string' || !isValidTimeZone(o.timeZone)) return bad('timeZone');
    tz = o.timeZone;
  }
  const off = m[7];
  if (off !== undefined) {
    let offMin = 0;
    if (off !== 'Z') {
      const hh = Number(off.slice(1, 3));
      const mm = Number(off.slice(4, 6));
      if (hh > 23 || mm > 59) return bad();
      offMin = (off.startsWith('-') ? -1 : 1) * (hh * 60 + mm);
    }
    const ms = Date.UTC(f.year, f.month - 1, f.day, f.hour, f.minute, f.second) - offMin * 60_000;
    if (tz === null || isUtcZone(tz)) return { kind: 'utc', ms };
    return { kind: 'zoned', tz, ms, wall: wallFields(tz, ms) };
  }
  const zone = tz ?? ownerTz;
  if (!isValidTimeZone(zone)) return bad('timeZone');
  if (isUtcZone(zone)) return { kind: 'utc', ms: Date.UTC(f.year, f.month - 1, f.day, f.hour, f.minute, f.second) };
  const ms = localToUtcMs(zone, f);
  return { kind: 'zoned', tz: zone, ms, wall: wallFields(zone, ms) };
}

/** U-4 fallback: with EMIT_TZID false, a non-recurring event's zoned times are written in UTC. */
function writeForm(n: NormTime, recurring: boolean): NormTime {
  if (!EMIT_TZID && !recurring && n.kind === 'zoned') return { kind: 'utc', ms: n.ms };
  return n;
}

function icalTime(n: NormTime): ICAL.Time {
  if (n.kind === 'date') return ICAL.Time.fromData({ year: n.year, month: n.month, day: n.day, isDate: true });
  if (n.kind === 'utc') return ICAL.Time.fromData({ ...wallFromMs(n.ms), isDate: false }, ICAL.Timezone.utcTimezone);
  return ICAL.Time.fromData({ ...n.wall, isDate: false });
}

/** Ensures the VCALENDAR carries a VTIMEZONE for `tz` (generated from Intl when absent). */
function ensureVtimezone(root: ICAL.Component, tz: string, startMs: number): void {
  for (const vtz of root.getAllSubcomponents('vtimezone')) if (vtz.getFirstPropertyValue('tzid') === tz) return;
  root.addSubcomponent(generateVtimezone(tz, startMs));
}

/** Replaces property `name` with the normalized time (TZID parameter for zoned times, VALUE=DATE for dates). */
function setNormTime(root: ICAL.Component, ev: ICAL.Component, name: string, n: NormTime): void {
  ev.removeAllProperties(name);
  addNormTime(root, ev, name, n);
}

/** Adds one property `name` with the normalized time, next to any existing one. */
function addNormTime(root: ICAL.Component, ev: ICAL.Component, name: string, n: NormTime): void {
  const p = ev.addPropertyWithValue(name, icalTime(n));
  if (n.kind === 'zoned') {
    if (!isValidTimeZone(n.tz)) throw new BridgeError('invalid_input', { field: 'timeZone' });
    p.setParameter('tzid', n.tz);
    ensureVtimezone(root, n.tz, n.ms);
  }
}

/**
 * Sets an ical.js time taken from the resource itself (an occurrence start, an EXDATE, a RECURRENCE-ID), in the
 * same form as the series master: UTC → Z, a resolvable TZID → that TZID, otherwise floating.
 */
function setSeriesTime(ev: ICAL.Component, name: string, t: ICAL.Time, tzid: string | null, add = false): void {
  if (!add) ev.removeAllProperties(name);
  const p = ev.addPropertyWithValue(name, t.clone());
  if (t.isDate || isUtc(t)) return;
  if (tzid !== null) p.setParameter('tzid', tzid);
  else if (!isFloating(t) && typeof t.zone?.tzid === 'string' && isValidTimeZone(t.zone.tzid)) p.setParameter('tzid', t.zone.tzid);
}

/** The master DTSTART's TZID if it is safe to copy (a valid IANA zone, or defined by a VTIMEZONE in the resource). */
function masterTzid(root: ICAL.Component, master: ICAL.Component): string | null {
  const p = master.getFirstProperty('dtstart');
  if (p === null) return null;
  const raw = paramString(p, 'tzid');
  if (raw === null) return null;
  const clean = sanitizeParam(raw);
  if (clean === null || clean !== raw) return null;
  if (isValidTimeZone(clean)) return clean;
  for (const vtz of root.getAllSubcomponents('vtimezone')) if (vtz.getFirstPropertyValue('tzid') === clean) return clean;
  return null;
}

function addDays(n: Extract<NormTime, { kind: 'date' }>, days: number, ownerTz: string): NormTime {
  const d = new Date(Date.UTC(n.year, n.month - 1, n.day + days));
  const year = d.getUTCFullYear(); const month = d.getUTCMonth() + 1; const day = d.getUTCDate();
  return { kind: 'date', year, month, day, ms: localToUtcMs(ownerTz, { year, month, day, hour: 0, minute: 0, second: 0 }) };
}

function shiftMs(n: NormTime, deltaMs: number): NormTime {
  if (n.kind === 'utc') return { kind: 'utc', ms: n.ms + deltaMs };
  if (n.kind === 'zoned') return { kind: 'zoned', tz: n.tz, ms: n.ms + deltaMs, wall: wallFields(n.tz, n.ms + deltaMs) };
  throw new BridgeError('internal');
}

function dateKey(n: Extract<NormTime, { kind: 'date' }>): string {
  return formatDate(n.year, n.month, n.day);
}

/** end must be strictly after start and of the same kind (date vs dateTime). */
function checkOrder(start: NormTime, end: NormTime): void {
  if ((start.kind === 'date') !== (end.kind === 'date')) throw new BridgeError('invalid_input', { field: 'end' });
  if (start.kind === 'date' && end.kind === 'date') {
    if (dateKey(end) <= dateKey(start)) throw new BridgeError('invalid_input', { field: 'end' });
  } else if (end.ms <= start.ms) {
    throw new BridgeError('invalid_input', { field: 'end' });
  }
}

// ---------------------------------------------------------------------------------------------
// RRULE

const RRULE_KEYS: ReadonlySet<string> = new Set(['FREQ', 'INTERVAL', 'COUNT', 'UNTIL', 'BYDAY', 'BYMONTHDAY', 'BYMONTH', 'BYSETPOS', 'WKST']);
const FREQS: ReadonlySet<string> = new Set(['DAILY', 'WEEKLY', 'MONTHLY', 'YEARLY']);
const WEEKDAY = '(?:MO|TU|WE|TH|FR|SA|SU)';

function intList(v: string, min: number, max: number, allowNegative: boolean): boolean {
  return v.split(',').every((x) => {
    if (!/^[+-]?\d{1,3}$/.test(x)) return false;
    const n = Number(x);
    if (n === 0 || (!allowNegative && n < 0)) return false;
    return Math.abs(n) >= min && Math.abs(n) <= max;
  });
}

/** The instant (ms) of the last second of a calendar day, in the zone an event takes place in. */
type DayEnd = (year: number, month: number, day: number) => number;

/** `YYYYMMDDTHHMMSSZ` for an instant. */
function basicUtc(ms: number): string {
  return new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z').replace(/[-:]/g, '');
}

const DAY_LAST = { hour: 23, minute: 59, second: 59 } as const;

/** The day end for a start given by the client: its zone, or for a dateTime with an offset and no zone that offset. */
function dayEndOfInput(raw: EventTimeIn, n: NormTime, ownerTz: string): DayEnd {
  if (n.kind === 'zoned') return (year, month, day) => localToUtcMs(n.tz, { year, month, day, ...DAY_LAST });
  if (n.kind === 'date') return (year, month, day) => localToUtcMs(ownerTz, { year, month, day, ...DAY_LAST });
  const o = raw as { dateTime: string; timeZone?: string | null };
  const off = o.timeZone === undefined || o.timeZone === null ? /([+-])(\d{2}):(\d{2})$/.exec(o.dateTime) : null;
  const offMs = off === null ? 0 : (off[1] === '-' ? -1 : 1) * (Number(off[2]) * 60 + Number(off[3])) * 60_000;
  return (year, month, day) => Date.UTC(year, month - 1, day, 23, 59, 59) - offMs;
}

/** The day end for a start read from a stored event: its own zone (the owner's for a floating one). */
function dayEndOfStored(t: ICAL.Time, ownerTz: string): DayEnd {
  return (year, month, day) => toUtcMs(ICAL.Time.fromData({ year, month, day, ...DAY_LAST, isDate: false }, t.zone), ownerTz);
}

/**
 * §9.7 RRULE input: FREQ DAILY/WEEKLY/MONTHLY/YEARLY, INTERVAL ≤ 365, COUNT ≤ 1000, UNTIL, BYDAY, BYMONTHDAY, BYMONTH,
 * BYSETPOS, WKST; anything else → invalid_input{field:'rrule'}. UNTIL is coerced to the DTSTART kind
 * (a date for all-day events, UTC for timed ones): a date-only UNTIL of a timed event includes that whole day where the
 * event takes place, so `dayEnd` gives the instant of its last second (without it: the day in UTC). Returns the parsed
 * ical.js Recur.
 * D-1: also refused are rules ical.js 2.2.1 would evaluate differently from what they say, and rules that can never
 * produce an occurrence from any start (rrule-safety.ts); the start-specific check is `assertSeriesSafe`.
 */
export function validateRrule(input: unknown, allDay: boolean, dayEnd?: DayEnd): ICAL.Recur {
  const bad = (): never => { throw new BridgeError('invalid_input', { field: 'rrule' }); };
  if (typeof input !== 'string' || input.length === 0 || input.length > 300) return bad();
  const s = input.trim().replace(/^RRULE:/i, '');
  if (!/^[A-Za-z0-9=;,+-]+$/.test(s)) return bad();
  const parts = new Map<string, string>();
  for (const seg of s.split(';')) {
    const eq = seg.indexOf('=');
    if (eq <= 0) return bad();
    const k = seg.slice(0, eq).toUpperCase();
    const v = seg.slice(eq + 1).toUpperCase();
    if (!RRULE_KEYS.has(k) || parts.has(k) || v.length === 0) return bad();
    parts.set(k, v);
  }
  const freq = parts.get('FREQ');
  if (freq === undefined || !FREQS.has(freq)) return bad();
  const interval = parts.get('INTERVAL');
  if (interval !== undefined && (!/^\d{1,3}$/.test(interval) || Number(interval) < 1 || Number(interval) > 365)) return bad();
  const count = parts.get('COUNT');
  if (count !== undefined && (!/^\d{1,4}$/.test(count) || Number(count) < 1 || Number(count) > 1000)) return bad();
  let until = parts.get('UNTIL');
  if (until !== undefined) {
    if (count !== undefined) return bad();
    const m = /^(\d{4})(\d{2})(\d{2})(?:T(\d{2})(\d{2})(\d{2})Z)?$/.exec(until);
    if (m === null || !validDate(Number(m[1]), Number(m[2]), Number(m[3]))) return bad();
    if (m[4] !== undefined && (Number(m[4]) > 23 || Number(m[5]) > 59 || Number(m[6]) > 59)) return bad();
    if (allDay) until = until.slice(0, 8);
    else if (m[4] === undefined) {
      const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
      until = basicUtc(dayEnd === undefined ? Date.UTC(y, mo - 1, d, 23, 59, 59) : dayEnd(y, mo, d));
    }
    parts.set('UNTIL', until);
  }
  const byday = parts.get('BYDAY');
  if (byday !== undefined && !new RegExp(`^[+-]?\\d{0,2}${WEEKDAY}(?:,[+-]?\\d{0,2}${WEEKDAY})*$`).test(byday)) return bad();
  if (byday !== undefined && byday.split(',').some((d) => /\d/.test(d) && (Number(d.replace(/[A-Z]+$/, '')) === 0 || Math.abs(Number(d.replace(/[A-Z]+$/, ''))) > 53))) return bad();
  const bymonthday = parts.get('BYMONTHDAY');
  if (bymonthday !== undefined && !intList(bymonthday, 1, 31, true)) return bad();
  const bymonth = parts.get('BYMONTH');
  if (bymonth !== undefined && !intList(bymonth, 1, 12, false)) return bad();
  const bysetpos = parts.get('BYSETPOS');
  if (bysetpos !== undefined && !intList(bysetpos, 1, 366, true)) return bad();
  const wkst = parts.get('WKST');
  if (wkst !== undefined && !new RegExp(`^${WEEKDAY}$`).test(wkst)) return bad();
  // ical.js 2.2.1 must evaluate the rule as written (otherwise the bridge would show instances other clients do not):
  // DAILY never matches, and WEEKLY ignores, BYDAY ordinals or signs (RFC 5545 forbids them there); BYSETPOS only
  // applies to BYDAY in MONTHLY, or BYDAY+BYMONTH in YEARLY; DAILY never matches a negative BYMONTHDAY; ordinals are
  // read from one digit (5 is the largest within a month).
  if (byday !== undefined && /(^|,)[+-][A-Z]/.test(byday)) return bad();
  if ((freq === 'DAILY' || freq === 'WEEKLY') && byday !== undefined && /\d/.test(byday)) return bad();
  if (freq === 'DAILY' && bymonthday !== undefined && bymonthday.includes('-')) return bad();
  const ordinalMax = freq === 'MONTHLY' || bymonth !== undefined ? 5 : 9;
  if (byday !== undefined && byday.split(',').some((d) => /\d/.test(d) && Math.abs(Number(d.replace(/[A-Z]+$/, ''))) > ordinalMax)) return bad();
  if (bysetpos !== undefined && !(byday !== undefined && bymonthday === undefined
    && (freq === 'MONTHLY' || (freq === 'YEARLY' && bymonth !== undefined)))) return bad();
  const norm = [...parts.entries()].map(([k, v]) => `${k}=${v}`).join(';');
  try {
    const r = ICAL.Recur.fromString(norm);
    if (String(r.freq) !== freq) return bad();
    // D-1: refuse a rule ical.js could never (or never safely) expand from ANY start, e.g. "every February 30th";
    // the start-specific check (INTERVAL can still make a rule unsatisfiable) runs once DTSTART is known.
    const n = normalizeRecur(r);
    if (!n.ok || shapeProblem(n.rule) !== null || !everSatisfiable(n.rule)) return bad();
    return r;
  } catch {
    return bad();
  }
}

/**
 * D-1: a recurring VEVENT's RRULE must be one rrule-safety.ts can bound from the VEVENT's own DTSTART (INTERVAL can
 * make an otherwise fine rule never match, e.g. DAILY;INTERVAL=7;BYDAY=TU from a Monday, which would hide the event
 * and hang every reader). Otherwise invalid_input{field:'rrule'} and nothing is written.
 */
function assertSeriesSafe(ev: ICAL.Component): void {
  const bad = (): never => { throw new BridgeError('invalid_input', { field: 'rrule' }); };
  const props = ev.getAllProperties('rrule');
  if (props.length === 0) return;
  if (props.length > 1) bad();
  const start = ev.getFirstPropertyValue('dtstart');
  if (!(start instanceof ICAL.Time)) bad();
  const n = normalizeRecur(props[0]!.getFirstValue());
  if (!n.ok) return bad();
  if (!planRule(n.rule, wallOf(start as ICAL.Time)).ok) bad();
}

// ---------------------------------------------------------------------------------------------
// Building new content

interface AttendeeIn { email: string; name?: string }

function normalizeAttendees(list: unknown): { emails: string[]; names: Map<string, string | null> } {
  if (!Array.isArray(list) || list.length > ATTENDEES_MAX) throw new BridgeError('invalid_input', { field: 'attendees' });
  const emails: string[] = [];
  const names = new Map<string, string | null>();
  for (const a of list as AttendeeIn[]) {
    if (a === null || typeof a !== 'object') throw new BridgeError('invalid_input', { field: 'attendees' });
    const n = normalizeAddress(a.email);
    if (n === null) throw new BridgeError('invalid_input', { field: 'attendees' });
    emails.push(n);
    if (!names.has(n)) names.set(n, a.name === undefined ? null : sanitizeParam(a.name));
  }
  return { emails, names };
}

const KEPT_ROLES = ['REQ-PARTICIPANT', 'OPT-PARTICIPANT', 'NON-PARTICIPANT', 'CHAIR'] as const;
const KEPT_PARTSTATS = ['NEEDS-ACTION', 'ACCEPTED', 'DECLINED', 'TENTATIVE'] as const;
const GUESTS_KEPT_HINT = 'Someone in attendees is not on the owner\'s allowlist, so nothing was changed and the event keeps the guests it has. '
  + 'Leave that person out, or ask the owner to add them to the allowlist or invite them from Apple Calendar.';

/**
 * Writes the participants of a §6.9 rule-2 decision onto `ev` (after removing any existing ones):
 * allow → `ORGANIZER:mailto:<MAIL_ADDRESS>` (no CN) plus one ATTENDEE each; stripped/none → none.
 * A guest who was on `ev` already keeps their reply, role and name: the list names who is invited, not who starts again.
 * Returns the participant set written.
 */
function writeNewParticipants(ev: ICAL.Component, gate: AttendeeGate, names: Map<string, string | null>, organizer: string | null): Set<string> {
  const before = new Map<string, ICAL.Property>();
  for (const p of ev.getAllProperties('attendee')) {
    const n = normalizeAddress(rawValue(p));
    if (n !== null && !before.has(n)) before.set(n, p);
  }
  ev.removeAllProperties('organizer');
  ev.removeAllProperties('attendee');
  if (gate.decision !== 'allow') return new Set();
  if (organizer === null) throw new BridgeError('unsupported', { reason: 'organizer_unavailable', field: 'attendees' });
  ev.addPropertyWithValue('organizer', `mailto:${organizer}`);
  const set = new Set<string>([organizer]);
  for (const addr of gate.attendees) {
    const n = normalizeAddress(addr);
    if (n === null) throw new BridgeError('internal');
    const p = ev.addPropertyWithValue('attendee', `mailto:${n}`);
    const old = before.get(n);
    const kept = (name: string): string | null => {
      const v = old?.getParameter(name);
      return typeof v === 'string' ? sanitizeParam(v) : null;
    };
    const cn = sanitizeParam(names.get(n) ?? null) ?? kept('cn');
    if (cn !== null) p.setParameter('cn', cn);
    const token = (name: string, allowed: readonly string[], otherwise: string): string => {
      const v = kept(name)?.toUpperCase();
      return v !== undefined && allowed.includes(v) ? v : otherwise;
    };
    p.setParameter('role', token('role', KEPT_ROLES, 'REQ-PARTICIPANT'));
    const partstat = token('partstat', KEPT_PARTSTATS, 'NEEDS-ACTION');
    p.setParameter('partstat', partstat);
    if (partstat === 'NEEDS-ACTION') p.setParameter('rsvp', 'TRUE');
    set.add(n);
  }
  return set;
}

function validateAlarms(list: unknown): number[] {
  if (!Array.isArray(list) || list.length > ALARMS_MAX) throw new BridgeError('invalid_input', { field: 'alarmsMinutesBefore' });
  for (const n of list) {
    if (typeof n !== 'number' || !Number.isInteger(n) || n < 0 || n > ALARM_MINUTES_MAX) {
      throw new BridgeError('invalid_input', { field: 'alarmsMinutesBefore' });
    }
  }
  return list as number[];
}

function addDisplayAlarm(ev: ICAL.Component, minutes: number): void {
  const a = new ICAL.Component('valarm');
  a.addPropertyWithValue('action', 'DISPLAY');
  const trig = ICAL.Property.fromString(`TRIGGER:${minutes === 0 ? 'PT0M' : `-PT${minutes}M`}`);
  a.addProperty(trig);
  a.addPropertyWithValue('description', 'Reminder');
  ev.addSubcomponent(a);
}

function nowUtc(nowMs: number): ICAL.Time {
  return ICAL.Time.fromData({ ...wallFromMs(Math.floor(nowMs / 1000) * 1000), isDate: false }, ICAL.Timezone.utcTimezone);
}

function stamp(ev: ICAL.Component, nowMs: number, bumpSequence: boolean): void {
  ev.updatePropertyWithValue('dtstamp', nowUtc(nowMs));
  ev.updatePropertyWithValue('last-modified', nowUtc(nowMs));
  if (bumpSequence) {
    const cur = ev.getFirstPropertyValue('sequence');
    const n = typeof cur === 'number' && Number.isInteger(cur) && cur >= 0 && cur < 1_000_000 ? cur : 0;
    ev.updatePropertyWithValue('sequence', n + 1);
  }
}

/**
 * `gate`: the outbound policy the gate rules read (the allowlist and draft-only come only from it, GATEWAY-DESIGN §8.3)
 * with the owner's own addresses; `cfg` gives identity and time only.
 */
export interface BuildContext { cfg: Pick<Config, 'selfAddresses' | 'timeZone' | 'mail'>; gate: GateView; nowMs: number }

export interface CreateFields extends EventFields { summary: string; start: EventTimeIn; end: EventTimeIn }

export interface BuiltEvent { ics: string; uid: string; gate: AttendeeGate; expected: Set<string> }

/** §9.7 "Create": a fresh VCALENDAR from typed fields only. The UID is `crypto.randomUUID().toUpperCase()`. */
export function buildNewEvent(i: CreateFields, ctx: BuildContext): BuiltEvent {
  const tz = ctx.cfg.timeZone;
  const summary = lineValue(i.summary, SUMMARY_MAX, 'summary');
  if (summary.trim().length === 0) throw new BridgeError('invalid_input', { field: 'summary' });
  const location = i.location === undefined || i.location === null ? null : lineValue(i.location, LOCATION_MAX, 'location');
  const description = i.description === undefined || i.description === null ? null : textValue(i.description, DESCRIPTION_MAX, 'description');
  const startIn = parseTimeIn(i.start, tz, 'start');
  const endIn = parseTimeIn(i.end, tz, 'end');
  checkOrder(startIn, endIn);
  const rrule = i.rrule === undefined || i.rrule === null ? null : validateRrule(i.rrule, startIn.kind === 'date', dayEndOfInput(i.start, startIn, tz));
  const recurring = rrule !== null;
  const start = writeForm(startIn, recurring);
  const end = writeForm(endIn, recurring);
  const alarms = i.alarmsMinutesBefore === undefined ? [] : validateAlarms(i.alarmsMinutesBefore);
  if (i.transparency !== undefined && i.transparency !== 'opaque' && i.transparency !== 'transparent') {
    throw new BridgeError('invalid_input', { field: 'transparency' });
  }
  const { emails, names } = normalizeAttendees(i.attendees ?? []);
  const gate = decideNewAttendeesFor(ctx.gate, emails);

  const uid = crypto.randomUUID().toUpperCase();
  const root = new ICAL.Component(['vcalendar', [], []]);
  root.addPropertyWithValue('prodid', PRODID);
  root.addPropertyWithValue('version', '2.0');
  root.addPropertyWithValue('calscale', 'GREGORIAN');
  for (const n of [start, end]) if (n.kind === 'zoned') ensureVtimezone(root, n.tz, start.ms);
  const ev = new ICAL.Component('vevent');
  root.addSubcomponent(ev);
  ev.addPropertyWithValue('uid', uid);
  ev.addPropertyWithValue('dtstamp', nowUtc(ctx.nowMs));
  ev.addPropertyWithValue('created', nowUtc(ctx.nowMs));
  ev.addPropertyWithValue('last-modified', nowUtc(ctx.nowMs));
  ev.addPropertyWithValue('sequence', 0);
  ev.addPropertyWithValue('summary', summary);
  setNormTime(root, ev, 'dtstart', start);
  setNormTime(root, ev, 'dtend', end);
  if (location !== null && location.length > 0) ev.addPropertyWithValue('location', location);
  if (description !== null && description.length > 0) ev.addPropertyWithValue('description', description);
  if (rrule !== null) ev.addPropertyWithValue('rrule', rrule);
  assertSeriesSafe(ev);
  if (i.transparency !== undefined) ev.addPropertyWithValue('transp', i.transparency === 'transparent' ? 'TRANSPARENT' : 'OPAQUE');
  const expected = writeNewParticipants(ev, gate, names, ctx.cfg.mail?.address ?? null);
  for (const m of alarms) addDisplayAlarm(ev, m);
  return { ics: root.toString(), uid, gate, expected };
}

// ---------------------------------------------------------------------------------------------
// Read-modify-write edits (§9.7 "Update", "Deletes", "Respond")

export type EditRequest =
  | { kind: 'update'; scope: 'this' | 'all'; recurrenceId?: string; changes: EventFields }
  | { kind: 'delete-instance'; recurrenceId: string }
  | { kind: 'respond'; recurrenceId?: string; response: 'accepted' | 'declined' | 'tentative' };

export interface EditOutcome {
  ics: string;
  gate: AttendeeGate;
  /** The participant set the body must carry (from the gate decision and the ORIGINAL data, never the output). */
  expected: Set<string>;
  recurrenceId: string | null;
}

class EditState {
  readonly original = new Map<ICAL.Component, Set<string>>();
  readonly replaced = new Map<ICAL.Component, Set<string>>();
  readonly touched = new Set<ICAL.Component>();
  constructor(readonly root: ICAL.Component) {
    for (const ev of root.getAllSubcomponents('vevent')) this.original.set(ev, eventParticipantKeys(ev));
  }
  expected(): Set<string> {
    const out = new Set<string>();
    for (const ev of this.root.getAllSubcomponents('vevent')) {
      const s = this.replaced.get(ev) ?? this.original.get(ev);
      if (s === undefined) throw new BridgeError('internal');
      for (const k of s) out.add(k);
    }
    return out;
  }
}

function onlySeries(root: ICAL.Component): { master: ICAL.Component | null; overrides: ICAL.Component[] } {
  const all = series(root);
  if (all.length !== 1) throw new BridgeError('unsupported', { reason: 'multiple_uids' });
  return all[0]!;
}

function isRecurringMaster(master: ICAL.Component | null): boolean {
  return master !== null && new ICAL.Event(master).isRecurring();
}

/** Creates an override for a generated occurrence: master copy without RRULE/RDATE/EXDATE, RECURRENCE-ID in the master's form. */
function createOverride(st: EditState, master: ICAL.Component, occ: Occurrence): ICAL.Component {
  const ov = new ICAL.Component(JSON.parse(JSON.stringify(master.toJSON())) as unknown[]);
  for (const n of ['rrule', 'rdate', 'exdate', 'exrule', 'recurrence-id', 'duration']) ov.removeAllProperties(n);
  const tzid = masterTzid(st.root, master);
  setSeriesTime(ov, 'recurrence-id', occ.originalStart!, tzid);
  setSeriesTime(ov, 'dtstart', occ.start, tzid);
  setSeriesTime(ov, 'dtend', occ.end, tzid);
  st.root.addSubcomponent(ov);
  // The copy carries exactly the master's ORIGINAL participants.
  const orig = st.original.get(master);
  if (orig === undefined) throw new BridgeError('internal');
  st.original.set(ov, new Set(orig));
  return ov;
}

/** The VEVENT addressed by `rid`: an existing override, or a new one created from the master. */
function instanceTarget(st: EditState, master: ICAL.Component | null, rid: string, ownerTz: string): ICAL.Component {
  const occ = findInstance(st.root, rid, ownerTz);
  if (occ === null) throw new BridgeError('not_found');
  if (occ.item !== master) return occ.item;
  if (master === null || !isRecurringMaster(master)) throw new BridgeError('invalid_input', { field: 'recurrenceId' });
  return createOverride(st, master, occ);
}

function normFromIcal(t: ICAL.Time, ownerTz: string): NormTime | null {
  if (t.isDate) {
    return { kind: 'date', year: t.year, month: t.month, day: t.day, ms: localToUtcMs(ownerTz, { year: t.year, month: t.month, day: t.day, hour: 0, minute: 0, second: 0 }) };
  }
  return null;
}

/** Times to apply, already in the terms of the VEVENT they are applied to. */
interface NewTimes { readonly start: NormTime | null; readonly end: NormTime | null }

function timesIn(changes: EventFields, ownerTz: string): NewTimes {
  return {
    start: changes.start === undefined ? null : parseTimeIn(changes.start, ownerTz, 'start'),
    end: changes.end === undefined ? null : parseTimeIn(changes.end, ownerTz, 'end'),
  };
}

/** Applies start/end changes to one VEVENT (duration kept when only the start moves). */
function applyTimes(st: EditState, ev: ICAL.Component, times: NewTimes, ownerTz: string, recurring: boolean): void {
  if (times.start === null && times.end === null) return;
  const e = new ICAL.Event(ev);
  const oldS = e.startDate;
  const oldE = e.endDate ?? oldS;
  if (oldS === null || oldS === undefined) throw new BridgeError('upstream_unavailable', { reason: 'ical_invalid' });
  const newS = times.start === null ? null : writeForm(times.start, recurring);
  let newE = times.end === null ? null : writeForm(times.end, recurring);
  const hasDuration = ev.hasProperty('duration') && !ev.hasProperty('dtend');

  if (newS !== null && newE === null && !hasDuration) {
    if (newS.kind === 'date') {
      if (!oldS.isDate) throw new BridgeError('invalid_input', { field: 'end' });
      const days = Math.max(1, Math.round((Date.UTC(oldE.year, oldE.month - 1, oldE.day) - Date.UTC(oldS.year, oldS.month - 1, oldS.day)) / DAY_MS));
      newE = addDays(newS, days, ownerTz);
    } else {
      if (oldS.isDate) throw new BridgeError('invalid_input', { field: 'end' });
      newE = shiftMs(newS, Math.max(0, toUtcMs(oldE, ownerTz) - toUtcMs(oldS, ownerTz)));
    }
  }
  if (newS !== null && newE !== null) checkOrder(newS, newE);
  if (newS === null && newE !== null) {
    const cur = normFromIcal(oldS, ownerTz);
    if (cur !== null) checkOrder(cur, newE);
    else {
      if (newE.kind === 'date') throw new BridgeError('invalid_input', { field: 'end' });
      if (newE.ms <= toUtcMs(oldS, ownerTz)) throw new BridgeError('invalid_input', { field: 'end' });
    }
  }
  if (newS !== null && newE === null && hasDuration && (newS.kind === 'date') !== oldS.isDate) {
    throw new BridgeError('invalid_input', { field: 'end' });
  }
  if (newS !== null) setNormTime(st.root, ev, 'dtstart', newS);
  if (newE !== null) {
    ev.removeAllProperties('duration');
    setNormTime(st.root, ev, 'dtend', newE);
  }
}

// ----- moving a whole series -----

const SERIES_START_HINT = 'These times are on another date than the first occurrence of the series, so applying them to the whole series would '
  + 'drop or add occurrences. Give recurrenceId too: the occurrence that start and end describe. The whole series then moves by the same amount.';
const SERIES_RULE_HINT = 'This moves the series to another day, but its repeat rule names days. Give the new rrule in the same change.';
const SERIES_KIND_HINT = 'This series has changed or cancelled occurrences, which cannot be carried over between all-day and timed. '
  + 'Ask the owner to make this change in Apple Calendar.';

/** A wall-clock time as if it were UTC: differences of these are wall-clock differences, whatever the zones. */
function wallMs(w: { year: number; month: number; day: number; hour: number; minute: number; second: number }): number {
  return Date.UTC(w.year, w.month - 1, w.day, w.hour, w.minute, w.second);
}

const normWall = (n: NormTime): number => (n.kind === 'date' ? Date.UTC(n.year, n.month - 1, n.day) : n.kind === 'utc' ? n.ms : wallMs(n.wall));

/** The wall time `ms` (wallMs form) written the way `like` is: a date, UTC, or its zone. */
function atWall(like: NormTime, ms: number, ownerTz: string): NormTime {
  const wall = wallFromMs(ms);
  if (like.kind === 'utc') return { kind: 'utc', ms };
  if (like.kind === 'zoned') return { kind: 'zoned', tz: like.tz, wall, ms: localToUtcMs(like.tz, wall) };
  const { year, month, day } = wall;
  return { kind: 'date', year, month, day, ms: localToUtcMs(ownerTz, { year, month, day, hour: 0, minute: 0, second: 0 }) };
}

/** A stored time's wall clock in the zone of the series (`first`, the old DTSTART), in wallMs form. */
function seriesWall(t: ICAL.Time, first: ICAL.Time, ownerTz: string): number {
  if (t.isDate) return Date.UTC(t.year, t.month - 1, t.day);
  if (first.isDate || t.zone === first.zone || (isFloating(t) && isFloating(first))) return wallMs(wallOf(t));
  const ms = toUtcMs(t, ownerTz);
  if (isUtc(first)) return ms;
  if (isFloating(first)) return wallMs(wallFields(ownerTz, ms));
  return wallMs(wallOf(ICAL.Time.fromData({ ...wallFromMs(ms), isDate: false }, ICAL.Timezone.utcTimezone).convertToZone(first.zone)));
}

/** The IANA zone a stored time is in, or null. */
function ianaZone(t: ICAL.Time): string | null {
  const id = t.zone?.tzid;
  return !t.isDate && !isFloating(t) && !isUtc(t) && typeof id === 'string' && isValidTimeZone(id) ? id : null;
}

/**
 * Scope `all` with new times on a series. Returns the master's new start and end, and moves what is tied to the old start
 * along with it by the same wall-clock amount: EXDATEs, RDATEs, the RECURRENCE-ID of every changed occurrence (and its
 * times, unless that occurrence had been moved by itself), and the rule's UNTIL when the rule stays. Without this a
 * cancelled occurrence comes back and a changed one is lost, because both are found by their original start.
 *
 * `recurrenceId` names the occurrence that the given times describe (a listing shows occurrences, not the series' first
 * start). Without it the times are the first occurrence's, and another start DATE is refused: it would silently drop every
 * earlier occurrence. Edits nothing when it throws before the last step.
 */
function moveSeries(st: EditState, master: ICAL.Component, overrides: ICAL.Component[], given: NewTimes, ruleChanges: boolean,
  recurrenceId: string | undefined, ownerTz: string): NewTimes {
  if (given.start === null && given.end === null) return given;
  const { root } = st;
  const event = new ICAL.Event(master);
  const first = event.startDate;
  if (first === null || first === undefined) throw new BridgeError('upstream_unavailable', { reason: 'ical_invalid' });
  // A time given as an instant stays in the zone of the series: in UTC the series would drift when the clocks change.
  const zone = ianaZone(first);
  const inZone = (n: NormTime | null): NormTime | null =>
    (n !== null && n.kind === 'utc' && zone !== null ? { kind: 'zoned', tz: zone, ms: n.ms, wall: wallFields(zone, n.ms) } : n);
  let start = inZone(given.start);
  let end = inZone(given.end);
  const firstWall = wallMs(wallOf(first));
  const dayOf = (ms: number): number => Math.floor(ms / DAY_MS);

  if (recurrenceId !== undefined) {
    const occ = findInstance(root, recurrenceId, ownerTz);
    if (occ === null) throw new BridgeError('not_found');
    const rebase = (n: NormTime | null, field: 'start' | 'end'): NormTime | null => {
      if (n === null) return null;
      // Another kind (all-day or timed) has no time to measure from: only the day moves.
      if ((n.kind === 'date') !== first.isDate) return atWall(n, normWall(n) + (dayOf(firstWall) - dayOf(wallMs(wallOf(occ.start)))) * DAY_MS, ownerTz);
      const from = wallMs(wallOf(field === 'start' ? occ.start : occ.end));
      const to = field === 'start' ? firstWall : wallMs(wallOf(event.endDate ?? first));
      return atWall(n, to + (normWall(n) - from), ownerTz);
    };
    start = rebase(start, 'start');
    end = rebase(end, 'end');
  }
  if (start === null) return { start, end };

  const delta = normWall(start) - firstWall;
  const days = dayOf(normWall(start)) - dayOf(firstWall);
  if (days !== 0 && recurrenceId === undefined) throw new BridgeError('invalid_input', { field: 'recurrenceId', hint: SERIES_START_HINT });

  const rule = master.getFirstPropertyValue('rrule');
  if (days !== 0 && !ruleChanges && rule instanceof ICAL.Recur) {
    const by = Object.keys(rule.parts as Record<string, unknown>);
    const wholeWeeks = days % 7 === 0 && rule.freq === 'WEEKLY' && by.every((k) => k === 'BYDAY');
    if (by.length > 0 && !wholeWeeks) throw new BridgeError('invalid_input', { field: 'rrule', hint: SERIES_RULE_HINT });
  }

  const dated = ['exdate', 'rdate'] as const;
  const hasExceptions = overrides.length > 0 || dated.some((n) => master.hasProperty(n));
  const kindChanges = (start.kind === 'date') !== first.isDate;
  if (kindChanges && hasExceptions) throw new BridgeError('unsupported', { reason: 'series_exceptions', field: 'start', hint: SERIES_KIND_HINT });
  const newStart = start;
  if (!kindChanges && (delta !== 0 || (newStart.kind === 'zoned' ? newStart.tz !== zone : newStart.kind === 'utc' && !isUtc(first)))) {
    /** The moved form of a stored time: a plain date moves by whole days and stays a date. */
    const moved = (t: ICAL.Time): NormTime => (t.isDate
      ? atWall({ kind: 'date', year: t.year, month: t.month, day: t.day, ms: 0 }, seriesWall(t, first, ownerTz) + days * DAY_MS, ownerTz)
      : atWall(newStart, seriesWall(t, first, ownerTz) + delta, ownerTz));
    const lists = dated.map((name) => ({ name, values: master.getAllProperties(name).flatMap((p) => p.getValues() as unknown[]) }));
    if (lists.some((l) => l.values.some((v) => !(v instanceof ICAL.Time)))) throw new BridgeError('unsupported', { reason: 'series_exceptions', field: 'start' });
    for (const l of lists) {
      if (l.values.length === 0) continue;
      const next = (l.values as ICAL.Time[]).map(moved);
      master.removeAllProperties(l.name);
      for (const n of next) addNormTime(root, master, l.name, n);
    }
    for (const ov of overrides) {
      const rid = ov.getFirstPropertyValue('recurrence-id');
      if (!(rid instanceof ICAL.Time)) continue;
      const e = new ICAL.Event(ov);
      const [s, t] = [e.startDate, ov.getFirstPropertyValue('dtend')];
      const inPlace = s !== null && s !== undefined && s.isDate === rid.isDate && seriesWall(s, first, ownerTz) === seriesWall(rid, first, ownerTz);
      const next = { rid: moved(rid), s: inPlace ? moved(s) : null, t: inPlace && t instanceof ICAL.Time ? moved(t) : null };
      st.touched.add(ov);
      const range = ov.getFirstProperty('recurrence-id')?.getParameter('range');
      setNormTime(root, ov, 'recurrence-id', next.rid);
      if (typeof range === 'string') ov.getFirstProperty('recurrence-id')!.setParameter('range', range);
      if (next.s !== null) setNormTime(root, ov, 'dtstart', next.s);
      if (next.t !== null) setNormTime(root, ov, 'dtend', next.t);
    }
    if (!ruleChanges && rule instanceof ICAL.Recur && rule.until instanceof ICAL.Time) {
      const u = rule.until;
      const n = u.isDate ? moved(u) : ((): NormTime => {
        const at = atWall(newStart, seriesWall(u, first, ownerTz) + delta, ownerTz);
        return isUtc(u) ? { kind: 'utc', ms: at.ms } : at;
      })();
      const r = rule.clone();
      r.until = icalTime(n);
      master.updatePropertyWithValue('rrule', r);
    }
  }
  return { start, end };
}

function applyScalarFields(ev: ICAL.Component, changes: EventFields): void {
  if (changes.summary !== undefined) {
    const s = lineValue(changes.summary, SUMMARY_MAX, 'summary');
    if (s.trim().length === 0) throw new BridgeError('invalid_input', { field: 'summary' });
    ev.updatePropertyWithValue('summary', s);
  }
  if (changes.location !== undefined) {
    ev.removeAllProperties('location');
    if (changes.location !== null) {
      const v = lineValue(changes.location, LOCATION_MAX, 'location');
      if (v.length > 0) ev.addPropertyWithValue('location', v);
    }
  }
  if (changes.description !== undefined) {
    ev.removeAllProperties('description');
    if (changes.description !== null) {
      const v = textValue(changes.description, DESCRIPTION_MAX, 'description');
      if (v.length > 0) ev.addPropertyWithValue('description', v);
    }
  }
  if (changes.transparency !== undefined) {
    if (changes.transparency !== 'opaque' && changes.transparency !== 'transparent') throw new BridgeError('invalid_input', { field: 'transparency' });
    ev.updatePropertyWithValue('transp', changes.transparency === 'transparent' ? 'TRANSPARENT' : 'OPAQUE');
  }
  if (changes.alarmsMinutesBefore !== undefined) {
    const alarms = validateAlarms(changes.alarmsMinutesBefore);
    ev.removeAllSubcomponents('valarm');
    for (const m of alarms) addDisplayAlarm(ev, m);
  }
}

function hasAnyChange(c: EventFields): boolean {
  return c !== null && typeof c === 'object' && Object.values(c).some((v) => v !== undefined);
}

/**
 * Runs one edit on a parsed resource (inside `withZones`). Applies rule 3 first (refused → gate_refused, nothing
 * changed). Returns the serialized VCALENDAR plus the expected participant set for `assertParticipants`.
 */
export function editEvent(root: ICAL.Component, req: EditRequest, ctx: BuildContext): EditOutcome {
  const ownerTz = ctx.cfg.timeZone;
  const existing = existingParticipantsGate(root, ctx.gate);
  const st = new EditState(root);
  const { master, overrides } = onlySeries(root);
  const recurring = isRecurringMaster(master);
  let gate: AttendeeGate = existing;
  let rid: string | null = null;

  if (req.kind === 'update') {
    const changes = req.changes;
    if (!hasAnyChange(changes)) throw new BridgeError('invalid_input', { field: 'changes' });
    if (req.scope !== 'this' && req.scope !== 'all') throw new BridgeError('invalid_input', { field: 'scope' });
    let primary: ICAL.Component;
    let attendeeTargets: ICAL.Component[];
    if (req.scope === 'all' || (!recurring && req.recurrenceId === undefined)) {
      if (master === null) throw new BridgeError('invalid_input', { field: 'scope' });
      primary = master;
      attendeeTargets = [master, ...overrides];
      let newRule: ICAL.Recur | null = null;
      if (changes.rrule !== undefined) {
        const startKindDate = changes.start !== undefined ? 'date' in (changes.start as object) : (new ICAL.Event(master).startDate?.isDate ?? false);
        if (changes.rrule === null) {
          for (const n of ['rrule', 'rdate', 'exdate', 'exrule']) master.removeAllProperties(n);
          for (const ov of overrides) root.removeSubcomponent(ov);
          attendeeTargets = [master];
        } else {
          const first = master.getFirstPropertyValue('dtstart');
          const dayEnd = changes.start !== undefined ? dayEndOfInput(changes.start, parseTimeIn(changes.start, ownerTz, 'start'), ownerTz)
            : first instanceof ICAL.Time ? dayEndOfStored(first, ownerTz) : undefined;
          newRule = validateRrule(changes.rrule, startKindDate, dayEnd);
        }
      }
      let times = timesIn(changes, ownerTz);
      // A series that stays one is moved as a whole, with its exceptions (the rule as it was: moveSeries reads it).
      if (recurring && changes.rrule !== null) times = moveSeries(st, master, overrides, times, newRule !== null, req.recurrenceId, ownerTz);
      if (newRule !== null) master.updatePropertyWithValue('rrule', newRule);
      applyTimes(st, master, times, ownerTz, recurring || newRule !== null);
      // D-1: a new rule, or a new start for an existing rule, must still be expandable (the start can change that).
      if ((changes.rrule !== undefined && changes.rrule !== null) || changes.start !== undefined) assertSeriesSafe(master);
    } else {
      if (req.recurrenceId === undefined) throw new BridgeError('invalid_input', { field: 'recurrenceId' });
      if (changes.rrule !== undefined) throw new BridgeError('invalid_input', { field: 'rrule' });
      primary = instanceTarget(st, master, req.recurrenceId, ownerTz);
      attendeeTargets = [primary];
      rid = req.recurrenceId;
      applyTimes(st, primary, timesIn(changes, ownerTz), ownerTz, true);
    }
    applyScalarFields(primary, changes);
    st.touched.add(primary);
    if (changes.attendees !== undefined) {
      const { emails, names } = normalizeAttendees(changes.attendees);
      gate = decideNewAttendeesFor(ctx.gate, emails);
      // Leaving everybody out is right for an event without guests; on one that has them it would uninvite them all.
      if (gate.decision === 'stripped' && existing.decision === 'allow' && existing.attendees.length > 0) {
        throw new BridgeError('gate_refused', { reason: 'participants_not_allowlisted', field: 'attendees', hint: GUESTS_KEPT_HINT });
      }
      for (const t of attendeeTargets) {
        st.replaced.set(t, writeNewParticipants(t, gate, names, ctx.cfg.mail?.address ?? null));
        st.touched.add(t);
      }
    }
    for (const t of st.touched) stamp(t, ctx.nowMs, true);
  } else if (req.kind === 'delete-instance') {
    if (master === null || !recurring) throw new BridgeError('invalid_input', { field: 'scope' });
    const occ = findInstance(root, req.recurrenceId, ownerTz);
    if (occ === null) throw new BridgeError('not_found');
    rid = req.recurrenceId;
    setSeriesTime(master, 'exdate', occ.originalStart!, masterTzid(root, master), true);
    for (const ov of overrides) {
      const r = ov.getFirstPropertyValue('recurrence-id') as ICAL.Time | null;
      if (r !== null && recurrenceIdOf(r, ownerTz) === req.recurrenceId) root.removeSubcomponent(ov);
    }
    stamp(master, ctx.nowMs, true);
  } else {
    const { organizers } = collectParticipants(root);
    const g = decideRespondFor(ctx.gate, organizers);
    if (g.decision === 'refused') throw new BridgeError('gate_refused', { reason: g.reason });
    if (g.decision === 'none') throw new BridgeError('not_found', { reason: 'not_invited' });
    gate = g;
    let targets: ICAL.Component[];
    if (req.recurrenceId !== undefined) {
      targets = [instanceTarget(st, master, req.recurrenceId, ownerTz)];
      rid = req.recurrenceId;
    } else {
      targets = master !== null ? [master, ...overrides] : [...overrides];
    }
    const partstat = req.response.toUpperCase();
    let hits = 0;
    for (const t of targets) {
      let hit = false;
      for (const p of t.getAllProperties('attendee')) {
        const n = normalizeAddress(rawValue(p));
        if (n === null || !ctx.cfg.selfAddresses.has(n)) continue;
        p.setParameter('partstat', partstat);
        p.removeParameter('rsvp');
        hit = true;
      }
      if (hit) {
        hits++;
        stamp(t, ctx.nowMs, false);
      }
    }
    if (hits === 0 || (req.recurrenceId !== undefined && hits !== targets.length)) throw new BridgeError('not_found', { reason: 'not_invited' });
  }

  stripEmailAlarms(root);
  return { ics: root.toString(), gate, expected: st.expected(), recurrenceId: rid };
}

// ---------------------------------------------------------------------------------------------
// DTOs

const PARTSTATS: ReadonlySet<string> = new Set(['needs-action', 'accepted', 'declined', 'tentative', 'delegated']);

function participantFrom(p: ICAL.Property, withStatus: boolean): Participant {
  const raw = rawValue(p);
  const email = normalizeAddress(raw) ?? truncateChars(sanitizeText(raw.replace(/^mailto:/i, '')).trim(), 254).text;
  const cn = paramString(p, 'cn');
  const name = cn === null ? null : truncateChars(sanitizeText(cn).trim(), 200).text || null;
  let partStat: PartStat | null = null;
  let role: string | null = null;
  if (withStatus) {
    const ps = paramString(p, 'partstat')?.toLowerCase() ?? null;
    partStat = ps !== null && PARTSTATS.has(ps) ? (ps as PartStat) : null;
    const r = paramString(p, 'role');
    role = r === null ? null : truncateChars(sanitizeText(r).toLowerCase(), 32).text || null;
  }
  return { email, name, partStat, role };
}

function textProp(ev: ICAL.Component, name: string): string | null {
  const v = ev.getFirstPropertyValue(name);
  return typeof v === 'string' ? v : null;
}

export interface InstanceMeta {
  eventId: EventId; calendarId: CalendarId; etag: string | null; writable: boolean;
  cfg: Pick<Config, 'selfAddresses' | 'timeZone'>;
}

export function toInstance(occ: Occurrence, m: InstanceMeta): EventInstance {
  const ev = occ.item;
  const tz = m.cfg.timeZone;
  const orgProp = ev.getFirstProperty('organizer');
  const attendees = ev.getAllProperties('attendee').map((p) => participantFrom(p, true));
  const mine = attendees.find((a) => m.cfg.selfAddresses.has(a.email));
  const status = textProp(ev, 'status')?.toLowerCase() ?? null;
  const location = textProp(ev, 'location');
  return {
    eventId: m.eventId, calendarId: m.calendarId, etag: m.etag, recurrenceId: occ.recurrenceId, isRecurring: occ.isRecurring,
    allDay: occ.allDay, start: timeOut(occ.start, tz), end: allDayEnd(occ, tz),
    summary: untrusted(textProp(ev, 'summary') ?? '', SUMMARY_MAX),
    location: location === null ? null : untrusted(location, LOCATION_MAX),
    status: status === 'confirmed' || status === 'tentative' || status === 'cancelled' ? status : null,
    organizer: orgProp === null ? null : participantFrom(orgProp, false),
    attendees, myPartStat: mine?.partStat ?? null, readOnly: !m.writable,
    ...(occ.unexpanded === true ? { recurrenceUnexpanded: true as const } : {}),
  };
}

/** All-day: exclusive end date; a missing or non-advancing DTEND means one day. */
function allDayEnd(occ: Occurrence, tz: string): ReturnType<typeof timeOut> {
  if (occ.start.isDate) {
    const s = occ.start;
    const e = occ.end;
    if (!e.isDate || Date.UTC(e.year, e.month - 1, e.day) <= Date.UTC(s.year, s.month - 1, s.day)) {
      const d = new Date(Date.UTC(s.year, s.month - 1, s.day + 1));
      return { date: formatDate(d.getUTCFullYear(), d.getUTCMonth() + 1, d.getUTCDate()) };
    }
  }
  return timeOut(occ.end, tz);
}

function alarmMinutes(ev: ICAL.Component): number[] {
  const out: number[] = [];
  for (const a of ev.getAllSubcomponents('valarm')) {
    const tp = a.getFirstProperty('trigger');
    if (tp === null) continue;
    const related = paramString(tp, 'related');
    if (related !== null && related.toUpperCase() === 'END') continue;
    const v = tp.getFirstValue();
    if (v instanceof ICAL.Duration) {
      const secs = v.toSeconds();
      if (secs <= 0) out.push(Math.round(-secs / 60));
    }
  }
  return out.slice(0, 20);
}

export function toDetail(occ: Occurrence, m: InstanceMeta): EventDetail {
  const base = toInstance(occ, m);
  const ev = occ.item;
  const master = occ.master ?? (occ.isRecurring ? null : occ.item);
  const description = textProp(ev, 'description');
  let rrule: string | null = null;
  const exdates: string[] = [];
  if (master !== null) {
    const r = master.getFirstPropertyValue('rrule');
    if (r instanceof ICAL.Recur) rrule = truncateChars(r.toString(), 1000).text;
    for (const p of master.getAllProperties('exdate')) {
      for (const v of p.getValues()) if (v instanceof ICAL.Time && exdates.length < 500) exdates.push(recurrenceIdOf(v, m.cfg.timeZone));
    }
  }
  const transp = textProp(ev, 'transp');
  const url = ev.getFirstPropertyValue('url');
  return {
    ...base,
    description: description === null ? null : untrusted(description, DESCRIPTION_MAX),
    rrule, exdates, alarmsMinutesBefore: alarmMinutes(ev),
    transparency: transp !== null && transp.toUpperCase() === 'TRANSPARENT' ? 'transparent' : 'opaque',
    // D6b D-FIX-URL: an empty URL property is no URL (null), not "".
    url: typeof url === 'string' && url.length > 0 ? truncateChars(url, 2048).text : null,
  };
}

/** Text filter for listings: case-insensitive substring over summary, location and description. */
export function matchesText(ev: ICAL.Component, needle: string): boolean {
  const n = needle.toLocaleLowerCase('en');
  for (const name of ['summary', 'location', 'description']) {
    const v = textProp(ev, name);
    if (v !== null && v.toLocaleLowerCase('en').includes(n)) return true;
  }
  return false;
}
