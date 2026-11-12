// test/fixtures/gate-d1.ts: a frozen copy, never edit. src/core/gate.ts exactly as it was before P2 (D1), with only the
// import paths adjusted; test/unit/core/gate-equivalence.test.ts compares the policy-based gate against it.
// Outbound and calendar gate decisions (DESIGN §6.9). Pure; imports only config, address, errors, ids.
// The allowlist comes only from Config and is never written or derived from contacts (SEC-17).
import { normalizeAddress } from '../../src/core/address';
import type { Config } from '../../src/core/config';
import type { CalendarId } from '../../src/core/ids';

export type RecipientGate =
  | { decision: 'send'; recipients: string[] }
  | { decision: 'draft'; reason: 'not_allowlisted' | 'allowlist_invalid' | 'daily_send_cap'; notAllowlisted: string[] };
export type AttendeeGate =
  | { decision: 'none' }
  | { decision: 'allow'; attendees: string[] }
  | { decision: 'stripped'; removed: string[] }
  | { decision: 'refused'; reason: 'participants_not_allowlisted' | 'organizer_not_allowlisted'; offending: string[] };
export type CalendarWriteCheck = { ok: true } | { ok: false; code: 'readonly_calendar' } | { ok: false; code: 'gate_refused'; reason: 'shared_calendar' };

/** A display form for an address that failed normalization (never matches the allowlist). */
function rawForm(s: unknown): string {
  return typeof s === 'string' ? s.trim().toLowerCase().slice(0, 254) : '';
}

interface Classified { normalized: string | null; display: string }

function classify(list: readonly string[]): Classified[] {
  const seen = new Set<string>();
  const out: Classified[] = [];
  for (const s of Array.isArray(list) ? list : []) {
    const normalized = typeof s === 'string' ? normalizeAddress(s) : null;
    const display = normalized ?? rawForm(s);
    // De-duplicate valid and invalid entries separately: an invalid entry's raw form can equal a valid address
    // (e.g. U+212A KELVIN SIGN lowercases to ASCII 'k') and must never be dropped in favour of it.
    const key = normalized !== null ? `n:${normalized}` : `r:${display}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ normalized, display });
  }
  return out;
}

export function isAllowlisted(cfg: Pick<Config, 'allowlist'>, address: string): boolean {
  const n = normalizeAddress(address);
  return n !== null && cfg.allowlist.has(n);
}

/** Rule 1: `send` only with ≥ 1 recipient, all allowlisted, and no `allowlist_invalid` problem. */
export function decideRecipients(cfg: Pick<Config, 'allowlist' | 'problems'>, recipients: string[]): RecipientGate {
  const items = classify(recipients);
  if (cfg.problems.includes('allowlist_invalid')) {
    return { decision: 'draft', reason: 'allowlist_invalid', notAllowlisted: items.map((i) => i.display) };
  }
  const notAllowlisted = items.filter((i) => i.normalized === null || !cfg.allowlist.has(i.normalized)).map((i) => i.display);
  if (items.length === 0 || notAllowlisted.length > 0) {
    return { decision: 'draft', reason: 'not_allowlisted', notAllowlisted };
  }
  return { decision: 'send', recipients: items.map((i) => i.normalized as string) };
}

function isSelf(cfg: Pick<Config, 'selfAddresses'>, i: Classified): boolean {
  return i.normalized !== null && cfg.selfAddresses.has(i.normalized);
}

/** Rule 2: self removed first; none left → `none`; all allowlisted → `allow`; otherwise `stripped`. */
export function decideNewAttendees(cfg: Pick<Config, 'allowlist' | 'selfAddresses'>, attendees: string[]): AttendeeGate {
  const others = classify(attendees).filter((i) => !isSelf(cfg, i));
  if (others.length === 0) return { decision: 'none' };
  const removed = others.filter((i) => i.normalized === null || !cfg.allowlist.has(i.normalized)).map((i) => i.display);
  if (removed.length > 0) return { decision: 'stripped', removed };
  return { decision: 'allow', attendees: others.map((i) => i.normalized as string) };
}

/**
 * Rule 3: when any VEVENT (master or override) carries an ATTENDEE, every ORGANIZER and ATTENDEE across
 * all VEVENTs, self excluded, must be allowlisted; otherwise `refused`. No attendees → `none`.
 */
export function decideExistingParticipants(cfg: Pick<Config, 'allowlist' | 'selfAddresses'>, organizers: string[], attendees: string[]): AttendeeGate {
  if (!Array.isArray(attendees) || attendees.length === 0) return { decision: 'none' };
  const others = classify([...(Array.isArray(organizers) ? organizers : []), ...attendees]).filter((i) => !isSelf(cfg, i));
  const offending = others.filter((i) => i.normalized === null || !cfg.allowlist.has(i.normalized)).map((i) => i.display);
  if (offending.length > 0) return { decision: 'refused', reason: 'participants_not_allowlisted', offending };
  return { decision: 'allow', attendees: others.map((i) => i.normalized as string) };
}

/** Rule 4: every ORGANIZER (self excluded) must be allowlisted. No organizer → `none`. */
export function decideRespond(cfg: Pick<Config, 'allowlist' | 'selfAddresses'>, organizers: string[]): AttendeeGate {
  const others = classify(organizers).filter((i) => !isSelf(cfg, i));
  if (others.length === 0) return { decision: 'none' };
  const offending = others.filter((i) => i.normalized === null || !cfg.allowlist.has(i.normalized)).map((i) => i.display);
  if (offending.length > 0) return { decision: 'refused', reason: 'organizer_not_allowlisted', offending };
  return { decision: 'allow', attendees: others.map((i) => i.normalized as string) };
}

/** Rule 5: server read-only → `readonly_calendar`; shared and not in CALENDAR_WRITE_SHARED → `gate_refused{shared_calendar}`. */
export function checkCalendarWrite(cfg: Pick<Config, 'calendarWriteShared'>, cal: { id: CalendarId; readOnly: boolean; shared: boolean }): CalendarWriteCheck {
  if (cal.readOnly !== false) return { ok: false, code: 'readonly_calendar' };
  if (cal.shared !== false && !cfg.calendarWriteShared.has(cal.id)) return { ok: false, code: 'gate_refused', reason: 'shared_calendar' };
  return { ok: true };
}
