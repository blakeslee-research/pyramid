// Outbound and calendar gate decisions (DESIGN §6.9). Pure; imports only config, address, errors, ids.
// The allowlist comes only from configuration (today's Config, or the resolved policy of src/core/policy.ts) and is
// never written or derived from contacts (SEC-17). From P2 rules 1-4 run over a structural OutboundPolicy, which the
// resolver's EffectivePolicy satisfies (GATEWAY-DESIGN §8.3); the Config-based exports are one-line adapters whose
// behaviour is unchanged for every input.
import { normalizeAddress } from './address';
import type { Config } from './config';
import type { CalendarId } from './ids';

export type RecipientGate =
  | { decision: 'send'; recipients: string[] }
  | { decision: 'draft'; reason: 'not_allowlisted' | 'allowlist_invalid' | 'draft_only' | 'daily_send_cap'; notAllowlisted: string[] };
export type AttendeeGate =
  | { decision: 'none' }
  | { decision: 'allow'; attendees: string[] }
  | { decision: 'stripped'; removed: string[] }
  | { decision: 'refused'; reason: 'participants_not_allowlisted' | 'organizer_not_allowlisted' | 'draft_only'; offending: string[] };
export type CalendarWriteCheck = { ok: true } | { ok: false; code: 'readonly_calendar' } | { ok: false; code: 'gate_refused'; reason: 'shared_calendar' };

/** The outbound part of a policy (GATEWAY-DESIGN §8.1). src/core/policy.ts EffectivePolicy satisfies it. */
export interface OutboundPolicy {
  readonly draftOnly: boolean;
  readonly allowlist: { readonly set: ReadonlySet<string>; readonly invalid: boolean };
}
/** What the participant rules need: the outbound policy and the owner's own addresses (identity, never allowlisted). */
export interface GateView { readonly policy: OutboundPolicy; readonly selfAddresses: ReadonlySet<string> }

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

const NOBODY: ReadonlySet<string> = new Set<string>();

/** The set every rule matches against: empty unless the list is valid and draft-only is off (fails closed). */
function effectiveSet(p: OutboundPolicy): ReadonlySet<string> {
  return p.allowlist.invalid === false && p.draftOnly === false ? p.allowlist.set : NOBODY;
}

function isSelfIn(self: ReadonlySet<string>, i: Classified): boolean {
  return i.normalized !== null && self.has(i.normalized);
}

/** Today's Config as an outbound policy: never draft-only; invalid when config reported `allowlist_invalid`. */
export function policyOfConfig(cfg: Pick<Config, 'allowlist' | 'problems'>): OutboundPolicy {
  return { draftOnly: false, allowlist: { set: cfg.allowlist, invalid: cfg.problems.includes('allowlist_invalid') } };
}

/** Today's participant rules never read `problems` (a parsed Config with an invalid list has an empty allowlist). */
function viewOfConfig(cfg: Pick<Config, 'allowlist' | 'selfAddresses'>): GateView {
  return { policy: policyOfConfig({ allowlist: cfg.allowlist, problems: [] }), selfAddresses: cfg.selfAddresses };
}

export function isAllowlistedFor(policy: OutboundPolicy, address: string): boolean {
  const n = normalizeAddress(address);
  return n !== null && effectiveSet(policy).has(n);
}

/**
 * Rule 1: `send` only with ≥ 1 recipient, all allowlisted, a valid list and draft-only off. Reason precedence:
 * `allowlist_invalid`, then `draft_only` (decision 29: every send becomes a draft), then `not_allowlisted`.
 */
export function decideRecipientsFor(policy: OutboundPolicy, recipients: string[]): RecipientGate {
  const items = classify(recipients);
  if (policy.allowlist.invalid !== false) {
    return { decision: 'draft', reason: 'allowlist_invalid', notAllowlisted: items.map((i) => i.display) };
  }
  if (policy.draftOnly !== false) {
    return { decision: 'draft', reason: 'draft_only', notAllowlisted: items.map((i) => i.display) };
  }
  const set = effectiveSet(policy);
  const notAllowlisted = items.filter((i) => i.normalized === null || !set.has(i.normalized)).map((i) => i.display);
  if (items.length === 0 || notAllowlisted.length > 0) {
    return { decision: 'draft', reason: 'not_allowlisted', notAllowlisted };
  }
  return { decision: 'send', recipients: items.map((i) => i.normalized as string) };
}

/** Rule 2: self removed first; none left → `none`; all allowlisted → `allow`; otherwise `stripped` (draft-only strips all). */
export function decideNewAttendeesFor(view: GateView, attendees: string[]): AttendeeGate {
  const others = classify(attendees).filter((i) => !isSelfIn(view.selfAddresses, i));
  if (others.length === 0) return { decision: 'none' };
  const set = effectiveSet(view.policy);
  const removed = others.filter((i) => i.normalized === null || !set.has(i.normalized)).map((i) => i.display);
  if (removed.length > 0) return { decision: 'stripped', removed };
  return { decision: 'allow', attendees: others.map((i) => i.normalized as string) };
}

/**
 * Rule 3: when any VEVENT (master or override) carries an ATTENDEE, every ORGANIZER and ATTENDEE across
 * all VEVENTs, self excluded, must be allowlisted; otherwise `refused` (so always, under draft-only). No attendees → `none`.
 */
export function decideExistingParticipantsFor(view: GateView, organizers: string[], attendees: string[]): AttendeeGate {
  if (!Array.isArray(attendees) || attendees.length === 0) return { decision: 'none' };
  const others = classify([...(Array.isArray(organizers) ? organizers : []), ...attendees]).filter((i) => !isSelfIn(view.selfAddresses, i));
  const set = effectiveSet(view.policy);
  const offending = others.filter((i) => i.normalized === null || !set.has(i.normalized)).map((i) => i.display);
  // Under draft-only the effective set is empty, so every other participant is offending; report that as `draft_only`
  // (this rule runs before the respond rule, so it is the one that names the reason for an invitation response).
  if (offending.length > 0) return { decision: 'refused', reason: view.policy.draftOnly !== false ? 'draft_only' : 'participants_not_allowlisted', offending };
  return { decision: 'allow', attendees: others.map((i) => i.normalized as string) };
}

/** Rule 4: every ORGANIZER (self excluded) must be allowlisted; under draft-only any is refused. No organizer → `none`. */
export function decideRespondFor(view: GateView, organizers: string[]): AttendeeGate {
  const others = classify(organizers).filter((i) => !isSelfIn(view.selfAddresses, i));
  if (others.length === 0) return { decision: 'none' };
  if (view.policy.draftOnly !== false) return { decision: 'refused', reason: 'draft_only', offending: others.map((i) => i.display) };
  const set = effectiveSet(view.policy);
  const offending = others.filter((i) => i.normalized === null || !set.has(i.normalized)).map((i) => i.display);
  if (offending.length > 0) return { decision: 'refused', reason: 'organizer_not_allowlisted', offending };
  return { decision: 'allow', attendees: others.map((i) => i.normalized as string) };
}

// ----- Config-based adapters (today's exports) -----

export function isAllowlisted(cfg: Pick<Config, 'allowlist'>, address: string): boolean {
  return isAllowlistedFor(policyOfConfig({ allowlist: cfg.allowlist, problems: [] }), address);
}

/** Rule 1: `send` only with ≥ 1 recipient, all allowlisted, and no `allowlist_invalid` problem. */
export function decideRecipients(cfg: Pick<Config, 'allowlist' | 'problems'>, recipients: string[]): RecipientGate {
  return decideRecipientsFor(policyOfConfig(cfg), recipients);
}

/** Rule 2 over Config. */
export function decideNewAttendees(cfg: Pick<Config, 'allowlist' | 'selfAddresses'>, attendees: string[]): AttendeeGate {
  return decideNewAttendeesFor(viewOfConfig(cfg), attendees);
}

/** Rule 3 over Config. */
export function decideExistingParticipants(cfg: Pick<Config, 'allowlist' | 'selfAddresses'>, organizers: string[], attendees: string[]): AttendeeGate {
  return decideExistingParticipantsFor(viewOfConfig(cfg), organizers, attendees);
}

/** Rule 4 over Config. */
export function decideRespond(cfg: Pick<Config, 'allowlist' | 'selfAddresses'>, organizers: string[]): AttendeeGate {
  return decideRespondFor(viewOfConfig(cfg), organizers);
}

/** Rule 5: server read-only → `readonly_calendar`; shared and not in CALENDAR_WRITE_SHARED → `gate_refused{shared_calendar}`. */
export function checkCalendarWrite(cfg: Pick<Config, 'calendarWriteShared'>, cal: { id: CalendarId; readOnly: boolean; shared: boolean }): CalendarWriteCheck {
  if (cal.readOnly !== false) return { ok: false, code: 'readonly_calendar' };
  if (cal.shared !== false && !cfg.calendarWriteShared.has(cal.id)) return { ok: false, code: 'gate_refused', reason: 'shared_calendar' };
  return { ok: true };
}
