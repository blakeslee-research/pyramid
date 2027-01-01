// Changing the guests of an event (ical-map.ts writeNewParticipants and the update branch of editEvent).
import { describe, expect, it } from 'vitest';
import { editEvent, type BuildContext, type EditRequest } from '../../../src/protocols/ical/ical-map';
import { parseIcs, withZones } from '../../../src/protocols/ical/recurrence';
import { BridgeError } from '../../../src/core/errors';
import { policyOfConfig } from '../../../src/core/gate';
import { testConfig } from '../../fakes/test-deps';

const cfg = testConfig({ OUTBOUND_ALLOWLIST: 'ann@example.org,bo@example.org,cy@example.org' });
const ctx: BuildContext = { cfg, nowMs: Date.UTC(2026, 10, 1), gate: { policy: policyOfConfig(cfg), selfAddresses: cfg.selfAddresses } };
const ME = cfg.mail!.address;

const ics = (...guests: string[]): string => `${[
  'BEGIN:VCALENDAR', 'VERSION:2.0', 'BEGIN:VEVENT', 'UID:G-1', 'DTSTAMP:20261001T000000Z', 'SUMMARY:Plan', 'DTSTART:20261110T100000Z', 'DTEND:20261110T110000Z',
  ...guests, 'END:VEVENT', 'END:VCALENDAR',
].join('\r\n')}\r\n`;
const WITH_GUESTS = ics(`ORGANIZER:mailto:${ME}`,
  'ATTENDEE;CN=Ann Lee;ROLE=OPT-PARTICIPANT;PARTSTAT=ACCEPTED:mailto:ann@example.org',
  'ATTENDEE;CN=Bo;PARTSTAT=DECLINED;RSVP=TRUE:mailto:bo@example.org');

function edit(text: string, attendees: { email: string; name?: string }[]): { ics: string; gate: { decision: string } } {
  const root = parseIcs(text);
  const req = { kind: 'update', scope: 'all', changes: { attendees } } as EditRequest;
  return withZones(root, { fromYear: 2025, toYear: 2028 }, () => editEvent(root, req, ctx));
}
/** Every guest as "address name role reply". */
function guests(text: string): string[] {
  return parseIcs(text).getFirstSubcomponent('vevent')!.getAllProperties('attendee')
    .map((p) => [String(p.getFirstValue()).replace('mailto:', ''), p.getParameter('cn') ?? '-', p.getParameter('role'), p.getParameter('partstat')].join(' ')).sort();
}

describe('changing the guests of an event', () => {
  it('adding one keeps the replies, names and roles of the others', () => {
    const out = edit(WITH_GUESTS, [{ email: 'Ann@example.org' }, { email: 'bo@example.org', name: 'Bo Ray' }, { email: 'cy@example.org' }]);
    expect(guests(out.ics)).toEqual([
      'ann@example.org Ann Lee OPT-PARTICIPANT ACCEPTED', 'bo@example.org Bo Ray REQ-PARTICIPANT DECLINED', 'cy@example.org - REQ-PARTICIPANT NEEDS-ACTION',
    ]);
  });

  it('a stored reply or role that is no known word is not carried over', () => {
    const odd = ics(`ORGANIZER:mailto:${ME}`, 'ATTENDEE;ROLE=X-BOSS;PARTSTAT=X-MAYBE:mailto:ann@example.org');
    expect(guests(edit(odd, [{ email: 'ann@example.org' }]).ics)).toEqual(['ann@example.org - REQ-PARTICIPANT NEEDS-ACTION']);
  });

  it('someone outside the allowlist: refused on an event with guests, which keeps them all', () => {
    try {
      edit(WITH_GUESTS, [{ email: 'ann@example.org' }, { email: 'stranger@example.net' }]);
      throw new Error('expected a refusal');
    } catch (e) {
      expect(e).toBeInstanceOf(BridgeError);
      expect(e).toMatchObject({ code: 'gate_refused', detail: { reason: 'participants_not_allowlisted', field: 'attendees' } });
      expect((e as BridgeError).detail.hint).toContain('nothing was changed');
    }
  });

  it('on an event without guests they are left out, as before', () => {
    const out = edit(ics(), [{ email: 'ann@example.org' }, { email: 'stranger@example.net' }]);
    expect(out.gate.decision).toBe('stripped');
    expect(guests(out.ics)).toEqual([]);
  });
});
