// Outbound and calendar gates (DESIGN §6.9, SEC-17, SEC-18, SEC-20, SEC-42). Pure functions; every 'else draft',
// strip and refuse path is exercised, plus attempts to get a non-allowlisted delivery address judged allowlisted.
import { describe, expect, it } from 'vitest';
import type { Config } from '../../../src/core/config';
import {
  checkCalendarWrite, decideExistingParticipants, decideNewAttendees, decideRecipients, decideRespond, isAllowlisted,
} from '../../../src/core/gate';
import { encodePathId } from '../../../src/core/ids';
import { testConfig } from '../../fakes/test-deps';

const cfg = testConfig(); // allowlist: owner@icloud.com, friend@example.org; self: owner@{icloud,me,mac}.com, owner@example.com

function gateCfg(allow: string[], self: string[] = [], problems: Config['problems'] = []): Pick<Config, 'allowlist' | 'selfAddresses' | 'problems'> {
  return { allowlist: new Set(allow), selfAddresses: new Set(self), problems };
}

// Strings that must never be judged equal to friend@example.org.
const NOT_FRIEND: readonly string[] = [
  '"friend@example.org" <evil@x.com>', 'Friend <friend@example.org>', '<friend@example.org>', 'friend@example.org,evil@x.com',
  'friend@example.org evil@x.com', 'friend@example.org;evil@x.com', '"friend"@example.org', 'friend(x)@example.org',
  '@x.com:friend@example.org', 'friend@example.org.', 'friend@example.org\r\nBcc: evil@x.com', 'friend@exаmple.org',
  'friеnd@example.org', 'friend\uFF20example.org', 'friend@example\u3002org', 'friend@example.org\u200B', 'friend+x@example.org',
  'f.riend@example.org', 'friend%example.org@evil.com', 'evil.com!friend@example.org', 'friend@example.org@evil.com',
  'friend@[127.0.0.1]', 'friend@example.org\u0000', 'mailto:mailto:friend@example.org', 'fri\u212Aend@example.org',
  'friends: friend@example.org;', 'friend@EXAMPLE.org.evil.com', `friend@example.org${' '.repeat(10)}x`, '',
];

describe('isAllowlisted', () => {
  it('matches exact addresses case-insensitively, after trim and mailto:', () => {
    for (const s of ['friend@example.org', 'FRIEND@Example.Org', '  friend@example.org ', 'mailto:friend@example.org', 'MAILTO:FRIEND@EXAMPLE.ORG']) {
      expect(isAllowlisted(cfg, s), s).toBe(true);
    }
  });

  it.each(NOT_FRIEND.map((s) => [JSON.stringify(s), s]))('never allowlists %s', (_l, s) => {
    expect(isAllowlisted(cfg, s)).toBe(false);
  });

  it('never allowlists self aliases or the DAV user (self is not allowlisted unless listed)', () => {
    for (const s of ['owner@me.com', 'owner@mac.com', 'owner@example.com']) expect(isAllowlisted(cfg, s), s).toBe(false);
    expect(isAllowlisted(cfg, 'owner@icloud.com')).toBe(true); // listed explicitly in the test allowlist
  });

  it('an empty allowlist allowlists nobody', () => {
    expect(isAllowlisted(gateCfg([]), 'friend@example.org')).toBe(false);
    expect(isAllowlisted(gateCfg([]), '')).toBe(false);
  });

  it('a malformed entry in the Set (never produced by config) still cannot match a non-normalizing input', () => {
    const c = gateCfg(['"friend@example.org" <evil@x.com>', 'Friend@Example.org', '']);
    expect(isAllowlisted(c, '"friend@example.org" <evil@x.com>')).toBe(false);
    expect(isAllowlisted(c, 'friend@example.org')).toBe(false);
    expect(isAllowlisted(c, '')).toBe(false);
  });

  it('rejects non-strings', () => {
    for (const v of [null, undefined, 1, {}, ['friend@example.org']]) expect(isAllowlisted(cfg, v as unknown as string)).toBe(false);
  });
});

describe('decideRecipients (rule 1: allowlist, else draft)', () => {
  it('sends when every recipient is allowlisted, returning normalized, de-duplicated recipients', () => {
    expect(decideRecipients(cfg, ['Friend@Example.org', 'owner@icloud.com', 'mailto:friend@example.org'])).toEqual({
      decision: 'send', recipients: ['friend@example.org', 'owner@icloud.com'],
    });
  });

  it('drafts with no recipients', () => {
    expect(decideRecipients(cfg, [])).toEqual({ decision: 'draft', reason: 'not_allowlisted', notAllowlisted: [] });
  });

  it('drafts when any recipient is not allowlisted, listing every offender', () => {
    expect(decideRecipients(cfg, ['friend@example.org', 'Evil@X.com', 'other@y.org'])).toEqual({
      decision: 'draft', reason: 'not_allowlisted', notAllowlisted: ['evil@x.com', 'other@y.org'],
    });
  });

  it.each(NOT_FRIEND.map((s) => [JSON.stringify(s), s]))('drafts when a recipient is %s', (_l, s) => {
    const g = decideRecipients(cfg, ['friend@example.org', s]);
    expect(g.decision).toBe('draft');
    const g2 = decideRecipients(cfg, [s, 'friend@example.org']);
    expect(g2.decision).toBe('draft');
  });

  it('never lets an invalid recipient be de-duplicated away by a valid one with the same display form', () => {
    // '\u212A' (KELVIN SIGN) lowercases to 'k': the raw display of the invalid entry equals the valid address.
    for (const order of [['kate@example.org', '\u212Aate@example.org'], ['\u212Aate@example.org', 'kate@example.org']]) {
      const g = decideRecipients(gateCfg(['kate@example.org']), order);
      expect(g.decision, JSON.stringify(order)).toBe('draft');
    }
  });

  it('drafts with reason allowlist_invalid whenever config reported allowlist_invalid, even for allowlisted recipients', () => {
    const c = gateCfg(['friend@example.org'], [], ['allowlist_invalid']);
    expect(decideRecipients(c, ['friend@example.org'])).toEqual({ decision: 'draft', reason: 'allowlist_invalid', notAllowlisted: ['friend@example.org'] });
  });

  it('drafts everything with an empty allowlist', () => {
    expect(decideRecipients(gateCfg([]), ['owner@icloud.com']).decision).toBe('draft');
  });

  it('does not treat self addresses as allowlisted for sending', () => {
    expect(decideRecipients(cfg, ['owner@me.com']).decision).toBe('draft');
  });

  it('is pure: it never mutates the allowlist or the input', () => {
    const allow = new Set(['friend@example.org']);
    const input = ['Evil@x.com', 'friend@example.org'];
    decideRecipients({ allowlist: allow, problems: [] }, input);
    expect([...allow]).toEqual(['friend@example.org']);
    expect(input).toEqual(['Evil@x.com', 'friend@example.org']);
  });

  it('caps the display form of a non-normalizable recipient', () => {
    const g = decideRecipients(cfg, [`  ${'X'.repeat(1000)}  `]);
    expect(g.decision).toBe('draft');
    if (g.decision === 'draft') expect(g.notAllowlisted[0]!.length).toBeLessThanOrEqual(254);
  });

  it('fails closed on a non-array recipient list', () => {
    expect(decideRecipients(cfg, 'friend@example.org' as unknown as string[]).decision).toBe('draft');
    expect(decideRecipients(cfg, null as unknown as string[]).decision).toBe('draft');
  });
});

describe('decideNewAttendees (rule 2)', () => {
  it('none when only self addresses remain (including derived aliases and the DAV user)', () => {
    expect(decideNewAttendees(cfg, [])).toEqual({ decision: 'none' });
    expect(decideNewAttendees(cfg, ['owner@icloud.com', 'OWNER@me.com', 'mailto:owner@mac.com', 'owner@example.com'])).toEqual({ decision: 'none' });
  });

  it('allow when every non-self attendee is allowlisted', () => {
    expect(decideNewAttendees(cfg, ['friend@example.org', 'owner@me.com', 'Friend@example.org'])).toEqual({ decision: 'allow', attendees: ['friend@example.org'] });
  });

  it('stripped when any attendee is not allowlisted, listing exactly the non-allowlisted ones', () => {
    expect(decideNewAttendees(cfg, ['friend@example.org', 'evil@x.com', 'owner@me.com'])).toEqual({ decision: 'stripped', removed: ['evil@x.com'] });
  });

  it.each(NOT_FRIEND.filter((s) => s !== '').map((s) => [JSON.stringify(s), s]))('strips %s', (_l, s) => {
    expect(decideNewAttendees(cfg, ['friend@example.org', s]).decision).toBe('stripped');
    expect(decideNewAttendees(cfg, [s, 'friend@example.org']).decision).toBe('stripped');
  });

  it('a self look-alike is not self', () => {
    expect(decideNewAttendees(cfg, ['"owner@icloud.com" <evil@x.com>']).decision).toBe('stripped');
    expect(decideNewAttendees(cfg, ['owner@icloud.com.evil.tld']).decision).toBe('stripped');
    expect(decideNewAttendees(cfg, ['owner@me.com.']).decision).toBe('stripped');
  });

  it('cannot be smuggled through de-duplication', () => {
    const c = gateCfg(['kate@example.org']);
    expect(decideNewAttendees(c, ['kate@example.org', '\u212Aate@example.org']).decision).toBe('stripped');
  });
});

describe('decideExistingParticipants (rule 3)', () => {
  it('none when no VEVENT carries an ATTENDEE (organizer alone does not count)', () => {
    expect(decideExistingParticipants(cfg, ['evil@x.com'], [])).toEqual({ decision: 'none' });
  });

  it('refused unless every organizer and attendee, self excluded, is allowlisted', () => {
    expect(decideExistingParticipants(cfg, ['owner@icloud.com'], ['friend@example.org', 'owner@me.com'])).toEqual({ decision: 'allow', attendees: ['friend@example.org'] });
    expect(decideExistingParticipants(cfg, ['evil@x.com'], ['friend@example.org'])).toEqual({
      decision: 'refused', reason: 'participants_not_allowlisted', offending: ['evil@x.com'],
    });
    expect(decideExistingParticipants(cfg, ['friend@example.org'], ['owner@icloud.com', 'other@y.org'])).toEqual({
      decision: 'refused', reason: 'participants_not_allowlisted', offending: ['other@y.org'],
    });
  });

  it('an attendee list of only self is allowed (nothing to notify)', () => {
    expect(decideExistingParticipants(cfg, ['owner@icloud.com'], ['owner@icloud.com'])).toEqual({ decision: 'allow', attendees: [] });
  });

  it('refuses malformed participants (fails closed)', () => {
    for (const s of NOT_FRIEND) {
      expect(decideExistingParticipants(cfg, [], ['friend@example.org', s]).decision, JSON.stringify(s)).toBe('refused');
      expect(decideExistingParticipants(cfg, [s], ['friend@example.org']).decision, JSON.stringify(s)).toBe('refused');
    }
    expect(decideExistingParticipants(gateCfg(['kate@example.org']), ['kate@example.org'], ['\u212Aate@example.org']).decision).toBe('refused');
  });
});

describe('decideRespond (rule 4)', () => {
  it('allows only when every organizer (self excluded) is allowlisted', () => {
    expect(decideRespond(cfg, ['friend@example.org'])).toEqual({ decision: 'allow', attendees: ['friend@example.org'] });
    expect(decideRespond(cfg, ['friend@example.org', 'evil@x.com'])).toEqual({ decision: 'refused', reason: 'organizer_not_allowlisted', offending: ['evil@x.com'] });
    expect(decideRespond(cfg, ['"friend@example.org" <evil@x.com>']).decision).toBe('refused');
    expect(decideRespond(cfg, ['owner@me.com'])).toEqual({ decision: 'none' });
    expect(decideRespond(cfg, [])).toEqual({ decision: 'none' });
    expect(decideRespond(gateCfg(['kate@example.org']), ['kate@example.org', '\u212Aate@example.org']).decision).toBe('refused');
  });
});

describe('checkCalendarWrite (rule 5, SEC-42)', () => {
  const id = encodePathId('k1', '/123/calendars/shared/');
  const other = encodePathId('k1', '/123/calendars/other/');
  const enabled = testConfig({ CALENDAR_WRITE_SHARED: id });

  it('read-only → readonly_calendar, regardless of sharing or CALENDAR_WRITE_SHARED', () => {
    expect(checkCalendarWrite(cfg, { id, readOnly: true, shared: false })).toEqual({ ok: false, code: 'readonly_calendar' });
    expect(checkCalendarWrite(enabled, { id, readOnly: true, shared: true })).toEqual({ ok: false, code: 'readonly_calendar' });
  });

  it('shared and not listed → gate_refused{shared_calendar}; listed → ok', () => {
    expect(checkCalendarWrite(cfg, { id, readOnly: false, shared: true })).toEqual({ ok: false, code: 'gate_refused', reason: 'shared_calendar' });
    expect(checkCalendarWrite(enabled, { id: other, readOnly: false, shared: true })).toEqual({ ok: false, code: 'gate_refused', reason: 'shared_calendar' });
    expect(checkCalendarWrite(enabled, { id, readOnly: false, shared: true })).toEqual({ ok: true });
  });

  it('own, writable → ok', () => {
    expect(checkCalendarWrite(cfg, { id, readOnly: false, shared: false })).toEqual({ ok: true });
  });

  it('fails closed on missing or non-boolean flags', () => {
    expect(checkCalendarWrite(cfg, { id } as unknown as { id: string; readOnly: boolean; shared: boolean })).toEqual({ ok: false, code: 'readonly_calendar' });
    expect(checkCalendarWrite(cfg, { id, readOnly: false } as unknown as { id: string; readOnly: boolean; shared: boolean })).toEqual({ ok: false, code: 'gate_refused', reason: 'shared_calendar' });
    expect(checkCalendarWrite(cfg, { id, readOnly: 0, shared: 0 } as unknown as { id: string; readOnly: boolean; shared: boolean }).ok).toBe(false);
  });

  it('matches CALENDAR_WRITE_SHARED ids exactly (no case folding, no prefix match)', () => {
    expect(checkCalendarWrite(enabled, { id: id.toUpperCase().replace('K1.', 'k1.'), readOnly: false, shared: true }).ok).toBe(id === id.toUpperCase().replace('K1.', 'k1.'));
    expect(checkCalendarWrite(enabled, { id: `${id}A`, readOnly: false, shared: true }).ok).toBe(false);
    expect(checkCalendarWrite(enabled, { id: id.slice(0, -1), readOnly: false, shared: true }).ok).toBe(false);
  });
});

describe('allowlist source (SEC-17)', () => {
  it('self aliases are never in the allowlist, and the allowlist is exactly the configured set', () => {
    expect([...cfg.allowlist].sort()).toEqual(['friend@example.org', 'owner@icloud.com']);
    for (const s of cfg.selfAddresses) if (s !== 'owner@icloud.com') expect(cfg.allowlist.has(s), s).toBe(false);
  });
});
