// The gate over a resolved policy (GATEWAY-DESIGN §8.2-§8.3, decision 29): the draft_only reason and its precedence,
// draft-only on every outbound channel, an invalid list meaning nobody, and the Config adapters agreeing with the
// policy-based functions.
import { describe, expect, it } from 'vitest';
import type { Config } from '../../../src/core/config';
import {
  decideExistingParticipants, decideExistingParticipantsFor, decideNewAttendees, decideNewAttendeesFor, decideRecipients, decideRecipientsFor,
  decideRespond, decideRespondFor, isAllowlisted, isAllowlistedFor, policyOfConfig, type GateView, type OutboundPolicy,
} from '../../../src/core/gate';
import { resolvePolicy } from '../../../src/core/policy';
import { testConfig } from '../../fakes/test-deps';

const FRIEND = 'friend@example.org';
const EVIL = 'evil@x.example';
const SELF = new Set(['owner@icloud.com', 'owner@me.com']);

const policy = (o: { list?: string[]; invalid?: boolean; draftOnly?: boolean } = {}): OutboundPolicy =>
  ({ draftOnly: o.draftOnly ?? false, allowlist: { set: new Set(o.list ?? [FRIEND]), invalid: o.invalid ?? false } });
const view = (p: OutboundPolicy): GateView => ({ policy: p, selfAddresses: SELF });

describe('rule 1: draft_only and its precedence', () => {
  it('draft-only drafts every send with reason draft_only, listing every recipient', () => {
    expect(decideRecipientsFor(policy({ draftOnly: true }), [FRIEND, 'Friend@Example.org', 'bad'])).toEqual(
      { decision: 'draft', reason: 'draft_only', notAllowlisted: [FRIEND, 'bad'] });
    expect(decideRecipientsFor(policy({ draftOnly: true }), [])).toEqual({ decision: 'draft', reason: 'draft_only', notAllowlisted: [] });
  });

  it('precedence: allowlist_invalid, then draft_only, then not_allowlisted', () => {
    expect(decideRecipientsFor(policy({ invalid: true, draftOnly: true }), [FRIEND])).toEqual(
      { decision: 'draft', reason: 'allowlist_invalid', notAllowlisted: [FRIEND] });
    expect(decideRecipientsFor(policy({ draftOnly: true }), [EVIL])).toMatchObject({ reason: 'draft_only' });
    expect(decideRecipientsFor(policy(), [EVIL])).toMatchObject({ reason: 'not_allowlisted', notAllowlisted: [EVIL] });
    expect(decideRecipientsFor(policy(), [FRIEND])).toEqual({ decision: 'send', recipients: [FRIEND] });
  });

  it('an invalid list means nobody, whatever the set holds', () => {
    expect(decideRecipientsFor(policy({ invalid: true }), [FRIEND])).toMatchObject({ decision: 'draft', reason: 'allowlist_invalid' });
    expect(isAllowlistedFor(policy({ invalid: true }), FRIEND)).toBe(false);
    expect(isAllowlistedFor(policy({ draftOnly: true }), FRIEND)).toBe(false);
    expect(isAllowlistedFor(policy(), FRIEND)).toBe(true);
  });

  it('a malformed policy object fails closed', () => {
    const odd = { draftOnly: 'no', allowlist: { set: new Set([FRIEND]), invalid: 0 } } as unknown as OutboundPolicy;
    expect(decideRecipientsFor(odd, [FRIEND]).decision).toBe('draft');
    expect(isAllowlistedFor(odd, FRIEND)).toBe(false);
    expect(decideNewAttendeesFor(view(odd), [FRIEND]).decision).toBe('stripped');
  });
});

describe('draft-only covers every outbound channel (decision 29)', () => {
  const d = view(policy({ draftOnly: true }));

  it('new attendees are stripped (self is never an invitation)', () => {
    expect(decideNewAttendeesFor(d, [FRIEND, 'owner@me.com'])).toEqual({ decision: 'stripped', removed: [FRIEND] });
    expect(decideNewAttendeesFor(d, ['owner@icloud.com'])).toEqual({ decision: 'none' });
  });

  it('an edit of an event with other participants is refused; one with only self or no attendees is not', () => {
    expect(decideExistingParticipantsFor(d, [FRIEND], ['owner@me.com'])).toEqual(
      { decision: 'refused', reason: 'draft_only', offending: [FRIEND] });
    expect(decideExistingParticipantsFor(d, ['owner@icloud.com'], ['owner@me.com'])).toEqual({ decision: 'allow', attendees: [] });
    expect(decideExistingParticipantsFor(d, [FRIEND], [])).toEqual({ decision: 'none' });
  });

  it('responding is refused with draft_only whenever an organizer other than self remains', () => {
    expect(decideRespondFor(d, [FRIEND])).toEqual({ decision: 'refused', reason: 'draft_only', offending: [FRIEND] });
    expect(decideRespondFor(d, [EVIL, 'owner@me.com'])).toEqual({ decision: 'refused', reason: 'draft_only', offending: [EVIL] });
    expect(decideRespondFor(d, ['owner@me.com'])).toEqual({ decision: 'none' });
    expect(decideRespondFor(view(policy()), [FRIEND])).toEqual({ decision: 'allow', attendees: [FRIEND] });
    expect(decideRespondFor(view(policy()), [EVIL])).toMatchObject({ decision: 'refused', reason: 'organizer_not_allowlisted' });
  });

  it('a resolved draft-only policy behaves the same (EffectivePolicy satisfies OutboundPolicy)', () => {
    const p = resolvePolicy({ readOnly: false, draftOnly: false, outboundAllowlist: [FRIEND], outboundAllowlistInvalid: false, dailyCaps: {} }, null,
      [{ tag: 'finance', policy: { readOnly: false, draftOnly: true, outboundAllowlist: null, outboundAllowlistInvalid: false, dailyCaps: {} } }],
      { id: 'fastmail', policy: { readOnly: false, draftOnly: false, outboundAllowlist: null, outboundAllowlistInvalid: false, dailyCaps: {} } });
    expect(decideRecipientsFor(p, [FRIEND])).toMatchObject({ reason: 'draft_only' });
    expect(decideRespondFor({ policy: p, selfAddresses: SELF }, [FRIEND])).toMatchObject({ reason: 'draft_only' });
  });
});

describe('rule 3 reasons: draft_only is named by the existing-participants rule (it runs before the respond rule)', () => {
  it('draft-only with other participants remaining → draft_only, listing every offender (organizers and attendees, self excluded)', () => {
    expect(decideExistingParticipantsFor(view(policy({ draftOnly: true })), [FRIEND], [EVIL, 'owner@me.com'])).toEqual(
      { decision: 'refused', reason: 'draft_only', offending: [FRIEND, EVIL] });
    // Even an address that WOULD be allowlisted is offending under draft-only (the effective set is empty).
    expect(decideExistingParticipantsFor(view(policy({ draftOnly: true, list: [FRIEND] })), [], [FRIEND])).toEqual(
      { decision: 'refused', reason: 'draft_only', offending: [FRIEND] });
  });

  it('draft-only with an invalid list: draft_only still wins (the rule only distinguishes draft-only from not)', () => {
    expect(decideExistingParticipantsFor(view(policy({ draftOnly: true, invalid: true })), [FRIEND], [EVIL])).toMatchObject({ reason: 'draft_only' });
  });

  it('draft-only with only self (or no attendees) is unchanged: allow with no participants, or none', () => {
    expect(decideExistingParticipantsFor(view(policy({ draftOnly: true })), ['owner@icloud.com'], ['owner@me.com'])).toEqual({ decision: 'allow', attendees: [] });
    expect(decideExistingParticipantsFor(view(policy({ draftOnly: true })), [FRIEND], [])).toEqual({ decision: 'none' });
  });

  it('not draft-only but not allowlisted → participants_not_allowlisted, with the same offending list', () => {
    expect(decideExistingParticipantsFor(view(policy()), [EVIL], [FRIEND, 'owner@me.com'])).toEqual(
      { decision: 'refused', reason: 'participants_not_allowlisted', offending: [EVIL] });
    expect(decideExistingParticipantsFor(view(policy()), [], [FRIEND])).toEqual({ decision: 'allow', attendees: [FRIEND] });
  });

  it('an invalid list without draft-only keeps its existing reason participants_not_allowlisted', () => {
    expect(decideExistingParticipantsFor(view(policy({ invalid: true })), [FRIEND], [EVIL])).toEqual(
      { decision: 'refused', reason: 'participants_not_allowlisted', offending: [FRIEND, EVIL] });
  });

  it('the Config adapter never reports draft_only (it passes draftOnly false)', () => {
    const cfg = { allowlist: new Set<string>(), selfAddresses: SELF };
    expect(decideExistingParticipants(cfg, [FRIEND], [EVIL])).toEqual({ decision: 'refused', reason: 'participants_not_allowlisted', offending: [FRIEND, EVIL] });
  });
});

describe('the Config adapters agree with the policy functions', () => {
  const cfgs: Pick<Config, 'allowlist' | 'selfAddresses' | 'problems'>[] = [
    testConfig(), testConfig({ OUTBOUND_ALLOWLIST: '' }), testConfig({ OUTBOUND_ALLOWLIST: 'a@example.com,,bad' }),
    { allowlist: new Set([FRIEND]), selfAddresses: SELF, problems: ['allowlist_invalid'] },
    { allowlist: new Set(['"friend@example.org" <evil@x.com>', 'Friend@Example.org']), selfAddresses: new Set(), problems: [] },
  ];
  const lists: string[][] = [[], [FRIEND], [EVIL], [FRIEND, EVIL], ['owner@me.com'], ['OWNER@ICLOUD.COM', FRIEND, FRIEND], ['bad', 'mailto:friend@example.org']];

  it('for every config and list', () => {
    for (const c of cfgs) {
      const p = policyOfConfig(c);
      const participantView: GateView = { policy: policyOfConfig({ allowlist: c.allowlist, problems: [] }), selfAddresses: c.selfAddresses };
      for (const l of lists) {
        expect(decideRecipients(c, l)).toEqual(decideRecipientsFor(p, l));
        expect(decideNewAttendees(c, l)).toEqual(decideNewAttendeesFor(participantView, l));
        expect(decideRespond(c, l)).toEqual(decideRespondFor(participantView, l));
        for (const o of lists) expect(decideExistingParticipants(c, o, l)).toEqual(decideExistingParticipantsFor(participantView, o, l));
        for (const a of l) expect(isAllowlisted(c, a)).toBe(isAllowlistedFor(participantView.policy, a));
      }
    }
  });

  it('policyOfConfig is never draft-only and is invalid exactly when config reported allowlist_invalid', () => {
    expect(policyOfConfig(testConfig())).toEqual({ draftOnly: false, allowlist: { set: testConfig().allowlist, invalid: false } });
    expect(policyOfConfig(testConfig({ OUTBOUND_ALLOWLIST: 'x,,y' })).allowlist.invalid).toBe(true);
  });
});
