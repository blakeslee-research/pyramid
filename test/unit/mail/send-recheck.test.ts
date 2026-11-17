// The recipient re-check just before SMTP (mail service, `checkedRecipients`): the recipients the gate approved are
// validated AGAIN against the policy, right before the SMTP transaction. In production the gate and the re-check read
// the same resolved policy object, so they cannot disagree; to prove the re-check works anyway, these tests make them
// disagree WITHOUT touching production code:
//  - `requireBindingPolicy` (the service's only source of policy) is replaced by a stub returning one mutable policy;
//  - a FakeState subclass changes that policy inside `countQuota('send')`, which the service awaits AFTER the gate
//    approved the send and BEFORE the re-check runs.
// Expected: internal{reason: gate_mismatch}, no SMTP connection (no egress, no connector call), and no draft or Sent
// copy is written. The IMAP session only logs in and out.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { QuotaKey } from '../../../src/core/state';
import type { EffectivePolicy } from '../../../src/core/policy';
import { createIcloudMailEntry as createMailService } from '../../../src/categories/mail/entry';
import { FakeClock, FakeState } from '../../fakes/fake-state';
import { caught, expectLeasesReleased, FRIEND, harness, imapLogin, logout, pinUuid } from './helpers';

interface LivePolicy {
  readOnly: boolean;
  draftOnly: boolean;
  allowlist: { set: Set<string>; invalid: boolean };
  caps: readonly never[];
}

const live: { policy: LivePolicy } = { policy: open() };

function open(): LivePolicy {
  return { readOnly: false, draftOnly: false, allowlist: { set: new Set([FRIEND]), invalid: false }, caps: [] };
}

vi.mock('../../../src/config/binding-policy', () => ({
  LEGACY_ACCOUNT: 'icloud',
  requireBindingPolicy: (): EffectivePolicy => live.policy as unknown as EffectivePolicy,
}));

/** A state whose send counter, reached between the gate and the re-check, changes the policy. */
class ChangesPolicyAfterGate extends FakeState {
  constructor(opts: { now: () => number }, private readonly change: (p: LivePolicy) => void) { super(opts); }
  override async countQuota(key: Parameters<FakeState['countQuota']>[0], amount: number): Promise<{ used: number }> {
    if ((key as QuotaKey) === 'send') this.change(live.policy);
    return super.countQuota(key, amount);
  }
}

beforeEach(() => {
  pinUuid();
  live.policy = open();
});
afterEach(() => {
  vi.restoreAllMocks();
});

describe('send: the re-check right before SMTP (a policy the gate approved but the re-check does not)', () => {
  async function sendAfter(change: (p: LivePolicy) => void) {
    const clock = new FakeClock();
    const state = new ChangesPolicyAfterGate({ now: clock.now }, change);
    // IMAP: login and logout only. No SMTP script: any SMTP connection would be an unexpected connect.
    const h = await harness([[...imapLogin(), ...logout('a2')]], { clock, state });
    const e = await caught(createMailService(h.deps, h.sctx).send({ to: [FRIEND], subject: 'x', body: 'y' }));
    return { h, e };
  }

  function expectNothingSent(h: Awaited<ReturnType<typeof sendAfter>>['h']): void {
    expect(h.egressCalls.filter((c) => c.detail === 'smtp')).toEqual([]);
    expect(h.connector.calls.filter((c) => c.hostname === 'smtp.mail.me.com')).toEqual([]);
    expect(h.connector.calls.length).toBe(1);   // the IMAP connection only
    h.connector.assertDone();
    expect(h.state.quotaUsed('drafts', 'utc-day')).toBe(0);
    expectLeasesReleased(h);
  }

  it('control: with a stable policy the same call is gated and SENT (the stub itself changes nothing)', async () => {
    const clock = new FakeClock();
    const h = await harness([[...imapLogin(), ...logout('a2')]], { clock });
    // No SMTP script exists, so the send attempt itself fails at connect: that is exactly what proves the re-check
    // passed and SMTP was reached.
    const e = await caught(createMailService(h.deps, h.sctx).send({ to: [FRIEND], subject: 'x', body: 'y' }));
    expect(e.detail.reason).not.toBe('gate_mismatch');
    expect(h.connector.calls.some((c) => c.hostname === 'smtp.mail.me.com')).toBe(true);
  });

  it('a recipient the policy no longer allows → internal{gate_mismatch}, nothing sent', async () => {
    const { h, e } = await sendAfter((p) => { p.allowlist.set.delete(FRIEND); });
    expect([e.code, e.detail.reason]).toEqual(['internal', 'gate_mismatch']);
    expectNothingSent(h);
  });

  it('the allowlist now holds only other addresses → internal{gate_mismatch}, nothing sent', async () => {
    const { h, e } = await sendAfter((p) => { p.allowlist.set = new Set(['someone-else@example.org']); });
    expect([e.code, e.detail.reason]).toEqual(['internal', 'gate_mismatch']);
    expectNothingSent(h);
  });

  it('the policy has become draft-only → internal{gate_mismatch}, nothing sent', async () => {
    const { h, e } = await sendAfter((p) => { p.draftOnly = true; });
    expect([e.code, e.detail.reason]).toEqual(['internal', 'gate_mismatch']);
    expectNothingSent(h);
  });

  it('the allowlist has become invalid → internal{gate_mismatch}, nothing sent', async () => {
    const { h, e } = await sendAfter((p) => { p.allowlist.invalid = true; });
    expect([e.code, e.detail.reason]).toEqual(['internal', 'gate_mismatch']);
    expectNothingSent(h);
  });
});
