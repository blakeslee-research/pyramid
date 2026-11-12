// requireBindingPolicy (GATEWAY-DESIGN §8; P2): the live account's binding policy for the write and send paths,
// failing closed. The model comes from the SAME Config the caller holds (getGatewayConfigFor).
import { afterEach, describe, expect, it } from 'vitest';
import { LEGACY_ACCOUNT, requireBindingPolicy } from '../../../src/config/binding-policy';
import { __setGatewayConfigForTest } from '../../../src/config/load';
import { BridgeError } from '../../../src/core/errors';
import { capFor } from '../../../src/core/policy';
import { captureLogger, testConfig, testEnv } from '../../fakes/test-deps';

afterEach(() => __setGatewayConfigForTest(null));

function deps(env: Parameters<typeof testEnv>[0] = {}) {
  const e = testEnv(env);
  const c = captureLogger();
  return { env: e, cfg: testConfig(env), log: c.log, records: c.records, lines: c.lines };
}

function refusal(f: () => unknown): { code: string; reason: unknown } {
  try {
    f();
  } catch (e) {
    expect(e).toBeInstanceOf(BridgeError);
    return { code: (e as BridgeError).code, reason: (e as BridgeError).detail.reason };
  }
  throw new Error('expected a refusal');
}

describe('requireBindingPolicy', () => {
  it('names the live account', () => {
    expect(LEGACY_ACCOUNT).toBe('icloud');
  });

  it('returns the synthesized policy of each category, with today\'s limits and allowlist', () => {
    const d = deps({ LIMIT_SEND_PER_DAY: '9', LIMIT_DELETES_PER_DAY: '2' });
    const mail = requireBindingPolicy(d, 'mail');
    expect([...mail.allowlist.set].sort()).toEqual(['friend@example.org', 'owner@icloud.com']);
    expect(capFor(mail, 'send')).toBe(9);
    expect(capFor(requireBindingPolicy(d, 'calendar'), 'deletes')).toBe(2);
    expect(capFor(requireBindingPolicy(d, 'contacts'), 'drafts')).toBeNull();
  });

  it('derives the model from the Config it is given (not from env alone)', () => {
    const d = deps();
    const narrowed = { ...d, cfg: testConfig({ OUTBOUND_ALLOWLIST: 'friend@example.org' }) };
    expect([...requireBindingPolicy(narrowed, 'mail').allowlist.set]).toEqual(['friend@example.org']);
  });

  it('internal{policy_unavailable} when the model throws, is invalid, or lacks the account or binding', () => {
    const d = deps();
    __setGatewayConfigForTest(null, new TypeError('forced'));
    expect(refusal(() => requireBindingPolicy(d, 'mail'))).toEqual({ code: 'internal', reason: 'policy_unavailable' });
    __setGatewayConfigForTest({ version: 2 });
    expect(refusal(() => requireBindingPolicy(d, 'mail'))).toEqual({ code: 'internal', reason: 'policy_unavailable' });
    __setGatewayConfigForTest({ version: 1, legacyEnv: 'off', tags: {}, accounts: [] });
    expect(refusal(() => requireBindingPolicy(d, 'calendar'))).toEqual({ code: 'internal', reason: 'policy_unavailable' });
    __setGatewayConfigForTest(null);
    const noPassword = deps({ APPLE_APP_PASSWORD: '' });
    expect(refusal(() => requireBindingPolicy(noPassword, 'contacts'))).toEqual({ code: 'internal', reason: 'policy_unavailable' });
    const noDav = deps({ DAV_USERNAME: undefined });
    expect(refusal(() => requireBindingPolicy(noDav, 'calendar'))).toEqual({ code: 'internal', reason: 'policy_unavailable' });
    expect(requireBindingPolicy(noDav, 'mail').readOnly).toBe(false);
    expect(d.records().filter((r) => r.event === 'config').map((r) => r.reason)).toEqual(['policy_unavailable', 'policy_unavailable', 'policy_unavailable']);
    expect(d.lines.join('\n')).not.toContain('forced');
  });

  it('disabled{read_only} when the effective policy is read-only', () => {
    const d = deps();
    __setGatewayConfigForTest({ version: 1, tags: { personal: { policy: { readOnly: true } }, work: {} }, accounts: [] });
    for (const c of ['mail', 'calendar', 'contacts'] as const) expect(refusal(() => requireBindingPolicy(d, c))).toEqual({ code: 'disabled', reason: 'read_only' });
    __setGatewayConfigForTest({ version: 1, global: { policy: { readOnly: true } }, tags: { personal: {} }, accounts: [] });
    expect(refusal(() => requireBindingPolicy(d, 'mail'))).toEqual({ code: 'disabled', reason: 'read_only' });
    // A malformed tag policy fails closed as read-only too.
    __setGatewayConfigForTest({ version: 1, tags: { personal: { policy: { draftOnly: 'yes' } } }, accounts: [] });
    expect(refusal(() => requireBindingPolicy(d, 'mail'))).toEqual({ code: 'disabled', reason: 'read_only' });
  });

  it('a draft-only tag policy is returned (sends become drafts at the gate), not refused', () => {
    const d = deps();
    __setGatewayConfigForTest({ version: 1, tags: { personal: { policy: { draftOnly: true } } }, accounts: [] });
    const p = requireBindingPolicy(d, 'mail');
    expect(p.draftOnly).toBe(true);
    expect(p.allowlist.set.size).toBe(0);
  });
});
