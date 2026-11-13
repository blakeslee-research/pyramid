// The `smtp` send recipe (src/gateway/send.ts; GATEWAY-P4b plan §3; DESIGN §9.2; SEC-18, SEC-26, SEC-38, SEC-85): today's
// submitSmtp moved and keyed by account. Its wire sequence (greeting, EHLO, STARTTLS, EHLO, AUTH, MAIL FROM, one RCPT TO
// per given recipient, DATA, QUIT) and its Durable Object sequence (checkCircuitFor('icloud') → smtp lease (max 1) →
// noteAuthFor('icloud') → release) are today's; the RCPT TO set is exactly the caller's (the gate's) list; a malformed
// envelope is refused before anything is contacted; and the mail-session wrapper runs it for the icloud account.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { LIMITS } from '../../../src/core/limits';
import { icloudSessionAccount } from '../../../src/gateway/accounts';
import { submitSmtp, type SmtpSubmission } from '../../../src/gateway/send';
import { submitSmtp as wrapperSubmit } from '../../../src/mail/session';
import { FakeClock, type FakeState } from '../../fakes/fake-state';
import { PLAIN_EHLO, QUIT, STARTTLS, tlsEhlo } from '../../fixtures/mail/smtp/transcripts';
import {
  caught, expected, expectLeasesReleased, expectNoEgress, expectNoSecrets, expectPinned, FRIEND, harness, OWNER, PW, smtpLogin, smtpSend,
  smtpTransaction, written, type Harness,
} from '../mail/helpers';

afterEach(() => { vi.restoreAllMocks(); });

const SECOND = 'second@example.net';

function submission(to: readonly string[] = [FRIEND]): SmtpSubmission {
  const m = expected('send', new FakeClock(), { to: [...to], subject: 'Status', body: 'All good.' });
  return { from: OWNER, recipients: to, message: m.bytes, messageIdHeader: m.messageIdHeader };
}

function calls(s: FakeState): string[] {
  return s.calls.map((c) => `${c.method} ${JSON.stringify(c.args).replace(/"cid-[A-Za-z0-9_.-]+"/g, '"<holder>"')}`);
}

async function fp1(password: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`fp1:${password}`)));
  return [...d].map((b) => b.toString(16).padStart(2, '0')).join('').slice(0, 16);
}

function send(h: Harness, m: SmtpSubmission): Promise<void> {
  return submitSmtp(h.deps, h.sctx, icloudSessionAccount(h.deps), m);
}

describe('today\'s sequence', () => {
  it('wire: STARTTLS on the pinned endpoint, AUTH as the SMTP user, MAIL FROM, RCPT TO for exactly the given list, DATA, QUIT', async () => {
    const m = submission([FRIEND, SECOND]);
    const h = await harness([smtpSend(m.message, [FRIEND, SECOND])]);
    await send(h, m);
    h.connector.assertDone();   // the scripted transcript is today's, byte for byte
    expect(h.connector.calls).toEqual([{ hostname: 'smtp.mail.me.com', port: 587, secureTransport: 'starttls' }]);
    expect(h.connector.transports[0]!.upgraded).toBe(true);
    expectPinned(h);
    expect([...written(h, 0).matchAll(/RCPT TO:<([^>]+)>/g)].map((x) => x[1])).toEqual([FRIEND, SECOND]);
    expectLeasesReleased(h);
    expectNoSecrets(h);
  });

  it('Durable Object: checkCircuitFor(icloud) → smtp lease (max 1) → noteAuthFor(icloud, ok) → release; no login quota', async () => {
    const m = submission();
    const h = await harness([smtpSend(m.message, [FRIEND])]);
    await send(h, m);
    const fp = await fp1(PW);
    expect(calls(h.state)).toEqual([
      `checkCircuitFor ${JSON.stringify(['icloud', fp])}`,
      `acquireLease ${JSON.stringify(['smtp', '<holder>', LIMITS.imapLeaseTtlMs, 1])}`,
      `noteAuthFor ${JSON.stringify(['icloud', 'ok', fp])}`,
      `releaseLease ${JSON.stringify(['smtp', '<holder>'])}`,
    ]);
  });

  it('the mail-session wrapper runs the recipe for the icloud account: identical calls and transcript', async () => {
    const m = submission();
    const a = await harness([smtpSend(m.message, [FRIEND])]);
    const b = await harness([smtpSend(m.message, [FRIEND])]);
    await send(a, m);
    await wrapperSubmit(b.deps, b.sctx, m);
    a.connector.assertDone();
    b.connector.assertDone();
    expect(calls(b.state)).toEqual(calls(a.state));
    expect(written(b, 0)).toBe(written(a, 0));
  });
});

describe('recipients: exactly the gate\'s list (SEC-85)', () => {
  it('a recipient never given to the recipe never gets a RCPT TO, whatever the message headers say', async () => {
    // The message names FRIEND and SECOND in its headers, but only FRIEND is passed (the gate allowed one).
    const all = submission([FRIEND, SECOND]);
    const m = { ...all, recipients: [FRIEND] };
    const h = await harness([smtpSend(m.message, [FRIEND])]);
    await send(h, m);
    h.connector.assertDone();
    expect(written(h, 0)).not.toContain(`RCPT TO:<${SECOND}>`);
  });

  it('a malformed envelope or Message-ID is refused before anything is contacted', async () => {
    const h = await harness([]);
    const m = submission();
    for (const bad of [
      { ...m, messageIdHeader: 'not-an-id' },
      { ...m, recipients: [] },
      { ...m, recipients: ['"friend@example.org" <evil@x.example>'] },
      { ...m, recipients: ['FRIEND@example.org'] },
      { ...m, recipients: [FRIEND, FRIEND] },
      { ...m, recipients: Array.from({ length: LIMITS.maxRecipients + 1 }, (_, i) => `r${i}@example.org`) },
      { ...m, from: 'Owner <owner@icloud.com>' },
      { ...m, message: new Uint8Array(0) },
      { ...m, message: 'text' as unknown as Uint8Array },
    ]) {
      expect(await caught(send(h, bad))).toMatchObject({ code: 'internal', detail: { reason: 'envelope_invalid' } });
    }
    expectNoEgress(h);
    expect(h.state.calls).toEqual([]);
  });
});

describe('error mapping and retries (unchanged)', () => {
  it('a connection lost after DATA → outcome_unknown with the hint; never retried; lease released', async () => {
    const m = submission();
    const steps = smtpTransaction(m.message, [FRIEND]);
    const h = await harness([[...smtpLogin(), ...steps.slice(0, -1), { close: true }]]);
    const e = await caught(send(h, m));
    expect(e).toMatchObject({ code: 'outcome_unknown', detail: { reason: 'connection_lost_after_data' } });
    const hint = String(e.detail.hint);
    expect(hint).toContain(m.messageIdHeader);
    expect(hint).toContain('may or may not have been delivered');
    expect(hint).toContain('will not contain a copy either way');
    expect(h.connector.calls).toHaveLength(1);
    expectLeasesReleased(h);
    expect(h.records().some((r) => r.event === 'upstream' && r.reason === 'connection_lost_after_data')).toBe(true);
  });

  it('a connection dropped before AUTH gets exactly one more connection; a missing STARTTLS gets none', async () => {
    const m = submission();
    const h = await harness([[{ s: '220 smtp.mail.me.com ESMTP' }, { c: 'EHLO bridge.test' }, { close: true }], smtpSend(m.message, [FRIEND])]);
    await send(h, m);
    h.connector.assertDone();
    expect(h.connector.calls).toHaveLength(2);
    expect(h.records().some((r) => r.reason === 'retry_connect')).toBe(true);

    const n = await harness([[{ s: '220 smtp.mail.me.com ESMTP' }, { c: 'EHLO bridge.test' }, { s: '250-smtp.mail.me.com\r\n250 AUTH PLAIN' }]]);
    expect(await caught(send(n, m))).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'starttls_missing' } });
    expect(written(n, 0)).not.toMatch(/AUTH|MAIL FROM|RCPT/);
    expect(n.connector.calls).toHaveLength(1);
    expect(n.state.callCount('noteAuthFor')).toBe(0);
    expectLeasesReleased(n);
  });

  it('busy when the one SMTP lease is held; circuit_open with nothing contacted; disabled without the account or its secret', async () => {
    const m = submission();
    const h = await harness([], { budgetMs: 700 });
    await h.state.acquireLease('smtp', 'other', LIMITS.imapLeaseTtlMs, 1);
    expect((await caught(send(h, m))).code).toBe('busy');
    expectNoEgress(h);

    const o = await harness([]);
    const fp = await fp1(PW);
    for (let i = 0; i < 3; i++) await o.state.noteAppleAuth('smtp', 'failed', fp);
    expect((await caught(send(o, m))).code).toBe('circuit_open');
    expectNoEgress(o);

    const d = await harness([], { env: { APPLE_APP_PASSWORD: '' } });
    expect((await caught(send(d, m))).code).toBe('disabled');
    expect((await caught(submitSmtp(d.deps, d.sctx, null, m))).code).toBe('disabled');
    expect(d.state.calls).toEqual([]);
    expectNoEgress(d);
  });

  it('535 → upstream_auth_failed, one failed signal, the password never echoed', async () => {
    const m = submission();
    const h = await harness([[...PLAIN_EHLO, ...STARTTLS, ...tlsEhlo(), { c: `AUTH PLAIN ${btoa(`\u0000${OWNER}\u0000${PW}`)}` }, { s: '535 5.7.8 Error: authentication failed' }, ...QUIT]]);
    const e = await caught(send(h, m));
    expect(e.code).toBe('upstream_auth_failed');
    expect(h.state.calls.filter((c) => c.method === 'noteAuthFor').map((c) => c.args)).toEqual([['icloud', 'failed', await fp1(PW)]]);
    expectLeasesReleased(h);
    expectNoSecrets(h, e);
  });
});

describe('a missing password is answered before the read-only check (SEC-84)', () => {
  // Today's submitSmtp threw a bare BridgeError('disabled') from the credential lookup, before any storage or network
  // call. With the password gone every mail family is off, so the descriptor is not writable; the secret-presence check
  // runs first, so the answer stays a bare disabled instead of disabled{read_only}.
  const MISSING: readonly [string, unknown][] = [['undefined', undefined], ['empty', ''], ['non-string', 12345]];

  it('undefined, empty and non-string password: a bare disabled for a writable, a not-writable and an absent descriptor; nothing called', async () => {
    const m = submission();
    const good = await harness([]);
    const base = icloudSessionAccount(good.deps)!;
    const descriptors: [string, typeof base | null][] = [['writable', base], ['not writable', Object.freeze({ ...base, writable: false })], ['absent', null]];
    for (const [label, pw] of MISSING) {
      for (const [dlabel, account] of descriptors) {
        const h = await harness([], { env: { APPLE_APP_PASSWORD: pw } as unknown as Record<string, string> });
        const e = await caught(submitSmtp(h.deps, h.sctx, account, m));
        expect(e.code, `${label} / ${dlabel}`).toBe('disabled');
        expect(e.detail.reason, `${label} / ${dlabel}`).toBeUndefined();
        expect(e.detail, `${label} / ${dlabel}`).toEqual({});
        expect(h.state.calls, `${label} / ${dlabel}`).toEqual([]);
        expect(h.connector.calls, `${label} / ${dlabel}`).toEqual([]);
        expectNoEgress(h);
      }
    }
  });

  it('the descriptor the config itself yields under a missing password also answers a bare disabled', async () => {
    const m = submission();
    for (const [label, pw] of MISSING) {
      const h = await harness([], { env: { APPLE_APP_PASSWORD: pw } as unknown as Record<string, string> });
      const e = await caught(submitSmtp(h.deps, h.sctx, icloudSessionAccount(h.deps), m));
      expect([e.code, e.detail.reason], label).toEqual(['disabled', undefined]);
      expect(h.state.calls, label).toEqual([]);
    }
  });

  it('password present but the account not writable: disabled{read_only} before any storage or network call', async () => {
    const m = submission();
    const h = await harness([]);
    const ro = Object.freeze({ ...icloudSessionAccount(h.deps)!, writable: false });
    expect(await caught(submitSmtp(h.deps, h.sctx, ro, m))).toMatchObject({ code: 'disabled', detail: { reason: 'read_only' } });
    expect(h.state.calls).toEqual([]);
    expect(h.connector.calls).toEqual([]);
    expectNoEgress(h);
  });
});
