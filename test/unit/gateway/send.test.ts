// The `smtp` send recipe (src/gateway/send.ts; GATEWAY-P4b plan §3; DESIGN §9.2; SEC-18, SEC-26, SEC-38, SEC-85): today's
// submitSmtp moved and keyed by account. Its wire sequence (greeting, EHLO, STARTTLS, EHLO, AUTH, MAIL FROM, one RCPT TO
// per given recipient, DATA, QUIT) and its Durable Object sequence (checkCircuitFor('icloud') → smtp lease (max 1) →
// noteAuthFor('icloud') → release) are today's; the RCPT TO set is exactly the caller's (the gate's) list; a malformed
// envelope is refused before anything is contacted; and the mail-session wrapper runs it for the icloud account.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { LIMITS } from '../../../src/core/limits';
import { accountDeps, icloudSessionAccount, sessionAccountOf } from '../../../src/gateway/accounts';
import { checkSmtp, submitSmtp, type SmtpSubmission } from '../../../src/gateway/send';
import {
  createProviderWorld, PANEL_ICLOUD_PASSWORD, PROVIDER_ADDRESS, PROVIDER_PASSWORD, providerDef, providerSeed, SMTP_HOST, type ProviderWorld,
} from '../../fakes/fake-providers';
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

// =====================================================================================================================
// S5a: sending for an account at another provider

describe('S5a: submission through the account\'s own server', () => {
  const TO = 'friend@example.org';
  const note = (from = PROVIDER_ADDRESS): SmtpSubmission => ({ from, recipients: [TO], messageIdHeader: '<s5a-1@example.org>',
    message: new TextEncoder().encode(`From: ${from}\r\nTo: ${TO}\r\nSubject: Status\r\nMessage-ID: <s5a-1@example.org>\r\n\r\nAll good.\r\n`) });
  const go = (w: ProviderWorld, m = note()) => submitSmtp(accountDeps(w.deps, 'fastmail'), w.sctx, sessionAccountOf(w.deps, 'fastmail'), m);
  const mail587 = { mail: { ...providerDef().mail!, smtpPort: 587 as const } };

  it('port 465: TLS from the start and no STARTTLS; port 587: nothing but EHLO before STARTTLS, AUTH only over TLS', async () => {
    const direct = await createProviderWorld({ accounts: [{ id: 'fastmail' }] });
    await go(direct);
    expect(direct.connects).toEqual([{ hostname: SMTP_HOST, port: 465, secureTransport: 'on' }]);
    expect(direct.at('fastmail').smtp.verbs).toEqual(['EHLO', 'AUTH', 'MAIL', 'RCPT', 'DATA', 'QUIT'].map((v) => `${v} tls`));
    const upgraded = await createProviderWorld({ accounts: [{ id: 'fastmail', def: mail587 }] });
    await go(upgraded);
    expect(upgraded.connects).toEqual([{ hostname: SMTP_HOST, port: 587, secureTransport: 'starttls' }]);
    expect(upgraded.at('fastmail').smtp.verbs).toEqual(['EHLO plain', 'STARTTLS plain', ...['EHLO', 'AUTH', 'MAIL', 'RCPT', 'DATA', 'QUIT'].map((v) => `${v} tls`)]);
    for (const w of [direct, upgraded]) expect(w.at('fastmail').smtp.mails).toMatchObject([{ user: PROVIDER_ADDRESS, from: PROVIDER_ADDRESS, recipients: [TO] }]);
  });

  it('its own SMTP user name, breaker, lease (one) and no login quota; never a key of iCloud\'s', async () => {
    const w = await createProviderWorld({ accounts: [{ id: 'fastmail', def: { smtpUser: 'alice-smtp' } }] });
    await go(w);
    expect(w.at('fastmail').smtp.logins).toEqual([{ user: 'alice-smtp', ok: true }]);
    // A password stored on the panel: the breaker is fed a hash of its sealed text, never of the password.
    const sealed = w.state.sealedSecrets.get(w.at('fastmail').def.passwordRef)!.sealed;
    const fp = [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`fp2:${sealed}`)))]
      .map((b) => b.toString(16).padStart(2, '0')).join('').slice(0, 16);
    expect(calls(w.state)).toEqual([
      `secretGet ${JSON.stringify([w.at('fastmail').def.passwordRef])}`,
      `checkCircuitFor ${JSON.stringify(['fastmail', fp])}`,
      `acquireLease ${JSON.stringify(['smtp@fastmail', '<holder>', LIMITS.imapLeaseTtlMs, 1])}`,
      `noteAuthFor ${JSON.stringify(['fastmail', 'ok', fp])}`,
      `releaseLease ${JSON.stringify(['smtp@fastmail', '<holder>'])}`,
    ]);
  });

  it('a server that lacks what is needed: starttls_missing, auth_unavailable; a wrong password; a missing one. Nothing is submitted', async () => {
    const plain = await createProviderWorld({ accounts: [{ id: 'fastmail', def: mail587, smtp: { starttls: false } }] });
    expect(await caught(go(plain))).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'starttls_missing' } });
    const login = await createProviderWorld({ accounts: [{ id: 'fastmail', smtp: { auth: 'LOGIN CRAM-MD5' } }] });
    expect(await caught(go(login))).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'auth_unavailable' } });
    const wrong = await createProviderWorld({ accounts: [{ id: 'fastmail', serverPassword: 'another one' }] });
    expect((await caught(go(wrong))).code).toBe('upstream_auth_failed');
    expect(wrong.state.calls.filter((c) => c.method === 'noteAuthFor').map((c) => c.args[1])).toEqual(['failed']);
    const missing = await createProviderWorld({ accounts: [{ id: 'fastmail', password: null }] });
    expect(await caught(go(missing))).toMatchObject({ code: 'disabled', detail: { reason: 'account_password_missing' } });
    expect(missing.connects).toEqual([]);
    for (const w of [plain, login, wrong, missing]) {
      expect(w.at('fastmail').smtp.mails).toEqual([]);
      expect(w.state.leaseHolders('smtp@fastmail')).toEqual([]);
      expect(w.logs.join('\n')).not.toContain(PROVIDER_PASSWORD);
    }
    expect([plain, login].map((w) => w.at('fastmail').smtp.logins)).toEqual([[], []]);
  });

  it('iCloud with the panel\'s password: its pinned server and STARTTLS as ever, that password', async () => {
    const w = await createProviderWorld({ accounts: [], icloudPassword: PANEL_ICLOUD_PASSWORD, icloud: { seed: providerSeed(), password: PANEL_ICLOUD_PASSWORD } });
    await submitSmtp(w.deps, w.sctx, icloudSessionAccount(w.deps), note(OWNER));
    expect(w.connects).toEqual([{ hostname: 'smtp.mail.me.com', port: 587, secureTransport: 'starttls' }]);
    expect(w.icloudSmtp!.logins).toEqual([{ user: OWNER, ok: true }]);
    expect(w.icloudSmtp!.mails).toHaveLength(1);
  });

  it('checkSmtp signs in and leaves: no transaction, also for an account that may not write', async () => {
    const w = await createProviderWorld({ accounts: [{ id: 'fastmail', def: { mail: { ...providerDef().mail!, ops: { read: true, write: false, send: false } } } }] });
    const account = sessionAccountOf(w.deps, 'fastmail')!;
    expect(account.writable).toBe(false);
    await checkSmtp(accountDeps(w.deps, 'fastmail'), w.sctx, account);
    expect(w.at('fastmail').smtp.verbs).toEqual(['EHLO tls', 'AUTH tls', 'QUIT tls']);
    expect(w.state.leaseHolders('smtp@fastmail')).toEqual([]);
    expect((await caught(submitSmtp(w.deps, w.sctx, account, note()))).detail).toEqual({ reason: 'read_only' });
    const wrong = await createProviderWorld({ accounts: [{ id: 'fastmail', serverPassword: 'another one' }] });
    expect((await caught(checkSmtp(wrong.deps, wrong.sctx, sessionAccountOf(wrong.deps, 'fastmail')!))).code).toBe('upstream_auth_failed');
  });
});
