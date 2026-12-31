// SMTP submission client (DESIGN §9.2; SEC-26, SEC-31/33 canary).
import { describe, expect, it } from 'vitest';
import { loginPassword } from '../../../src/core/secrets';
import { BridgeError, toToolError } from '../../../src/core/errors';
import type { ByteTransport } from '../../../src/core/transport';
import { dotStuff, parseEhlo, SmtpClient } from '../../../src/protocols/smtp/client';
import { ScriptedConnector, ScriptedTransport, type ScriptStep } from '../../fakes/scripted-transport';
import { createTestDeps, TEST_PASSWORD } from '../../fakes/test-deps';
import { auth, EHLO_NAME, PLAIN_EHLO, QUIT, session, STARTTLS, tlsEhlo } from '../../fixtures/mail/smtp/transcripts';

const enc = new TextEncoder();
const dec = new TextDecoder();
const CRED = { user: 'owner@icloud.com', password: TEST_PASSWORD };
const PW_B64 = btoa(`\0owner@icloud.com\0${TEST_PASSWORD}`);
const MESSAGE = enc.encode('From: owner@icloud.com\r\nTo: friend@example.org\r\nSubject: hi\r\n\r\nHello\r\n.dot line\n..two dots\rlast');
const STUFFED = 'From: owner@icloud.com\r\nTo: friend@example.org\r\nSubject: hi\r\n\r\nHello\r\n..dot line\r\n...two dots\r\nlast\r\n.\r\n';

function client(steps: ScriptStep[], opts: { stepTimeoutMs?: number; maxMessageBytes?: number } = {}): { t: ScriptedTransport; c: SmtpClient } {
  const t = new ScriptedTransport(steps);
  const c = new SmtpClient(t, { stepTimeoutMs: opts.stepTimeoutMs ?? 2000, ehloName: EHLO_NAME, maxMessageBytes: opts.maxMessageBytes });
  return { t, c };
}

async function caught(p: Promise<unknown>): Promise<BridgeError> {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(BridgeError);
    return e as BridgeError;
  }
  throw new Error('expected a rejection');
}

/** The canary is never in an error (message, detail, tool payload) nor in plaintext bytes. */
function assertNoCanary(e: unknown): void {
  const err = e as BridgeError;
  const blob = `${err.message} ${JSON.stringify(err.detail)} ${JSON.stringify(toToolError(err, 'cid'))} ${String(err.stack)}`;
  expect(blob).not.toContain(TEST_PASSWORD);
  expect(blob).not.toContain(PW_B64);
}

const MAIL_TX = (rcpts: string[], size = STUFFED.length): ScriptStep[] => [
  { c: `MAIL FROM:<owner@icloud.com> SIZE=${size}` }, { s: '250 2.1.0 OK' },
  ...rcpts.flatMap((r): ScriptStep[] => [{ c: `RCPT TO:<${r}>` }, { s: '250 2.1.5 OK' }]),
  { c: 'DATA' }, { s: '354 End data with <CR><LF>.<CR><LF>' },
  { c: STUFFED, raw: true },
];

describe('dotStuff', () => {
  it('normalizes bare LF and bare CR to CRLF, doubles line-initial dots and terminates', () => {
    expect(dec.decode(dotStuff(enc.encode('a\n.b\r\n..c\rd')))).toBe('a\r\n..b\r\n...c\r\nd\r\n.\r\n');
    expect(dec.decode(dotStuff(enc.encode('.\r\n')))).toBe('..\r\n.\r\n');
    expect(dec.decode(dotStuff(enc.encode('x\r\n')))).toBe('x\r\n.\r\n');
    expect(dec.decode(dotStuff(new Uint8Array(0)))).toBe('.\r\n');
    expect(dec.decode(dotStuff(enc.encode('a\r\r\nb')))).toBe('a\r\n\r\nb\r\n.\r\n');
  });

  it('rejects 8-bit bytes, NUL and lines over 998 octets', () => {
    expect(() => dotStuff(enc.encode('Grüße'))).toThrow(BridgeError);
    expect(() => dotStuff(new Uint8Array([0x61, 0x00, 0x62]))).toThrow(BridgeError);
    expect(() => dotStuff(enc.encode('x'.repeat(999)))).toThrow(BridgeError);
    expect(dotStuff(enc.encode('x'.repeat(998))).byteLength).toBe(998 + 2 + 3);
  });
});

describe('parseEhlo', () => {
  it('reads keywords and parameters, skipping the greeting line', () => {
    const caps = parseEhlo({ code: 250, lines: ['smtp.example STARTTLS AUTH', 'SIZE 1000', 'AUTH LOGIN PLAIN', 'auth=login', '8BITMIME'] });
    expect(caps.get('SIZE')).toBe('1000');
    expect(caps.get('AUTH')).toBe('login');   // the later line wins
    expect(caps.has('8BITMIME')).toBe(true);
    expect(caps.has('STARTTLS')).toBe(false);
  });
});

describe('SmtpClient happy path', () => {
  it('greets, upgrades with STARTTLS, authenticates only over TLS, sends and quits', async () => {
    const { t, c } = client([...session(), ...MAIL_TX(['friend@example.org', 'owner@icloud.com']), { s: '250 2.0.0 queued' }, ...QUIT]);
    await c.start();
    expect(c.secure).toBe(true);
    expect(c.capabilities.get('SIZE')).toBe('28319744');
    await c.authenticate(CRED);
    await c.send({ from: 'owner@icloud.com', recipients: ['friend@example.org', 'owner@icloud.com'] }, MESSAGE);
    await c.quit();
    t.assertDone();
    expect(t.upgraded).toBe(true);
    expect(t.clientClosed).toBe(true);
    const w = t.written();
    // AUTH happens strictly after the STARTTLS exchange, and carries the PLAIN token.
    expect(w.indexOf('AUTH PLAIN')).toBeGreaterThan(w.indexOf('STARTTLS'));
    const token = /AUTH PLAIN (\S+)\r\n/.exec(w)?.[1];
    expect(token).toBe(PW_B64);
    expect(w.slice(0, w.indexOf('STARTTLS'))).not.toContain(PW_B64);
  });

  it('omits SIZE= when the server does not advertise SIZE, and accepts 251 for RCPT', async () => {
    const { t, c } = client([
      ...PLAIN_EHLO, ...STARTTLS, ...tlsEhlo(null), ...auth(),
      { c: 'MAIL FROM:<owner@icloud.com>' }, { s: '250 OK' },
      { c: 'RCPT TO:<friend@example.org>' }, { s: '251 User not local; will forward' },
      { c: 'DATA' }, { s: '354 go' }, { c: STUFFED, raw: true }, { s: '250 OK' }, ...QUIT,
    ]);
    await c.start();
    await c.authenticate(CRED);
    await c.send({ from: 'owner@icloud.com', recipients: ['friend@example.org'] }, MESSAGE);
    await c.quit();
    t.assertDone();
  });

  it('works through the real egress (pinned host, starttls mode) with the real credential source; nothing is logged', async () => {
    const connector = new ScriptedConnector([[...session(), ...MAIL_TX(['friend@example.org']), { s: '250 OK' }, ...QUIT]]);
    const td = createTestDeps({ connect: connector.connect });
    const transport = await td.deps.egress.openTcp('smtp', 5000);
    const c = new SmtpClient(transport, { stepTimeoutMs: 2000, ehloName: td.cfg.hostname, deadlineAt: td.sctx.deadlineAt });
    await c.start();
    await c.authenticate({ user: td.cfg.mail!.smtpUser, password: loginPassword(td.env, 'APPLE_APP_PASSWORD')! });
    await c.send({ from: td.cfg.mail!.address, recipients: ['friend@example.org'] }, MESSAGE);
    await c.quit();
    connector.assertDone();
    expect(connector.calls).toEqual([{ hostname: 'smtp.mail.me.com', port: 587, secureTransport: 'starttls' }]);
    expect(td.logs.join('\n')).not.toContain(TEST_PASSWORD);
  });
});

describe('SmtpClient STARTTLS is mandatory (fail closed)', () => {
  it('no STARTTLS advertised → starttls_missing, connection closed, no credentials sent', async () => {
    const { t, c } = client([
      { s: '220 ready' }, { c: `EHLO ${EHLO_NAME}` }, { s: '250-smtp Hello\r\n250-AUTH PLAIN LOGIN\r\n250 SIZE 1000' },
    ]);
    const e = await caught(c.start());
    expect(e).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'starttls_missing' } });
    t.assertDone();
    expect(t.upgraded).toBe(false);
    expect(t.clientClosed).toBe(true);
    // AUTH is impossible afterwards and writes nothing.
    await expect(c.authenticate(CRED)).rejects.toMatchObject({ code: 'internal' });
    expect(t.written()).not.toContain('AUTH');
    expect(t.written()).not.toContain(PW_B64);
    assertNoCanary(e);
  });

  it('a transport without startTls() → starttls_missing before STARTTLS is even sent', async () => {
    const st = new ScriptedTransport([...PLAIN_EHLO]);
    const plain: ByteTransport = {
      readable: st.readable, writable: st.writable, opened: st.opened, closed: st.closed, close: () => st.close(),
    };
    const c = new SmtpClient(plain, { stepTimeoutMs: 2000, ehloName: EHLO_NAME });
    await expect(c.start()).rejects.toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'starttls_missing' } });
    st.assertDone();
    expect(st.clientClosed).toBe(true);
  });

  it('STARTTLS refused → starttls_failed, no upgrade, no AUTH', async () => {
    const { t, c } = client([...PLAIN_EHLO, { c: 'STARTTLS' }, { s: '454 4.7.0 TLS not available' }]);
    await expect(c.start()).rejects.toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'starttls_failed' } });
    t.assertDone();
    expect(t.upgraded).toBe(false);
    expect(t.clientClosed).toBe(true);
    expect(t.written()).not.toContain('AUTH');
  });

  it('data injected with the STARTTLS 220 (buffered at the upgrade point) → fail closed, no upgrade, no credentials', async () => {
    const { t, c } = client([
      ...PLAIN_EHLO, { c: 'STARTTLS' },
      { s: '220 2.0.0 Ready to start TLS\r\n250-injected\r\n250 AUTH PLAIN\r\n235 fake success\r\n' },
    ]);
    const e = await caught(c.start());
    expect(e).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'unexpected_buffered_data' } });
    t.assertDone();
    expect(t.upgraded).toBe(false);
    expect(t.clientClosed).toBe(true);
    await expect(c.authenticate(CRED)).rejects.toMatchObject({ code: 'internal' });
    expect(t.written()).not.toContain('AUTH');
    assertNoCanary(e);
  });

  it('plaintext injected after the 220 in a later segment is never interpreted: only the post-TLS EHLO counts', async () => {
    const { t, c } = client([
      ...PLAIN_EHLO, { c: 'STARTTLS' }, { s: '220 Ready' }, { s: '250-injected\r\n250 AUTH LOGIN' }, { tls: true },
      ...tlsEhlo(), ...auth(), ...QUIT,
    ]);
    await c.start();
    expect(c.capabilities.has('INJECTED')).toBe(false);
    expect(c.capabilities.get('AUTH')).toBe('LOGIN PLAIN ATOKEN');
    await c.authenticate(CRED);
    await c.quit();
    t.assertDone();
  });

  it('a failing TLS upgrade → starttls_failed', async () => {
    const st = new ScriptedTransport([...PLAIN_EHLO, { c: 'STARTTLS' }, { s: '220 go' }]);
    const broken: ByteTransport = {
      readable: st.readable, writable: st.writable, opened: st.opened, closed: st.closed, close: () => st.close(),
      startTls: () => { throw new Error('handshake failed'); },
    };
    const c = new SmtpClient(broken, { stepTimeoutMs: 2000, ehloName: EHLO_NAME });
    await expect(c.start()).rejects.toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'starttls_failed' } });
    expect(st.clientClosed).toBe(true);
  });

  it('AUTH before STARTTLS is refused locally with nothing written', async () => {
    const { t, c } = client([]);
    await expect(c.authenticate(CRED)).rejects.toMatchObject({ code: 'internal' });
    expect(t.written()).toBe('');
  });
});

describe('SmtpClient reply handling and error mapping', () => {
  it('greeting not 220 → greeting_rejected; EHLO refused → ehlo_rejected', async () => {
    const a = client([{ s: '554 5.3.2 no service' }]);
    await expect(a.c.start()).rejects.toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'greeting_rejected' } });
    a.t.assertDone();
    const b = client([{ s: '220-first\r\n220 ready' }, { c: `EHLO ${EHLO_NAME}` }, { s: '501 5.5.4 bad' }]);
    await expect(b.c.start()).rejects.toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'ehlo_rejected' } });
    b.t.assertDone();
    expect(b.t.clientClosed).toBe(true);
  });

  it('malformed multi-line replies and over-long lines are rejected', async () => {
    const mixed = client([{ s: '220-a\r\n250 b' }]);
    await expect(mixed.c.start()).rejects.toMatchObject({ detail: { reason: 'bad_reply' } });
    const garbage = client([{ s: 'HELLO there' }]);
    await expect(garbage.c.start()).rejects.toMatchObject({ detail: { reason: 'bad_reply' } });
    const long = client([{ s: `220 ${'x'.repeat(1200)}` }]);
    await expect(long.c.start()).rejects.toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'reply_too_long' } });
    const tooMany = client([{ s: `${'220-x\r\n'.repeat(150)}220 end` }]);
    await expect(tooMany.c.start()).rejects.toMatchObject({ detail: { reason: 'bad_reply' } });
  });

  it('a silent server times out per step', async () => {
    const { t, c } = client([], { stepTimeoutMs: 30 });
    await expect(c.start()).rejects.toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'timeout' } });
    expect(t.clientClosed).toBe(true);
  });

  it('an expired deadline fails before waiting', async () => {
    const t = new ScriptedTransport([{ s: '220 ready' }]);
    const c = new SmtpClient(t, { stepTimeoutMs: 2000, ehloName: EHLO_NAME, deadlineAt: Date.now() - 1 });
    await expect(c.start()).rejects.toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'deadline' } });
  });

  it.each([
    ['535 5.7.8 Authentication credentials invalid', 'upstream_auth_failed', undefined],
    ['534 5.7.9 Please log in with your web browser', 'upstream_auth_failed', undefined],
    ['454 4.7.0 Temporary authentication failure', 'upstream_unavailable', 'auth_temporary'],
    ['504 5.5.4 Unrecognized authentication type', 'upstream_unavailable', 'auth_rejected'],
    ['334 ', 'upstream_unavailable', 'auth_rejected'],
  ])('AUTH reply %s → %s', async (reply, code, reason) => {
    const { t, c } = client([...PLAIN_EHLO, ...STARTTLS, ...tlsEhlo(), ...auth(reply)]);
    await c.start();
    const e = await caught(c.authenticate(CRED));
    expect(e.code).toBe(code);
    if (reason !== undefined) expect(e.detail.reason).toBe(reason);
    t.assertDone();
    expect(t.clientClosed).toBe(true);
    assertNoCanary(e);
  });

  it('PLAIN not advertised → auth_unavailable and no credentials sent', async () => {
    const { t, c } = client([
      ...PLAIN_EHLO, ...STARTTLS, { c: `EHLO ${EHLO_NAME}` }, { s: '250-smtp\r\n250 AUTH LOGIN XOAUTH2' },
    ]);
    await c.start();
    await expect(c.authenticate(CRED)).rejects.toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'auth_unavailable' } });
    t.assertDone();
    expect(t.written()).not.toContain('AUTH');
  });

  it('credentials with CR/LF/NUL are refused locally', async () => {
    const { t, c } = client([...PLAIN_EHLO, ...STARTTLS, ...tlsEhlo()]);
    await c.start();
    await expect(c.authenticate({ user: 'owner@icloud.com\r\nRSET', password: 'x' })).rejects.toMatchObject({ code: 'internal' });
    t.assertDone();
    expect(t.written()).not.toContain('AUTH');
  });

  async function authed(rest: ScriptStep[], opts: { stepTimeoutMs?: number; maxMessageBytes?: number; size?: number | null } = {}) {
    const { t, c } = client([...session(opts.size === undefined ? 28319744 : opts.size), ...rest], opts);
    await c.start();
    await c.authenticate(CRED);
    return { t, c };
  }

  it('MAIL FROM 552 → too_large; 451 → sender_rejected', async () => {
    const a = await authed([{ c: `MAIL FROM:<owner@icloud.com> SIZE=${STUFFED.length}` }, { s: '552 5.3.4 too big' }]);
    await expect(a.c.send({ from: 'owner@icloud.com', recipients: ['friend@example.org'] }, MESSAGE)).rejects.toMatchObject({ code: 'too_large' });
    a.t.assertDone();
    const b = await authed([{ c: /^MAIL FROM:<owner@icloud\.com> SIZE=\d+$/ }, { s: '451 4.3.0 try later' }]);
    await expect(b.c.send({ from: 'owner@icloud.com', recipients: ['friend@example.org'] }, MESSAGE))
      .rejects.toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'sender_rejected' } });
    b.t.assertDone();
    expect(b.t.clientClosed).toBe(true);
  });

  it('RCPT refused mid-transaction → RSET, QUIT, recipient_rejected; DATA never sent', async () => {
    const { t, c } = await authed([
      { c: /^MAIL FROM:<owner@icloud\.com> SIZE=\d+$/ }, { s: '250 OK' },
      { c: 'RCPT TO:<friend@example.org>' }, { s: '250 OK' },
      { c: 'RCPT TO:<owner@icloud.com>' }, { s: '550 5.1.1 mailbox unavailable' },
      { c: 'RSET' }, { s: '250 OK' }, ...QUIT,
    ]);
    const e = await caught(c.send({ from: 'owner@icloud.com', recipients: ['friend@example.org', 'owner@icloud.com'] }, MESSAGE));
    expect(e).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'recipient_rejected' } });
    t.assertDone();
    expect(t.written()).not.toContain('DATA');
    expect(t.clientClosed).toBe(true);
  });

  it('DATA refused → RSET, QUIT, data_rejected', async () => {
    const { t, c } = await authed([
      { c: /^MAIL FROM:/ }, { s: '250 OK' }, { c: 'RCPT TO:<friend@example.org>' }, { s: '250 OK' },
      { c: 'DATA' }, { s: '554 5.5.1 no valid recipients' }, { c: 'RSET' }, { s: '250 OK' }, ...QUIT,
    ]);
    await expect(c.send({ from: 'owner@icloud.com', recipients: ['friend@example.org'] }, MESSAGE))
      .rejects.toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'data_rejected' } });
    t.assertDone();
  });

  it.each([
    ['452 4.3.1 insufficient storage', 'upstream_unavailable', 'message_deferred'],
    ['554 5.7.1 message rejected as spam', 'upstream_unavailable', 'message_rejected'],
    ['552 5.3.4 message too big', 'too_large', undefined],
  ])('final reply %s → %s', async (reply, code, reason) => {
    const { t, c } = await authed([...MAIL_TX(['friend@example.org']), { s: reply }]);
    const e = await caught(c.send({ from: 'owner@icloud.com', recipients: ['friend@example.org'] }, MESSAGE));
    expect(e.code).toBe(code);
    if (reason !== undefined) expect(e.detail.reason).toBe(reason);
    t.assertDone();
    expect(t.clientClosed).toBe(true);
  });

  it('connection lost after the final dot → outcome_unknown', async () => {
    const { t, c } = await authed([...MAIL_TX(['friend@example.org']), { close: true }]);
    const e = await caught(c.send({ from: 'owner@icloud.com', recipients: ['friend@example.org'] }, MESSAGE));
    expect(e).toMatchObject({ code: 'outcome_unknown', detail: { reason: 'connection_lost_after_data' } });
    t.assertDone();
    expect(t.clientClosed).toBe(true);
  });

  it('no reply after the final dot (timeout) → outcome_unknown', async () => {
    const { t, c } = await authed([...MAIL_TX(['friend@example.org'])], { stepTimeoutMs: 200 });
    await expect(c.send({ from: 'owner@icloud.com', recipients: ['friend@example.org'] }, MESSAGE))
      .rejects.toMatchObject({ code: 'outcome_unknown' });
    t.assertDone();
  });

  it('server gone between 354 and the data → outcome_unknown (bytes may have been accepted)', async () => {
    const { t, c } = await authed([
      { c: /^MAIL FROM:/ }, { s: '250 OK' }, { c: 'RCPT TO:<friend@example.org>' }, { s: '250 OK' },
      { c: 'DATA' }, { s: '354 go' }, { close: true },
    ]);
    await expect(c.send({ from: 'owner@icloud.com', recipients: ['friend@example.org'] }, MESSAGE))
      .rejects.toMatchObject({ code: 'outcome_unknown' });
    t.assertDone();
  });

  it('oversized message (above the advertised SIZE) → too_large{limit}, QUIT, no MAIL FROM', async () => {
    const { t, c } = await authed([...QUIT], { size: 100 });
    const big = enc.encode(`Subject: x\r\n\r\n${'y'.repeat(200)}\r\n`);
    await expect(c.send({ from: 'owner@icloud.com', recipients: ['friend@example.org'] }, big))
      .rejects.toMatchObject({ code: 'too_large', detail: { limit: 100 } });
    t.assertDone();
    expect(t.written()).not.toContain('MAIL FROM');
  });

  it('oversized message without SIZE advertised hits the hard cap', async () => {
    const { t, c } = await authed([...QUIT], { size: null, maxMessageBytes: 64 });
    await expect(c.send({ from: 'owner@icloud.com', recipients: ['friend@example.org'] }, MESSAGE))
      .rejects.toMatchObject({ code: 'too_large', detail: { limit: 64 } });
    t.assertDone();
  });

  it.each([
    [{ from: 'owner@icloud.com', recipients: ['Friend <friend@example.org>'] }],
    [{ from: 'owner@icloud.com', recipients: ['Friend@Example.org'] }],
    [{ from: 'owner@icloud.com', recipients: ['friend@example.org>\r\nRCPT TO:<evil@x.example'] }],
    [{ from: 'owner@icloud.com', recipients: ['friend@example.org', 'friend@example.org'] }],
    [{ from: 'owner@icloud.com', recipients: [] }],
    [{ from: 'Owner <owner@icloud.com>', recipients: ['friend@example.org'] }],
    [{ from: 'owner@icloud.com', recipients: Array.from({ length: 51 }, (_, i) => `r${i}@example.org`) }],
  ])('envelope %# that is not strictly bare/valid → internal, nothing written', async (env) => {
    const { t, c } = await authed([]);
    const before = t.written().length;
    await expect(c.send(env, MESSAGE)).rejects.toMatchObject({ code: 'internal' });
    expect(t.written().length).toBe(before);
    t.assertDone();
  });

  it('send before authentication is refused locally', async () => {
    const { t, c } = client([...PLAIN_EHLO, ...STARTTLS, ...tlsEhlo()]);
    await c.start();
    await expect(c.send({ from: 'owner@icloud.com', recipients: ['friend@example.org'] }, MESSAGE)).rejects.toMatchObject({ code: 'internal' });
    t.assertDone();
  });

  it('rejects an EHLO name with CR/LF at construction', () => {
    const t = new ScriptedTransport([]);
    expect(() => new SmtpClient(t, { stepTimeoutMs: 1000, ehloName: 'bridge.test\r\nRCPT TO:<x@y.z>' })).toThrow(BridgeError);
  });

  it('quit() and close() never throw, even after the server is gone', async () => {
    const { t, c } = await authed([{ close: true }]);
    await c.quit();
    await c.close();
    t.assertDone();
    expect(t.clientClosed).toBe(true);
  });
});

// =====================================================================================================================
// S5a: a server with TLS from the start (port 465)

describe('S5a: implicit TLS', () => {
  /** The transport as the runtime's socket is when it was opened with TLS: there is nothing to upgrade. */
  const secured = (t: ScriptedTransport): ByteTransport => ({ readable: t.readable, writable: t.writable, opened: t.opened, closed: t.closed, close: () => t.close() });
  const over = (steps: ScriptStep[]): { t: ScriptedTransport; c: SmtpClient } => {
    const t = new ScriptedTransport(steps);
    return { t, c: new SmtpClient(secured(t), { stepTimeoutMs: 2000, ehloName: EHLO_NAME }) };
  };
  const GREETING: ScriptStep = { s: '220 smtp.example.org ready' };

  it('greeting, one EHLO, AUTH PLAIN, one transaction, QUIT: STARTTLS is never spoken, though the server offers it', async () => {
    const offer = [{ c: `EHLO ${EHLO_NAME}` }, { s: `250-smtp.example.org\r\n250-STARTTLS\r\n250-AUTH LOGIN PLAIN\r\n250 SIZE 28319744` }] as ScriptStep[];
    const { t, c } = over([GREETING, ...offer, ...auth(), ...MAIL_TX(['friend@example.org']), { s: '250 queued' }, ...QUIT]);
    expect(c.secure).toBe(false);
    await c.start({ implicitTls: true });
    expect(c.secure).toBe(true);
    await c.authenticate(CRED);
    await c.send({ from: 'owner@icloud.com', recipients: ['friend@example.org'] }, MESSAGE);
    await c.quit();
    t.assertDone();
    expect(t.written()).not.toContain('STARTTLS');
  });

  it('a transport that could still be upgraded is a plaintext one: refused, and no credential is ever sent', async () => {
    const t = new ScriptedTransport([GREETING, ...tlsEhlo()]);
    const c = new SmtpClient(t, { stepTimeoutMs: 2000, ehloName: EHLO_NAME });
    expect((await caught(c.start({ implicitTls: true }))).code).toBe('internal');
    expect((await caught(c.authenticate(CRED))).code).toBe('internal');
    expect(t.written()).not.toContain('AUTH');
  });

  it('without the option nothing changed: a server that offers no STARTTLS is refused before AUTH', async () => {
    for (const o of [undefined, {}, { implicitTls: false }]) {
      const { t, c } = over([GREETING, { c: `EHLO ${EHLO_NAME}` }, { s: '250-smtp.example.org\r\n250 AUTH PLAIN' }]);
      expect((await caught(o === undefined ? c.start() : c.start(o))).detail).toEqual({ reason: 'starttls_missing' });
      expect(t.written()).not.toContain('AUTH');
    }
  });

  it('no AUTH PLAIN: auth_unavailable and nothing sent (LOGIN and CRAM-MD5 are never used); a refused password: upstream_auth_failed', async () => {
    const none = over([GREETING, { c: `EHLO ${EHLO_NAME}` }, { s: '250-smtp.example.org\r\n250 AUTH LOGIN CRAM-MD5 XOAUTH2' }]);
    await none.c.start({ implicitTls: true });
    expect(await caught(none.c.authenticate(CRED))).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'auth_unavailable' } });
    expect(none.t.written()).not.toContain('AUTH');
    const wrong = over([GREETING, ...tlsEhlo(), ...auth('535 5.7.8 rejected')]);
    await wrong.c.start({ implicitTls: true });
    const e = await caught(wrong.c.authenticate(CRED));
    expect(e.code).toBe('upstream_auth_failed');
    assertNoCanary(e);
  });

  it('a greeting that is not 220, and a connection that ends, fail closed', async () => {
    expect(await caught(over([{ s: '554 no' }]).c.start({ implicitTls: true }))).toMatchObject({ detail: { reason: 'greeting_rejected' } });
    expect((await caught(over([{ close: true }]).c.start({ implicitTls: true }))).code).toBe('upstream_unavailable');
  });
});
