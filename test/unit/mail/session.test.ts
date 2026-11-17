// Mail sessions (DESIGN §9.1 "Session", §9.2, §9.5; SEC-15 circuit breaker, SEC-39 leases and login quota,
// SEC-23 pinned egress, SEC-26 STARTTLS, SEC-31/33 canary) through the REAL egress with scripted iCloud transcripts.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { secretFingerprint } from '../../../src/core/secrets';
import { BridgeError } from '../../../src/core/errors';
import { LIMITS } from '../../../src/core/limits';
import { encodeFolderCache } from '../../../src/protocols/imap/folders';
import { FOLDER_CACHE_TTL_SEC, submitSmtp, withImapSession, type SmtpSubmission } from '../../../src/mail/session';
import { FakeClock, FakeState } from '../../fakes/fake-state';
import type { ScriptStep } from '../../fakes/scripted-transport';
import { ICLOUD_CAPS, ICLOUD_GREETING, ICLOUD_LIST, plainIr } from '../../fixtures/mail/imap/icloud';
import { PLAIN_EHLO, QUIT, STARTTLS, tlsEhlo } from '../../fixtures/mail/smtp/transcripts';
import {
  caught, expected, expectLeasesReleased, expectNoEgress, expectNoSecrets, expectPinned, FRIEND, harness, ICLOUD_FOLDERS,
  imapLogin, imapLoginRejected, list, logout, OWNER, PW, smtpAuth, smtpLogin, smtpSend, smtpTransaction, written,
} from './helpers';

afterEach(() => {
  vi.restoreAllMocks();
});

const okWork = async (): Promise<string> => 'done';

function message(clock: FakeClock): SmtpSubmission {
  const m = expected('send', clock, { to: [FRIEND], subject: 'Status', body: 'All good.' });
  return { from: OWNER, recipients: [FRIEND], message: m.bytes, messageIdHeader: m.messageIdHeader };
}

describe('IMAP session lifecycle (SEC-39)', () => {
  it('logs in over the pinned egress with the mail credentials, logs out, closes and releases its lease', async () => {
    const h = await harness([[...imapLogin(), ...logout('a2')]]);
    let heldDuringWork: string[] = [];
    const out = await withImapSession(h.deps, h.sctx, 'read', async (s) => {
      heldDuringWork = h.state.leaseHolders('imap');
      expect(s.imap.hasCapability('UIDPLUS')).toBe(true);   // the post-login capability set
      return 42;
    });
    expect(out).toBe(42);
    expect(heldDuringWork).toHaveLength(1);
    h.connector.assertDone();
    expect(h.connector.calls).toEqual([{ hostname: 'imap.mail.me.com', port: 993, secureTransport: 'on' }]);
    expect(h.connector.transports[0]!.clientClosed).toBe(true);
    expectLeasesReleased(h);
    expect(h.state.quotaUsed('imap-logins', 'minute')).toBe(1);
    const fp = await secretFingerprint(h.env, 'APPLE_APP_PASSWORD');
    // circuit check → login quota → lease → (connect, login) → 'ok' signal → release
    expect(h.state.calls.map((c) => c.method)).toEqual(['checkCircuitFor', 'consumeQuota', 'acquireLease', 'noteAuthFor', 'releaseLease']);
    expect(h.state.calls[0]!.args).toEqual(['icloud', fp]);
    expect(h.state.calls[1]!.args).toEqual(['imap-logins', 1, LIMITS.imapLoginsPerMinute, 'minute']);
    expect(h.state.calls[2]!.args).toEqual(['imap', expect.stringMatching(/^cid-test-0001\./), LIMITS.imapLeaseTtlMs, 2]);
    expect(h.state.calls[3]!.args).toEqual(['icloud', 'ok', fp]);
    expect(h.state.calls[4]!.args).toEqual(['imap', h.state.calls[2]!.args[1]]);
    expectNoSecrets(h);
  });

  it('uses IMAP_USERNAME for IMAP, never the DAV login', async () => {
    const h = await harness([[
      { s: ICLOUD_GREETING }, { c: `a1 AUTHENTICATE PLAIN ${plainIr('owner', PW)}` }, { s: `a1 OK [CAPABILITY ${ICLOUD_CAPS}] ok` },
      ...logout('a2'),
    ]], { env: { IMAP_USERNAME: 'owner' } });
    await withImapSession(h.deps, h.sctx, 'read', okWork);
    h.connector.assertDone();
    expect(written(h, 0)).not.toContain(btoa(`\u0000owner@example.com\u0000${PW}`));
  });

  it('nothing starts once the budget is spent or the call was aborted', async () => {
    const h = await harness([]);
    for (const sctx of [{ ...h.sctx, deadlineAt: Date.now() - 1 }, { ...h.sctx, signal: AbortSignal.abort() }]) {
      expect(await caught(withImapSession(h.deps, sctx, 'read', okWork))).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'deadline' } });
      expect(await caught(submitSmtp(h.deps, sctx, message(h.clock)))).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'deadline' } });
    }
    expectNoEgress(h);
    expect(h.state.calls).toEqual([]);
  });

  it('passes errors from the work through after LOGOUT, close and lease release', async () => {
    const h = await harness([[...imapLogin(), ...logout('a2')], [...imapLogin(), ...logout('a2')]]);
    const e = await caught(withImapSession(h.deps, h.sctx, 'read', async () => { throw new BridgeError('not_found'); }));
    expect(e.code).toBe('not_found');
    await expect(withImapSession(h.deps, h.sctx, 'write', async () => { throw new TypeError('boom'); })).rejects.toBeInstanceOf(TypeError);
    h.connector.assertDone();
    expect(h.connector.transports.every((t) => t.clientClosed)).toBe(true);
    expectLeasesReleased(h);
  });

  it('a command that never completes ends at the deadline; the connection is closed and the lease released', async () => {
    const h = await harness([[...imapLogin(), { c: 'a2 LIST "" "*"' }]], { budgetMs: 800, cachedFolders: false });
    const started = Date.now();
    const e = await caught(withImapSession(h.deps, h.sctx, 'read', (s) => s.folders()));
    expect(e.code).toBe('upstream_unavailable');
    expect(Date.now() - started).toBeLessThan(3_000);
    expect(h.connector.transports[0]!.clientClosed).toBe(true);
    expect(h.connector.calls).toHaveLength(1);   // no retry without budget
    expectLeasesReleased(h);
  });
});

describe('circuit breaker (SEC-15)', () => {
  it('an open circuit means circuit_open with no network I/O, no login quota and no lease (IMAP and SMTP)', async () => {
    const h = await harness([]);
    const fp = await secretFingerprint(h.env, 'APPLE_APP_PASSWORD');
    for (let i = 0; i < 3; i++) await h.state.noteAppleAuth('imap', 'failed', fp);
    h.state.calls.length = 0;
    expect((await caught(withImapSession(h.deps, h.sctx, 'read', okWork))).code).toBe('circuit_open');
    expect((await caught(submitSmtp(h.deps, h.sctx, message(h.clock)))).code).toBe('circuit_open');
    expectNoEgress(h);
    expect(h.state.calls.map((c) => c.method)).toEqual(['checkCircuitFor', 'checkCircuitFor']);
    expect(h.records().some((r) => r.event === 'circuit' && r.reason === 'open')).toBe(true);
  });

  it('three rejected logins open it, the fourth call makes no connection; a new password closes it', async () => {
    const state = new FakeState();
    const h = await harness([imapLoginRejected(), imapLoginRejected(), imapLoginRejected()], { state });
    for (let i = 0; i < 3; i++) {
      const e = await caught(withImapSession(h.deps, h.sctx, 'read', okWork));
      expect(e.code).toBe('upstream_auth_failed');
      expectNoSecrets(h, e);
    }
    expect(state.circuit.open).toBe(true);
    expect((await caught(withImapSession(h.deps, h.sctx, 'read', okWork))).code).toBe('circuit_open');
    expect(h.connector.calls).toHaveLength(3);
    expect(state.calls.filter((c) => c.method === 'noteAuthFor').map((c) => c.args.slice(0, 2))).toEqual([
      ['icloud', 'failed'], ['icloud', 'failed'], ['icloud', 'failed'],
    ]);
    expectLeasesReleased(h);
    // The owner rotates the app-specific password: the fingerprint changes and the breaker closes by itself.
    const rotated = await harness([[...imapLogin(ICLOUD_CAPS, 'owner@icloud.com', 'new-app-password-1234'), ...logout('a2')]],
      { state, env: { APPLE_APP_PASSWORD: 'new-app-password-1234' } });
    expect(await withImapSession(rotated.deps, rotated.sctx, 'read', okWork)).toBe('done');
    expect(state.circuit.open).toBe(false);
  });

  it.each([
    ['a1 NO [LIMIT] Too many logins', 'rate_limited', 'login_throttled'],
    ['a1 NO [UNAVAILABLE] Try later', 'upstream_unavailable', 'login_unavailable'],
    ['a1 BAD Bad command', 'upstream_unavailable', 'login_rejected'],
  ])('a throttled or temporary login answer (%j) is %s{%s} and never counts against the breaker', async (answer, code, reason) => {
    const h = await harness([imapLoginRejected(answer)]);
    expect(await caught(withImapSession(h.deps, h.sctx, 'read', okWork))).toMatchObject({ code, detail: { reason } });
    expect(h.state.callCount('noteAuthFor')).toBe(0);
    expect(h.connector.calls).toHaveLength(1);   // no session retry before a successful login
    expectLeasesReleased(h);
  });

  it('a failing circuit check fails closed (internal) before any connection', async () => {
    const h = await harness([]);
    h.state.failNext('checkCircuitFor', 2);
    expect(await caught(withImapSession(h.deps, h.sctx, 'read', okWork))).toMatchObject({ code: 'internal', detail: { reason: 'state_unavailable' } });
    expect((await caught(submitSmtp(h.deps, h.sctx, message(h.clock)))).code).toBe('internal');
    expectNoEgress(h);
  });

  it('a failing breaker signal after a good login does not fail the call', async () => {
    const h = await harness([[...imapLogin(), ...logout('a2')]]);
    h.state.failNext('noteAuthFor');
    expect(await withImapSession(h.deps, h.sctx, 'read', okWork)).toBe('done');
    expect(h.records().some((r) => r.event === 'circuit' && r.reason === 'note_failed')).toBe(true);
  });
});

describe('login quota and leases (SEC-39)', () => {
  it('the 21st login within a minute is rate_limited before any connection or lease', async () => {
    const h = await harness([]);
    for (let i = 0; i < LIMITS.imapLoginsPerMinute; i++) await h.state.consumeQuota('imap-logins', 1, LIMITS.imapLoginsPerMinute, 'minute');
    h.state.calls.length = 0;
    const e = await caught(withImapSession(h.deps, h.sctx, 'read', okWork));
    expect(e).toMatchObject({ code: 'rate_limited', detail: { reason: 'login_quota' } });
    expect(e.detail.retryAfterSec).toBeGreaterThan(0);
    expect(e.detail.retryAfterSec).toBeLessThanOrEqual(60);
    expectNoEgress(h);
    expect(h.state.callCount('acquireLease')).toBe(0);
  });

  it('a failing quota store fails closed', async () => {
    const h = await harness([]);
    h.state.failNext('consumeQuota');
    expect(await caught(withImapSession(h.deps, h.sctx, 'read', okWork))).toMatchObject({ code: 'internal', detail: { reason: 'state_unavailable' } });
    expectNoEgress(h);
  });

  it('waits for a lease and gives up with busy: never more than imapMaxConnections sessions', async () => {
    const h = await harness([], { budgetMs: 1_200 });
    await h.state.acquireLease('imap', 'other-1', LIMITS.imapLeaseTtlMs, 2);
    await h.state.acquireLease('imap', 'other-2', LIMITS.imapLeaseTtlMs, 2);
    const started = Date.now();
    const e = await caught(withImapSession(h.deps, h.sctx, 'read', okWork));
    expect(e.code).toBe('busy');
    expect(Date.now() - started).toBeGreaterThanOrEqual(800);
    expect(h.state.callCount('acquireLease')).toBeGreaterThan(3);   // the two above, then retries every 250–500 ms
    expectNoEgress(h);
    expect(h.state.leaseHolders('imap').sort()).toEqual(['other-1', 'other-2']);
  });

  it('IMAP_MAX_CONNECTIONS=1 admits one session; the SMTP lease admits one submission', async () => {
    const h = await harness([], { budgetMs: 700, env: { IMAP_MAX_CONNECTIONS: '1' } });
    await h.state.acquireLease('imap', 'other', LIMITS.imapLeaseTtlMs, 1);
    await h.state.acquireLease('smtp', 'other', LIMITS.imapLeaseTtlMs, 1);
    expect((await caught(withImapSession(h.deps, h.sctx, 'read', okWork))).code).toBe('busy');
    expect(h.state.calls.filter((c) => c.method === 'acquireLease' && c.args[1] !== 'other').every((c) => c.args[3] === 1)).toBe(true);
    const h2 = await harness([], { budgetMs: 700, state: h.state });
    expect((await caught(submitSmtp(h2.deps, h2.sctx, message(h2.clock)))).code).toBe('busy');
    expect(h.state.calls.filter((c) => c.method === 'acquireLease' && c.args[0] === 'smtp' && c.args[1] !== 'other').every((c) => c.args[3] === 1)).toBe(true);
    expectNoEgress(h);
    expectNoEgress(h2);
  });

  it('takes the lease as soon as another session releases it', async () => {
    const h = await harness([[...imapLogin(), ...logout('a2')]], { budgetMs: 5_000 });
    await h.state.acquireLease('imap', 'a', LIMITS.imapLeaseTtlMs, 2);
    await h.state.acquireLease('imap', 'b', LIMITS.imapLeaseTtlMs, 2);
    setTimeout(() => void h.state.releaseLease('imap', 'a'), 300);
    expect(await withImapSession(h.deps, h.sctx, 'read', okWork)).toBe('done');
    expect(h.state.leaseHolders('imap')).toEqual(['b']);
  });

  it('a failing lease call fails closed and gives back a lease that may have been granted', async () => {
    const h = await harness([]);
    h.state.failNext('acquireLease');
    expect(await caught(withImapSession(h.deps, h.sctx, 'read', okWork))).toMatchObject({ code: 'internal', detail: { reason: 'state_unavailable' } });
    const acquired = h.state.calls.find((c) => c.method === 'acquireLease')!;
    expect(h.state.calls.find((c) => c.method === 'releaseLease')?.args).toEqual(['imap', acquired.args[1]]);
    expectNoEgress(h);
  });

  it('a failing lease release does not change the result (the lease expires on its own)', async () => {
    const h = await harness([[...imapLogin(), ...logout('a2')]]);
    h.state.failNext('releaseLease');
    expect(await withImapSession(h.deps, h.sctx, 'read', okWork)).toBe('done');
    expect(h.records().some((r) => r.reason === 'lease_release_failed')).toBe(true);
  });
});

describe('connection retries (§9.5)', () => {
  it('a BYE greeting is upstream_unavailable{greeting_bye} and is not retried', async () => {
    const h = await harness([[{ s: '* BYE [UNAVAILABLE] Maximum number of connections reached' }]]);
    expect(await caught(withImapSession(h.deps, h.sctx, 'read', okWork))).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'greeting_bye' } });
    expect(h.connector.calls).toHaveLength(1);
    expectLeasesReleased(h);
  });

  it('a connection closed before its greeting gets one more connection (same lease, no extra login quota)', async () => {
    const h = await harness([[{ close: true }], [...imapLogin(), ...logout('a2')]]);
    expect(await withImapSession(h.deps, h.sctx, 'write', okWork)).toBe('done');
    h.connector.assertDone();
    expect(h.connector.calls).toHaveLength(2);
    expect(h.state.quotaUsed('imap-logins', 'minute')).toBe(1);
    expect(h.state.callCount('acquireLease')).toBe(1);
    expectLeasesReleased(h);
  });

  it('only one such retry: two missing greetings → upstream_unavailable{no_greeting}', async () => {
    const h = await harness([[{ close: true }], [{ close: true }]]);
    expect(await caught(withImapSession(h.deps, h.sctx, 'read', okWork))).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'no_greeting' } });
    expect(h.connector.calls).toHaveLength(2);
    expectLeasesReleased(h);
  });

  it('connect failures are retried by the egress, then reported', async () => {
    const h = await harness([{ openError: true }, { openError: true }, { openError: true }]);
    expect(await caught(withImapSession(h.deps, h.sctx, 'read', okWork))).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'connect_failed' } });
    expect(h.connector.calls).toHaveLength(3);
    expect(h.egressCalls).toEqual([{ kind: 'tcp', detail: 'imap' }]);
    expectLeasesReleased(h);
  });

  it('a read session that fails after login gets exactly one more session', async () => {
    const h = await harness([
      [...imapLogin(), { c: 'a2 LIST "" "*"' }, { s: '* BYE Server shutting down' }, { close: true }],
      [...imapLogin(), ...list('a2', ICLOUD_LIST), ...logout('a3')],
    ], { cachedFolders: false });
    const view = await withImapSession(h.deps, h.sctx, 'read', (s) => s.folders());
    expect(view.entries.map((e) => e.name)).toContain('Sent Messages');
    h.connector.assertDone();
    expect(h.state.quotaUsed('imap-logins', 'minute')).toBe(2);
    expect(h.records().some((r) => r.reason === 'retry_session')).toBe(true);
    expectLeasesReleased(h);
  });

  it('a write session is never retried, and a read session is not retried without budget', async () => {
    const lost: ScriptStep[] = [...imapLogin(), { c: 'a2 LIST "" "*"' }, { s: '* BYE Server shutting down' }, { close: true }];
    const w = await harness([lost], { cachedFolders: false });
    expect(await caught(withImapSession(w.deps, w.sctx, 'write', (s) => s.folders()))).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'bye' } });
    expect(w.connector.calls).toHaveLength(1);
    const r = await harness([lost], { cachedFolders: false, budgetMs: 2_000 });
    expect((await caught(withImapSession(r.deps, r.sctx, 'read', (s) => s.folders()))).code).toBe('upstream_unavailable');
    expect(r.connector.calls).toHaveLength(1);
    expectLeasesReleased(w);
    expectLeasesReleased(r);
  });
});

describe('folders and roles (§9.1 "Folder roles", cache mail:folders)', () => {
  it('LISTs once, caches the entries for 10 minutes and resolves iCloud roles by name', async () => {
    const h = await harness([
      [...imapLogin(), ...list('a2', ICLOUD_LIST), ...logout('a3')],
      [...imapLogin(), ...logout('a2')],
    ], { cachedFolders: false });
    const first = await withImapSession(h.deps, h.sctx, 'read', (s) => s.folders());
    expect(first.fromCache).toBe(false);
    expect(first.roles).toEqual({ inbox: 'INBOX', sent: 'Sent Messages', drafts: 'Drafts', trash: 'Deleted Messages', junk: 'Junk', archive: 'Archive' });
    const put = h.state.calls.find((c) => c.method === 'cachePut')!;
    expect(put.args[0]).toBe('mail:folders');
    expect(put.args[2]).toBe(FOLDER_CACHE_TTL_SEC);
    const second = await withImapSession(h.deps, h.sctx, 'read', (s) => s.folders());
    expect(second.fromCache).toBe(true);
    expect(second.entries).toEqual(first.entries);
    h.connector.assertDone();   // no LIST on the second connection
  });

  it('MAILBOX_OVERRIDES win over names', async () => {
    const h = await harness([[...imapLogin(), ...logout('a2')]], { env: { MAILBOX_OVERRIDES: '{"archive":"Projects/2026","trash":"Notes"}' } });
    const v = await withImapSession(h.deps, h.sctx, 'read', (s) => s.folders());
    expect(v.roles.archive).toBe('Projects/2026');
    expect(v.roles.trash).toBe('Notes');
  });

  it('a folder missing from the cache is looked up with one fresh LIST before not_found', async () => {
    const h = await harness([[...imapLogin(), ...list('a2', [...ICLOUD_LIST, '* LIST (\\HasNoChildren) "/" Receipts']), ...logout('a3')]]);
    const got = await withImapSession(h.deps, h.sctx, 'read', async (s) => {
      const a = await s.resolveFolder('Receipts', 'moveTo');
      const b = await s.resolveFolder('inbox', 'folder');
      const e = await caught(s.resolveFolder('Nope', 'folder'));
      return { a, b, e };
    });
    expect(got.a).toBe('Receipts');
    expect(got.b).toBe('INBOX');
    expect(got.e).toMatchObject({ code: 'not_found', detail: { field: 'folder' } });
    h.connector.assertDone();   // exactly one LIST
  });

  it('an unresolvable role is unsupported{folder_role_missing}; role keywords are case-insensitive', async () => {
    const noTrash = ICLOUD_LIST.filter((l) => !l.includes('Deleted Messages'));
    const h = await harness([[...imapLogin(), ...list('a2', noTrash), ...logout('a3')]], { cachedFolders: false });
    const got = await withImapSession(h.deps, h.sctx, 'read', async (s) => ({
      trash: await caught(s.roleFolder('trash')),
      moveTo: await caught(s.resolveFolder('TRASH', 'moveTo')),
      junk: await s.resolveFolder('JUNK', 'moveTo'),
    }));
    expect(got.trash).toMatchObject({ code: 'unsupported', detail: { reason: 'folder_role_missing' } });
    expect(got.moveTo).toMatchObject({ code: 'unsupported', detail: { reason: 'folder_role_missing' } });
    expect(got.junk).toBe('Junk');
  });

  it('an unreadable or corrupt cache falls back to LIST; forgetFolders drops the cache', async () => {
    const state = new FakeState();
    const h = await harness([
      [...imapLogin(), ...list('a2', ICLOUD_LIST), ...logout('a3')],   // corrupt cache value → LIST, cache repaired
      [...imapLogin(), ...list('a2', ICLOUD_LIST), ...logout('a3')],   // cache read fails → LIST
    ], { state, cachedFolders: false });
    await state.cachePut('mail:folders', '{"v":1,"f":[["INBOX",null,"not-a-list"]]}', 600);
    const v1 = await withImapSession(h.deps, h.sctx, 'read', (s) => s.folders());
    expect(v1.fromCache).toBe(false);
    expect(v1.entries.map((e) => e.name)).toEqual(ICLOUD_FOLDERS.map((e) => e.name));
    expect(await state.cacheGet('mail:folders')).toBe(encodeFolderCache(v1.entries));
    state.failNext('cacheGet');
    const v2 = await withImapSession(h.deps, h.sctx, 'read', async (s) => {
      const v = await s.folders();
      await s.forgetFolders();
      return v;
    });
    expect(v2.fromCache).toBe(false);
    expect(await state.cacheGet('mail:folders')).toBeNull();
    expect(state.callCount('cacheDelete')).toBe(1);
    h.connector.assertDone();
  });
});

describe('SMTP submission (§9.2, SEC-26)', () => {
  it('submits over the pinned STARTTLS endpoint with the mail login to exactly the given recipients', async () => {
    const clock = new FakeClock();
    const m = message(clock);
    const h = await harness([smtpSend(m.message, [FRIEND])], { clock });
    await submitSmtp(h.deps, h.sctx, m);
    h.connector.assertDone();
    expect(h.connector.calls).toEqual([{ hostname: 'smtp.mail.me.com', port: 587, secureTransport: 'starttls' }]);
    expect(h.connector.transports[0]!.upgraded).toBe(true);
    expectPinned(h);
    const fp = await secretFingerprint(h.env, 'APPLE_APP_PASSWORD');
    expect(h.state.calls.filter((c) => c.method === 'noteAuthFor').map((c) => c.args)).toEqual([['icloud', 'ok', fp]]);
    expect(h.state.calls.find((c) => c.method === 'acquireLease')!.args).toEqual(['smtp', expect.any(String), LIMITS.imapLeaseTtlMs, 1]);
    expect(h.state.quotaUsed('imap-logins', 'minute')).toBe(0);
    expectLeasesReleased(h);
    expectNoSecrets(h);
  });

  it('535 → upstream_auth_failed and a circuit failure signal; the password is never echoed', async () => {
    const clock = new FakeClock();
    const h = await harness([[...PLAIN_EHLO, ...STARTTLS, ...tlsEhlo(), ...smtpAuth(OWNER, PW, '535 5.7.8 Error: authentication failed')]], { clock });
    const e = await caught(submitSmtp(h.deps, h.sctx, message(clock)));
    expect(e.code).toBe('upstream_auth_failed');
    expect(h.state.calls.filter((c) => c.method === 'noteAuthFor').map((c) => c.args.slice(0, 2))).toEqual([['icloud', 'failed']]);
    expect(h.connector.calls).toHaveLength(1);
    expectLeasesReleased(h);
    expectNoSecrets(h, e);
  });

  it('no STARTTLS → upstream_unavailable{starttls_missing}: no AUTH, no retry (fail closed)', async () => {
    const clock = new FakeClock();
    const h = await harness([[{ s: '220 smtp.mail.me.com ESMTP' }, { c: 'EHLO bridge.test' }, { s: '250-smtp.mail.me.com\r\n250 AUTH PLAIN' }]], { clock });
    expect(await caught(submitSmtp(h.deps, h.sctx, message(clock)))).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'starttls_missing' } });
    expect(written(h, 0)).not.toMatch(/AUTH|MAIL FROM|RCPT/);
    expect(h.connector.calls).toHaveLength(1);
    expect(h.state.callCount('noteAuthFor')).toBe(0);
    expectLeasesReleased(h);
  });

  it('a connection lost after DATA → outcome_unknown: may or may not be delivered, do not retry, Sent holds no copy', async () => {
    const clock = new FakeClock();
    const m = message(clock);
    const steps = smtpTransaction(m.message, [FRIEND]);
    const h = await harness([[...smtpLogin(), ...steps.slice(0, -1), { close: true }]], { clock });
    const e = await caught(submitSmtp(h.deps, h.sctx, m));
    expect(e).toMatchObject({ code: 'outcome_unknown', detail: { reason: 'connection_lost_after_data' } });
    const hint = (e as { detail: { hint: string } }).detail.hint;
    expect(hint).toContain(m.messageIdHeader);
    expect(hint).toContain('may or may not have been delivered');
    expect(hint).toContain('Do not retry it automatically');
    expect(hint).toContain('will not contain a copy either way');
    expect(hint).not.toMatch(/check Sent/i);
    expect(h.connector.calls).toHaveLength(1);   // never retried
    expectLeasesReleased(h);
  });

  it('a connection dropped before AUTH gets one more connection', async () => {
    const clock = new FakeClock();
    const m = message(clock);
    const h = await harness([[{ s: '220 smtp.mail.me.com ESMTP' }, { c: 'EHLO bridge.test' }, { close: true }], smtpSend(m.message, [FRIEND])], { clock });
    await submitSmtp(h.deps, h.sctx, m);
    h.connector.assertDone();
    expect(h.connector.calls).toHaveLength(2);
  });

  it('a refused recipient → upstream_unavailable{recipient_rejected} after RSET and QUIT', async () => {
    const clock = new FakeClock();
    const m = message(clock);
    const h = await harness([[
      ...smtpLogin(), { c: /^MAIL FROM:<owner@icloud\.com> SIZE=\d+$/ }, { s: '250 OK' },
      { c: `RCPT TO:<${FRIEND}>` }, { s: '550 5.1.1 No such user' }, { c: 'RSET' }, { s: '250 OK' }, ...QUIT,
    ]], { clock });
    expect(await caught(submitSmtp(h.deps, h.sctx, m))).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'recipient_rejected' } });
    h.connector.assertDone();
    expectLeasesReleased(h);
  });

  it('refuses a malformed envelope or Message-ID before contacting anything', async () => {
    const clock = new FakeClock();
    const h = await harness([], { clock });
    const m = message(clock);
    for (const bad of [
      { ...m, messageIdHeader: 'not-an-id' },
      { ...m, recipients: [] },
      { ...m, recipients: ['"friend@example.org" <evil@x.example>'] },
      { ...m, recipients: ['FRIEND@example.org'] },
      { ...m, recipients: [FRIEND, FRIEND] },
      { ...m, recipients: Array.from({ length: 51 }, (_, i) => `r${i}@example.org`) },
      { ...m, from: 'Owner <owner@icloud.com>' },
    ]) {
      expect(await caught(submitSmtp(h.deps, h.sctx, bad))).toMatchObject({ code: 'internal', detail: { reason: 'envelope_invalid' } });
    }
    expectNoEgress(h);
    expect(h.state.calls).toEqual([]);
  });
});
