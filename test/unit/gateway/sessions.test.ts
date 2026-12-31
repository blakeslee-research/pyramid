// Per-account IMAP sessions and the SMTP recipe (GATEWAY-P4b plan §3, §4(c), §4(d); SEC-15, SEC-39, SEC-84, SEC-90).
//  - For `icloud` the Durable Object sees exactly today's calls, in today's order, with today's keys, except the two
//    declared renames: checkCircuit(fp) → checkCircuitFor('icloud', fp) and noteAppleAuth(svc, o, fp) →
//    noteAuthFor('icloud', o, fp). (The D3 golden in equivalence.test.ts checks the same against the recording.)
//  - Another account uses its own scoped keys and its own breaker, lease pool, login quota and folder cache.
//  - internal{state_method_missing} propagates from every gating call and is never turned into state_unavailable; the
//    two approved advisory exceptions (lease release in `finally`, forgetFolders) log it at error level and keep the
//    operation's result.
//  - Leases: retried with 250–500 ms jitter, released on every exit path. Login quota refusal. Auth-outcome bookkeeping.
//  - A write session (or a send) for an account that may not write is refused before any network or storage call.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import { encodeMessageId } from '../../../src/core/ids';
import { LIMITS } from '../../../src/core/limits';
import type { BridgeStateApi } from '../../../src/core/state';
import { accountDeps, icloudSessionAccount, sessionAccountOf, type SessionAccount } from '../../../src/gateway/accounts';
import {
  createProviderWorld, MAIL_HOST, PANEL_ICLOUD_PASSWORD, PROVIDER_PASSWORD, providerBox, providerDef, providerSeed, type ProviderWorld,
} from '../../fakes/fake-providers';
import { submitSmtp } from '../../../src/gateway/send';
import { FOLDER_CACHE_TTL_SEC, withImapSession } from '../../../src/gateway/sessions/imap';
import { createIcloudMailEntry as createMailService } from '../../../src/categories/mail/entry';
import { FakeClock, FakeState } from '../../fakes/fake-state';
import { ICLOUD_LIST } from '../../fixtures/mail/imap/icloud';
import {
  caught, expected, expectLeasesReleased, expectNoEgress, fetchSummaries, FRIEND, harness, imapLogin, imapLoginRejected, list, logout, open,
  OWNER, PW, smtpAuth, smtpSend, store, UV, type Harness,
} from '../mail/helpers';
import { PLAIN_EHLO, STARTTLS, tlsEhlo } from '../../fixtures/mail/smtp/transcripts';
// D4c-mail-1 (the deep-frozen folder view, appended at the end of this file).
import type { FolderView } from '../../../src/gateway/sessions/imap';
import {
  encodeFolderCache, type FolderEntry, isSelectable, requireRole, resolveFolder, resolveRoles, roleOf,
} from '../../../src/protocols/imap/folders';
import { ICLOUD_FOLDERS, status } from '../mail/helpers';

afterEach(() => { vi.restoreAllMocks(); });

const okWork = async (): Promise<string> => 'done';
const MSG = 'From: a@example.org\r\nTo: b@example.org\r\nSubject: hi\r\nMessage-ID: <1@example.org>\r\n\r\nbody\r\n';

/** sha256('fp1:' + password)[0:16], computed here independently of the code under test. */
async function fp1(password: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`fp1:${password}`)));
  return [...d].map((b) => b.toString(16).padStart(2, '0')).join('').slice(0, 16);
}

/** A password stored on the panel: sha256('fp2:' + its SEALED text)[0:16], never anything computed from the password. */
async function fp2(s: FakeState, ref: string): Promise<string> {
  const sealed = s.sealedSecrets.get(ref)!.sealed;
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`fp2:${sealed}`)));
  return [...d].map((b) => b.toString(16).padStart(2, '0')).join('').slice(0, 16);
}

/** The recorded Durable Object calls, lease holders normalised (random per call). */
function calls(s: FakeState): string[] {
  return s.calls.map((c) => `${c.method} ${JSON.stringify(c.args).replace(/"cid-[A-Za-z0-9_.-]+"/g, '"<holder>"')}`);
}

function icloud(h: Harness): SessionAccount {
  return icloudSessionAccount(h.deps)!;
}

function other(h: Harness, id = 'fastmail', over: Partial<SessionAccount> = {}): SessionAccount {
  return Object.freeze({ ...icloud(h), id, ...over });
}

/** A BridgeStateApi without `method` (an object running older code), or whose RPC stub rejects it as workerd does. */
function lacking(base: FakeState, method: keyof BridgeStateApi, form: 'absent' | 'rpc' = 'absent'): FakeState {
  return new Proxy(base, {
    get: (t, p) => {
      if (p !== method) return Reflect.get(t, p, t);
      if (form === 'absent') return undefined;
      return async () => { throw new TypeError(`The RPC receiver does not implement "${String(method)}".`); };
    },
  });
}

const MISSING = { code: 'internal', detail: { reason: 'state_method_missing' } };

function records(h: Harness, reason: string): Record<string, string | number>[] {
  return h.records().filter((r) => r.reason === reason);
}

// ---------------------------------------------------------------------------------------------------------------------
describe('icloud: today\'s Durable Object calls, with only the two declared renames', () => {
  it('read session with a fresh LIST: circuit, login quota, lease, ok signal, folder cache read and write, release', async () => {
    const h = await harness([[...imapLogin(), ...list('a2', ICLOUD_LIST), ...logout('a3')]], { cachedFolders: false });
    await withImapSession(h.deps, h.sctx, icloud(h), 'read', (s) => s.folders());
    h.connector.assertDone();
    const fp = await fp1(PW);
    const put = h.state.calls.find((c) => c.method === 'cachePut')!.args[1] as string;
    expect(calls(h.state)).toEqual([
      `checkCircuitFor ${JSON.stringify(['icloud', fp])}`,
      `consumeQuota ${JSON.stringify(['imap-logins', 1, LIMITS.imapLoginsPerMinute, 'minute'])}`,
      `acquireLease ${JSON.stringify(['imap', '<holder>', LIMITS.imapLeaseTtlMs, h.cfg.imapMaxConnections])}`,
      `noteAuthFor ${JSON.stringify(['icloud', 'ok', fp])}`,
      `cacheGet ${JSON.stringify(['mail:folders'])}`,
      `cachePut ${JSON.stringify(['mail:folders', put, FOLDER_CACHE_TTL_SEC])}`,
      `releaseLease ${JSON.stringify(['imap', '<holder>'])}`,
    ]);
    // The same holder is acquired and released.
    expect(h.state.calls.find((c) => c.method === 'releaseLease')!.args[1]).toBe(h.state.calls.find((c) => c.method === 'acquireLease')!.args[1]);
  });

  it('forgetFolders: cacheDelete of mail:folders', async () => {
    const h = await harness([[...imapLogin(), ...logout('a2')]]);
    await withImapSession(h.deps, h.sctx, icloud(h), 'write', async (s) => { await s.forgetFolders(); });
    expect(calls(h.state).map((l) => l.split(' ')[0])).toEqual(['checkCircuitFor', 'consumeQuota', 'acquireLease', 'noteAuthFor', 'cacheDelete', 'releaseLease']);
    expect(h.state.calls.find((c) => c.method === 'cacheDelete')!.args).toEqual(['mail:folders']);
  });

  it('SMTP recipe: circuit, the smtp lease (max 1), ok signal, release; no login quota', async () => {
    const m = expected('send', new FakeClock(), { to: [FRIEND], subject: 'S', body: 'B' });
    const h = await harness([smtpSend(m.bytes, [FRIEND])]);
    await submitSmtp(h.deps, h.sctx, icloud(h), { from: OWNER, recipients: [FRIEND], message: m.bytes, messageIdHeader: m.messageIdHeader });
    h.connector.assertDone();
    const fp = await fp1(PW);
    expect(calls(h.state)).toEqual([
      `checkCircuitFor ${JSON.stringify(['icloud', fp])}`,
      `acquireLease ${JSON.stringify(['smtp', '<holder>', LIMITS.imapLeaseTtlMs, 1])}`,
      `noteAuthFor ${JSON.stringify(['icloud', 'ok', fp])}`,
      `releaseLease ${JSON.stringify(['smtp', '<holder>'])}`,
    ]);
  });

  it('the breaker fingerprint is today\'s fp1 derivation (no account in the hash), so an open breaker stays open', async () => {
    const h = await harness([]);
    const fp = await fp1(PW);
    for (let i = 0; i < 3; i++) await h.state.noteAppleAuth('imap', 'failed', fp);   // opened by today's code
    expect((await caught(withImapSession(h.deps, h.sctx, icloud(h), 'read', okWork))).code).toBe('circuit_open');
    expect(h.state.calls.at(-1)).toEqual({ method: 'checkCircuitFor', args: ['icloud', fp] });
    expectNoEgress(h);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
describe('another account: scoped keys and its own breaker, leases, login quota and cache (SEC-90)', () => {
  it('uses imap@<id>, imap-logins@a:<id>, c:<id>:mail:folders and its own circuit row', async () => {
    const h = await harness([[...imapLogin(), ...list('a2', ICLOUD_LIST), ...logout('a3')]], { cachedFolders: false });
    await withImapSession(h.deps, h.sctx, other(h), 'read', async (s) => { await s.folders(); await s.forgetFolders(); });
    const fp = await fp1(PW);
    const put = h.state.calls.find((c) => c.method === 'cachePut')!.args[1] as string;
    expect(calls(h.state)).toEqual([
      `checkCircuitFor ${JSON.stringify(['fastmail', fp])}`,
      `consumeQuota ${JSON.stringify(['imap-logins@a:fastmail', 1, LIMITS.imapLoginsPerMinute, 'minute'])}`,
      `acquireLease ${JSON.stringify(['imap@fastmail', '<holder>', LIMITS.imapLeaseTtlMs, h.cfg.imapMaxConnections])}`,
      `noteAuthFor ${JSON.stringify(['fastmail', 'ok', fp])}`,
      `cacheGet ${JSON.stringify(['c:fastmail:mail:folders'])}`,
      `cachePut ${JSON.stringify(['c:fastmail:mail:folders', put, FOLDER_CACHE_TTL_SEC])}`,
      `cacheDelete ${JSON.stringify(['c:fastmail:mail:folders'])}`,
      `releaseLease ${JSON.stringify(['imap@fastmail', '<holder>'])}`,
    ]);
    expect(await h.state.cacheGet('mail:folders')).toBeNull();   // icloud's cache untouched
  });

  it('three rejected logins on one account never open the other\'s breaker (both directions)', async () => {
    const state = new FakeState();
    const h = await harness([imapLoginRejected(), imapLoginRejected(), imapLoginRejected(), [...imapLogin(), ...logout('a2')]], { state });
    for (let i = 0; i < 3; i++) expect((await caught(withImapSession(h.deps, h.sctx, other(h), 'read', okWork))).code).toBe('upstream_auth_failed');
    expect((await caught(withImapSession(h.deps, h.sctx, other(h), 'read', okWork))).code).toBe('circuit_open');
    expect(state.circuit.open).toBe(false);
    expect(await withImapSession(h.deps, h.sctx, icloud(h), 'read', okWork)).toBe('done');
    expect(h.connector.calls).toHaveLength(4);   // the fourth fastmail call made no connection

    const g = await harness([imapLoginRejected(), imapLoginRejected(), imapLoginRejected(), [...imapLogin(), ...logout('a2')]]);
    for (let i = 0; i < 3; i++) expect((await caught(withImapSession(g.deps, g.sctx, icloud(g), 'read', okWork))).code).toBe('upstream_auth_failed');
    expect((await caught(withImapSession(g.deps, g.sctx, icloud(g), 'read', okWork))).code).toBe('circuit_open');
    expect(await withImapSession(g.deps, g.sctx, other(g), 'read', okWork)).toBe('done');
    expect(g.connector.calls).toHaveLength(4);
  });

  it('a full lease pool or an exhausted login quota of icloud does not block another account, and the reverse', async () => {
    const ok = [...imapLogin(), ...logout('a2')];
    const h = await harness([ok, ok, ok], { budgetMs: 1_500 });
    // icloud's IMAP pool is full: another account still gets a session from its own pool.
    for (const holder of ['x', 'y']) await h.state.acquireLease('imap', holder, LIMITS.imapLeaseTtlMs, 2);
    expect(await withImapSession(h.deps, h.sctx, other(h), 'read', okWork)).toBe('done');
    expect(h.state.leaseHolders('imap').sort()).toEqual(['x', 'y']);
    expect(h.state.leaseHolders('imap@fastmail')).toEqual([]);
    // ...and the reverse: fastmail's pool full, icloud gets one.
    await h.state.releaseLease('imap', 'x');
    await h.state.releaseLease('imap', 'y');
    for (const holder of ['p', 'q']) await h.state.acquireLease('imap@fastmail', holder, LIMITS.imapLeaseTtlMs, 2);
    expect(await withImapSession(h.deps, h.sctx, icloud(h), 'read', okWork)).toBe('done');
    expect(h.state.leaseHolders('imap@fastmail').sort()).toEqual(['p', 'q']);
    await h.state.releaseLease('imap@fastmail', 'p');
    await h.state.releaseLease('imap@fastmail', 'q');
    // icloud's login quota exhausted: icloud is refused, fastmail is not; then the reverse.
    for (let i = 0; i < LIMITS.imapLoginsPerMinute; i++) await h.state.consumeQuota('imap-logins', 1, LIMITS.imapLoginsPerMinute, 'minute');
    expect((await caught(withImapSession(h.deps, h.sctx, icloud(h), 'read', okWork))).code).toBe('rate_limited');
    expect(await withImapSession(h.deps, h.sctx, other(h), 'read', okWork)).toBe('done');
    h.connector.assertDone();
    const g = await harness([ok]);
    for (let i = 0; i < LIMITS.imapLoginsPerMinute; i++) await g.state.consumeQuota('imap-logins@a:fastmail', 1, LIMITS.imapLoginsPerMinute, 'minute');
    expect((await caught(withImapSession(g.deps, g.sctx, other(g), 'read', okWork))).code).toBe('rate_limited');
    expect(await withImapSession(g.deps, g.sctx, icloud(g), 'read', okWork)).toBe('done');
    g.connector.assertDone();
  });
});

// ---------------------------------------------------------------------------------------------------------------------
describe('internal{state_method_missing} propagates (deploy skew), never state_unavailable', () => {
  it.each(['checkCircuitFor', 'consumeQuota', 'acquireLease'] as const)('%s missing: IMAP refuses before any connection', async (method) => {
    for (const form of ['absent', 'rpc'] as const) {
      const base = new FakeState();
      const h = await harness([], { state: lacking(base, method, form) });
      const e = await caught(withImapSession(h.deps, h.sctx, icloud(h), 'read', okWork));
      expect(e, `${method} ${form}`).toMatchObject(MISSING);
      expectNoEgress(h);
      expect(base.leaseHolders('imap')).toEqual([]);
      expect(records(h, 'state_method_missing').length, `${method} ${form}`).toBeGreaterThan(0);
    }
  });

  it('noteAuthFor missing after a good login: the call fails with it, the connection is closed and the lease released', async () => {
    const base = new FakeState();
    const h = await harness([[...imapLogin(), ...logout('a2')]], { state: lacking(base, 'noteAuthFor') });
    let ran = false;
    expect(await caught(withImapSession(h.deps, h.sctx, icloud(h), 'read', async () => { ran = true; }))).toMatchObject(MISSING);
    expect(ran).toBe(false);
    h.connector.assertDone();
    expect(h.connector.transports[0]!.clientClosed).toBe(true);
    expect(h.connector.calls).toHaveLength(1);   // not retried as an upstream failure
    expect(base.leaseHolders('imap')).toEqual([]);
  });

  it('noteAuthFor missing after a rejected login: state_method_missing, not upstream_auth_failed', async () => {
    const base = new FakeState();
    const h = await harness([imapLoginRejected()], { state: lacking(base, 'noteAuthFor') });
    expect(await caught(withImapSession(h.deps, h.sctx, icloud(h), 'read', okWork))).toMatchObject(MISSING);
    expect(base.leaseHolders('imap')).toEqual([]);
  });

  it('the folder cache read and write rethrow it (they run before any write)', async () => {
    for (const method of ['cacheGet', 'cachePut'] as const) {
      const base = new FakeState();
      const h = await harness([[...imapLogin(), ...list('a2', ICLOUD_LIST), ...logout('a3')]], { state: lacking(base, method), cachedFolders: false });
      const e = await caught(withImapSession(h.deps, h.sctx, icloud(h), 'read', (s) => s.folders({ fresh: method === 'cachePut' })));
      expect(e, method).toMatchObject(MISSING);
      expect(base.leaseHolders('imap')).toEqual([]);
    }
  });

  it('the SMTP recipe: checkCircuitFor, acquireLease or noteAuthFor missing → state_method_missing, nothing sent', async () => {
    for (const method of ['checkCircuitFor', 'acquireLease', 'noteAuthFor'] as const) {
      const base = new FakeState();
      const m = expected('send', new FakeClock(), { to: [FRIEND], subject: 'S', body: 'B' });
      const h = await harness([[...PLAIN_EHLO, ...STARTTLS, ...tlsEhlo(), ...smtpAuth(), { c: 'QUIT' }, { s: '221 bye' }]], { state: lacking(base, method) });
      const e = await caught(submitSmtp(h.deps, h.sctx, icloud(h), { from: OWNER, recipients: [FRIEND], message: m.bytes, messageIdHeader: m.messageIdHeader }));
      expect(e, method).toMatchObject(MISSING);
      for (const t of h.connector.transports) expect(t.written()).not.toMatch(/MAIL FROM|RCPT TO|DATA/);
      expect(base.leaseHolders('smtp')).toEqual([]);
    }
  });

  it('any other Durable Object failure keeps today\'s mapping: internal{state_unavailable}', async () => {
    for (const method of ['checkCircuitFor', 'consumeQuota', 'acquireLease'] as const) {
      const h = await harness([]);
      h.state.failNext(method);
      expect(await caught(withImapSession(h.deps, h.sctx, icloud(h), 'read', okWork)), method).toMatchObject({ code: 'internal', detail: { reason: 'state_unavailable' } });
      expectNoEgress(h);
    }
  });
});

describe('the two approved advisory exceptions (supervisor decision): logged at error level, the result stands', () => {
  /** mail_update over two mailbox groups: INBOX is written (STORE), then `Gone` turns out not to exist (forgetFolders). */
  async function update(state: FakeState): Promise<{ h: Harness; result: unknown }> {
    const h = await harness([[
      ...imapLogin(), ...open('a2', 'SELECT', 'INBOX'), ...fetchSummaries('a3', [{ uid: 5, raw: MSG }]), ...store('a4', [5], '+', '\\Seen'),
      { c: 'a5 SELECT Gone' }, { s: 'a5 NO [NONEXISTENT] No such mailbox' }, ...logout('a6'),
    ]], { state });
    const svc = createMailService(h.deps, h.sctx);
    const result = await svc.update({ ids: [encodeMessageId('INBOX', UV, 5), encodeMessageId('Gone', UV, 9)], markRead: true });
    h.connector.assertDone();
    return { h, result };
  }
  const EXPECTED = (ids: string[]): unknown => ({ results: [
    { id: ids[0], ok: true, newId: null, error: null }, { id: ids[1], ok: false, newId: null, error: 'not_found' },
  ] });
  const IDS = [encodeMessageId('INBOX', UV, 5), encodeMessageId('Gone', UV, 9)];

  it('forgetFolders between mailbox groups (cacheDelete missing): the completed write is still reported; one error line, no values', async () => {
    const base = new FakeState();
    const { h, result } = await update(lacking(base, 'cacheDelete'));
    expect(result).toEqual(EXPECTED(IDS));
    const lines = records(h, 'state_method_missing');
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatchObject({ level: 'error', event: 'upstream', upstream: 'imap', reason: 'state_method_missing', errName: 'BridgeError' });
    expect(Object.keys(lines[0]!).sort()).toEqual(['cid', 'errName', 'event', 'level', 'reason', 'upstream']);
    expect(JSON.stringify(lines[0])).not.toMatch(/Gone|INBOX|mail:folders|owner@|canary/);
    expect(base.leaseHolders('imap')).toEqual([]);
  });

  it('the lease release in `finally` after the work ran (releaseLease missing): success stands; one error line, no values', async () => {
    const base = new FakeState();
    const { h, result } = await update(lacking(base, 'releaseLease'));
    expect(result).toEqual(EXPECTED(IDS));
    const lines = records(h, 'state_method_missing');
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatchObject({ level: 'error', event: 'upstream', upstream: 'imap', reason: 'state_method_missing', errName: 'BridgeError' });
    expect(JSON.stringify(lines[0])).not.toMatch(/Gone|INBOX|imap-logins|"imap\.|owner@|canary|cid-test-0001\./);
    expect(records(h, 'lease_release_failed')).toEqual([]);
  });

  it('any other storage error at those two sites keeps today\'s behaviour and log output', async () => {
    const a = new FakeState();
    a.failNext('cacheDelete');
    const ra = await update(a);
    expect(ra.result).toEqual(EXPECTED(IDS));
    expect(records(ra.h, 'folder_cache_delete_failed')).toEqual([expect.objectContaining({ level: 'warn', event: 'upstream', upstream: 'imap', errName: 'Error' })]);
    expect(records(ra.h, 'state_method_missing')).toEqual([]);
    const b = new FakeState();
    b.failNext('releaseLease');
    const rb = await update(b);
    expect(rb.result).toEqual(EXPECTED(IDS));
    expect(records(rb.h, 'lease_release_failed')).toEqual([expect.objectContaining({ level: 'warn', event: 'upstream', upstream: 'imap', errName: 'Error' })]);
    expect(records(rb.h, 'state_method_missing')).toEqual([]);
  });

  it('the SMTP lease release after a confirmed send: success stands, one error line', async () => {
    const base = new FakeState();
    const m = expected('send', new FakeClock(), { to: [FRIEND], subject: 'S', body: 'B' });
    const h = await harness([smtpSend(m.bytes, [FRIEND])], { state: lacking(base, 'releaseLease') });
    await submitSmtp(h.deps, h.sctx, icloud(h), { from: OWNER, recipients: [FRIEND], message: m.bytes, messageIdHeader: m.messageIdHeader });
    h.connector.assertDone();
    expect(records(h, 'state_method_missing')).toEqual([expect.objectContaining({ level: 'error', upstream: 'smtp' })]);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
describe('leases: retry with jitter, release on every exit path (SEC-39)', () => {
  class TimedState extends FakeState {
    readonly times: number[] = [];
    override async acquireLease(...a: Parameters<FakeState['acquireLease']>): ReturnType<FakeState['acquireLease']> {
      this.times.push(Date.now());
      return super.acquireLease(...a);
    }
  }

  it.each([[0, 250, 330], [0.999, 480, 700]])('retries every 250 ms + random × 250 ms (random %s → %s–%s ms)', async (r, lo, hi) => {
    const state = new TimedState();
    const h = await harness([[...imapLogin(), ...logout('a2')]], { state, budgetMs: 10_000 });
    for (const holder of ['x', 'y']) await state.acquireLease('imap', holder, LIMITS.imapLeaseTtlMs, 2);
    state.times.length = 0;
    vi.spyOn(Math, 'random').mockReturnValue(r);
    setTimeout(() => void state.releaseLease('imap', 'x'), 3 * lo + 20);
    expect(await withImapSession(h.deps, h.sctx, icloud(h), 'read', okWork)).toBe('done');
    expect(state.times.length).toBeGreaterThanOrEqual(3);
    for (let i = 1; i < state.times.length; i++) {
      const gap = state.times[i]! - state.times[i - 1]!;
      expect(gap).toBeGreaterThanOrEqual(lo);
      expect(gap).toBeLessThan(hi);
    }
    expect(state.leaseHolders('imap')).toEqual(['y']);
  });

  it('busy after leaseWaitMs (bounded by the deadline), with nothing contacted', async () => {
    const h = await harness([], { budgetMs: 900 });
    for (const holder of ['x', 'y']) await h.state.acquireLease('imap', holder, LIMITS.imapLeaseTtlMs, 2);
    expect((await caught(withImapSession(h.deps, h.sctx, icloud(h), 'read', okWork))).code).toBe('busy');
    expectNoEgress(h);
    expect(records(h, 'lease_busy')).toHaveLength(1);
  });

  it('released (and the connection closed) on every exit path', async () => {
    const paths: [string, Parameters<typeof harness>[0], 'read' | 'write', (s: never) => Promise<unknown>][] = [
      ['success', [[...imapLogin(), ...logout('a2')]], 'read', okWork],
      ['work throws a BridgeError', [[...imapLogin(), ...logout('a2')]], 'read', async () => { throw new BridgeError('not_found'); }],
      ['work throws something else', [[...imapLogin(), ...logout('a2')]], 'write', async () => { throw new TypeError('boom'); }],
      ['rejected login', [imapLoginRejected()], 'read', okWork],
      ['BYE greeting', [[{ s: '* BYE [UNAVAILABLE] busy' }]], 'read', okWork],
      ['connect failures', [{ openError: true }, { openError: true }, { openError: true }], 'read', okWork],
      ['connection lost in a write', [[...imapLogin(), { c: 'a2 SELECT INBOX' }, { close: true as const }]], 'write',
        (async (s: { imap: { select(m: string): Promise<unknown> } }) => s.imap.select('INBOX')) as never],
    ];
    for (const [name, scripts, kind, work] of paths) {
      const h = await harness(scripts);
      await withImapSession(h.deps, h.sctx, icloud(h), kind, work as never).catch(() => undefined);
      expectLeasesReleased(h);
      expect(h.state.callCount('releaseLease'), name).toBe(1);
      expect(h.connector.transports.every((t) => t.clientClosed), name).toBe(true);
    }
  });

  it('a failing lease call gives back the grant it may have recorded', async () => {
    const h = await harness([]);
    h.state.failNext('acquireLease');
    expect(await caught(withImapSession(h.deps, h.sctx, icloud(h), 'read', okWork))).toMatchObject({ code: 'internal', detail: { reason: 'state_unavailable' } });
    const acquired = h.state.calls.find((c) => c.method === 'acquireLease')!;
    expect(h.state.calls.find((c) => c.method === 'releaseLease')?.args).toEqual(['imap', acquired.args[1]]);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
describe('login quota and auth-outcome bookkeeping', () => {
  it('the 21st login within a minute is rate_limited{login_quota} before any lease or connection', async () => {
    const h = await harness([]);
    for (let i = 0; i < LIMITS.imapLoginsPerMinute; i++) await h.state.consumeQuota('imap-logins', 1, LIMITS.imapLoginsPerMinute, 'minute');
    h.state.calls.length = 0;
    const e = await caught(withImapSession(h.deps, h.sctx, icloud(h), 'read', okWork));
    expect(e).toMatchObject({ code: 'rate_limited', detail: { reason: 'login_quota' } });
    expect(e.detail.retryAfterSec).toBeGreaterThan(0);
    expect(h.state.calls.map((c) => c.method)).toEqual(['checkCircuitFor', 'consumeQuota']);
    expectNoEgress(h);
  });

  it('only a genuine credential rejection counts against the breaker; success notes ok once; throttling notes nothing', async () => {
    const fp = await fp1(PW);
    const ok = await harness([[...imapLogin(), ...logout('a2')]]);
    await withImapSession(ok.deps, ok.sctx, icloud(ok), 'read', okWork);
    expect(ok.state.calls.filter((c) => c.method === 'noteAuthFor').map((c) => c.args)).toEqual([['icloud', 'ok', fp]]);

    const bad = await harness([imapLoginRejected()]);
    expect((await caught(withImapSession(bad.deps, bad.sctx, icloud(bad), 'read', okWork))).code).toBe('upstream_auth_failed');
    expect(bad.state.calls.filter((c) => c.method === 'noteAuthFor').map((c) => c.args)).toEqual([['icloud', 'failed', fp]]);
    expect(records(bad, 'auth_failed')).toHaveLength(1);

    for (const answer of ['a1 NO [LIMIT] Too many', 'a1 NO [UNAVAILABLE] later', 'a1 BAD what']) {
      const t = await harness([imapLoginRejected(answer)]);
      await caught(withImapSession(t.deps, t.sctx, icloud(t), 'read', okWork));
      expect(t.state.callCount('noteAuthFor'), answer).toBe(0);
    }

    const smtp = await harness([[...PLAIN_EHLO, ...STARTTLS, ...tlsEhlo(), ...smtpAuth(OWNER, PW, '535 5.7.8 Error: authentication failed')]]);
    const m = expected('send', new FakeClock(), { to: [FRIEND], subject: 'S', body: 'B' });
    expect((await caught(submitSmtp(smtp.deps, smtp.sctx, icloud(smtp), { from: OWNER, recipients: [FRIEND], message: m.bytes, messageIdHeader: m.messageIdHeader }))).code)
      .toBe('upstream_auth_failed');
    expect(smtp.state.calls.filter((c) => c.method === 'noteAuthFor').map((c) => c.args)).toEqual([['icloud', 'failed', fp]]);
  });

  it('a failing ok signal (not skew) stays advisory: the call succeeds and note_failed is logged', async () => {
    const h = await harness([[...imapLogin(), ...logout('a2')]]);
    h.state.failNext('noteAuthFor');
    expect(await withImapSession(h.deps, h.sctx, icloud(h), 'read', okWork)).toBe('done');
    expect(records(h, 'note_failed')).toHaveLength(1);
  });

  it('IMAP logs in as the account\'s IMAP user, SMTP as its SMTP user, with the broker\'s password', async () => {
    const h = await harness([[...imapLogin(undefined, 'someone@icloud.com'), ...logout('a2')]]);
    await withImapSession(h.deps, h.sctx, other(h, 'fastmail', { imapUser: 'someone@icloud.com' }), 'read', okWork);
    h.connector.assertDone();
    const m = expected('send', new FakeClock(), { to: [FRIEND], subject: 'S', body: 'B' });
    const s = await harness([[...PLAIN_EHLO, ...STARTTLS, ...tlsEhlo(), ...smtpAuth('sender@icloud.com', PW, '535 5.7.8 no')]]);
    expect((await caught(submitSmtp(s.deps, s.sctx, other(s, 'fastmail', { smtpUser: 'sender@icloud.com' }),
      { from: OWNER, recipients: [FRIEND], message: m.bytes, messageIdHeader: m.messageIdHeader }))).code).toBe('upstream_auth_failed');
    expect(s.connector.transports[0]!.written()).toContain(`AUTH PLAIN ${btoa(`\u0000sender@icloud.com\u0000${PW}`)}`);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
describe('read-only accounts and missing accounts (SEC-84)', () => {
  it('a write session or a send for an account that may not write: disabled{read_only}, no storage call, no network', async () => {
    const h = await harness([[...imapLogin(), ...logout('a2')]]);
    const ro = other(h, 'icloud', { writable: false });
    expect(await caught(withImapSession(h.deps, h.sctx, ro, 'write', okWork))).toMatchObject({ code: 'disabled', detail: { reason: 'read_only' } });
    const m = expected('send', new FakeClock(), { to: [FRIEND], subject: 'S', body: 'B' });
    expect(await caught(submitSmtp(h.deps, h.sctx, ro, { from: OWNER, recipients: [FRIEND], message: m.bytes, messageIdHeader: m.messageIdHeader })))
      .toMatchObject({ code: 'disabled', detail: { reason: 'read_only' } });
    expect(h.state.calls).toEqual([]);
    expect(h.egressCalls).toEqual([]);
    // A read session on the same account is unaffected.
    expect(await withImapSession(h.deps, h.sctx, ro, 'read', okWork)).toBe('done');
    h.connector.assertDone();
  });

  it('no account (mail not configured) or no secret: disabled, nothing contacted', async () => {
    const h = await harness([]);
    for (const kind of ['read', 'write'] as const) expect((await caught(withImapSession(h.deps, h.sctx, null, kind, okWork))).code).toBe('disabled');
    const noPw = await harness([], { env: { APPLE_APP_PASSWORD: '' } });
    expect((await caught(withImapSession(noPw.deps, noPw.sctx, icloud(noPw), 'read', okWork))).code).toBe('disabled');
    expect(h.state.calls).toEqual([]);
    expect(noPw.state.calls).toEqual([]);
    expectNoEgress(h);
    expectNoEgress(noPw);
  });

  it('an unknown session kind is refused before anything happens', async () => {
    const h = await harness([]);
    expect((await caught(withImapSession(h.deps, h.sctx, icloud(h), 'admin' as 'read', okWork))).code).toBe('internal');
    expect(h.state.calls).toEqual([]);
  });

  it('read sessions retry once after a post-login upstream failure; write sessions never', async () => {
    const lost = [...imapLogin(), { c: 'a2 LIST "" "*"' }, { s: '* BYE going away' }, { close: true as const }];
    const r = await harness([lost, [...imapLogin(), ...list('a2', ICLOUD_LIST), ...logout('a3')]], { cachedFolders: false });
    expect((await withImapSession(r.deps, r.sctx, icloud(r), 'read', (s) => s.folders())).fromCache).toBe(false);
    expect(r.state.quotaUsed('imap-logins', 'minute')).toBe(2);
    const w = await harness([lost], { cachedFolders: false });
    expect((await caught(withImapSession(w.deps, w.sctx, icloud(w), 'write', (s) => s.folders()))).code).toBe('upstream_unavailable');
    expect(w.connector.calls).toHaveLength(1);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
describe('a missing password answers what the live code answered, ahead of the read-only check (SEC-84)', () => {
  // Today's runImapSession / submitSmtp (git show HEAD:src/mail/session.ts) threw a bare BridgeError('disabled') from
  // the credential lookup, before any storage or network call. With the password gone every mail family is off, so the
  // account descriptor is not writable: the secret-presence check must answer first or the detail would be read_only.
  const MISSING: readonly [string, unknown][] = [['undefined', undefined], ['empty', ''], ['non-string', 12345]];
  const envWith = (v: unknown) => ({ APPLE_APP_PASSWORD: v } as unknown as Record<string, string>);
  const m = () => expected('send', new FakeClock(), { to: [FRIEND], subject: 'S', body: 'B' });

  /** The descriptors a missing password can meet: the one the config now yields (not writable), the same one marked writable, and none. */
  async function accounts(): Promise<[string, SessionAccount | null][]> {
    const good = await harness([]);
    const base = icloud(good);
    return [['not writable', other(good, 'icloud', { writable: false })], ['writable', base], ['no descriptor', null]];
  }

  it('a write session, a read session and a submission: a bare disabled (no reason), no storage call, no network', async () => {
    for (const [label, pw] of MISSING) {
      for (const [alabel, account] of await accounts()) {
        const h = await harness([], { env: envWith(pw) });
        const tag = `${label} / ${alabel}`;
        for (const kind of ['write', 'read'] as const) {
          const e = await caught(withImapSession(h.deps, h.sctx, account, kind, okWork));
          expect(e.code, `${tag} ${kind}`).toBe('disabled');
          expect(e.detail.reason, `${tag} ${kind}`).toBeUndefined();
          expect(e.detail, `${tag} ${kind}`).toEqual({});
        }
        const env = m();
        const e = await caught(submitSmtp(h.deps, h.sctx, account, { from: OWNER, recipients: [FRIEND], message: env.bytes, messageIdHeader: env.messageIdHeader }));
        expect(e.code, `${tag} smtp`).toBe('disabled');
        expect(e.detail, `${tag} smtp`).toEqual({});
        expect(h.state.calls, tag).toEqual([]);
        expectNoEgress(h);
        expect(h.connector.calls, tag).toEqual([]);
      }
    }
  });

  it('the descriptor the config yields for a missing password (not writable) is what the check order is for', async () => {
    for (const [label, pw] of MISSING) {
      const h = await harness([], { env: envWith(pw) });
      const account = icloudSessionAccount(h.deps);
      // Whether the config keeps a descriptor or not, a write session answers the live code's bare disabled.
      const e = await caught(withImapSession(h.deps, h.sctx, account, 'write', okWork));
      expect([e.code, e.detail.reason], label).toEqual(['disabled', undefined]);
      expect(h.state.calls, label).toEqual([]);
    }
  });

  it('password present but the account not writable: a write session and a submission answer disabled{read_only} before any call; a read session works', async () => {
    const h = await harness([[...imapLogin(), ...logout('a2')]]);
    const ro = other(h, 'icloud', { writable: false });
    expect(await caught(withImapSession(h.deps, h.sctx, ro, 'write', okWork))).toMatchObject({ code: 'disabled', detail: { reason: 'read_only' } });
    const env = m();
    expect(await caught(submitSmtp(h.deps, h.sctx, ro, { from: OWNER, recipients: [FRIEND], message: env.bytes, messageIdHeader: env.messageIdHeader })))
      .toMatchObject({ code: 'disabled', detail: { reason: 'read_only' } });
    expect(h.state.calls).toEqual([]);
    expect(h.egressCalls).toEqual([]);
    expect(await withImapSession(h.deps, h.sctx, ro, 'read', okWork)).toBe('done');
    h.connector.assertDone();
  });
});

// =====================================================================================================================
// D4c-mail-1 (plan §2.2): the folder view is DEEP-FROZEN when built (the view, its entries array, every entry and its
// flag list, the roles record), on both the cache path and the LIST path; every consumer still works on it (the mail
// service's listing, the role and folder resolution, the cache encoding, the refresh-on-miss), and a mutation attempt
// throws in the test that makes it (no production path mutates the view; the mail suites pin that unchanged).
describe('D4c-mail-1: the deep-frozen folder view', () => {
  const MUTATIONS: readonly [string, (v: FolderView) => unknown][] = [
    ['push an entry', (v) => (v.entries as FolderEntry[]).push({ name: 'X', delimiter: '/', flags: [] })],
    ['sort the entries', (v) => (v.entries as FolderEntry[]).sort()],
    ['replace an entry', (v) => { (v.entries as FolderEntry[])[0] = { name: 'X', delimiter: '/', flags: [] }; }],
    ['rename an entry', (v) => { (v.entries[0] as { name: string }).name = 'X'; }],
    ['add a flag', (v) => (v.entries[0]!.flags as string[]).push('\\Drafts')],
    ['reassign a role', (v) => { (v.roles as Record<string, string | null>).drafts = 'INBOX'; }],
    ['flip fromCache', (v) => { (v as { fromCache: boolean }).fromCache = false; }],
  ];

  function expectDeepFrozen(v: FolderView): void {
    expect(Object.isFrozen(v)).toBe(true);
    expect(Object.isFrozen(v.entries)).toBe(true);
    expect(Object.isFrozen(v.roles)).toBe(true);
    for (const e of v.entries) expect(Object.isFrozen(e) && Object.isFrozen(e.flags)).toBe(true);
    for (const [name, mutate] of MUTATIONS) expect(() => mutate(v), name).toThrow(TypeError);
  }

  it('from the cache and from a LIST: deep-frozen, and every mutation throws TypeError', async () => {
    const cached = await harness([[...imapLogin(), ...logout('a2')]]);
    const v1 = await withImapSession(cached.deps, cached.sctx, icloud(cached), 'read', (s) => s.folders());
    expect(v1.fromCache).toBe(true);
    expectDeepFrozen(v1);
    const listed = await harness([[...imapLogin(), ...list('a2', ICLOUD_LIST), ...logout('a3')]], { cachedFolders: false });
    const v2 = await withImapSession(listed.deps, listed.sctx, icloud(listed), 'read', (s) => s.folders());
    expect(v2.fromCache).toBe(false);
    expectDeepFrozen(v2);
    expect(v2.entries.map((e) => e.name)).toEqual(v1.entries.map((e) => e.name));
  });

  it('every folder function a consumer uses answers on the frozen view exactly as on an unfrozen copy', async () => {
    const h = await harness([[...imapLogin(), ...logout('a2')]]);
    const v = await withImapSession(h.deps, h.sctx, icloud(h), 'read', (s) => s.folders());
    const copy: FolderEntry[] = JSON.parse(JSON.stringify(v.entries)) as FolderEntry[];
    const rolesCopy = resolveRoles(copy, {});
    expect(resolveRoles(v.entries, {})).toEqual(rolesCopy);
    expect(v.roles).toEqual(rolesCopy);
    expect(resolveRoles(v.entries, { archive: 'Notes' })).toEqual(resolveRoles(copy, { archive: 'Notes' }));
    for (const e of v.entries) {
      expect(isSelectable(e)).toBe(isSelectable(copy.find((c) => c.name === e.name)!));
      expect(roleOf(e.name, v.roles)).toBe(roleOf(e.name, rolesCopy));
    }
    for (const input of ['drafts', 'Archive', 'inbox', 'Projects/2026']) expect(resolveFolder(input, v.entries, v.roles)).toBe(resolveFolder(input, copy, rolesCopy));
    expect(() => resolveFolder('Nope', v.entries, v.roles)).toThrow(BridgeError);
    expect(requireRole(v.roles, 'trash')).toBe('Deleted Messages');
    expect(encodeFolderCache(v.entries)).toBe(encodeFolderCache(copy));
  });

  it('the mail service lists folders from the frozen view (names, roles, STATUS counts) as before', async () => {
    const h = await harness([[
      ...imapLogin(),
      ...ICLOUD_FOLDERS.flatMap((f, i) => status(`a${i + 2}`, f.name, i, 0)),
      ...logout(`a${ICLOUD_FOLDERS.length + 2}`),
    ]]);
    const folders = await createMailService(h.deps, h.sctx).listFolders();
    h.connector.assertDone();
    expect(folders.map((f) => [f.name, f.role])).toEqual(ICLOUD_FOLDERS.map((f) => [f.name, roleOf(f.name, resolveRoles(ICLOUD_FOLDERS, {}))]));
  });

  it('a miss against the cached (frozen) view re-lists once and resolves against the new frozen view', async () => {
    const h = await harness([[...imapLogin(), ...list('a2', [...ICLOUD_LIST, '* LIST (\\HasNoChildren) "/" Fresh']), ...logout('a3')]]);
    const got = await withImapSession(h.deps, h.sctx, icloud(h), 'read', async (s) => {
      const name = await s.resolveFolder('Fresh', 'moveTo');
      const v = await s.folders();
      return { name, v };
    });
    h.connector.assertDone();
    expect(got.name).toBe('Fresh');
    expect(got.v.fromCache).toBe(false);
    expectDeepFrozen(got.v);
  });

  it('the typed handle\'s folder helpers answer what the session object\'s answer (the same closures)', async () => {
    const h = await harness([[...imapLogin(), ...logout('a2')]]);
    await withImapSession(h.deps, h.sctx, icloud(h), 'write', async (s) => {
      expect(await s.imap.folders()).toBe(await s.folders());
      for (const role of ['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive'] as const) expect(await s.imap.roleFolder(role)).toBe(await s.roleFolder(role));
      expect(await s.imap.resolveFolder('Notes', 'folder')).toBe('Notes');
    });
    expect(h.state.calls.filter((c) => c.method === 'cacheGet')).toHaveLength(1);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// S5a: sessions whose login is a PasswordOwner (an account at another provider, or iCloud with its password on the panel)

describe('S5a: a session signs in at the servers and with the password of ONE login object (R3, R4, R11)', () => {
  const sess = (w: ProviderWorld, id: string): SessionAccount => sessionAccountOf(w.deps, id)!;
  const ownDeps = (w: ProviderWorld, id: string) => accountDeps(w.deps, id);

  it('its own server and password; the breaker, quota, lease and cache keys are the account\'s; two leases, twenty logins', async () => {
    const w = await createProviderWorld({ accounts: [{ id: 'fastmail' }] });
    const roles = await withImapSession(ownDeps(w, 'fastmail'), w.sctx, sess(w, 'fastmail'), 'read', async (s) => (await s.folders()).roles);
    expect(roles).toEqual({ inbox: 'INBOX', sent: 'Sent', drafts: 'Drafts', trash: 'Trash', junk: 'Spam', archive: 'Archive' });
    expect(w.connects).toEqual([{ hostname: MAIL_HOST, port: 993, secureTransport: 'on' }]);
    expect(w.at('fastmail').imap.logins).toEqual([{ user: 'alice@example.org', ok: true }]);
    const fp = await fp2(w.state, w.at('fastmail').def.passwordRef);
    const put = w.state.calls.find((c) => c.method === 'cachePut')!.args[1] as string;
    expect(calls(w.state)).toEqual([
      `secretGet ${JSON.stringify([w.at('fastmail').def.passwordRef])}`,
      `checkCircuitFor ${JSON.stringify(['fastmail', fp])}`,
      `consumeQuota ${JSON.stringify(['imap-logins@a:fastmail', 1, 20, 'minute'])}`,
      `acquireLease ${JSON.stringify(['imap@fastmail', '<holder>', LIMITS.imapLeaseTtlMs, 2])}`,
      `noteAuthFor ${JSON.stringify(['fastmail', 'ok', fp])}`,
      `cacheGet ${JSON.stringify(['c:fastmail:mail:folders'])}`,
      `cachePut ${JSON.stringify(['c:fastmail:mail:folders', put, FOLDER_CACHE_TTL_SEC])}`,
      `releaseLease ${JSON.stringify(['imap@fastmail', '<holder>'])}`,
    ]);
  });

  it('the generic connector\'s accounts use the wider folder names, an Apple Account and iCloud do not; the owner\'s choice wins', async () => {
    const seed = providerSeed({ mailboxes: [providerBox('INBOX', 1), providerBox('Sent Items', 2), providerBox('Entwürfe', 3), providerBox('Keep', 4)] });
    const rolesOf = async (w: ProviderWorld, id: string) => withImapSession(ownDeps(w, id), w.sctx, sess(w, id), 'read', async (s) => (await s.folders()).roles);
    const w = await createProviderWorld({ accounts: [{ id: 'fastmail', seed, def: { mail: { ...providerDef().mail!, folders: { archive: 'Keep', junk: 'Gone' } } } }], icloud: { seed, password: PW } });
    expect(await rolesOf(w, 'fastmail')).toEqual({ inbox: 'INBOX', sent: 'Sent Items', drafts: 'Entwürfe', trash: null, junk: null, archive: 'Keep' });
    expect(await rolesOf(w, 'icloud')).toMatchObject({ sent: null, drafts: null });
  });

  it('no stored password, or one sealed for other servers: disabled{account_password_missing}, no breaker, lease, login or socket; nothing falls back', async () => {
    const w = await createProviderWorld({ accounts: [{ id: 'fastmail', password: null }] });
    expect(await caught(withImapSession(ownDeps(w, 'fastmail'), w.sctx, sess(w, 'fastmail'), 'read', okWork))).toMatchObject({ code: 'disabled', detail: { reason: 'account_password_missing' } });
    expect(w.state.calls.map((c) => c.method)).toEqual(['secretGet']);
    expect(w.connects).toEqual([]);

    // The same id and reference name, but the value was sealed for another server.
    const other = await createProviderWorld({ accounts: [{ id: 'fastmail', def: { mail: { ...providerDef().mail!, imapHost: 'old.example.org' } } }] });
    const sealed = await other.state.secretGet(other.at('fastmail').def.passwordRef);
    await w.state.secretPut(w.at('fastmail').def.passwordRef, sealed!.sealed);
    expect(await caught(withImapSession(ownDeps(w, 'fastmail'), w.sctx, sess(w, 'fastmail'), 'read', okWork))).toMatchObject({ code: 'disabled', detail: { reason: 'account_password_missing' } });
    expect(w.connects).toEqual([]);
  });

  it('three refused passwords open this account\'s breaker alone; a new password closes it by itself', async () => {
    const state = new FakeState();
    const two = { address: 'o@example.org', user: 'o@example.org', mail: { ...providerDef().mail!, imapHost: 'imap.other.example', smtpHost: 'smtp.other.example' } };
    const wrong = await createProviderWorld({ state, accounts: [{ id: 'fastmail', password: 'wrong-password', serverPassword: PROVIDER_PASSWORD }, { id: 'other', def: two }] });
    const go = (w: ProviderWorld, id: string) => withImapSession(ownDeps(w, id), w.sctx, sess(w, id), 'read', okWork);
    for (let i = 0; i < 3; i++) expect((await caught(go(wrong, 'fastmail'))).code).toBe('upstream_auth_failed');
    expect((await caught(go(wrong, 'fastmail'))).code).toBe('circuit_open');
    expect(wrong.connects).toHaveLength(3);
    expect(await go(wrong, 'other')).toBe('done');
    expect(state.circuit.open).toBe(false);
    const fixed = await createProviderWorld({ state, accounts: [{ id: 'fastmail' }] });
    expect(await go(fixed, 'fastmail')).toBe('done');
  });

  it('a server without AUTH=PLAIN: unsupported{auth_plain_missing}, no credential sent, the breaker untouched', async () => {
    const w = await createProviderWorld({ accounts: [{ id: 'fastmail' }] });
    w.at('fastmail').imap.setGreeting('* OK [CAPABILITY IMAP4rev1 SASL-IR AUTH=LOGIN AUTH=CRAM-MD5 LOGINDISABLED] ready');
    expect(await caught(withImapSession(ownDeps(w, 'fastmail'), w.sctx, sess(w, 'fastmail'), 'read', okWork))).toMatchObject({ code: 'unsupported', detail: { reason: 'auth_plain_missing' } });
    expect(w.at('fastmail').imap.sent('AUTHENTICATE')).toEqual([]);
    expect(w.state.callCount('noteAuthFor')).toBe(0);
  });

  it('iCloud: the panel\'s password wins over the Worker secret, works without one, and is never replaced by it', async () => {
    const seed = providerSeed();
    for (const env of [{}, { APPLE_APP_PASSWORD: undefined }, { APPLE_APP_PASSWORD: 'the-old-worker-secret' }]) {
      const w = await createProviderWorld({ accounts: [], env, icloudPassword: PANEL_ICLOUD_PASSWORD, icloud: { seed, password: PANEL_ICLOUD_PASSWORD } });
      expect(await withImapSession(w.deps, w.sctx, sess(w, 'icloud'), 'read', okWork)).toBe('done');
      expect(w.connects).toEqual([{ hostname: 'imap.mail.me.com', port: 993, secureTransport: 'on' }]);
      expect(w.state.calls.map((c) => c.method).slice(0, 4)).toEqual(['secretGet', 'checkCircuitFor', 'consumeQuota', 'acquireLease']);
      const ref = w.state.calls[0]!.args[0] as string;
      expect(w.state.calls.find((c) => c.method === 'checkCircuitFor')!.args).toEqual(['icloud', await fp2(w.state, ref)]);
      expect(w.state.calls.find((c) => c.method === 'consumeQuota')!.args[0]).toBe('imap-logins');
    }
    // Stored but unreadable: refused, though the Worker secret would work.
    const gone = await createProviderWorld({ accounts: [], icloudPassword: null, icloud: { seed, password: PW } });
    expect(await caught(withImapSession(gone.deps, gone.sctx, sess(gone, 'icloud'), 'read', okWork))).toMatchObject({ code: 'disabled', detail: { reason: 'account_password_missing' } });
    expect(gone.connects).toEqual([]);
    // Taken back: the Worker secret again, and no sealed value is read.
    const back = await createProviderWorld({ accounts: [], icloud: { seed, password: PW } });
    expect(await withImapSession(back.deps, back.sctx, sess(back, 'icloud'), 'read', okWork)).toBe('done');
    expect(back.state.callCount('secretGet')).toBe(0);
  });

  it('no password in any log line or error', async () => {
    const w = await createProviderWorld({ accounts: [{ id: 'fastmail', serverPassword: 'another one' }] });
    const e = await caught(withImapSession(ownDeps(w, 'fastmail'), w.sctx, sess(w, 'fastmail'), 'read', okWork));
    const text = `${w.logs.join('\n')} ${JSON.stringify(e.detail)} ${e.message} ${String(e.stack)} ${JSON.stringify(sess(w, 'fastmail'))}`;
    for (const s of [PROVIDER_PASSWORD, btoa(`\0alice@example.org\0${PROVIDER_PASSWORD}`)]) expect(text).not.toContain(s);
  });
});
