// src/gateway/account-state.ts (GATEWAY-P4b plan §3, §4(d); SEC-90 groundwork). For the legacy account `icloud` the
// helpers must produce exactly today's keys and today's Durable Object effects: they are compared here with what
// src/mail/session.ts and src/protocols/dav/client.ts actually call (recorded on a FakeState), allowing only the
// planned one-for-one switch to the per-account methods under the `icloud` alias. Another account gets suffixed keys
// and its own breaker, lease pool and login quota. A missing Durable Object method stays internal{state_method_missing}.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { secretFingerprint } from '../../../src/core/secrets';
import { BridgeError } from '../../../src/core/errors';
import { LIMITS } from '../../../src/core/limits';
import type { BridgeStateApi, CardIndexEntry } from '../../../src/core/state';
import {
  acquireLeaseFor, cacheDeleteFor, cacheGetFor, cacheKeyFor, cachePutFor, cardIndexApplyFor, cardIndexGetFor, checkCircuitFor,
  consumeLoginFor, davCircuitPort, isStateMethodMissing, LEGACY_ACCOUNT, leaseKindFor, loginQuotaKeyFor, noteAuthFor,
  noteAuthOutcome, releaseLeaseFor, requireCircuitClosed, resetCircuitFor, stateFailure, type AccountStateContext,
} from '../../../src/gateway/account-state';
import { icloudSessionAccount } from '../../../src/gateway/accounts';
import { submitSmtp, withImapSession } from '../../../src/mail/session';
import { DavClient } from '../../../src/protocols/dav/client';
import { LEGACY_CACHE_KEYS, LEGACY_LEASE_KINDS, LOGIN_QUOTA } from '../../../src/state/state-keys';
import { FakeDav } from '../../fakes/fake-dav';
import { FakeClock, FakeState } from '../../fakes/fake-state';
import { captureLogger, createTestDeps, TEST_PASSWORD, testConfig } from '../../fakes/test-deps';
import { expected, FIXED_MESSAGE_ID, FRIEND, harness, imapLogin, logout, OWNER, pinUuid, smtpSend } from '../mail/helpers';

afterEach(() => { vi.restoreAllMocks(); });

const FP = 'f00dfeedf00dfeed';

function ctx(state: BridgeStateApi, account = LEGACY_ACCOUNT): AccountStateContext & { lines: string[] } {
  const { log, lines } = captureLogger();
  return { state, log, cid: 'cid-acct-0001', account, lines };
}

/** The recorded calls with lease holders replaced (they are random per call). */
function calls(s: FakeState): string[] {
  return s.calls.map((c) => `${c.method} ${JSON.stringify(c.args).replace(/"cid-[A-Za-z0-9_.-]+"/g, '"<holder>"')}`);
}

/**
 * The planned switch (plan §3 "Which calls switch"), applied to TODAY's recorded calls: checkCircuit(fp) →
 * checkCircuitFor('icloud', fp); noteAppleAuth(svc, o, fp) → noteAuthFor('icloud', o, fp); cardIndexGet/Apply →
 * cardIndex2Get/Apply('icloud', …). Nothing else may differ.
 */
function planned(today: string[]): string[] {
  return today.map((l) => {
    const sp = l.indexOf(' ');
    const m = l.slice(0, sp);
    const args = JSON.parse(l.slice(sp + 1)) as unknown[];
    if (m === 'checkCircuit') return `checkCircuitFor ${JSON.stringify(['icloud', ...args])}`;
    if (m === 'noteAppleAuth') return `noteAuthFor ${JSON.stringify(['icloud', ...args.slice(1)])}`;
    if (m === 'cardIndexGet') return `cardIndex2Get ${JSON.stringify(['icloud', ...args])}`;
    if (m === 'cardIndexApply') return `cardIndex2Apply ${JSON.stringify(['icloud', ...args])}`;
    return l;
  });
}

/** A BridgeStateApi without `method`, as an object running older code looks to stateCall. */
function without(method: keyof BridgeStateApi, base: FakeState = new FakeState()): BridgeStateApi {
  return new Proxy(base, { get: (t, p) => (p === method ? undefined : Reflect.get(t, p, t)) }) as unknown as BridgeStateApi;
}

/** A BridgeStateApi whose RPC stub rejects `method` the way workerd does for a method the object lacks. */
function rpcMissing(method: keyof BridgeStateApi, base: FakeState = new FakeState()): BridgeStateApi {
  return new Proxy(base, {
    get: (t, p) => (p === method ? async () => { throw new TypeError(`The RPC receiver does not implement "${String(method)}".`); } : Reflect.get(t, p, t)),
  }) as unknown as BridgeStateApi;
}

async function caught(p: Promise<unknown>): Promise<unknown> {
  try { await p; } catch (e) { return e; }
  throw new Error('expected a rejection');
}

// ---------------------------------------------------------------------------------------------------------------------
describe('keys: icloud keeps today\'s bare keys, another account gets suffixed ones', () => {
  it('icloud: lease kinds imap/smtp, login quota imap-logins, cache keys mail:folders, dav:caldav, dav:carddav', () => {
    expect(leaseKindFor('icloud', 'imap')).toBe('imap');
    expect(leaseKindFor('icloud', 'smtp')).toBe('smtp');
    expect(loginQuotaKeyFor('icloud')).toBe('imap-logins');
    expect(loginQuotaKeyFor('icloud')).toBe(LOGIN_QUOTA);
    for (const k of LEGACY_CACHE_KEYS) expect(cacheKeyFor('icloud', k)).toBe(k);
    expect([leaseKindFor('icloud', 'imap'), leaseKindFor('icloud', 'smtp')]).toEqual([...LEGACY_LEASE_KINDS]);
  });

  it('the literals the session code passes are exactly these (src/gateway/sessions/imap.ts, src/gateway/send.ts, src/mail/session.ts, src/protocols/dav/connector-io.ts)', () => {
    const imap = Object.values(import.meta.glob('/src/gateway/sessions/imap.ts', { query: '?raw', import: 'default', eager: true }))[0]! as string;
    const send = Object.values(import.meta.glob('/src/gateway/send.ts', { query: '?raw', import: 'default', eager: true }))[0]! as string;
    const wrapper = Object.values(import.meta.glob('/src/mail/session.ts', { query: '?raw', import: 'default', eager: true }))[0]! as string;
    const discovery = Object.values(import.meta.glob('/src/protocols/dav/connector-io.ts', { query: '?raw', import: 'default', eager: true }))[0]! as string; // D6c: src/protocols/dav/discovery.ts is deleted; the key lives in davHomeCacheKey
    // The icloud keys the helpers produce are today's bare keys.
    expect([leaseKindFor('icloud', 'imap'), leaseKindFor('icloud', 'smtp'), loginQuotaKeyFor('icloud'), cacheKeyFor('icloud', 'mail:folders')])
      .toEqual(['imap', 'smtp', 'imap-logins', 'mail:folders']);
    // The sessions reach those keys only through the per-account helpers, with today's arguments.
    expect(imap).toContain('consumeLoginFor(deps.state, account.id, LIMITS.imapLoginsPerMinute)');
    expect(imap).toContain("acquireLease(deps, sctx, account, 'imap', account.maxLeases)");
    expect(imap).toContain("releaseLease(deps, sctx, account, 'imap', holder)");
    expect(imap).toContain('acquireLeaseFor(deps.state, account.id, svc, holder, LIMITS.imapLeaseTtlMs, max)');
    expect(imap).toContain('releaseLeaseFor(deps.state, account.id, svc, holder)');
    expect(imap).toContain(`const FOLDER_CACHE_KEY = '${cacheKeyFor('icloud', 'mail:folders')}';`);
    expect(imap).toContain('cacheGetFor(deps.state, account.id, FOLDER_CACHE_KEY)');
    // S5a: a provider account's value is stored behind its password's name. S5b: icloud's mark is its descriptor's (the panel's
    // sign-in name), and '' with nothing set on the panel.
    expect(imap).toContain('cachePutFor(deps.state, account.id, FOLDER_CACHE_KEY, (await folderCacheMark(account)) + value, FOLDER_CACHE_TTL_SEC)');
    expect(imap).toContain("if (login === null || account.id === LEGACY_ACCOUNT) return account.cacheMark ?? '';");
    expect(icloudSessionAccount(createTestDeps().deps)!.cacheMark).toBeUndefined();
    expect(imap).toContain('cacheDeleteFor(deps.state, account.id, FOLDER_CACHE_KEY)');
    expect(send).toContain("acquireLease(deps, sctx, account, 'smtp', 1)");
    expect(send).toContain("releaseLease(deps, sctx, account, 'smtp', holder)");
    // No session module calls the Durable Object directly (every call goes through src/gateway/account-state.ts).
    for (const src of [imap, send, wrapper]) expect(src).not.toMatch(/\bstate\s*\.\s*(?:checkCircuit|noteAppleAuth|consumeQuota|acquireLease|releaseLease|cache(?:Get|Put|Delete))\b/);
    // The wrapper runs them for the icloud account, whose lease limit is today's IMAP_MAX_CONNECTIONS.
    expect(wrapper.match(/icloudSessionAccount\(deps\)/g)).toHaveLength(2);
    expect(icloudSessionAccount(createTestDeps().deps)!.id).toBe(LEGACY_ACCOUNT);
    expect(icloudSessionAccount(createTestDeps().deps)!.maxLeases).toBe(testConfig().imapMaxConnections);
    expect(discovery).toContain(`if (service === 'caldav') return '${cacheKeyFor('icloud', 'dav:caldav')}';`);
    expect(discovery).toContain(`if (service === 'carddav') return '${cacheKeyFor('icloud', 'dav:carddav')}';`);
  });

  it('another account: imap@<id>, smtp@<id>, imap-logins@a:<id>, c:<id>:<key>', () => {
    expect(leaseKindFor('fastmail', 'imap')).toBe('imap@fastmail');
    expect(leaseKindFor('fastmail', 'smtp')).toBe('smtp@fastmail');
    expect(loginQuotaKeyFor('fastmail')).toBe('imap-logins@a:fastmail');
    expect(cacheKeyFor('fastmail', 'mail:folders')).toBe('c:fastmail:mail:folders');
    expect(cacheKeyFor('icloud', 'mail:uidmap')).toBe('c:icloud:mail:uidmap');
  });

  it('refuses an invalid account id or key (never a suffixed icloud key)', () => {
    for (const a of ['', 'iCloud', 'x', 'a.b', '1abc', 'icloud@x']) expect(() => leaseKindFor(a, 'imap'), a).toThrow();
    expect(() => cacheKeyFor('icloud', 'Bad Key')).toThrow();
    expect(() => leaseKindFor('icloud', 'pop' as never)).toThrow();
  });
});

// ---------------------------------------------------------------------------------------------------------------------
describe('call equivalence with today\'s code for icloud (only the planned per-account switch differs)', () => {
  it('IMAP session: circuit, login quota, lease, auth signal, release — same order, same keys, same arguments', async () => {
    const h = await harness([[...imapLogin(), ...logout('a2')]], { cachedFolders: false });
    await withImapSession(h.deps, h.sctx, 'read', async () => 1);
    h.connector.assertDone();
    const now = calls(h.state);
    // P4b (WC): the session itself now makes the per-account calls; nothing of today's names is left to translate.
    expect(now.map((l) => l.split(' ')[0])).toEqual(['checkCircuitFor', 'consumeQuota', 'acquireLease', 'noteAuthFor', 'releaseLease']);
    expect(planned(now)).toEqual(now);

    const fp = await secretFingerprint(h.env, 'APPLE_APP_PASSWORD');
    const acct = icloudSessionAccount(h.deps)!;
    const s = new FakeState();
    const c = ctx(s, acct.id);
    await requireCircuitClosed(c, 'imap', fp);
    expect((await consumeLoginFor(s, acct.id, LIMITS.imapLoginsPerMinute)).allowed).toBe(true);
    expect((await acquireLeaseFor(s, acct.id, 'imap', 'cid-x.holder', LIMITS.imapLeaseTtlMs, acct.maxLeases)).granted).toBe(true);
    await noteAuthOutcome(c, 'imap', 'ok', fp);
    await releaseLeaseFor(s, acct.id, 'imap', 'cid-x.holder');
    expect(calls(s)).toEqual(now);
  });

  it('SMTP submission: circuit, the smtp lease (max 1), auth signal, release', async () => {
    pinUuid();
    const clock = new FakeClock();
    const m = expected('send', clock, { to: [FRIEND], subject: 'S', body: 'B' });
    const h = await harness([smtpSend(m.bytes, [FRIEND])], { clock, cachedFolders: false });
    await submitSmtp(h.deps, h.sctx, { from: OWNER, recipients: [FRIEND], message: m.bytes, messageIdHeader: FIXED_MESSAGE_ID });
    h.connector.assertDone();
    const now = calls(h.state);
    expect(now.map((l) => l.split(' ')[0])).toEqual(['checkCircuitFor', 'acquireLease', 'noteAuthFor', 'releaseLease']);
    expect(planned(now)).toEqual(now);

    const fp = await secretFingerprint(h.env, 'APPLE_APP_PASSWORD');
    const s = new FakeState();
    const c = ctx(s);
    await requireCircuitClosed(c, 'smtp', fp);
    await acquireLeaseFor(s, 'icloud', 'smtp', 'cid-x.holder', LIMITS.imapLeaseTtlMs, 1);
    await noteAuthOutcome(c, 'smtp', 'ok', fp);
    await releaseLeaseFor(s, 'icloud', 'smtp', 'cid-x.holder');
    expect(calls(s)).toEqual(now);
  });

  it('the folder cache: cacheGet / cachePut / cacheDelete of mail:folders', async () => {
    const s = new FakeState();
    await cachePutFor(s, 'icloud', 'mail:folders', '[]', 600);
    expect(await cacheGetFor(s, 'icloud', 'mail:folders')).toBe('[]');
    await cacheDeleteFor(s, 'icloud', 'mail:folders');
    expect(calls(s)).toEqual(['cachePut ["mail:folders","[]",600]', 'cacheGet ["mail:folders"]', 'cacheDelete ["mail:folders"]']);
  });

  it.each([['caldav', 207, 'ok'], ['carddav', 401, 'failed']] as const)('DAV (%s, %s): the client, through the port, makes today\'s circuit calls under the planned switch', async (service, _status, outcome) => {
    const dav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD });
    dav.authFailure = outcome === 'failed';
    const t = createTestDeps({ dav });
    const client = new DavClient({ egress: t.egress, service, circuit: davCircuitPort(t.deps.state, LEGACY_ACCOUNT, () => secretFingerprint(t.env, 'APPLE_APP_PASSWORD')), log: t.log, sctx: t.sctx });
    const url = service === 'caldav' ? 'https://caldav.icloud.com/' : 'https://contacts.icloud.com/';
    await client.propfind(url, 0, '<d:propfind xmlns:d="DAV:"><d:prop><d:current-user-principal/></d:prop></d:propfind>').catch(() => undefined);
    const now = calls(t.state);
    // Today's DavClient (D3) called exactly these, with today's fingerprint, and nothing else.
    const fp = await secretFingerprint(t.env, 'APPLE_APP_PASSWORD');
    const today = [`checkCircuit ${JSON.stringify([fp])}`, `noteAppleAuth ${JSON.stringify([service, outcome, fp])}`];
    expect(now).toEqual(planned(today));

    // And they are exactly what the helpers produce for icloud.
    const s = new FakeState();
    const port = davCircuitPort(s, 'icloud', () => secretFingerprint(t.env, 'APPLE_APP_PASSWORD'));
    expect(await port.check()).toBe(fp);
    await port.note(outcome, fp);
    expect(calls(s)).toEqual(now);
    const raw = new FakeState();
    await checkCircuitFor(raw, 'icloud', fp);
    await noteAuthFor(raw, 'icloud', outcome, fp);
    expect(calls(raw)).toEqual(now);
  });

  it('the breaker is today\'s: three failures through the helpers open what checkCircuit sees, and the reverse', async () => {
    const s = new FakeState();
    const c = ctx(s);
    for (let i = 0; i < 3; i++) await noteAuthOutcome(c, 'imap', 'failed', FP);
    expect((await s.checkCircuit(FP)).open).toBe(true);
    expect(await caught(requireCircuitClosed(c, 'imap', FP))).toMatchObject({ code: 'circuit_open' });
    expect(c.lines.map((l) => JSON.parse(l).reason)).toEqual(['auth_failed', 'auth_failed', 'opened', 'open']);
    await resetCircuitFor(s, 'icloud');
    expect((await s.checkCircuit(FP)).open).toBe(false);

    const legacy = new FakeState();
    for (let i = 0; i < 3; i++) await legacy.noteAppleAuth('caldav', 'failed', FP);
    expect(await caught(davCircuitPort(legacy, 'icloud', async () => FP).check())).toMatchObject({ code: 'circuit_open' });
    // A new password (another fingerprint) closes it, as today.
    expect(await davCircuitPort(legacy, 'icloud', async () => 'aaaaaaaaaaaaaaaa').check()).toBe('aaaaaaaaaaaaaaaa');
  });

  it('the contact index: cardIndex2* under the icloud alias reads and writes today\'s rows', async () => {
    const s = new FakeState();
    const e: CardIndexEntry = { href: '/123/carddavhome/card/a.vcf', etag: '"e1"', summaryJson: '{"v":1}' };
    await s.cardIndexApply('/123/carddavhome/card/', [e], []);
    expect(await cardIndexGetFor(s, 'icloud', '/123/carddavhome/card/')).toEqual([e]);
    await cardIndexApplyFor(s, 'icloud', '/123/carddavhome/card/', [{ ...e, href: '/123/carddavhome/card/b.vcf' }], [e.href]);
    expect((await s.cardIndexGet('/123/carddavhome/card/')).map((x) => x.href)).toEqual(['/123/carddavhome/card/b.vcf']);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
describe('isolation: another account never touches icloud\'s breaker, leases, login quota, cache or index', () => {
  it('three failures for fastmail open only fastmail\'s breaker', async () => {
    const s = new FakeState();
    for (let i = 0; i < 3; i++) await noteAuthOutcome(ctx(s, 'fastmail'), 'imap', 'failed', FP);
    expect((await checkCircuitFor(s, 'fastmail', FP)).open).toBe(true);
    expect((await checkCircuitFor(s, 'icloud', FP)).open).toBe(false);
    expect((await s.checkCircuit(FP)).open).toBe(false);
    await requireCircuitClosed(ctx(s, 'icloud'), 'imap', FP);
    expect(calls(s).filter((l) => l.startsWith('noteAuthFor')).every((l) => l.includes('"fastmail"'))).toBe(true);
  });

  it('separate lease pools and login quotas', async () => {
    const s = new FakeState();
    for (const h of ['a', 'b']) expect((await acquireLeaseFor(s, 'icloud', 'imap', h, 60_000, 2)).granted).toBe(true);
    expect((await acquireLeaseFor(s, 'icloud', 'imap', 'c', 60_000, 2)).granted).toBe(false);
    expect((await acquireLeaseFor(s, 'fastmail', 'imap', 'c', 60_000, 2)).granted).toBe(true);
    expect(s.leaseHolders('imap')).toEqual(['a', 'b']);
    expect(s.leaseHolders('imap@fastmail' as never)).toEqual(['c']);
    await s.consumeQuota('imap-logins', 20, 20, 'minute');
    expect((await consumeLoginFor(s, 'icloud', 20)).allowed).toBe(false);
    expect((await consumeLoginFor(s, 'fastmail', 20)).allowed).toBe(true);
    expect(s.quotaUsed('imap-logins@a:fastmail' as never, 'minute')).toBe(1);
  });

  it('separate caches and contact indexes', async () => {
    const s = new FakeState();
    await cachePutFor(s, 'icloud', 'mail:folders', 'icloud', 600);
    await cachePutFor(s, 'fastmail', 'mail:folders', 'fastmail', 600);
    expect(await cacheGetFor(s, 'icloud', 'mail:folders')).toBe('icloud');
    expect(await cacheGetFor(s, 'fastmail', 'mail:folders')).toBe('fastmail');
    const e: CardIndexEntry = { href: '/x/a.vcf', etag: '"1"', summaryJson: '{}' };
    await cardIndexApplyFor(s, 'fastmail', '/x/', [e], []);
    expect(await cardIndexGetFor(s, 'icloud', '/x/')).toEqual([]);
    expect(await cardIndexGetFor(s, 'fastmail', '/x/')).toEqual([e]);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
describe('a missing Durable Object method is internal{state_method_missing}, never swallowed (SEC-105 skew)', () => {
  const MISSING = { code: 'internal', detail: { reason: 'state_method_missing' } };
  const builders = [['a plain object lacking it', without], ['an RPC stub rejecting it', rpcMissing]] as const;

  it.each(builders)('raw helpers propagate it (%s)', async (_label, make) => {
    expect(await caught(checkCircuitFor(make('checkCircuitFor'), 'icloud', FP))).toMatchObject(MISSING);
    expect(await caught(noteAuthFor(make('noteAuthFor'), 'icloud', 'ok', FP))).toMatchObject(MISSING);
    expect(await caught(resetCircuitFor(make('resetCircuitFor'), 'icloud'))).toMatchObject(MISSING);
    expect(await caught(cardIndexGetFor(make('cardIndex2Get'), 'icloud', '/c/'))).toMatchObject(MISSING);
    expect(await caught(cardIndexApplyFor(make('cardIndex2Apply'), 'icloud', '/c/', [], []))).toMatchObject(MISSING);
    expect(await caught(acquireLeaseFor(make('acquireLease'), 'icloud', 'imap', 'h', 1000, 2))).toMatchObject(MISSING);
    expect(await caught(consumeLoginFor(make('consumeQuota'), 'icloud', 20))).toMatchObject(MISSING);
    expect(await caught(cacheGetFor(make('cacheGet'), 'icloud', 'mail:folders'))).toMatchObject(MISSING);
  });

  it.each(builders)('the circuit check fails closed with it, not with state_unavailable (%s)', async (_label, make) => {
    const c = ctx(make('checkCircuitFor'));
    const e = await caught(requireCircuitClosed(c, 'imap', FP));
    expect(e).toBeInstanceOf(BridgeError);
    expect(e).toMatchObject(MISSING);
    expect(isStateMethodMissing(e)).toBe(true);
    expect(JSON.parse(c.lines[0]!)).toMatchObject({ event: 'circuit', reason: 'state_method_missing' });
    expect(await caught(davCircuitPort(make('checkCircuitFor'), 'icloud', async () => FP).check())).toMatchObject(MISSING);
  });

  it.each(builders)('the advisory auth signal rethrows it (and only it) (%s)', async (_label, make) => {
    expect(await caught(noteAuthOutcome(ctx(make('noteAuthFor')), 'imap', 'ok', FP))).toMatchObject(MISSING);
    expect(await caught(davCircuitPort(make('noteAuthFor'), 'icloud', async () => FP).note('ok', FP))).toMatchObject(MISSING);
  });

  it('any other Durable Object failure keeps today\'s mapping', async () => {
    const down = new FakeState();
    down.failNext('checkCircuitFor', 2);
    const c = ctx(down);
    expect(await caught(requireCircuitClosed(c, 'smtp', FP))).toMatchObject({ code: 'internal', detail: { reason: 'state_unavailable' } });
    expect(JSON.parse(c.lines[0]!)).toMatchObject({ reason: 'check_failed', errName: 'Error' });
    const dav = await caught(davCircuitPort(down, 'icloud', async () => FP).check());
    expect(dav).toMatchObject({ code: 'internal' });
    expect((dav as BridgeError).detail.reason).toBeUndefined();
    const noteDown = new FakeState();
    noteDown.failNext('noteAuthFor', 2);
    const n = ctx(noteDown);
    await noteAuthOutcome(n, 'imap', 'failed', FP);   // swallowed, logged
    expect(JSON.parse(n.lines[0]!)).toMatchObject({ reason: 'note_failed', errName: 'Error' });
    await davCircuitPort(noteDown, 'icloud', async () => FP).note('failed', FP);   // swallowed, as today
    expect(stateFailure(new Error('x'))).toMatchObject({ code: 'internal', detail: { reason: 'state_unavailable' } });
    const missing = new BridgeError('internal', { reason: 'state_method_missing' });
    expect(stateFailure(missing)).toBe(missing);
  });

  it('an open or malformed circuit answer is circuit_open (fail closed)', async () => {
    for (const answer of [{ open: true }, null, {}, { open: 'false' }]) {
      const s = new FakeState();
      vi.spyOn(s, 'checkCircuitFor').mockResolvedValue(answer as never);
      expect(await caught(requireCircuitClosed(ctx(s), 'imap', FP)), JSON.stringify(answer)).toMatchObject({ code: 'circuit_open' });
    }
  });
});

describe('the session account feeds the helpers', () => {
  it('icloudSessionAccount(cfg).id is the legacy account, so its keys are today\'s', () => {
    const acct = icloudSessionAccount(createTestDeps().deps)!;
    expect(acct.id).toBe(LEGACY_ACCOUNT);
    expect(leaseKindFor(acct.id, 'imap')).toBe('imap');
  });
});
