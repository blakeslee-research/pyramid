// The DAV client's circuit port and the per-account contact index (GATEWAY-P4b plan §3 "Which calls switch", §4(d);
// workstream WD; SEC-90 for DAV). The client no longer calls the Durable Object for circuits: it is handed
// `davCircuitPort(state, account, fingerprint)`, and the calendar and contacts services hand it the legacy account.
// For `icloud` the Durable Object calls are today's, one for one, under the planned renames (checkCircuit →
// checkCircuitFor('icloud', …), noteAppleAuth(svc, …) → noteAuthFor('icloud', …), cardIndexGet/Apply →
// cardIndex2Get/Apply('icloud', …)), with today's fingerprint and today's stored breaker; another account gets its own
// breaker; and a missing Durable Object method (deploy skew) is internal{state_method_missing}, never swallowed by the
// client's own error mapping.
import { describe, expect, it } from 'vitest';
import { createCalendarEntry as createCalendarService } from '../../../src/categories/calendar/entry';
import { createContactsEntry as createContactsService } from '../../../src/categories/contacts/entry';
import { sha256Hex } from '../../../src/core/crypto';
import { BridgeError } from '../../../src/core/errors';
import { secretFingerprint } from '../../../src/core/secrets';
import type { BridgeStateApi } from '../../../src/core/state';
import { davCircuitPort, LEGACY_ACCOUNT } from '../../../src/gateway/account-state';
import { DavClient, type DavCircuit } from '../../../src/protocols/dav/client';
import { FakeDav } from '../../fakes/fake-dav';
import { FakeState } from '../../fakes/fake-state';
import { createTestDeps, TEST_PASSWORD, type TestDeps } from '../../fakes/test-deps';
import { simpleCard } from '../../fixtures/vcard/cards';

const ROOT = { caldav: 'https://caldav.icloud.com/', carddav: 'https://contacts.icloud.com/' } as const;
const BODY = '<d:propfind xmlns:d="DAV:"><d:prop><d:current-user-principal/></d:prop></d:propfind>';
const CAL = '/123/calendars/home/';
const BOOK = '/123/carddavhome/card/';
const T0 = 1_700_000_000_000;
/** The methods the DAV and contact-index code called before P4b; none may be called now. */
const OLD = ['checkCircuit', 'noteAppleAuth', 'cardIndexGet', 'cardIndexApply'] as const;

/** Today's fingerprint, by its pinned formula (independent of src/): 16 hex of sha256('fp1:' + password). */
async function todaysFp(): Promise<string> {
  return (await sha256Hex(`fp1:${TEST_PASSWORD}`)).slice(0, 16);
}

function world(state?: FakeState): { dav: FakeDav; t: TestDeps } {
  const dav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD });
  dav.addCalendar(CAL, { displayname: 'Home' });
  return { dav, t: createTestDeps({ dav, state: state ?? new FakeState({ now: () => T0 }) }) };
}

/** A DAV client wired as the services wire it, for `account`, over `state` (default: the world's FakeState). */
function client(t: TestDeps, service: 'caldav' | 'carddav', account = LEGACY_ACCOUNT, state: BridgeStateApi = t.deps.state): DavClient {
  return new DavClient({ egress: t.egress, service, circuit: davCircuitPort(state, account, () => secretFingerprint(t.env, 'APPLE_APP_PASSWORD')), log: t.log, sctx: t.sctx });
}

function calls(s: FakeState): string[] {
  return s.calls.map((c) => `${c.method} ${JSON.stringify(c.args)}`);
}

/** The planned renames, applied to today's calls (the same rule as the equivalence test's WD entries). */
function planned(today: readonly string[]): string[] {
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
function without(method: keyof BridgeStateApi, base: FakeState): BridgeStateApi {
  return new Proxy(base, { get: (t, p) => (p === method ? undefined : Reflect.get(t, p, t)) }) as unknown as BridgeStateApi;
}

/** A BridgeStateApi whose RPC stub rejects `method` the way workerd does for a method the object lacks. */
function rpcMissing(method: keyof BridgeStateApi, base: FakeState): BridgeStateApi {
  return new Proxy(base, {
    get: (t, p) => (p === method ? async () => { throw new TypeError(`The RPC receiver does not implement "${String(method)}".`); } : Reflect.get(t, p, t)),
  }) as unknown as BridgeStateApi;
}

async function failure(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    if (e instanceof BridgeError) return e.detail.reason === undefined ? e.code : `${e.code}:${e.detail.reason}`;
    return `non-bridge:${String(e)}`;
  }
  return 'resolved';
}

// ---------------------------------------------------------------------------------------------------------------------
describe('icloud: the DAV client makes today\'s Durable Object calls, under the planned renames only', () => {
  it.each(['caldav', 'carddav'] as const)('%s: check before the first request, ok once on the first 2xx, failed on every 401 — call by call', async (service) => {
    const { dav, t } = world();
    const fp = await todaysFp();
    const c = client(t, service);
    await c.propfind(ROOT[service], 0, BODY);
    await c.propfind(ROOT[service], 0, BODY);
    dav.authFailure = true;
    expect(await failure(c.propfind(ROOT[service], 0, BODY))).toBe('upstream_auth_failed');
    expect(await failure(c.propfind(ROOT[service], 0, BODY))).toBe('upstream_auth_failed');
    // Today (D3) the same four requests made exactly these calls, in this order.
    const today = [
      `checkCircuit ${JSON.stringify([fp])}`,
      `noteAppleAuth ${JSON.stringify([service, 'ok', fp])}`,
      `noteAppleAuth ${JSON.stringify([service, 'failed', fp])}`,
      `noteAppleAuth ${JSON.stringify([service, 'failed', fp])}`,
    ];
    expect(calls(t.state)).toEqual(planned(today));
    for (const m of OLD) expect(t.state.callCount(m), m).toBe(0);
    expect(dav.requests).toHaveLength(4);
  });

  it('the breaker the client records into is today\'s: same circuit, same fingerprint, same opening, as the old calls produce', async () => {
    const fp = await todaysFp();
    // Today's calls on one FakeState …
    const old = new FakeState({ now: () => T0 });
    await old.checkCircuit(fp);
    await old.noteAppleAuth('caldav', 'ok', fp);
    for (let i = 0; i < 3; i++) {
      await old.checkCircuit(fp);
      await old.noteAppleAuth('caldav', 'failed', fp);
    }
    // … and the client through the port on another: one success, then three clients each refused with a 401.
    const { dav, t } = world();
    await client(t, 'caldav').propfind(ROOT.caldav, 0, BODY);
    dav.authFailure = true;
    for (let i = 0; i < 3; i++) expect(await failure(client(t, 'caldav').propfind(ROOT.caldav, 0, BODY))).toBe('upstream_auth_failed');
    expect(old.circuit.open).toBe(true);
    expect(t.state.circuit).toEqual(old.circuit);
    expect(t.state.circuitFingerprint).toBe(old.circuitFingerprint);
    expect(calls(t.state)).toEqual(planned(calls(old)));
    // The only stored addition is the icloud health row (D3 never reads it).
    expect(t.state.circuits.get('icloud')).toMatchObject({ lastOkAt: T0, lastErrorCode: 'upstream_auth_failed', lastErrorAt: T0 });
    // Open: the next client is circuit_open with no request, for either DAV service (one icloud breaker, as today).
    const n = dav.requests.length;
    expect(await failure(client(t, 'caldav').propfind(ROOT.caldav, 0, BODY))).toBe('circuit_open');
    expect(await failure(client(t, 'carddav').propfind(ROOT.carddav, 0, BODY))).toBe('circuit_open');
    expect(dav.requests).toHaveLength(n);
  });

  it('a changed credential still closes an open breaker (the check carries the new fingerprint)', async () => {
    const { dav, t } = world();
    t.state.circuit = { open: true, consecutiveFailures: 3, openedAt: 1 };
    t.state.circuitFingerprint = 'old-fingerprint0';
    expect(await client(t, 'caldav').propfind(ROOT.caldav, 0, BODY)).toHaveLength(1);
    expect(dav.requests).toHaveLength(1);
    expect(t.state.circuit.open).toBe(false);
  });

  it('the services build the client for the legacy account with today\'s fingerprint (calendar listing)', async () => {
    const { t } = world();
    const fp = await todaysFp();
    expect(await secretFingerprint(t.env, 'APPLE_APP_PASSWORD')).toBe(fp);
    await createCalendarService(t.deps, t.sctx).listCalendars();
    const circuit = calls(t.state).filter((l) => /^(checkCircuitFor|noteAuthFor) /.test(l));
    expect(circuit).toEqual(planned([`checkCircuit ${JSON.stringify([fp])}`, `noteAppleAuth ${JSON.stringify(['caldav', 'ok', fp])}`]));
    for (const m of OLD) expect(t.state.callCount(m), m).toBe(0);
    // The discovery cache key is today's bare key.
    expect(t.state.calls.filter((c) => c.method === 'cacheGet').map((c) => c.args)).toContainEqual(['dav:caldav']);
  });

  it('the services build the client for the legacy account with today\'s fingerprint (contacts search: circuit and index)', async () => {
    const { dav, t } = world();
    dav.putResource(`${BOOK}P1.vcf`, simpleCard({ uid: 'P1', fn: 'Bob Builder', emails: ['bob@example.org'] }));
    const fp = await todaysFp();
    const page = await createContactsService(t.deps, t.sctx).search({ query: 'bob', limit: 10 });
    expect(page.items.map((s) => s.fullName)).toEqual(['Bob Builder']);
    const circuit = calls(t.state).filter((l) => /^(checkCircuitFor|noteAuthFor) /.test(l));
    expect(circuit).toEqual(planned([`checkCircuit ${JSON.stringify([fp])}`, `noteAppleAuth ${JSON.stringify(['carddav', 'ok', fp])}`]));
    for (const m of OLD) expect(t.state.callCount(m), m).toBe(0);
    const index = t.state.calls.filter((c) => c.method === 'cardIndex2Get' || c.method === 'cardIndex2Apply');
    expect(index.map((c) => [c.method, c.args[0], c.args[1]])).toEqual([['cardIndex2Get', 'icloud', BOOK], ['cardIndex2Apply', 'icloud', BOOK]]);
    // Stored in today's table (the legacy index), nothing in the per-account one.
    expect(t.state.cardIndexCollection).toBe(BOOK);
    expect([...t.state.cardIndex.keys()]).toEqual([`${BOOK}P1.vcf`]);
    expect(t.state.cardIndex2.size).toBe(0);
  });

  it('the contact index reads rows that today\'s method wrote, and today\'s method reads the rows it writes', async () => {
    const { dav, t } = world();
    dav.putResource(`${BOOK}P1.vcf`, simpleCard({ uid: 'P1', fn: 'Person One', emails: ['p1@example.org'] }));
    // The index sync now runs inside the search (the category's syncIndex over the connector).
    const search = () => createContactsService(t.deps, t.sctx).search({ limit: 10 });
    expect((await search()).items).toHaveLength(1);
    expect(dav.requestsFor('REPORT')).toHaveLength(1);
    const legacy = await t.state.cardIndexGet(BOOK);
    expect(legacy.map((e) => e.href)).toEqual([`${BOOK}P1.vcf`]);
    // A second sync sees the row through cardIndex2Get('icloud', …) and fetches nothing.
    expect((await search()).items).toHaveLength(1);
    expect(dav.requestsFor('REPORT')).toHaveLength(1);
    expect(await t.state.cardIndexGet(BOOK)).toEqual(legacy);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
describe('another account gets its own breaker (SEC-90, DAV)', () => {
  it('three 401s for fastmail open only fastmail\'s breaker; icloud keeps working', async () => {
    const { dav, t } = world();
    const fp = await todaysFp();
    dav.authFailure = true;
    for (let i = 0; i < 3; i++) expect(await failure(client(t, 'caldav', 'fastmail').propfind(ROOT.caldav, 0, BODY))).toBe('upstream_auth_failed');
    expect(t.state.calls.filter((c) => c.method === 'checkCircuitFor').map((c) => c.args)).toEqual([['fastmail', fp], ['fastmail', fp], ['fastmail', fp]]);
    expect(t.state.calls.filter((c) => c.method === 'noteAuthFor').map((c) => c.args)).toEqual([['fastmail', 'failed', fp], ['fastmail', 'failed', fp], ['fastmail', 'failed', fp]]);
    expect(t.state.circuits.get('fastmail')?.circuit.open).toBe(true);
    expect(t.state.circuit).toEqual({ open: false, consecutiveFailures: 0, openedAt: null });
    expect(t.state.circuitFingerprint).toBeNull();
    const n = dav.requests.length;
    expect(await failure(client(t, 'caldav', 'fastmail').propfind(ROOT.caldav, 0, BODY))).toBe('circuit_open');
    expect(dav.requests).toHaveLength(n);
    dav.authFailure = false;
    expect(await client(t, 'caldav').propfind(ROOT.caldav, 0, BODY)).toHaveLength(1);
    expect(dav.requests).toHaveLength(n + 1);
  });

  it('an open icloud breaker never blocks another account', async () => {
    const { dav, t } = world();
    t.state.circuit = { open: true, consecutiveFailures: 3, openedAt: 1 };
    t.state.circuitFingerprint = await todaysFp();
    expect(await failure(client(t, 'carddav').propfind(ROOT.carddav, 0, BODY))).toBe('circuit_open');
    expect(dav.requests).toHaveLength(0);
    expect(await client(t, 'carddav', 'fastmail').propfind(ROOT.carddav, 0, BODY)).toHaveLength(1);
    expect(t.state.circuit.open).toBe(true);
    expect(t.state.circuits.get('fastmail')?.circuit).toEqual({ open: false, consecutiveFailures: 0, openedAt: null });
  });
});

// ---------------------------------------------------------------------------------------------------------------------
describe('a missing Durable Object method is internal{state_method_missing}; the client never swallows or remaps it', () => {
  it.each([['absent', without], ['RPC-rejected', rpcMissing]] as const)('checkCircuitFor %s: no request is made', async (_how, mk) => {
    const { dav, t } = world();
    expect(await failure(client(t, 'caldav', LEGACY_ACCOUNT, mk('checkCircuitFor', t.state)).propfind(ROOT.caldav, 0, BODY))).toBe('internal:state_method_missing');
    expect(dav.requests).toHaveLength(0);
  });

  it.each([['absent', without], ['RPC-rejected', rpcMissing]] as const)('noteAuthFor %s: a 2xx and a 401 both fail closed with it (not success, not upstream_auth_failed)', async (_how, mk) => {
    const { dav, t } = world();
    const state = mk('noteAuthFor', t.state);
    expect(await failure(client(t, 'carddav', LEGACY_ACCOUNT, state).propfind(ROOT.carddav, 0, BODY))).toBe('internal:state_method_missing');
    expect(dav.requests).toHaveLength(1);   // not retried
    dav.authFailure = true;
    expect(await failure(client(t, 'carddav', LEGACY_ACCOUNT, state).propfind(ROOT.carddav, 0, BODY))).toBe('internal:state_method_missing');
    expect(dav.requests).toHaveLength(2);
  });

  it('it reaches the service caller unchanged (calendar listing)', async () => {
    const base = new FakeState({ now: () => T0 });
    const { dav, t } = world(base);
    const deps = { ...t.deps, state: without('checkCircuitFor', base) };
    expect(await failure(createCalendarService(deps, t.sctx).listCalendars())).toBe('internal:state_method_missing');
    expect(dav.requests).toHaveLength(0);
  });

  it('a missing cardIndex2Get / cardIndex2Apply propagates out of the index sync', async () => {
    for (const m of ['cardIndex2Get', 'cardIndex2Apply'] as const) {
      const base = new FakeState({ now: () => T0 });
      const { dav, t } = world(base);
      dav.putResource(`${BOOK}P1.vcf`, simpleCard({ uid: 'P1', fn: 'Person One', emails: ['p1@example.org'] }));
      const state = without(m, base);
      const svc = createContactsService({ ...t.deps, state }, t.sctx);
      expect(await failure(svc.search({ limit: 10 })), m).toBe('internal:state_method_missing');
    }
  });

  it('contrast — any other failure keeps today\'s mapping: a failed check is plain internal (no request), a failed note is ignored', async () => {
    const { dav, t } = world();
    t.state.failNext('checkCircuitFor', 1);
    expect(await failure(client(t, 'caldav').propfind(ROOT.caldav, 0, BODY))).toBe('internal');
    expect(dav.requests).toHaveLength(0);
    t.state.failNext('noteAuthFor', 1);
    expect(await client(t, 'caldav').propfind(ROOT.caldav, 0, BODY)).toHaveLength(1);
    dav.authFailure = true;
    t.state.failNext('noteAuthFor', 1);
    expect(await failure(client(t, 'caldav').propfind(ROOT.caldav, 0, BODY))).toBe('upstream_auth_failed');
  });

  it('the client\'s own handling of a port: BridgeErrors pass through, anything else is internal (check) or ignored (note)', async () => {
    const { dav, t } = world();
    const mk = (circuit: DavCircuit): DavClient => new DavClient({ egress: t.egress, service: 'caldav', circuit, log: t.log, sctx: t.sctx });
    const missing = new BridgeError('internal', { reason: 'state_method_missing' });
    expect(await failure(mk({ check: async () => { throw missing; }, note: async () => undefined }).propfind(ROOT.caldav, 0, BODY))).toBe('internal:state_method_missing');
    expect(await failure(mk({ check: async () => { throw new BridgeError('circuit_open'); }, note: async () => undefined }).propfind(ROOT.caldav, 0, BODY))).toBe('circuit_open');
    expect(await failure(mk({ check: async () => { throw new Error('boom'); }, note: async () => undefined }).propfind(ROOT.caldav, 0, BODY))).toBe('internal');
    expect(dav.requests).toHaveLength(0);
    const notes: string[] = [];
    expect(await mk({ check: async () => 'fp', note: async (o, fp) => { notes.push(`${o}:${fp}`); throw new Error('boom'); } }).propfind(ROOT.caldav, 0, BODY)).toHaveLength(1);
    expect(notes).toEqual(['ok:fp']);
    expect(await failure(mk({ check: async () => 'fp', note: async () => { throw missing; } }).propfind(ROOT.caldav, 0, BODY))).toBe('internal:state_method_missing');
  });
});

describe('S5a: the breaker of an account at another provider', () => {
  it('is that account\'s own: its fingerprint and its row, apart from iCloud\'s', async () => {
    const s = new FakeState({ now: () => T0 });
    const work = davCircuitPort(s, 'work', async () => 'fp-work');
    for (let i = 0; i < 3; i++) await work.note('failed', 'fp-work');
    await expect(work.check()).rejects.toMatchObject({ code: 'circuit_open' });
    await expect(davCircuitPort(s, LEGACY_ACCOUNT, async () => 'fp-icloud').check()).resolves.toBe('fp-icloud');
    // A new password (another fingerprint) closes it.
    await expect(davCircuitPort(s, 'work', async () => 'fp-new').check()).resolves.toBe('fp-new');
  });

  it('a password that is not there is said as `disabled`, not turned into internal', async () => {
    const s = new FakeState({ now: () => T0 });
    const port = davCircuitPort(s, 'work', async () => { throw new BridgeError('disabled', { reason: 'account_password_missing' }); });
    await expect(port.check()).rejects.toMatchObject({ code: 'disabled', detail: { reason: 'account_password_missing' } });
    expect(s.calls).toEqual([]);
  });
});
