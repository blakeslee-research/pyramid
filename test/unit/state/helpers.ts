// Shared harness for the state suites: every behavioural assertion runs against BOTH the real
// BridgeState Durable Object (on workerd, through its RPC stub) and FakeState, which every other
// workstream tests against. Any divergence fails one of the two variants.
import { runDurableObjectAlarm, runInDurableObject } from 'cloudflare:test';
import { env } from 'cloudflare:workers';
import { describe, expect } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import type { BridgeStateApi, StoredCredential } from '../../../src/core/state';
import type { BridgeState } from '../../../src/state/bridge-state';
import { FakeClock, FakeState } from '../../fakes/fake-state';

export type Impl = 'real' | 'fake';

export interface Subject {
  impl: Impl;
  /** The API under test: the RPC stub (real) or the fake. */
  state: BridgeStateApi;
  /** Controls every expiry decision of `state`. */
  clock: FakeClock;
  /** Real only: the Durable Object stub. */
  stub: DurableObjectStub<BridgeState> | null;
  /**
   * Runs `fn` against the API without RPC overhead: inside the Durable Object on the instance itself
   * (same code path, minus the RPC hop), or directly on the fake. For bulk seeding (thousands of calls).
   */
  direct<R>(fn: (api: BridgeStateApi) => Promise<R>): Promise<R>;
}

/**
 * Time seam: the real object reads time from its `clock` own property (DESIGN §6.6 names no seam;
 * this is the smallest one that leaves production behaviour unchanged). Only code holding the
 * instance — i.e. a test inside `runInDurableObject` — can replace it.
 */
function setClock(instance: BridgeState, now: () => number): void {
  (instance as unknown as { clock: () => number }).clock = now;
}

/** A fresh, empty real Durable Object (unique id) whose clock is `clock`. */
export async function makeReal(clock: FakeClock = new FakeClock()): Promise<Subject> {
  const stub = env.STATE.get(env.STATE.newUniqueId());
  await runInDurableObject(stub, (instance) => setClock(instance, clock.now));
  return {
    impl: 'real',
    state: stub as unknown as BridgeStateApi,
    clock,
    stub,
    direct: (fn) => runInDurableObject(stub, (instance) => fn(instance)),
  };
}

/**
 * Real only: evictDurableObject discards the instance, and with it the clock installed by makeReal (the next call
 * builds a new instance on the wall clock). Re-install the subject's clock on the new instance.
 */
export async function reinstallClock(s: Subject): Promise<void> {
  if (s.stub === null) return;
  await runInDurableObject(s.stub, (instance) => setClock(instance, s.clock.now));
}

export function makeFake(clock: FakeClock = new FakeClock()): Subject {
  const fake = new FakeState({ now: clock.now });
  return { impl: 'fake', state: fake, clock, stub: null, direct: (fn) => fn(fake) };
}

/** Declares the suite `body` once for the real object and once for the fake. */
export function describeBoth(name: string, body: (make: () => Promise<Subject>) => void): void {
  describe.each(['real', 'fake'] as const)(`${name} [%s]`, (impl) => {
    body(() => (impl === 'real' ? makeReal() : Promise.resolve(makeFake())));
  });
}

/** Argument violations reject with a plain Error (not a BridgeError) naming the argument. */
export async function expectInvalid(p: Promise<unknown>): Promise<void> {
  const e: unknown = await p.then(() => undefined, (err: unknown) => err);
  expect(e, 'expected an argument violation').toBeInstanceOf(Error);
  expect(e).not.toBeInstanceOf(BridgeError);
  expect((e as Error).message).toMatch(/invalid argument/);
}

/** Real only: runs a read-only SQL query inside the object (white-box checks of storage). */
export function sql<T extends Record<string, SqlStorageValue>>(s: Subject, query: string, ...bindings: unknown[]): Promise<T[]> {
  if (s.stub === null) throw new Error('sql() needs the real object');
  return runInDurableObject(s.stub, (_instance, st) => st.storage.sql.exec<T>(query, ...bindings).toArray());
}

/** Real only: row count of a table. */
export async function count(s: Subject, table: string): Promise<number> {
  const [r] = await sql<{ n: number }>(s, `SELECT count(*) AS n FROM ${table}`);
  return r?.n ?? 0;
}

/** Real only: runs the scheduled alarm now; true when one was scheduled. */
export function runAlarm(s: Subject): Promise<boolean> {
  if (s.stub === null) throw new Error('runAlarm() needs the real object');
  return runDurableObjectAlarm(s.stub);
}

/**
 * White-box bulk seeding of `n` audit rows dated `at` (cids 'seed-0' … oldest first), on either variant, for the
 * storage-bound tests (100,000 rows through the API would take minutes).
 */
export async function seedAudit(s: Subject, n: number, at: number): Promise<void> {
  if (s.stub === null) {
    const fake = s.state as FakeState;
    for (let i = 0; i < n; i++) fake.audit.push({ at, cid: `seed-${i}`, tool: 'mail_update', outcome: 'ok', targets: [], decision: null });
    return;
  }
  await runInDurableObject(s.stub, (_instance, st) => {
    st.storage.sql.exec(`WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM c WHERE i + 1 < ?)
      INSERT INTO audit (at, cid, tool, outcome, targets, decision) SELECT ?, 'seed-' || i, 'mail_update', 'ok', '[]', NULL FROM c`, n, at);
  });
}

/** Whether an audit row with this cid is stored (either variant). */
export async function hasAuditCid(s: Subject, cid: string): Promise<boolean> {
  if (s.stub === null) return (s.state as FakeState).audit.some((e) => e.cid === cid);
  return (await sql<{ n: number }>(s, 'SELECT count(*) AS n FROM audit WHERE cid = ?', cid))[0]!.n > 0;
}

/** White-box: one stored backup (id 999,999, dated `at`, empty body) whose recorded size is `bytes` (either variant). */
export async function seedBackupBytes(s: Subject, bytes: number, at: number): Promise<void> {
  if (s.stub === null) {
    (s.state as FakeState).backups.push({ meta: { id: 999_999, at, cid: 'seed', kind: 'event', target: 'e1.seed', op: 'update', bytes }, body: '' });
    return;
  }
  await sql(s, `INSERT INTO backups (id, at, cid, kind, target, op, bytes) VALUES (999999, ?, 'seed', 'event', 'e1.seed', 'update', ?)`, at, bytes);
}

let credSeq = 0;
/** A valid StoredCredential. */
export function credential(over: Partial<StoredCredential> = {}): StoredCredential {
  credSeq++;
  return {
    id: `cred-${credSeq}`,
    publicKey: new Uint8Array([0xa5, 1, 2, 3, credSeq & 0xff]),
    counter: 0,
    transports: ['internal', 'hybrid'],
    name: `Passkey ${credSeq}`,
    createdAt: Date.UTC(2026, 10, 1),
    lastUsedAt: null,
    ...over,
  };
}

/** Exactly `n` of the results are true. */
export function expectExactlyTrue(results: boolean[], n: number): void {
  expect(results.filter((x) => x).length).toBe(n);
}

export const MIN = 60_000;
export const HOUR = 3_600_000;
export const DAY = 86_400_000;
