// The D3 rollback rehearsal on REAL Durable Object storage (GATEWAY-DESIGN §13.3, SEC-91): one store opened in turn by
// the frozen D2 code (test/fixtures/bridge-state-d2.ts, three migrations) and by the current code (the current schema
// version, SCHEMA_VERSION).
//
// Technique: `runInDurableObject` hands us the object's own storage, on which `new BridgeStateD2(state, env)` runs the
// D2 constructor (its migrateSchema) exactly as a rolled-back deployment would; `evictDurableObject` makes the next call
// construct the current class. A fresh object is built by the current class (at the current schema version), so a
// D2-era store is made by dropping every table first and letting the D2 constructor build schema v3 from empty, as it
// did in production.
import { evictDurableObject, runInDurableObject } from 'cloudflare:test';
import { env } from 'cloudflare:workers';
import { describe, expect, it } from 'vitest';
import type { Env } from '../../../src/core/env';
import type { AuditEntry, BridgeStateApi, CardIndexEntry, StoredCredential } from '../../../src/core/state';
import { MIGRATIONS, migrateSchema, SCHEMA_VERSION, type BridgeState, type MigrationStep } from '../../../src/state/bridge-state';
import { FakeClock } from '../../fakes/fake-state';
import { BridgeStateD2 } from '../../fixtures/bridge-state-d2';
import { credential, DAY, makeReal, MIN, reinstallClock, type Subject } from './helpers';

type Row = Record<string, SqlStorageValue>;
type Dump = Record<string, Row[]>;
/** The API both classes share: every method that existed at D2. */
type D2Api = Omit<BridgeStateApi, 'checkCircuitFor' | 'noteAuthFor' | 'resetCircuitFor' | 'healthFor' | 'linkGet' | 'linkPut' | 'linkRotate'
  | 'linkDelete' | 'linkList' | 'cardIndex2Get' | 'cardIndex2Apply'> & { alarm(): Promise<void> };

const V3_TABLES = ['audit', 'backup_chunks', 'backups', 'cache', 'card_index', 'challenges', 'claims', 'control', 'credentials', 'idem',
  'leases', 'linked_accounts', 'lockout_failures', 'lockouts', 'quotas', 'schema_meta', 'sessions'];
const V4_TABLES = ['card_index2', 'circuits', 'cursors', 'grant_views', 'links'];
const V6_TABLES = ['sealed_secrets', 'settings_revs'];
const SEALED = `s1.${'A'.repeat(16)}.${'B'.repeat(40)}`;
const SEALED_2 = `s1.${'C'.repeat(16)}.${'D'.repeat(40)}`;
const COL = '/123/carddavhome/card/';
const ICS = 'BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n';
const entry = (href: string, etag = '"e1"'): CardIndexEntry => ({ href, etag, summaryJson: '{"v":1}' });

/** [name, type, notnull, dflt_value, pk] of every column, in order: the exact shape the v4 statements create. */
const V4_COLUMNS: Record<string, [string, string, number, string | null, number][]> = {
  circuits: [['account', 'TEXT', 0, null, 1], ['open', 'INTEGER', 1, '0', 0], ['failures', 'INTEGER', 1, '0', 0], ['opened_at', 'INTEGER', 0, null, 0],
    ['fp', 'TEXT', 0, null, 0], ['last_ok_at', 'INTEGER', 0, null, 0], ['last_error_code', 'TEXT', 0, null, 0], ['last_error_at', 'INTEGER', 0, null, 0]],
  links: [['account', 'TEXT', 0, null, 1], ['provider', 'TEXT', 1, null, 0], ['address', 'TEXT', 1, null, 0], ['sealed', 'TEXT', 1, null, 0],
    ['link_id', 'TEXT', 1, null, 0], ['scopes', 'TEXT', 1, null, 0], ['linked_at', 'INTEGER', 1, null, 0], ['updated_at', 'INTEGER', 1, null, 0]],
  card_index2: [['account', 'TEXT', 1, null, 1], ['collection', 'TEXT', 1, null, 2], ['href', 'TEXT', 1, null, 3], ['etag', 'TEXT', 1, null, 0],
    ['summary_json', 'TEXT', 1, null, 0]],
  cursors: [['handle', 'TEXT', 0, null, 1], ['grant_id', 'TEXT', 1, null, 0], ['tool', 'TEXT', 1, null, 0], ['qhash', 'TEXT', 1, null, 0],
    ['state', 'TEXT', 1, null, 0], ['expires_at', 'INTEGER', 1, null, 0]],
  grant_views: [['grant_id', 'TEXT', 1, null, 1], ['config_hash', 'TEXT', 1, null, 2], ['view_json', 'TEXT', 1, null, 0],
    ['widened', 'INTEGER', 1, '0', 0], ['computed_at', 'INTEGER', 1, null, 0]],
};

// ----- helpers ---------------------------------------------------------------------------------------------------------

function setClock(o: object, now: () => number): void {
  (o as { clock: () => number }).clock = now;
}

/** Every user table in sqlite_master (not SQLite's own `sqlite_*` nor Cloudflare's `_cf_*`), by name. */
function tables(st: DurableObjectState): string[] {
  return st.storage.sql.exec<{ name: string }>(`SELECT name FROM sqlite_master WHERE type = 'table'
    AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' AND name NOT LIKE '\\_cf\\_%' ESCAPE '\\' ORDER BY name`).toArray().map((r) => r.name);
}

function columns(st: DurableObjectState, table: string): [string, string, number, string | null, number][] {
  return st.storage.sql.exec<{ name: string; type: string; notnull: number; dflt_value: string | null; pk: number }>(
    'SELECT name, type, "notnull", dflt_value, pk FROM pragma_table_info(?) ORDER BY cid', table).toArray()
    .map((c) => [c.name, c.type, c.notnull, c.dflt_value, c.pk]);
}

/** Every table listed in sqlite_master, each ordered by its primary key (BLOBs as hex). */
function dump(st: DurableObjectState): Dump {
  const out: Dump = {};
  for (const t of tables(st)) {
    const pk = st.storage.sql.exec<{ name: string }>('SELECT name FROM pragma_table_info(?) WHERE pk > 0 ORDER BY pk', t).toArray().map((c) => c.name);
    out[t] = st.storage.sql.exec<Row>(`SELECT * FROM "${t}" ORDER BY ${pk.length > 0 ? pk.map((c) => `"${c}"`).join(', ') : 'rowid'}`).toArray()
      .map((r) => Object.fromEntries(Object.entries(r).map(([k, v]) => [k, v instanceof ArrayBuffer ? `blob:${[...new Uint8Array(v)].map((b) => b.toString(16).padStart(2, '0')).join('')}` : v])));
  }
  return out;
}

/** The dump as the D2 schema sees it: no v4 or v6 tables, no `account` column (each one asserted NULL first), no v5
 *  `control.mail_remove_to` column (asserted 'archive' first: nothing in this file sets it), no schema_meta. */
function asD2(d: Dump, nullAccountsOnly = true): Dump {
  const out: Dump = {};
  for (const [t, rows] of Object.entries(d)) {
    if (V4_TABLES.includes(t) || V6_TABLES.includes(t) || t === 'schema_meta') continue;
    out[t] = rows.map((r) => {
      if (t === 'control' && 'mail_remove_to' in r) {
        expect(r.mail_remove_to, 'control.mail_remove_to').toBe('archive');
        const { mail_remove_to: _m, ...rest } = r;
        return rest;
      }
      if (!('account' in r) || !(t === 'audit' || t === 'backups')) return r;
      if (nullAccountsOnly) expect(r.account, `${t}.account`).toBeNull();
      const { account: _a, ...rest } = r;
      return rest;
    });
  }
  return out;
}

/** Drops every table, so the next constructor builds its schema from an empty store. */
function emptyStore(st: DurableObjectState): void {
  for (const t of tables(st)) st.storage.sql.exec(`DROP TABLE "${t}"`);
  expect(tables(st)).toEqual([]);
}

function meta(st: DurableObjectState): Row[] {
  return st.storage.sql.exec<Row>('SELECT k, v FROM schema_meta ORDER BY k').toArray();
}

/** Wraps SqlStorage to record every statement and the rows each one wrote (as migration-compat.test.ts does). */
function recording(sql: SqlStorage): { sql: SqlStorage; statements: string[]; rowsWritten: () => number } {
  const statements: string[] = [];
  const cursors: SqlStorageCursor<Row>[] = [];
  const proxy = {
    exec: (query: string, ...bindings: unknown[]) => {
      statements.push(query);
      const c = sql.exec(query, ...bindings);
      cursors.push(c);
      return c;
    },
  } as unknown as SqlStorage;
  return { sql: proxy, statements, rowsWritten: () => cursors.reduce((n, c) => n + c.rowsWritten, 0) };
}

/**
 * The D2 code opening this object's storage (its constructor runs migrateSchema with the three D2 migrations). With
 * `sql`, the instance is built while `storage.sql` reads as `sql` (an own property shadowing the runtime's getter, removed
 * again at once): the constructor and every later call of that instance go through `sql`. (workerd refuses a Proxy as
 * the DurableObjectState, so the state itself cannot be wrapped.)
 */
function openD2(st: DurableObjectState, clock: FakeClock, sql?: SqlStorage): BridgeStateD2 {
  const own = Object.getOwnPropertyDescriptor(st.storage, 'sql');
  if (sql !== undefined) Object.defineProperty(st.storage, 'sql', { value: sql, configurable: true });
  try {
    const d2 = new BridgeStateD2(st, env as unknown as Env);
    setClock(d2, clock.now);
    return d2;
  } finally {
    if (sql !== undefined) {
      if (own !== undefined) Object.defineProperty(st.storage, 'sql', own);
      else delete (st.storage as unknown as { sql?: SqlStorage }).sql;
      expect(st.storage.sql).not.toBe(sql);
    }
  }
}

function inObject<R>(s: Subject, fn: (st: DurableObjectState, current: BridgeState) => R | Promise<R>): Promise<R> {
  return runInDurableObject(s.stub!, (instance, st) => fn(st, instance));
}

/** A fresh object whose store the D2 code built (schema v3), as on the live deployment before D3. */
async function d2Store(clock = new FakeClock()): Promise<Subject> {
  const s = await makeReal(clock);
  await inObject(s, (st) => {
    emptyStore(st);
    openD2(st, clock);
    expect(meta(st)).toEqual([{ k: 'version', v: 3 }]);
    expect(tables(st)).toEqual(V3_TABLES);
  });
  return s;
}

/** Evicts the instance, so the next call constructs the CURRENT class on the same storage (and re-installs the clock). */
async function reopenCurrent(s: Subject): Promise<void> {
  await evictDurableObject(s.stub!);
  await reinstallClock(s);
}

async function settle<T>(p: Promise<T>): Promise<T | { error: string }> {
  return p.then((v) => v, (e: unknown) => ({ error: String((e as Error).message) }));
}

const AUDIT = (cid: string): Omit<AuditEntry, 'at'> => ({ cid, tool: 'contacts_update', outcome: 'ok', targets: ['k1.x'], decision: null });

/** D2-era writes covering every kind of row: passkey, session, client id, bare quota keys, lease, idempotency, cache, contact
 *  index, audit, backup, claim. Returns what the D2 code read back. */
async function d2Writes(d2: D2Api, cred: StoredCredential): Promise<Record<string, unknown>> {
  expect(await d2.enrollCredential({ mode: 'setup', setupHash: 'setup-hash', credential: cred })).toEqual({ ok: true, replaced: 0 });
  await d2.createSession('tok-hash', 'csrf-hash', 3600);
  await d2.setOAuthClientId('client-1');
  expect((await d2.consumeQuota('send', 1, 25, 'utc-day')).used).toBe(1);
  expect((await d2.consumeQuota('imap-logins', 1, 20, 'minute')).used).toBe(1);
  expect((await d2.countQuota('drafts', 2)).used).toBe(2);
  expect(await d2.acquireLease('imap', 'holder-1', 150_000, 2)).toEqual({ granted: true });
  expect(await d2.idemBegin('mail_send:k1', 'mail_send', 'fp')).toEqual({ state: 'new' });
  await d2.idemFinish('mail_send:k1', 'done', '{"ok":true}');
  await d2.cachePut('mail:folders', '["INBOX"]', 600);
  await d2.cardIndexApply(COL, [entry(`${COL}A.vcf`), entry(`${COL}B.vcf`)], []);
  await d2.recordAudit(AUDIT('audit-d2'));
  const backupId = await d2.putBackup({ cid: 'backup-d2', kind: 'contact', target: 'k1.x', op: 'update', body: 'BEGIN:VCARD' });
  expect(await d2.claimOnce('authcode', 'code-1', 600)).toBe(true);
  return {
    credentials: await d2.listCredentials(), session: await d2.getSession('tok-hash'), control: await d2.getControl(),
    audit: await d2.listAudit(100), backup: await d2.getBackup(backupId), backups: await d2.listBackups(100),
    cache: await d2.cacheGet('mail:folders'), index: await d2.cardIndexGet(COL), backupId,
  };
}

// ----- the rehearsal -------------------------------------------------------------------------------------------------------

describe('D2 -> D3 -> D2 -> D3 on one store (SEC-91, GATEWAY-DESIGN §13.3)', () => {
  it('(a) D2 builds v3 and writes; (b) D3 opens it; (c) D2 reopens the v4 store; (d) D3 reopens again', async () => {
    const clock = new FakeClock();
    const s = await d2Store(clock);
    const cred = credential();

    // (a) The D2 code on its own v3 store.
    const a = await inObject(s, async (st) => {
      const d2 = openD2(st, clock);
      const reads = await d2Writes(d2 as unknown as D2Api, cred);
      expect(await d2.storageStats()).toMatchObject({ schemaVersion: 3, minReader: 3, codeVersion: 3 });
      return { reads, dump: dump(st) };
    });
    expect(Object.keys(a.dump)).toEqual(V3_TABLES);

    // (b) The current code opens it: v4 runs once, additively.
    await reopenCurrent(s);
    const b = await inObject(s, (st) => {
      expect(meta(st)).toEqual([{ k: 'min_reader', v: 3 }, { k: 'version', v: SCHEMA_VERSION }]);
      expect(tables(st)).toEqual([...V3_TABLES, ...V4_TABLES, ...V6_TABLES].sort());
      for (const [t, cols] of Object.entries(V4_COLUMNS)) expect(columns(st, t), t).toEqual(cols);
      expect(st.storage.sql.exec(`SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'cursors_exp'`).toArray()).toHaveLength(1);
      expect(columns(st, 'audit').at(-1)).toEqual(['account', 'TEXT', 0, null, 0]);
      expect(columns(st, 'backups').at(-1)).toEqual(['account', 'TEXT', 0, null, 0]);
      const d = dump(st);
      for (const t of [...V4_TABLES, ...V6_TABLES]) expect(d[t], t).toEqual([]);
      // Every pre-existing table is exactly as D2 left it, apart from the added NULL account column.
      expect(asD2(d)).toEqual(asD2(a.dump));
      return d;
    });
    const st = s.state;
    expect(await st.listCredentials()).toEqual(a.reads.credentials);
    expect(await st.getSession('tok-hash')).toEqual(a.reads.session);
    expect(await st.getControl()).toEqual(a.reads.control);
    expect(await st.consumeQuota('send', 0, 25, 'utc-day')).toMatchObject({ used: 1 });
    expect(await st.countQuota('drafts', 0)).toEqual({ used: 2 });
    expect(await st.listAudit(100)).toEqual(a.reads.audit);
    expect(await st.listBackups(100)).toEqual(a.reads.backups);
    expect(await st.getBackup(a.reads.backupId as number)).toEqual(a.reads.backup);
    expect(await st.cacheGet('mail:folders')).toBe(a.reads.cache);
    expect(await st.cardIndexGet(COL)).toEqual(a.reads.index);
    expect(await st.claimOnce('authcode', 'code-1', 600)).toBe(false);
    expect(await st.storageStats()).toMatchObject({ schemaVersion: SCHEMA_VERSION, minReader: 3, codeVersion: SCHEMA_VERSION });
    // Passkey paths of the current code on the migrated store.
    await st.updateCredentialUse(cred.id, 7);
    const cred2 = credential();
    expect(await st.enrollCredential({ mode: 'add', credential: cred2 })).toEqual({ ok: true, replaced: 0 });
    expect((await st.listCredentials()).map((c) => [c.id, c.counter])).toEqual([[cred.id, 7], [cred2.id, 0]]);
    // The current code writes v4 rows too, for (c) and (d).
    await st.recordAudit({ ...AUDIT('audit-d3'), account: 'gmail' });
    await st.putBackup({ cid: 'backup-d3', kind: 'event', target: 'e1.y', op: 'delete', body: ICS, account: 'm365' });
    await st.noteAuthFor('m365', 'failed', 'fp-m');
    await st.noteAuthFor('icloud', 'ok', 'fp-i');
    const link = await st.linkPut('gmail', 'google', 'owner@corp.example', SEALED, ['openid']);
    await st.cardIndex2Apply('gmail', COL, [entry(`${COL}G.vcf`)], []);
    void b;

    // (c) The D2 code (a one-step rollback) reopens the v4 store: it executes and writes nothing to schema_meta, and every
    // D2 read and write path still works against the altered tables.
    clock.advance(MIN);
    const c = await inObject(s, async (sto, current) => {
      const before = dump(sto);
      const rec = recording(sto.storage.sql);
      const d2 = openD2(sto, clock, rec.sql);
      expect(rec.statements).toEqual(['CREATE TABLE IF NOT EXISTS schema_meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL)',
        `SELECT k, v FROM schema_meta WHERE k IN ('version', 'min_reader')`]);
      expect(rec.rowsWritten()).toBe(0);
      expect(dump(sto)).toEqual(before);
      const api = d2 as unknown as D2Api;
      expect(await api.storageStats()).toMatchObject({ schemaVersion: SCHEMA_VERSION, minReader: 3, codeVersion: 3 });
      expect((await api.listCredentials()).map((c2) => c2.id)).toEqual([cred.id, cred2.id]);
      await api.updateCredentialUse(cred2.id, 3);
      const cred3 = credential();
      expect(await api.enrollCredential({ mode: 'add', credential: cred3 })).toEqual({ ok: true, replaced: 0 });
      expect(await api.deleteCredential(cred3.id)).toBe(true);
      expect(await api.getSession('tok-hash')).toEqual(a.reads.session);
      await api.createSession('tok-2', 'csrf-2', 3600);
      expect(await api.getEnrollment()).toMatchObject({ hasCredentials: true, consumedSetupHash: 'setup-hash' });
      expect((await api.consumeQuota('send', 1, 25, 'utc-day')).used).toBe(2);
      expect(await api.consumeQuotas([{ key: 'drafts', amount: 1, limit: null }, { key: 'send', amount: 1, limit: 25 }])).toEqual({ allowed: true, used: [3, 3] });
      expect(await api.acquireLease('imap', 'holder-2', 150_000, 2)).toEqual({ granted: true });
      expect(await api.acquireLease('imap', 'holder-3', 150_000, 2)).toMatchObject({ granted: false });
      await api.releaseLease('imap', 'holder-2');
      expect(await api.idemBegin('mail_send:k1', 'mail_send', 'fp')).toEqual({ state: 'done', resultJson: '{"ok":true}' });
      expect(await api.cacheGet('mail:folders')).toBe('["INBOX"]');
      await api.cachePut('dav:caldav', '{}', 600);
      await api.cardIndexApply(COL, [entry(`${COL}C.vcf`)], [`${COL}A.vcf`]);
      expect((await api.cardIndexGet(COL)).map((e) => e.href)).toEqual([`${COL}B.vcf`, `${COL}C.vcf`]);
      await api.recordAudit(AUDIT('audit-rollback'));
      const backupId = await api.putBackup({ cid: 'backup-rollback', kind: 'event', target: 'e1.z', op: 'update', body: ICS });
      expect(await api.claimUse('owner-action', 'tok', 600)).toBe(true);
      expect(await api.claimOnce('authcode', 'code-2', 600)).toBe(true);
      await api.noteAppleAuth('imap', 'failed', 'fp-i');
      expect(await api.checkCircuit('fp-i')).toMatchObject({ consecutiveFailures: 1 });
      const legacy = await api.linkedPut('m365', 'legacy@work.example', SEALED_2);
      expect(await api.linkedRotate('m365', legacy.linkId, SEALED)).toBe(true);
      expect(typeof (await api.getChallengeKey())).toBe('string');
      await api.armConnect(clock.now() + MIN);
      expect((await api.takeConnectArmForGrant()).armed).toBe(true);
      await api.alarm();
      // Nothing D2 did touched schema_meta beyond reading it.
      for (const q of rec.statements.filter((x) => x.includes('schema_meta'))) expect(q).toMatch(/^(CREATE TABLE IF NOT EXISTS schema_meta|SELECT )/);
      expect(meta(sto)).toEqual([{ k: 'min_reader', v: 3 }, { k: 'version', v: SCHEMA_VERSION }]);
      // Rows D2 wrote carry a NULL account, and the current code reads them identically.
      expect(sto.storage.sql.exec(`SELECT account FROM audit WHERE cid = 'audit-rollback'`).toArray()).toEqual([{ account: null }]);
      expect(sto.storage.sql.exec('SELECT account FROM backups WHERE id = ?', backupId).toArray()).toEqual([{ account: null }]);
      const strip = (l: AuditEntry[]): AuditEntry[] => l.map(({ account: _x, ...e }) => e);
      expect(strip(await current.listAudit(100))).toEqual(await api.listAudit(100));
      expect((await current.listAudit(100)).find((e) => e.cid === 'audit-rollback')).toEqual((await api.listAudit(100)).find((e) => e.cid === 'audit-rollback'));
      expect(await current.getBackup(backupId)).toEqual(await api.getBackup(backupId));
      expect((await current.listBackups(100)).filter((m) => m.account === undefined)).toEqual((await api.listBackups(100)).filter((m) => m.cid !== 'backup-d3'));
      expect(await current.listCredentials()).toEqual(await api.listCredentials());
      expect(await current.getControl()).toEqual(await api.getControl());
      expect(await current.linkedList()).toEqual(await api.linkedList());
      expect(await current.cardIndexGet(COL)).toEqual(await api.cardIndexGet(COL));
      // The v4 rows the current code wrote are untouched by the D2 code.
      expect(asD2(dump(sto), false)).not.toHaveProperty('links');
      expect(dump(sto).links).toEqual(before.links);
      expect(dump(sto).card_index2).toEqual(before.card_index2);
      expect(dump(sto).circuits).toEqual(before.circuits);
      return { dump: dump(sto), backupId };
    });

    // (d) The current code reopens: equal version, nothing runs, nothing is lost or rewritten.
    await inObject(s, (sto) => {
      const r = recording(sto.storage.sql);
      sto.storage.transactionSync(() => migrateSchema(r.sql, MIGRATIONS));
      expect(r.statements).toHaveLength(2);
      expect(r.rowsWritten()).toBe(0);
    });
    await reopenCurrent(s);
    await inObject(s, (sto) => {
      expect(dump(sto)).toEqual(c.dump);
      expect(meta(sto)).toEqual([{ k: 'min_reader', v: 3 }, { k: 'version', v: SCHEMA_VERSION }]);
    });
    expect((await st.listAudit(100)).map((e) => [e.cid, e.account])).toEqual([['audit-rollback', undefined], ['audit-d3', 'gmail'], ['audit-d2', undefined]]);
    expect(await st.getBackup(c.backupId)).toMatchObject({ meta: { cid: 'backup-rollback' }, body: ICS });
    expect((await st.healthFor(['m365', 'icloud'])).map((h) => [h.circuit.consecutiveFailures, h.lastErrorCode, h.lastOkAt])).toEqual([
      [1, 'upstream_auth_failed', null], [1, null, expect.any(Number)],
    ]);
    expect(await st.linkGet('gmail')).toMatchObject({ linkId: link.linkId, sealed: SEALED });
    expect(await st.cardIndex2Get('gmail', COL)).toEqual([entry(`${COL}G.vcf`)]);
    expect(await st.linkedGet('m365')).toMatchObject({ address: 'legacy@work.example', sealed: SEALED });
    expect(await st.getSession('tok-2')).not.toBeNull();
    expect(await st.storageStats()).toMatchObject({ schemaVersion: SCHEMA_VERSION, minReader: 3, codeVersion: SCHEMA_VERSION });
  });

  it('(e) a version row forced back to 3 under the v4 objects: v4 re-runs cleanly and every v4 row survives', async () => {
    const s = await makeReal();
    await s.state.noteAuthFor('m365', 'failed', 'fp');
    const link = await s.state.linkPut('gmail', 'google', 'owner@corp.example', SEALED, ['openid']);
    await s.state.cardIndex2Apply('gmail', COL, [entry(`${COL}G.vcf`)], []);
    await s.state.recordAudit({ ...AUDIT('a'), account: 'm365' });
    const before = await inObject(s, (st) => {
      st.storage.sql.exec(`UPDATE schema_meta SET v = 3 WHERE k = 'version'`);
      return dump(st);
    });
    // Simulated first, under a recording wrapper: only the re-runnable v4 steps run (no ALTER: the columns exist).
    await inObject(s, (st) => {
      const r = recording(st.storage.sql);
      st.storage.transactionSync(() => migrateSchema(r.sql, MIGRATIONS));
      const rerun = (steps: readonly MigrationStep[]): string[] =>
        steps.flatMap((step: MigrationStep) => typeof step === 'string' ? [step] : 'checkTable' in step ? [
          `SELECT 1 AS x FROM sqlite_master WHERE type = 'table' AND name = ?`,
          'SELECT name, type, "notnull", dflt_value, pk FROM pragma_table_info(?) ORDER BY cid',
        ] : ['SELECT 1 AS x FROM pragma_table_info(?) WHERE name = ?']);
      const expected = rerun(MIGRATIONS.slice(3).flat());
      expect(r.statements.slice(2, -1)).toEqual(expected);
      // Every migration above the forced version re-runs, in order: the v4, v5 and v6 steps (and nothing else).
      expect(r.statements.slice(2, -1)).toEqual([...rerun(MIGRATIONS[3]!), ...rerun(MIGRATIONS[4]!), ...rerun(MIGRATIONS[5]!)]);
      expect(SCHEMA_VERSION).toBe(6);
      expect(meta(st)).toEqual([{ k: 'min_reader', v: 3 }, { k: 'version', v: SCHEMA_VERSION }]);
      st.storage.sql.exec(`UPDATE schema_meta SET v = 3 WHERE k = 'version'`);
    });
    // Then through the real constructor.
    await reopenCurrent(s);
    await inObject(s, (st) => {
      expect(meta(st)).toEqual([{ k: 'min_reader', v: 3 }, { k: 'version', v: SCHEMA_VERSION }]);
      const after = dump(st);
      expect({ ...after, schema_meta: [] }).toEqual({ ...before, schema_meta: [] });
      expect(after.circuits).toHaveLength(1);
      expect(after.links).toHaveLength(1);
      expect(after.card_index2).toHaveLength(1);
    });
    expect(await s.state.linkGet('gmail')).toMatchObject({ linkId: link.linkId, sealed: SEALED });
    expect((await s.state.healthFor(['m365']))[0]).toMatchObject({ circuit: { consecutiveFailures: 1 }, lastErrorCode: 'upstream_auth_failed' });
    expect(await s.state.cardIndex2Get('gmail', COL)).toEqual([entry(`${COL}G.vcf`)]);
    expect((await s.state.listAudit(10))[0]).toMatchObject({ cid: 'a', account: 'm365' });
  });

  it('(f) v4 followed by a failing statement rolls back atomically: the v3 store is untouched and D2 still opens it', async () => {
    const clock = new FakeClock();
    const s = await d2Store(clock);
    await inObject(s, async (st) => {
      const d2 = openD2(st, clock);
      await d2.setOAuthClientId('kept');
      await d2.recordAudit(AUDIT('kept'));
      const before = dump(st);
      const bad: readonly (readonly MigrationStep[])[] = [...MIGRATIONS.slice(0, 3), [...MIGRATIONS[3]!, 'INSERT INTO no_such_table (x) VALUES (1)']];
      expect(() => st.storage.transactionSync(() => migrateSchema(st.storage.sql, bad))).toThrow();
      expect(tables(st)).toEqual(V3_TABLES);
      expect(columns(st, 'audit').map((c) => c[0])).not.toContain('account');
      expect(columns(st, 'backups').map((c) => c[0])).not.toContain('account');
      expect(meta(st)).toEqual([{ k: 'version', v: 3 }]);
      expect(dump(st)).toEqual(before);
      // The D2 code still opens the store and works.
      const again = openD2(st, clock);
      expect((await again.getControl()).oauthClientId).toBe('kept');
      expect((await again.listAudit(10)).map((e) => e.cid)).toEqual(['kept']);
      await again.recordAudit(AUDIT('after'));
      expect(meta(st)).toEqual([{ k: 'version', v: 3 }]);
    });
  });

  it('(g) a legacy linked_accounts row survives v4 byte for byte; both classes read it; the new link read does not', async () => {
    const clock = new FakeClock();
    const s = await d2Store(clock);
    const raw = (st: DurableObjectState): unknown =>
      st.storage.sql.exec(`SELECT provider, address, sealed, link_id, linked_at, updated_at, typeof(linked_at) AS t1, typeof(updated_at) AS t2,
        hex(sealed) AS hs, hex(link_id) AS hl FROM linked_accounts ORDER BY provider`).toArray();
    const before = await inObject(s, async (st) => {
      const d2 = openD2(st, clock);
      const info = await d2.linkedPut('m365', 'legacy@work.example', SEALED);
      return { raw: raw(st), info, record: await d2.linkedGet('m365'), list: await d2.linkedList() };
    });
    expect(before.record).toEqual({ ...before.info, sealed: SEALED });
    await reopenCurrent(s);
    await inObject(s, async (st) => {
      expect(meta(st)).toEqual([{ k: 'min_reader', v: 3 }, { k: 'version', v: SCHEMA_VERSION }]);
      expect(raw(st)).toEqual(before.raw);
      expect(st.storage.sql.exec('SELECT count(*) AS n FROM links').toArray()).toEqual([{ n: 0 }]);
      // Under the D2 code again (a rollback), the row reads the same.
      const d2 = openD2(st, clock);
      expect(await d2.linkedGet('m365')).toEqual(before.record);
      expect(await d2.linkedList()).toEqual(before.list);
    });
    expect(await s.state.linkedGet('m365')).toEqual(before.record);
    expect(await s.state.linkedList()).toEqual(before.list);
    expect(await s.state.linkGet('m365')).toBeNull();
    expect(await s.state.linkList()).toEqual([]);
    await inObject(s, (st) => expect(raw(st)).toEqual(before.raw));
  });
});

// ----- (h) differential: every pre-existing method, current class vs frozen D2 class -------------------------------------

/** One scripted sequence of every method that existed at D2; returns every outcome (values, or error messages). */
async function script(api: D2Api, clock: FakeClock, [c1, c2]: readonly [StoredCredential, StoredCredential]): Promise<unknown[]> {
  const out: unknown[] = [];
  const r = async (name: string, p: () => Promise<unknown>, mask?: (v: unknown) => unknown): Promise<unknown> => {
    const v = await settle(p());
    out.push([name, mask !== undefined && !(typeof v === 'object' && v !== null && 'error' in v) ? mask(v) : v]);
    return v;
  };
  const tick = (): void => clock.advance(1234);
  await r('getControl', () => api.getControl());
  await r('getEnrollment', () => api.getEnrollment(), (v) => ({ ...(v as object), webauthnUserId: typeof (v as { webauthnUserId: unknown }).webauthnUserId }));
  await r('enroll setup', () => api.enrollCredential({ mode: 'setup', setupHash: 'h1', credential: c1 }));
  await r('enroll setup again', () => api.enrollCredential({ mode: 'setup', setupHash: 'h1', credential: c1 }));
  await r('enroll add', () => api.enrollCredential({ mode: 'add', credential: c2 }));
  await r('enroll dup', () => api.enrollCredential({ mode: 'add', credential: c2 }));
  tick();
  await r('updateCredentialUse', () => api.updateCredentialUse(c1.id, 9));
  await r('listCredentials', () => api.listCredentials());
  await r('deleteCredential', () => api.deleteCredential(c2.id));
  await r('deleteCredential last', () => api.deleteCredential(c1.id));
  await r('createSession', () => api.createSession('t1', 'c1', 600));
  await r('getSession', () => api.getSession('t1'));
  await r('deleteSession', () => api.deleteSession('t1'));
  await r('getSession gone', () => api.getSession('t1'));
  await r('createSession 2', () => api.createSession('t2', 'c2', 60));
  await r('setOAuthClientId', () => api.setOAuthClientId('client-x'));
  await r('setKillSwitch', () => api.setKillSwitch(true));
  await r('setKillSwitch off', () => api.setKillSwitch(false));
  await r('armConnect', () => api.armConnect(clock.now() + 10 * MIN));
  await r('takeConnectArmForGrant', () => api.takeConnectArmForGrant());
  await r('armConnect 2', () => api.armConnect(clock.now() + MIN));
  await r('disarmConnect', () => api.disarmConnect());
  await r('advanceGrantsNotBefore', () => api.advanceGrantsNotBefore());
  for (let i = 0; i < 3; i++) await r('noteAppleAuth', () => api.noteAppleAuth('imap', 'failed', 'fp'));
  await r('checkCircuit same', () => api.checkCircuit('fp'));
  await r('checkCircuit new', () => api.checkCircuit('fp-2'));
  await r('noteAppleAuth ok', () => api.noteAppleAuth('smtp', 'ok', 'fp-2'));
  await r('resetCircuit', () => api.resetCircuit());
  await r('claimOnce', () => api.claimOnce('authcode', 'k', 60));
  await r('claimOnce again', () => api.claimOnce('authcode', 'k', 60));
  await r('releaseOnce', () => api.releaseOnce('authcode', 'k'));
  await r('claimOnce after release', () => api.claimOnce('sent-append', 'k', 60));
  await r('putChallenge', () => api.putChallenge('login', 'ch-1', 'bind', 300, 'ip'));
  await r('takeChallenge', () => api.takeChallenge('login', 'ch-1', 'bind'));
  await r('takeChallenge again', () => api.takeChallenge('login', 'ch-1', 'bind'));
  for (let i = 0; i < 5; i++) await r('recordFailure', () => api.recordFailure('passkey', 'ip-a'));
  await r('lockoutStatus', () => api.lockoutStatus('passkey', 'ip-a'));
  await r('recordFailure setup', () => api.recordFailure('setup', 'ip-b'));
  await r('clearFailures', () => api.clearFailures('setup', 'ip-b'));
  for (let i = 0; i < 3; i++) await r('acquireLease', () => api.acquireLease('imap', `h${i}`, 150_000, 2));
  await r('releaseLease', () => api.releaseLease('imap', 'h0'));
  await r('acquireLease account kind', () => api.acquireLease('smtp@m365', 'h', 150_000, 1));
  for (let i = 0; i < 3; i++) await r('consumeQuota', () => api.consumeQuota('send', 1, 2, 'utc-day'));
  await r('consumeQuota minute', () => api.consumeQuota('imap-logins', 1, 20, 'minute'));
  await r('consumeQuota scoped', () => api.consumeQuota('send@a:m365', 1, 5, 'utc-day'));
  await r('countQuota', () => api.countQuota('drafts', 2));
  await r('consumeQuotas', () => api.consumeQuotas([{ key: 'drafts', amount: 1, limit: null }, { key: 'deletes@g', amount: 1, limit: 3 }]));
  await r('consumeQuotas refused', () => api.consumeQuotas([{ key: 'send', amount: 1, limit: 2 }]));
  await r('idemBegin', () => api.idemBegin('k1', 'mail_send', 'fp'));
  await r('idemBegin in progress', () => api.idemBegin('k1', 'mail_send', 'fp'));
  await r('idemFinish', () => api.idemFinish('k1', 'done', '{"r":1}'));
  await r('idemBegin done', () => api.idemBegin('k1', 'mail_send', 'fp'));
  await r('idemBegin mismatch', () => api.idemBegin('k1', 'mail_draft', 'fp'));
  await r('idemFinish failed', () => api.idemFinish('k2', 'failed'));
  await r('cachePut', () => api.cachePut('dav:carddav', '{"x":1}', 60));
  await r('cacheGet', () => api.cacheGet('dav:carddav'));
  await r('cachePut caps', () => api.cachePut('caps:m365:mail', '{}', 60));
  await r('cacheDelete', () => api.cacheDelete('dav:carddav'));
  await r('cacheGet gone', () => api.cacheGet('dav:carddav'));
  await r('cardIndexApply', () => api.cardIndexApply(COL, [entry(`${COL}B.vcf`), entry(`${COL}A.vcf`)], []));
  await r('cardIndexGet', () => api.cardIndexGet(COL));
  await r('cardIndexGet other', () => api.cardIndexGet('/other/'));
  tick();
  await r('recordAudit', () => api.recordAudit(AUDIT('x1')));
  await r('recordAudit 2', () => api.recordAudit({ cid: 'x2', tool: 'mail_send', outcome: 'gate_refused', targets: [], decision: 'refused:x' }));
  await r('listAudit', () => api.listAudit(10));
  await r('putBackup', () => api.putBackup({ cid: 'b1', kind: 'event', target: 'e1.a', op: 'update', body: ICS }));
  await r('putBackup 2', () => api.putBackup({ cid: 'b2', kind: 'contact', target: 'c1.a', op: 'delete', body: '' }));
  await r('listBackups', () => api.listBackups(10));
  await r('getBackup', () => api.getBackup(1));
  await r('getBackup missing', () => api.getBackup(99));
  await r('getChallengeKey', () => api.getChallengeKey(), (v) => typeof v);
  await r('claimUse', () => api.claimUse('webauthn', 'u', 60));
  await r('claimUse again', () => api.claimUse('webauthn', 'u', 60));
  const linked = await r('linkedPut', () => api.linkedPut('gmail', 'owner@corp.example', SEALED), (v) => ({ ...(v as object), linkId: '<random>' }));
  const linkId = (linked as { linkId: string }).linkId;
  await r('linkedRotate', () => api.linkedRotate('gmail', linkId, SEALED_2));
  await r('linkedRotate stale', () => api.linkedRotate('gmail', 'A'.repeat(22), SEALED));
  await r('linkedGet', () => api.linkedGet('gmail'), (v) => ({ ...(v as object), linkId: '<random>' }));
  await r('linkedList', () => api.linkedList(), (v) => (v as object[]).map((x) => ({ ...x, linkId: '<random>' })));
  await r('linkedDelete', () => api.linkedDelete('gmail'));
  await r('linkedDelete none', () => api.linkedDelete('m365'));
  await r('storageStats', () => api.storageStats(), (v) => ({ ...(v as object), schemaVersion: '-', minReader: '-', codeVersion: '-' }));
  // Argument violations: the same messages.
  await r('bad claimOnce', () => api.claimOnce('authcode', '', 10));
  await r('bad recordAudit', () => api.recordAudit({ ...AUDIT('x'), outcome: 'exploded' as 'ok' }));
  await r('bad putBackup', () => api.putBackup({ cid: '', kind: 'event', target: 't', op: 'update', body: '' }));
  await r('bad consumeQuota', () => api.consumeQuota('send@a:icloud' as 'send', 1, 1, 'utc-day'));
  await r('bad lease', () => api.acquireLease('imap@icloud' as 'imap', 'h', 1, 1));
  await r('bad linkedPut', () => api.linkedPut('m365', 'x@y', 'plain'));
  // Retention and expiry: the alarm and the 30-day prune.
  clock.advance(31 * DAY);
  await r('alarm', () => api.alarm());
  await r('listAudit after', () => api.listAudit(10));
  await r('listBackups after', () => api.listBackups(10));
  await r('getSession expired', () => api.getSession('t2'));
  await r('getControl end', () => api.getControl());
  return out;
}

/** Masks the random values both classes generate (the WebAuthn user id, the challenge key, link ids). */
function maskRandom(d: Dump): Dump {
  const mask = (v: SqlStorageValue): SqlStorageValue => (v === null ? null : '<random>');
  return {
    ...d,
    control: (d.control ?? []).map((r) => ({ ...r, webauthn_user_id: mask(r.webauthn_user_id!), challenge_key: mask(r.challenge_key!) })),
    linked_accounts: (d.linked_accounts ?? []).map((r) => ({ ...r, link_id: mask(r.link_id!) })),
  };
}

describe('(h) differential: every pre-existing method gives the same outputs and rows under the current and the D2 code', () => {
  it('one script, fresh stores, the same clock', async () => {
    const t0 = Date.UTC(2026, 10, 12, 9, 0, 0);
    const curClock = new FakeClock(t0);
    const d2Clock = new FakeClock(t0);
    const cur = await makeReal(curClock);
    const old = await d2Store(d2Clock);
    const creds = [credential({ id: 'diff-cred-1' }), credential({ id: 'diff-cred-2' })] as const;

    const curRun = await inObject(cur, async (st, instance) => {
      const outputs = await script(instance as unknown as D2Api, curClock, creds);
      return { outputs, dump: dump(st), stats: await instance.storageStats() };
    });
    const d2Run = await inObject(old, async (st) => {
      const d2 = openD2(st, d2Clock);
      const outputs = await script(d2 as unknown as D2Api, d2Clock, creds);
      return { outputs, dump: dump(st), stats: await d2.storageStats() };
    });

    expect(curRun.outputs).toEqual(d2Run.outputs);
    expect(curRun.outputs.length).toBeGreaterThan(100);
    expect(curRun.stats).toMatchObject({ schemaVersion: SCHEMA_VERSION, minReader: 3, codeVersion: SCHEMA_VERSION });
    expect(d2Run.stats).toMatchObject({ schemaVersion: 3, minReader: 3, codeVersion: 3 });
    // Equal rows, ignoring the v4 tables (empty: no pre-existing method writes them), the account column (NULL) and schema_meta.
    for (const t of V4_TABLES) expect(curRun.dump[t], t).toEqual([]);
    expect(maskRandom(asD2(curRun.dump))).toEqual(maskRandom(asD2(d2Run.dump)));
    expect(Object.keys(asD2(curRun.dump))).toEqual(V3_TABLES.filter((t) => t !== 'schema_meta'));
  });
});
