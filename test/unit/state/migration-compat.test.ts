// The tolerant schema reader (GATEWAY-DESIGN §13.2-13.3, SEC-91). Two techniques: the real constructor path (alter
// schema_meta inside the object, evict it, call the stub), and code-version simulation (run migrateSchema inside the
// object's own transaction with MIGRATIONS.slice(0, k), or with a synthetic, re-runnable, additive v4). Each test uses
// its own Durable Object.
import { evictDurableObject, runInDurableObject } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';
import { MIGRATIONS, SCHEMA_VERSION, migrateSchema, type MigrationStep } from '../../../src/state/bridge-state';
import { makeReal, reinstallClock, type Subject } from './helpers';

type Migrations = readonly (readonly MigrationStep[])[];
interface MetaRow extends Record<string, SqlStorageValue> { k: string; v: number }

/** A test-only v4 in the shape §13.1 prescribes: every step re-runnable and additive; it records min_reader 3. */
const SYNTH_V4: readonly MigrationStep[] = [
  'CREATE TABLE IF NOT EXISTS synth_v4 (k TEXT PRIMARY KEY, v TEXT NOT NULL)',
  'CREATE INDEX IF NOT EXISTS synth_v4_v ON synth_v4 (v)',
  { addColumn: ['audit', 'account', 'TEXT'] },
  { addColumn: ['backups', 'account', 'TEXT'] },
  `INSERT INTO schema_meta (k, v) VALUES ('min_reader', 3) ON CONFLICT (k) DO NOTHING`,
];
const WITH_V4: Migrations = [...MIGRATIONS, SYNTH_V4];

const SCHEMA_META_CREATE = 'CREATE TABLE IF NOT EXISTS schema_meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL)';

/** The migration rule as shipped before P0 (src/state/bridge-state.ts `#migrate`), frozen for comparison. */
function preP0Migrate(sql: SqlStorage, migrations: readonly (readonly string[])[]): void {
  sql.exec('CREATE TABLE IF NOT EXISTS schema_meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL)');
  const row = sql.exec<{ v: number }>(`SELECT v FROM schema_meta WHERE k = 'version'`).toArray()[0];
  const current = row?.v ?? 0;
  if (current > migrations.length) throw new Error('bridge-state: schema is newer than this code');
  for (let v = current; v < migrations.length; v++) for (const stmt of migrations[v]!) sql.exec(stmt);
  if (current !== migrations.length) {
    sql.exec(`INSERT INTO schema_meta (k, v) VALUES ('version', ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v`, migrations.length);
  }
}

/** Wraps SqlStorage to record every statement and the rows each one wrote. */
function recording(sql: SqlStorage): { sql: SqlStorage; statements: string[]; rowsWritten: () => number } {
  const statements: string[] = [];
  const cursors: SqlStorageCursor<Record<string, SqlStorageValue>>[] = [];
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

/** Runs `fn` with the object's storage (constructing it if needed). */
function inObject<R>(s: Subject, fn: (st: DurableObjectState) => R): Promise<R> {
  return runInDurableObject(s.stub!, (_instance, st) => fn(st));
}

/** Simulates code version `migrations.length` opening the store: migrateSchema in one transaction, as the constructor does. */
function openAs(st: DurableObjectState, migrations: Migrations, sql: SqlStorage = st.storage.sql): void {
  st.storage.transactionSync(() => migrateSchema(sql, migrations));
}

function meta(st: DurableObjectState): MetaRow[] {
  return st.storage.sql.exec<MetaRow>('SELECT k, v FROM schema_meta ORDER BY k').toArray();
}

function hasTable(st: DurableObjectState, name: string): boolean {
  return st.storage.sql.exec(`SELECT 1 AS x FROM sqlite_master WHERE type = 'table' AND name = ?`, name).toArray().length > 0;
}

function hasColumn(st: DurableObjectState, table: string, column: string): boolean {
  return st.storage.sql.exec('SELECT 1 AS x FROM pragma_table_info(?) WHERE name = ?', table, column).toArray().length > 0;
}

/** Sets schema_meta to exactly these rows (white-box). */
function setMeta(st: DurableObjectState, rows: Record<string, number>): void {
  st.storage.sql.exec('DELETE FROM schema_meta');
  for (const [k, v] of Object.entries(rows)) st.storage.sql.exec('INSERT INTO schema_meta (k, v) VALUES (?, ?)', k, v);
}

/** Discards the instance so the next call runs the constructor (the code version under test: MIGRATIONS) again. */
async function reopen(s: Subject): Promise<void> {
  await evictDurableObject(s.stub!);
}

async function rejection(p: Promise<unknown>): Promise<unknown> {
  return p.then(() => undefined, (e: unknown) => e);
}

const V3_TABLES = ['control', 'claims', 'challenges', 'lockouts', 'lockout_failures', 'credentials', 'sessions', 'leases', 'quotas',
  'idem', 'cache', 'card_index', 'audit', 'backups', 'backup_chunks', 'linked_accounts'];

describe('tolerant schema reader (SEC-91)', () => {
  it('the shipped code is schema v3 and its migrations are plain statements', () => {
    expect(SCHEMA_VERSION).toBe(3);
    expect(MIGRATIONS.length).toBe(3);
    for (const steps of MIGRATIONS) for (const step of steps) expect(typeof step).toBe('string');
  });

  it('a fresh store migrates to the code version (every v1-v3 table) without a min_reader row', async () => {
    const s = await makeReal();
    await inObject(s, (st) => {
      expect(meta(st)).toEqual([{ k: 'version', v: 3 }]);
      for (const t of V3_TABLES) expect(hasTable(st, t), t).toBe(true);
    });
    expect(await s.state.storageStats()).toMatchObject({ schemaVersion: 3, minReader: 3, codeVersion: 3 });
  });

  it('runs every migration on an empty store (simulated), then writes only the version', async () => {
    const s = await makeReal();
    await inObject(s, (st) => {
      for (const t of [...V3_TABLES, 'schema_meta']) st.storage.sql.exec(`DROP TABLE ${t}`);
      const r = recording(st.storage.sql);
      openAs(st, MIGRATIONS, r.sql);
      expect(r.statements[0]).toBe(SCHEMA_META_CREATE);
      expect(r.statements.slice(2, -1)).toEqual(MIGRATIONS.flat());
      expect(r.statements.at(-1)).toMatch(/^INSERT INTO schema_meta .*MAX\(schema_meta\.v, excluded\.v\)/);
      expect(meta(st)).toEqual([{ k: 'version', v: 3 }]);
      for (const t of V3_TABLES) expect(hasTable(st, t), t).toBe(true);
    });
  });

  it('an equal version runs no statement beyond the schema_meta create and its read, and writes nothing', async () => {
    const s = await makeReal();
    await inObject(s, (st) => {
      const before = meta(st);
      const r = recording(st.storage.sql);
      openAs(st, MIGRATIONS, r.sql);
      expect(r.statements[0]).toBe(SCHEMA_META_CREATE);
      expect(r.statements).toHaveLength(2);
      expect(r.statements[1]).toMatch(/^SELECT k, v FROM schema_meta/);
      expect(r.rowsWritten()).toBe(0);
      expect(meta(st)).toEqual(before);
    });
  });

  it('a store newer by one with min_reader <= code opens through the constructor, serves reads and writes, and writes no schema_meta', async () => {
    const s = await makeReal();
    await s.state.setOAuthClientId('kept');
    await inObject(s, (st) => setMeta(st, { version: 4, min_reader: 3 }));
    await reopen(s);
    await reinstallClock(s);
    expect(await s.state.getControl()).toMatchObject({ oauthClientId: 'kept', killSwitch: false });
    await s.state.setKillSwitch(true);
    expect((await s.state.getControl()).killSwitch).toBe(true);
    expect(await s.state.storageStats()).toMatchObject({ schemaVersion: 4, minReader: 3, codeVersion: 3 });
    await inObject(s, (st) => {
      expect(meta(st)).toEqual([{ k: 'min_reader', v: 3 }, { k: 'version', v: 4 }]);
      const r = recording(st.storage.sql);
      openAs(st, MIGRATIONS, r.sql);
      expect(r.statements).toHaveLength(2);
      expect(r.rowsWritten()).toBe(0);
    });
  });

  it('a store newer by several opens and writes nothing (min_reader below the code too)', async () => {
    const s = await makeReal();
    await inObject(s, (st) => setMeta(st, { version: 9, min_reader: 2 }));
    await reopen(s);
    expect(await s.state.getControl()).toMatchObject({ killSwitch: false });
    await inObject(s, (st) => {
      expect(meta(st)).toEqual([{ k: 'min_reader', v: 2 }, { k: 'version', v: 9 }]);
      const r = recording(st.storage.sql);
      openAs(st, MIGRATIONS.slice(0, 2), r.sql);   // code v2 (= min_reader) too
      expect(() => openAs(st, MIGRATIONS.slice(0, 1))).toThrow('bridge-state: schema requires newer code');   // v1 < min_reader
      expect(r.rowsWritten()).toBe(0);
      expect(meta(st)).toEqual([{ k: 'min_reader', v: 2 }, { k: 'version', v: 9 }]);
    });
  });

  it('a newer store without min_reader refuses to open: the constructor throws and every call fails', async () => {
    const s = await makeReal();
    await inObject(s, (st) => setMeta(st, { version: 4 }));
    await reopen(s);
    const e = await rejection(s.state.getControl());
    expect(e).toBeInstanceOf(Error);
    expect(String((e as Error).message)).toMatch(/schema requires newer code/);
    // Not once only: every later call fails the same way (passkey sign-in included).
    expect(String(await rejection(s.state.getEnrollment()))).toMatch(/schema requires newer code/);
  });

  it('min_reader above the code refuses and leaves schema_meta untouched (simulated and through the constructor)', async () => {
    const s = await makeReal();
    await inObject(s, (st) => {
      setMeta(st, { version: 5, min_reader: 4 });
      expect(() => openAs(st, MIGRATIONS)).toThrow('bridge-state: schema requires newer code');
      expect(meta(st)).toEqual([{ k: 'min_reader', v: 4 }, { k: 'version', v: 5 }]);
      // Version 4 code may open it (4 >= min_reader 4), still writing nothing.
      const r = recording(st.storage.sql);
      openAs(st, WITH_V4, r.sql);
      expect(r.rowsWritten()).toBe(0);
      expect(meta(st)).toEqual([{ k: 'min_reader', v: 4 }, { k: 'version', v: 5 }]);
      expect(hasTable(st, 'synth_v4')).toBe(false);
    });
    await reopen(s);
    expect(String(await rejection(s.state.getControl()))).toMatch(/schema requires newer code/);
  });

  it('an older store runs only the missing steps, keeps its data, and the version never goes down', async () => {
    const s = await makeReal();
    await s.state.setOAuthClientId('kept');
    await inObject(s, (st) => {
      st.storage.sql.exec('DROP TABLE linked_accounts');   // back to v2
      setMeta(st, { version: 2 });
      const r = recording(st.storage.sql);
      openAs(st, MIGRATIONS, r.sql);
      expect(r.statements.slice(2, -1)).toEqual([...MIGRATIONS[2]!]);
      expect(meta(st)).toEqual([{ k: 'version', v: 3 }]);
      expect(hasTable(st, 'linked_accounts')).toBe(true);
      // Older code (v2) on this v3 store, allowed by min_reader 2: opens, and the version stays 3.
      setMeta(st, { version: 3, min_reader: 2 });
      openAs(st, MIGRATIONS.slice(0, 2));
      expect(meta(st)).toEqual([{ k: 'min_reader', v: 2 }, { k: 'version', v: 3 }]);
    });
    expect((await s.state.getControl()).oauthClientId).toBe('kept');
  });

  it('forward, back, forward with a synthetic v4: rows survive, v3-era queries agree, and v4 re-runs cleanly', async () => {
    const s = await makeReal();
    await s.state.setOAuthClientId('cid');
    await s.state.recordAudit({ cid: 'a1', tool: 'contacts_update', outcome: 'ok', targets: ['k1.x'], decision: null });
    const backupId = await s.state.putBackup({ cid: 'b1', kind: 'contact', target: 'k1.x', op: 'update', body: 'BEGIN:VCARD' });
    expect(await s.state.claimOnce('authcode', 'once', 600)).toBe(true);
    // The v3 code's own queries (frozen as the API answers them now).
    const v3Reads = async (): Promise<unknown> => ({
      control: await s.state.getControl(), audit: await s.state.listAudit(100), backups: await s.state.listBackups(100),
      backup: await s.state.getBackup(backupId), linked: await s.state.linkedList(),
    });
    const before = await v3Reads();

    // Forward to v4.
    await inObject(s, (st) => {
      openAs(st, WITH_V4);
      expect(meta(st)).toEqual([{ k: 'min_reader', v: 3 }, { k: 'version', v: 4 }]);
      expect(hasTable(st, 'synth_v4')).toBe(true);
      expect(hasColumn(st, 'audit', 'account')).toBe(true);
      expect(hasColumn(st, 'backups', 'account')).toBe(true);
      st.storage.sql.exec(`INSERT INTO synth_v4 (k, v) VALUES ('row', 'v4-data')`);
    });

    // Back: the v3 code (the real constructor) opens the v4 store and works as before.
    await reopen(s);
    await reinstallClock(s);
    expect(await v3Reads()).toEqual(before);
    expect(await s.state.claimOnce('authcode', 'once', 600)).toBe(false);
    await s.state.recordAudit({ cid: 'a2', tool: 'contacts_update', outcome: 'ok', targets: [], decision: null });
    await s.state.putBackup({ cid: 'b2', kind: 'event', target: 'e1.y', op: 'delete', body: 'BEGIN:VCALENDAR' });
    await inObject(s, (st) => {
      expect(meta(st)).toEqual([{ k: 'min_reader', v: 3 }, { k: 'version', v: 4 }]);
      // Rows the v3 code wrote under the v4 schema carry NULL in the added columns.
      expect(st.storage.sql.exec(`SELECT account FROM audit WHERE cid = 'a2'`).toArray()).toEqual([{ account: null }]);
    });

    // Forward again: v4 = v4, nothing runs.
    await inObject(s, (st) => {
      const r = recording(st.storage.sql);
      openAs(st, WITH_V4, r.sql);
      expect(r.rowsWritten()).toBe(0);
      // Even if the version were forced back to 3, re-running v4 succeeds and loses nothing.
      st.storage.sql.exec(`UPDATE schema_meta SET v = 3 WHERE k = 'version'`);
      openAs(st, WITH_V4);
      expect(meta(st)).toEqual([{ k: 'min_reader', v: 3 }, { k: 'version', v: 4 }]);
      expect(st.storage.sql.exec('SELECT k, v FROM synth_v4').toArray()).toEqual([{ k: 'row', v: 'v4-data' }]);
      expect(st.storage.sql.exec('SELECT cid FROM audit ORDER BY seq').toArray()).toEqual([{ cid: 'a1' }, { cid: 'a2' }]);
    });
    expect((await s.state.listBackups(100)).map((b) => b.cid)).toEqual(['b2', 'b1']);
    expect((await s.state.getControl()).oauthClientId).toBe('cid');
  });

  it('a failing step rolls the whole open back: no table, no column, no version written', async () => {
    const s = await makeReal();
    await inObject(s, (st) => {
      const bad: Migrations = [...MIGRATIONS, [
        'CREATE TABLE IF NOT EXISTS synth_partial (x TEXT)', { addColumn: ['control', 'synth_col', 'TEXT'] }, 'INSERT INTO no_such_table VALUES (1)',
      ]];
      expect(() => openAs(st, bad)).toThrow();
      expect(hasTable(st, 'synth_partial')).toBe(false);
      expect(hasColumn(st, 'control', 'synth_col')).toBe(false);
      expect(meta(st)).toEqual([{ k: 'version', v: 3 }]);
    });
    expect(await s.state.getControl()).toMatchObject({ killSwitch: false });
  });

  it('a guarded addColumn step is a no-op when the column exists, and adds it when absent', async () => {
    const s = await makeReal();
    await inObject(s, (st) => {
      const r = recording(st.storage.sql);
      openAs(st, [...MIGRATIONS, [{ addColumn: ['control', 'kill_switch', 'INTEGER NOT NULL DEFAULT 0'] }]], r.sql);
      expect(r.statements.some((q) => q.startsWith('ALTER TABLE'))).toBe(false);
      expect(meta(st)).toEqual([{ k: 'version', v: 4 }]);
      setMeta(st, { version: 3 });
      openAs(st, [...MIGRATIONS, [{ addColumn: ['control', 'synth_col', 'TEXT'] }]]);
      expect(hasColumn(st, 'control', 'synth_col')).toBe(true);
      setMeta(st, { version: 3 });
      expect(() => openAs(st, [...MIGRATIONS, [{ addColumn: ['control; DROP TABLE audit', 'x', 'TEXT'] }]])).toThrow(/invalid migration step/);
      expect(hasTable(st, 'audit')).toBe(true);
    });
  });

  it.each([['version', "'abc'"], ['version', '-1'], ['version', '2.5'], ['min_reader', "'x'"]])(
    'a malformed schema_meta %s of %s refuses to open and leaves schema_meta byte-identical (simulated and through the constructor)', async (key, lit) => {
      const s = await makeReal();
      const raw = (st: DurableObjectState): unknown => st.storage.sql.exec('SELECT k, v, typeof(v) AS t FROM schema_meta ORDER BY k').toArray();
      await inObject(s, (st) => {
        setMeta(st, { version: 3 });
        if (key === 'version') st.storage.sql.exec(`UPDATE schema_meta SET v = ${lit} WHERE k = 'version'`);
        else st.storage.sql.exec(`INSERT INTO schema_meta (k, v) VALUES ('min_reader', ${lit})`);
        const before = raw(st);
        expect(() => openAs(st, MIGRATIONS)).toThrow('bridge-state: invalid schema_meta');
        expect(() => openAs(st, WITH_V4)).toThrow('bridge-state: invalid schema_meta');
        expect(raw(st)).toEqual(before);
        expect(hasTable(st, 'synth_v4')).toBe(false);
      });
      await reopen(s);
      expect(String(await rejection(s.state.getControl()))).toMatch(/invalid schema_meta/);
      // Every later call fails the same way: the constructor refuses, so the store cannot even be inspected through the object.
      expect(String(await rejection(s.state.getEnrollment()))).toMatch(/invalid schema_meta/);
    });

  it('the frozen PRE-P0 rule throws on a newer store, which is why D0 must ship before any schema change', async () => {
    const s = await makeReal();
    await inObject(s, (st) => {
      openAs(st, WITH_V4);   // the store a later phase leaves behind
      const v3 = MIGRATIONS as readonly (readonly string[])[];
      // Rolling back to pre-P0 code: every Durable Object call, passkey sign-in included, would fail.
      expect(() => st.storage.transactionSync(() => preP0Migrate(st.storage.sql, v3))).toThrow('bridge-state: schema is newer than this code');
      // The tolerant reader opens the same store and writes nothing.
      const r = recording(st.storage.sql);
      openAs(st, MIGRATIONS, r.sql);
      expect(r.rowsWritten()).toBe(0);
      expect(meta(st)).toEqual([{ k: 'min_reader', v: 3 }, { k: 'version', v: 4 }]);
    });
  });
});
