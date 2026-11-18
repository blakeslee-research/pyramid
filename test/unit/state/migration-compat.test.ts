// The tolerant schema reader (GATEWAY-DESIGN §13.2-13.3, SEC-91). Two techniques: the real constructor path (alter
// schema_meta inside the object, evict it, call the stub), and code-version simulation (run migrateSchema inside the
// object's own transaction with MIGRATIONS.slice(0, k), or with a synthetic, re-runnable, additive migration NEXT =
// SCHEMA_VERSION + 1 on top of the shipped code). Each test uses its own Durable Object. The D2 -> D3 -> D2 -> D3
// rehearsal with the frozen D2 class is in rollback-d3.test.ts; schema v5 itself (D4c-0b) is pinned here and in
// mail-remove.test.ts; schema v6 (Run 2 S1a: settings_revs, sealed_secrets) here and in rollback-d6c.test.ts.
import { evictDurableObject, runInDurableObject } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';
import { MIGRATIONS, SCHEMA_VERSION, migrateSchema, type MigrationStep } from '../../../src/state/bridge-state';
import { makeReal, reinstallClock, type Subject } from './helpers';

type Migrations = readonly (readonly MigrationStep[])[];
interface MetaRow extends Record<string, SqlStorageValue> { k: string; v: number }

/** The synthetic next schema version, one above the shipped code (so these tests follow every real schema step). */
const NEXT = SCHEMA_VERSION + 1;
/**
 * A test-only migration to NEXT in the shape §13.1 prescribes: every step re-runnable and additive. It raises min_reader
 * to SCHEMA_VERSION (the code one step behind it) with max(existing, SCHEMA_VERSION) (§13.2 rule 6).
 */
const SYNTH_NEXT: readonly MigrationStep[] = [
  'CREATE TABLE IF NOT EXISTS synth_next (k TEXT PRIMARY KEY, v TEXT NOT NULL)',
  'CREATE INDEX IF NOT EXISTS synth_next_v ON synth_next (v)',
  { addColumn: ['audit', 'synth_note', 'TEXT'] },
  { addColumn: ['backups', 'synth_note', 'TEXT'] },
  `INSERT INTO schema_meta (k, v) VALUES ('min_reader', ${SCHEMA_VERSION}) ON CONFLICT (k) DO UPDATE SET v = MAX(schema_meta.v, excluded.v)`,
];
const WITH_NEXT: Migrations = [...MIGRATIONS, SYNTH_NEXT];

/** The exact v5 steps (deploy D4c-0b): one guarded column on `control`, then min_reader kept at 3. */
const V5_STEPS: readonly MigrationStep[] = [
  { addColumn: ['control', 'mail_remove_to', "TEXT NOT NULL DEFAULT 'archive'"] },
  `INSERT INTO schema_meta (k, v) VALUES ('min_reader', 3) ON CONFLICT (k) DO NOTHING`,
];
/** The exact v6 steps (Run 2 deploy S1a): two shape-checked tables, then min_reader kept at 3. */
const V6_STEPS: readonly MigrationStep[] = [
  `CREATE TABLE IF NOT EXISTS settings_revs (rev INTEGER PRIMARY KEY, at INTEGER NOT NULL, doc TEXT NOT NULL, summary TEXT NOT NULL,
      undo_of INTEGER)`,
  { checkTable: ['settings_revs', [['rev', 'INTEGER', 0, null, 1], ['at', 'INTEGER', 1, null, 0], ['doc', 'TEXT', 1, null, 0],
    ['summary', 'TEXT', 1, null, 0], ['undo_of', 'INTEGER', 0, null, 0]]] },
  `CREATE TABLE IF NOT EXISTS sealed_secrets (name TEXT PRIMARY KEY, sealed TEXT NOT NULL, at INTEGER NOT NULL)`,
  { checkTable: ['sealed_secrets', [['name', 'TEXT', 0, null, 1], ['sealed', 'TEXT', 1, null, 0], ['at', 'INTEGER', 1, null, 0]]] },
  `INSERT INTO schema_meta (k, v) VALUES ('min_reader', 3) ON CONFLICT (k) DO NOTHING`,
];
/** The two statements a { checkTable } step executes (a mismatch throws after the second). */
const CHECK_TABLE_STATEMENTS = [
  `SELECT 1 AS x FROM sqlite_master WHERE type = 'table' AND name = ?`,
  'SELECT name, type, "notnull", dflt_value, pk FROM pragma_table_info(?) ORDER BY cid',
];
/** The store this code leaves behind. */
const META_NOW = [{ k: 'min_reader', v: 3 }, { k: 'version', v: SCHEMA_VERSION }];

/** The statements migrateSchema executes for these steps (a guarded addColumn reads pragma_table_info first; a checkTable runs two reads). */
function executed(steps: readonly MigrationStep[], absent: boolean): string[] {
  return steps.flatMap((s) => typeof s === 'string' ? [s] : 'checkTable' in s ? CHECK_TABLE_STATEMENTS : [
    'SELECT 1 AS x FROM pragma_table_info(?) WHERE name = ?', ...(absent ? [`ALTER TABLE ${s.addColumn[0]} ADD COLUMN ${s.addColumn[1]} ${s.addColumn[2]}`] : []),
  ]);
}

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
const V4_TABLES = ['circuits', 'links', 'card_index2', 'cursors', 'grant_views'];
const V6_TABLES = ['settings_revs', 'sealed_secrets'];
const V4_STEP = /^(CREATE (TABLE|INDEX) IF NOT EXISTS|INSERT .* ON CONFLICT \(k\) DO NOTHING)/;

/** Takes a fresh store back to exactly a v4 store: the v5 column and the two v6 tables removed, the version row back to 4 (min_reader 3 kept). */
function toV4(st: DurableObjectState): void {
  st.storage.sql.exec('ALTER TABLE control DROP COLUMN mail_remove_to');
  for (const t of V6_TABLES) st.storage.sql.exec(`DROP TABLE ${t}`);
  setMeta(st, { version: 4, min_reader: 3 });
}

/** Takes a fresh store back to exactly a v3 store: the v6 tables, the v5 column, the v4 tables and columns and the min_reader row removed. */
function toV3(st: DurableObjectState): void {
  toV4(st);
  for (const t of V4_TABLES) st.storage.sql.exec(`DROP TABLE ${t}`);
  st.storage.sql.exec('ALTER TABLE audit DROP COLUMN account');
  st.storage.sql.exec('ALTER TABLE backups DROP COLUMN account');
  setMeta(st, { version: 3 });
}

/** The whole control row, as stored. */
function controlRow(st: DurableObjectState): Record<string, SqlStorageValue> {
  return st.storage.sql.exec('SELECT * FROM control').toArray()[0]!;
}

describe('tolerant schema reader (SEC-91)', () => {
  it('the shipped code is schema v6; v1-v3 are plain statements and every v4, v5 and v6 step is re-runnable', () => {
    expect(SCHEMA_VERSION).toBe(6);
    expect(MIGRATIONS.length).toBe(6);
    for (const steps of MIGRATIONS.slice(0, 3)) for (const step of steps) expect(typeof step).toBe('string');
    for (const step of MIGRATIONS[3]!) {
      if (typeof step === 'string') expect(step).toMatch(V4_STEP);
      else expect('addColumn' in step && step.addColumn[2]).toBe('TEXT');   // nullable, no DEFAULT needed
    }
    expect(MIGRATIONS[3]!.filter((s) => typeof s !== 'string')).toEqual([{ addColumn: ['audit', 'account', 'TEXT'] }, { addColumn: ['backups', 'account', 'TEXT'] }]);
    // v4 itself records min_reader 3, as its last step, so the D2 code (three migrations) still opens the store.
    expect(MIGRATIONS[3]!.at(-1)).toBe(`INSERT INTO schema_meta (k, v) VALUES ('min_reader', 3) ON CONFLICT (k) DO NOTHING`);
    // v5 is exactly one guarded column with a DEFAULT (NOT NULL is safe: the only insert into control names only `id`) and
    // the explicit min_reader 3, so the v4 code (D4c-0a) still opens the store after a one-step rollback.
    expect(MIGRATIONS[4]).toEqual(V5_STEPS);
    // v6 is two shape-checked CREATE TABLE IF NOT EXISTS steps and the explicit min_reader 3, so the v5 code (D6c) still opens the store.
    expect(MIGRATIONS[5]).toEqual(V6_STEPS);
    expect(MIGRATIONS[5]!.at(-1)).toBe(`INSERT INTO schema_meta (k, v) VALUES ('min_reader', 3) ON CONFLICT (k) DO NOTHING`);
    for (const step of MIGRATIONS[5]!) if (typeof step === 'string') expect(step).toMatch(V4_STEP);
    for (const step of MIGRATIONS[4]!) if (typeof step === 'string') expect(step).toMatch(V4_STEP);
  });

  it('a fresh store migrates to the code version (every v1-v6 table and column) with min_reader 3, recorded by v4, v5 and v6', async () => {
    const s = await makeReal();
    await inObject(s, (st) => {
      expect(meta(st)).toEqual([{ k: 'min_reader', v: 3 }, { k: 'version', v: 6 }]);
      for (const t of [...V3_TABLES, ...V4_TABLES, ...V6_TABLES]) expect(hasTable(st, t), t).toBe(true);
      expect(hasColumn(st, 'audit', 'account')).toBe(true);
      expect(hasColumn(st, 'backups', 'account')).toBe(true);
      expect(controlRow(st)).toMatchObject({ mail_remove_to: 'archive' });
    });
    expect(await s.state.storageStats()).toMatchObject({ schemaVersion: 6, minReader: 3, codeVersion: 6 });
  });

  it('runs every migration on an empty store (simulated), then writes only the version (min_reader comes from v4\'s own step)', async () => {
    const s = await makeReal();
    await inObject(s, (st) => {
      for (const t of [...V3_TABLES, ...V4_TABLES, ...V6_TABLES, 'schema_meta']) st.storage.sql.exec(`DROP TABLE ${t}`);
      const r = recording(st.storage.sql);
      openAs(st, MIGRATIONS, r.sql);
      expect(r.statements[0]).toBe(SCHEMA_META_CREATE);
      expect(r.statements.slice(2, -1)).toEqual(executed(MIGRATIONS.flat(), true));
      expect(r.statements.at(-1)).toMatch(/^INSERT INTO schema_meta .*MAX\(schema_meta\.v, excluded\.v\)/);
      expect(meta(st)).toEqual(META_NOW);
      for (const t of [...V3_TABLES, ...V4_TABLES, ...V6_TABLES]) expect(hasTable(st, t), t).toBe(true);
      expect(controlRow(st)).toMatchObject({ mail_remove_to: 'archive' });
    });
  });

  it('migrateSchema itself never writes min_reader: a migration list without such a step leaves the row absent', async () => {
    const s = await makeReal();
    await inObject(s, (st) => {
      toV3(st);
      const r = recording(st.storage.sql);
      openAs(st, [...MIGRATIONS.slice(0, 3), MIGRATIONS[3]!.slice(0, -1)], r.sql);
      expect(r.statements.filter((q) => q.includes('min_reader'))).toEqual([expect.stringMatching(/^SELECT k, v FROM schema_meta/)]);
      expect(meta(st)).toEqual([{ k: 'version', v: 4 }]);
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
    await inObject(s, (st) => setMeta(st, { version: NEXT, min_reader: SCHEMA_VERSION }));
    await reopen(s);
    await reinstallClock(s);
    expect(await s.state.getControl()).toMatchObject({ oauthClientId: 'kept', killSwitch: false });
    await s.state.setKillSwitch(true);
    expect((await s.state.getControl()).killSwitch).toBe(true);
    expect(await s.state.storageStats()).toMatchObject({ schemaVersion: NEXT, minReader: SCHEMA_VERSION, codeVersion: SCHEMA_VERSION });
    await inObject(s, (st) => {
      expect(meta(st)).toEqual([{ k: 'min_reader', v: SCHEMA_VERSION }, { k: 'version', v: NEXT }]);
      const r = recording(st.storage.sql);
      openAs(st, MIGRATIONS, r.sql);
      expect(r.statements).toHaveLength(2);
      expect(r.rowsWritten()).toBe(0);
    });
  });

  it('a store newer by several opens and writes nothing (min_reader below the code too)', async () => {
    const s = await makeReal();
    await inObject(s, (st) => setMeta(st, { version: 10, min_reader: 3 }));
    await reopen(s);
    expect(await s.state.getControl()).toMatchObject({ killSwitch: false });
    await inObject(s, (st) => {
      expect(meta(st)).toEqual([{ k: 'min_reader', v: 3 }, { k: 'version', v: 10 }]);
      const r = recording(st.storage.sql);
      openAs(st, MIGRATIONS.slice(0, 3), r.sql);   // code v3 (= min_reader) too
      expect(() => openAs(st, MIGRATIONS.slice(0, 2))).toThrow('bridge-state: schema requires newer code');   // v2 < min_reader
      expect(r.rowsWritten()).toBe(0);
      expect(meta(st)).toEqual([{ k: 'min_reader', v: 3 }, { k: 'version', v: 10 }]);
    });
  });

  it('a newer store without min_reader refuses to open: the constructor throws and every call fails', async () => {
    const s = await makeReal();
    await inObject(s, (st) => setMeta(st, { version: NEXT }));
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
      setMeta(st, { version: NEXT + 1, min_reader: NEXT });
      expect(() => openAs(st, MIGRATIONS)).toThrow('bridge-state: schema requires newer code');
      expect(meta(st)).toEqual([{ k: 'min_reader', v: NEXT }, { k: 'version', v: NEXT + 1 }]);
      // Code at NEXT may open it (NEXT >= min_reader NEXT), still writing nothing.
      const r = recording(st.storage.sql);
      openAs(st, WITH_NEXT, r.sql);
      expect(r.rowsWritten()).toBe(0);
      expect(meta(st)).toEqual([{ k: 'min_reader', v: NEXT }, { k: 'version', v: NEXT + 1 }]);
      expect(hasTable(st, 'synth_next')).toBe(false);
    });
    await reopen(s);
    expect(String(await rejection(s.state.getControl()))).toMatch(/schema requires newer code/);
  });

  it('an older store runs only the missing steps, keeps its data, and the version never goes down', async () => {
    const s = await makeReal();
    await s.state.setOAuthClientId('kept');
    await inObject(s, (st) => {
      toV3(st);   // back to exactly v3
      const r = recording(st.storage.sql);
      openAs(st, MIGRATIONS, r.sql);
      // v4, v5 then v6, in order, and nothing else.
      expect(r.statements.slice(2, -1)).toEqual(executed(MIGRATIONS.slice(3).flat(), true));
      expect(r.statements.slice(2, -1)).toEqual([...executed(MIGRATIONS[3]!, true), ...executed(V5_STEPS, true), ...executed(V6_STEPS, true)]);
      expect(meta(st)).toEqual(META_NOW);
      for (const t of V4_TABLES) expect(hasTable(st, t), t).toBe(true);
      expect(controlRow(st)).toMatchObject({ oauth_client_id: 'kept', mail_remove_to: 'archive' });
      // Older code (v3) on this v6 store, allowed by min_reader 3: opens, writes nothing, and the version stays 6.
      const old = recording(st.storage.sql);
      openAs(st, MIGRATIONS.slice(0, 3), old.sql);
      expect(old.rowsWritten()).toBe(0);
      expect(meta(st)).toEqual(META_NOW);
    });
    expect((await s.state.getControl()).oauthClientId).toBe('kept');
  });

  it('v5 on a v4 store runs only the v5 steps (the guarded column and the min_reader insert), keeps every row, writes min_reader 3 no higher', async () => {
    const s = await makeReal();
    await s.state.setOAuthClientId('kept');
    await s.state.setKillSwitch(true);
    await inObject(s, (st) => {
      toV4(st);   // back to exactly v4 (as D4c-0a leaves it)
      expect(hasColumn(st, 'control', 'mail_remove_to')).toBe(false);
      const before = controlRow(st);
      const r = recording(st.storage.sql);
      openAs(st, MIGRATIONS.slice(0, 5), r.sql);   // the v5 code (D4c-0b) opening a v4 store
      expect(r.statements.slice(2, -1)).toEqual(executed(V5_STEPS, true));
      expect(r.statements.slice(2, -1)).toEqual([
        'SELECT 1 AS x FROM pragma_table_info(?) WHERE name = ?',
        `ALTER TABLE control ADD COLUMN mail_remove_to TEXT NOT NULL DEFAULT 'archive'`,
        `INSERT INTO schema_meta (k, v) VALUES ('min_reader', 3) ON CONFLICT (k) DO NOTHING`,
      ]);
      expect(meta(st)).toEqual([{ k: 'min_reader', v: 3 }, { k: 'version', v: 5 }]);
      expect(controlRow(st)).toEqual({ ...before, mail_remove_to: 'archive' });
    });
    expect(await s.state.getControl()).toMatchObject({ oauthClientId: 'kept', killSwitch: true });
    expect(await s.state.getMailRemoveDefault()).toBe('archive');
  });

  it('v5 on a v4 store that somehow lacks min_reader records 3 (never the version), so the v4 and v3 code can still open it', async () => {
    const s = await makeReal();
    await inObject(s, (st) => {
      toV4(st);
      setMeta(st, { version: 4 });
      openAs(st, MIGRATIONS);
      expect(meta(st)).toEqual([{ k: 'min_reader', v: 3 }, { k: 'version', v: 6 }]);
      const r = recording(st.storage.sql);
      openAs(st, MIGRATIONS.slice(0, 4), r.sql);
      openAs(st, MIGRATIONS.slice(0, 3), r.sql);
      expect(r.rowsWritten()).toBe(0);
    });
  });

  it('the v4 code (D4c-0a: the first four migrations) opens a v6 store and writes nothing; v4-era writes keep the v5 value', async () => {
    const s = await makeReal();
    await s.state.setMailRemoveDefault('trash');
    await inObject(s, (st) => {
      const before = { meta: meta(st), control: controlRow(st) };
      expect(before.meta).toEqual([{ k: 'min_reader', v: 3 }, { k: 'version', v: 6 }]);
      const r = recording(st.storage.sql);
      openAs(st, MIGRATIONS.slice(0, 4), r.sql);
      expect(r.statements).toEqual([SCHEMA_META_CREATE, `SELECT k, v FROM schema_meta WHERE k IN ('version', 'min_reader')`]);
      expect(r.rowsWritten()).toBe(0);
      expect(meta(st)).toEqual(before.meta);
      expect(controlRow(st)).toEqual(before.control);
      // Every UPDATE of control in the v4 code names its own columns, so the v5 column is untouched by them.
      st.storage.sql.exec('UPDATE control SET kill_switch = 1, oauth_client_id = ? WHERE id = 1', 'v4-client');
      expect(controlRow(st)).toMatchObject({ kill_switch: 1, oauth_client_id: 'v4-client', mail_remove_to: 'trash' });
      // The only insert into control (v1's, which names only `id`) still succeeds and gets the default.
      st.storage.sql.exec('DELETE FROM control');
      st.storage.sql.exec('INSERT INTO control (id) VALUES (1)');
      expect(controlRow(st)).toMatchObject({ mail_remove_to: 'archive' });
    });
  });

  it('forward (v5), back (v4 code), forward (v5) through the real constructor keeps the stored trash', async () => {
    const s = await makeReal();
    await s.state.setOAuthClientId('cid');
    await s.state.setMailRemoveDefault('trash');
    // Back: the v4 code opens the v5 store (as a one-step rollback to D4c-0a would) and works through the methods it shares.
    await inObject(s, (st) => {
      const r = recording(st.storage.sql);
      openAs(st, MIGRATIONS.slice(0, 4), r.sql);
      expect(r.rowsWritten()).toBe(0);
    });
    await s.state.setKillSwitch(true);
    await s.state.armConnect(Date.now() + 60_000);
    await s.state.disarmConnect();
    // Forward again through the real constructor: equal version, nothing runs, the choice is still there.
    await reopen(s);
    await reinstallClock(s);
    await inObject(s, (st) => {
      expect(meta(st)).toEqual([{ k: 'min_reader', v: 3 }, { k: 'version', v: 6 }]);
      const r = recording(st.storage.sql);
      openAs(st, MIGRATIONS, r.sql);
      expect(r.statements).toHaveLength(2);
      expect(r.rowsWritten()).toBe(0);
    });
    expect(await s.state.getMailRemoveDefault()).toBe('trash');
    expect(await s.state.getControl()).toMatchObject({ oauthClientId: 'cid', killSwitch: true, connectArmedUntil: null });
  });

  it('a version forced back to 4 under a v6 store re-runs v5 and v6 cleanly (no ALTER), simulated and through the real constructor, keeping trash', async () => {
    const s = await makeReal();
    await s.state.setMailRemoveDefault('trash');
    await inObject(s, (st) => {
      const before = controlRow(st);
      st.storage.sql.exec(`UPDATE schema_meta SET v = 4 WHERE k = 'version'`);
      const r = recording(st.storage.sql);
      openAs(st, MIGRATIONS, r.sql);
      expect(r.statements.slice(2, -1)).toEqual([...executed(V5_STEPS, false), ...executed(V6_STEPS, false)]);
      expect(r.statements.some((q) => q.startsWith('ALTER TABLE'))).toBe(false);
      expect(meta(st)).toEqual([{ k: 'min_reader', v: 3 }, { k: 'version', v: 6 }]);
      expect(controlRow(st)).toEqual(before);
      st.storage.sql.exec(`UPDATE schema_meta SET v = 4 WHERE k = 'version'`);
    });
    await reopen(s);
    await reinstallClock(s);
    await inObject(s, (st) => expect(meta(st)).toEqual([{ k: 'min_reader', v: 3 }, { k: 'version', v: 6 }]));
    expect(await s.state.getMailRemoveDefault()).toBe('trash');
  });

  it('v6 on a v5 store runs only the v6 steps (two shape-checked creates and the min_reader insert), keeps every row, min_reader stays 3', async () => {
    const s = await makeReal();
    await s.state.setOAuthClientId('kept');
    await s.state.setMailRemoveDefault('trash');
    await inObject(s, (st) => {
      for (const t of V6_TABLES) st.storage.sql.exec(`DROP TABLE ${t}`);
      setMeta(st, { version: 5, min_reader: 3 });   // exactly the v5 store D6c leaves
      const before = controlRow(st);
      const r = recording(st.storage.sql);
      openAs(st, MIGRATIONS, r.sql);
      expect(r.statements.slice(2, -1)).toEqual(executed(V6_STEPS, true));
      expect(r.statements.slice(2, -1).filter((q) => q.startsWith('CREATE TABLE IF NOT EXISTS'))).toHaveLength(2);
      expect(r.statements.slice(2, -1).filter((q) => CHECK_TABLE_STATEMENTS.includes(q))).toHaveLength(4);
      expect(meta(st)).toEqual(META_NOW);
      for (const t of V6_TABLES) expect(hasTable(st, t), t).toBe(true);
      expect(controlRow(st)).toEqual(before);
    });
    expect(await s.state.getControl()).toMatchObject({ oauthClientId: 'kept' });
    expect(await s.state.getMailRemoveDefault()).toBe('trash');
  });

  it('the v5 code (D6c: the first five migrations) opens a v6 store holding settings and secrets, writes nothing and leaves them; forward again keeps them', async () => {
    const s = await makeReal();
    expect(await s.state.settingsApply(0, '{"a":1}', 'first', null)).toMatchObject({ ok: true, rev: 1 });
    await s.state.secretPut('app:k', 's1.AAAA.BBBB');
    await inObject(s, (st) => {
      const before = meta(st);
      expect(before).toEqual(META_NOW);
      const r = recording(st.storage.sql);
      openAs(st, MIGRATIONS.slice(0, 5), r.sql);
      expect(r.statements).toEqual([SCHEMA_META_CREATE, `SELECT k, v FROM schema_meta WHERE k IN ('version', 'min_reader')`]);
      expect(r.rowsWritten()).toBe(0);
      expect(meta(st)).toEqual(before);
    });
    // v5-era writes (what the previous code does) neither touch nor need the two tables.
    await s.state.setKillSwitch(true);
    await reopen(s);
    await reinstallClock(s);
    await inObject(s, (st) => {
      const r = recording(st.storage.sql);
      openAs(st, MIGRATIONS, r.sql);
      expect(r.statements).toHaveLength(2);
      expect(r.rowsWritten()).toBe(0);
    });
    expect(await s.state.settingsGet(-1)).toMatchObject({ rev: 1, doc: '{"a":1}' });
    expect(await s.state.secretGet('app:k')).toMatchObject({ sealed: 's1.AAAA.BBBB' });
    expect((await s.state.getControl()).killSwitch).toBe(true);
  });

  it('a version forced back to 5 under a v6 store re-runs v6 cleanly: the checks pass on the existing tables and no row is lost', async () => {
    const s = await makeReal();
    await s.state.settingsApply(0, '{"a":1}', 'first', null);
    await s.state.secretPut('app:k', 's1.AAAA.BBBB');
    await inObject(s, (st) => {
      st.storage.sql.exec(`UPDATE schema_meta SET v = 5 WHERE k = 'version'`);
      const r = recording(st.storage.sql);
      openAs(st, MIGRATIONS, r.sql);
      expect(r.statements.slice(2, -1)).toEqual(executed(V6_STEPS, false));
      expect(meta(st)).toEqual(META_NOW);
      expect(st.storage.sql.exec('SELECT rev, doc FROM settings_revs').toArray()).toEqual([{ rev: 1, doc: '{"a":1}' }]);
      expect(st.storage.sql.exec('SELECT name FROM sealed_secrets').toArray()).toEqual([{ name: 'app:k' }]);
    });
  });

  it('forward, back, forward with a synthetic next migration: rows survive, the current code\'s queries agree, and it re-runs cleanly', async () => {
    const s = await makeReal();
    await s.state.setOAuthClientId('cid');
    await s.state.setMailRemoveDefault('trash');
    await s.state.recordAudit({ cid: 'a1', tool: 'contacts_update', outcome: 'ok', targets: ['k1.x'], decision: null });
    const backupId = await s.state.putBackup({ cid: 'b1', kind: 'contact', target: 'k1.x', op: 'update', body: 'BEGIN:VCARD' });
    expect(await s.state.claimOnce('authcode', 'once', 600)).toBe(true);
    // The current code's own queries (frozen as the API answers them now).
    const currentReads = async (): Promise<unknown> => ({
      control: await s.state.getControl(), audit: await s.state.listAudit(100), backups: await s.state.listBackups(100),
      backup: await s.state.getBackup(backupId), linked: await s.state.linkedList(), mailRemove: await s.state.getMailRemoveDefault(),
    });
    const before = await currentReads();

    // Forward to NEXT.
    await inObject(s, (st) => {
      openAs(st, WITH_NEXT);
      expect(meta(st)).toEqual([{ k: 'min_reader', v: SCHEMA_VERSION }, { k: 'version', v: NEXT }]);
      expect(hasTable(st, 'synth_next')).toBe(true);
      expect(hasColumn(st, 'audit', 'synth_note')).toBe(true);
      expect(hasColumn(st, 'backups', 'synth_note')).toBe(true);
      st.storage.sql.exec(`INSERT INTO synth_next (k, v) VALUES ('row', 'next-data')`);
    });

    // Back: the current code (the real constructor) opens the NEXT store and works as before.
    await reopen(s);
    await reinstallClock(s);
    expect(await currentReads()).toEqual(before);
    expect(await s.state.claimOnce('authcode', 'once', 600)).toBe(false);
    await s.state.recordAudit({ cid: 'a2', tool: 'contacts_update', outcome: 'ok', targets: [], decision: null });
    await s.state.putBackup({ cid: 'b2', kind: 'event', target: 'e1.y', op: 'delete', body: 'BEGIN:VCALENDAR' });
    await inObject(s, (st) => {
      expect(meta(st)).toEqual([{ k: 'min_reader', v: SCHEMA_VERSION }, { k: 'version', v: NEXT }]);
      // Rows the current code wrote under the NEXT schema carry NULL in the added columns.
      expect(st.storage.sql.exec(`SELECT synth_note FROM audit WHERE cid = 'a2'`).toArray()).toEqual([{ synth_note: null }]);
    });

    // Forward again: NEXT = NEXT, nothing runs.
    await inObject(s, (st) => {
      const r = recording(st.storage.sql);
      openAs(st, WITH_NEXT, r.sql);
      expect(r.rowsWritten()).toBe(0);
      // Even if the version were forced back to SCHEMA_VERSION, re-running NEXT succeeds and loses nothing.
      st.storage.sql.exec(`UPDATE schema_meta SET v = ? WHERE k = 'version'`, SCHEMA_VERSION);
      openAs(st, WITH_NEXT);
      expect(meta(st)).toEqual([{ k: 'min_reader', v: SCHEMA_VERSION }, { k: 'version', v: NEXT }]);
      expect(st.storage.sql.exec('SELECT k, v FROM synth_next').toArray()).toEqual([{ k: 'row', v: 'next-data' }]);
      expect(st.storage.sql.exec('SELECT cid FROM audit ORDER BY seq').toArray()).toEqual([{ cid: 'a1' }, { cid: 'a2' }]);
    });
    expect(await s.state.getMailRemoveDefault()).toBe('trash');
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
      expect(meta(st)).toEqual(META_NOW);
    });
    expect(await s.state.getControl()).toMatchObject({ killSwitch: false });
  });

  it('a guarded addColumn step is a no-op when the column exists, and adds it when absent', async () => {
    const s = await makeReal();
    await inObject(s, (st) => {
      const r = recording(st.storage.sql);
      openAs(st, [...MIGRATIONS, [{ addColumn: ['control', 'kill_switch', 'INTEGER NOT NULL DEFAULT 0'] }]], r.sql);
      expect(r.statements.some((q) => q.startsWith('ALTER TABLE'))).toBe(false);
      expect(meta(st)).toEqual([{ k: 'min_reader', v: 3 }, { k: 'version', v: NEXT }]);
      setMeta(st, { version: SCHEMA_VERSION, min_reader: 3 });
      openAs(st, [...MIGRATIONS, [{ addColumn: ['control', 'synth_col', 'TEXT'] }]]);
      expect(hasColumn(st, 'control', 'synth_col')).toBe(true);
      setMeta(st, { version: SCHEMA_VERSION, min_reader: 3 });
      expect(() => openAs(st, [...MIGRATIONS, [{ addColumn: ['control; DROP TABLE audit', 'x', 'TEXT'] }]])).toThrow(/invalid migration step/);
      expect(hasTable(st, 'audit')).toBe(true);
    });
  });

  it.each([['version', "'abc'"], ['version', '-1'], ['version', '2.5'], ['min_reader', "'x'"]])(
    'a malformed schema_meta %s of %s refuses to open and leaves schema_meta byte-identical (simulated and through the constructor)', async (key, lit) => {
      const s = await makeReal();
      const raw = (st: DurableObjectState): unknown => st.storage.sql.exec('SELECT k, v, typeof(v) AS t FROM schema_meta ORDER BY k').toArray();
      await inObject(s, (st) => {
        setMeta(st, { version: SCHEMA_VERSION });
        if (key === 'version') st.storage.sql.exec(`UPDATE schema_meta SET v = ${lit} WHERE k = 'version'`);
        else st.storage.sql.exec(`INSERT INTO schema_meta (k, v) VALUES ('min_reader', ${lit})`);
        const before = raw(st);
        expect(() => openAs(st, MIGRATIONS)).toThrow('bridge-state: invalid schema_meta');
        expect(() => openAs(st, WITH_NEXT)).toThrow('bridge-state: invalid schema_meta');
        expect(raw(st)).toEqual(before);
        expect(hasTable(st, 'synth_next')).toBe(false);
      });
      await reopen(s);
      expect(String(await rejection(s.state.getControl()))).toMatch(/invalid schema_meta/);
      // Every later call fails the same way: the constructor refuses, so the store cannot even be inspected through the object.
      expect(String(await rejection(s.state.getEnrollment()))).toMatch(/invalid schema_meta/);
    });

  it('the frozen PRE-P0 rule throws on a newer store, which is why D0 must ship before any schema change', async () => {
    const s = await makeReal();
    await inObject(s, (st) => {
      // The store this code leaves behind; and a synthetic NEXT store above it.
      expect(meta(st)).toEqual(META_NOW);
      const v3 = MIGRATIONS.slice(0, 3) as readonly (readonly string[])[];
      // Rolling back to pre-P0 code (schema v3): every Durable Object call, passkey sign-in included, would fail.
      expect(() => st.storage.transactionSync(() => preP0Migrate(st.storage.sql, v3))).toThrow('bridge-state: schema is newer than this code');
      openAs(st, WITH_NEXT);
      const current = MIGRATIONS as readonly (readonly string[])[];   // never executed: the rule throws before any step
      expect(() => st.storage.transactionSync(() => preP0Migrate(st.storage.sql, current))).toThrow('bridge-state: schema is newer than this code');
      // The tolerant reader opens the same store and writes nothing.
      const r = recording(st.storage.sql);
      openAs(st, MIGRATIONS, r.sql);
      expect(r.rowsWritten()).toBe(0);
      expect(meta(st)).toEqual([{ k: 'min_reader', v: SCHEMA_VERSION }, { k: 'version', v: NEXT }]);
    });
  });
});

// A SHIPPED migration entry may never be edited. The tests above simulate "the previous code" with slices of the current
// MIGRATIONS list (MIGRATIONS.slice(0, k)); if an old entry were changed, the simulated previous code and the code that is
// really deployed would silently drift apart, and every rollback test would keep passing against a build that never
// existed. This pins the first FIVE entries (v1 to v5, all deployed or committed for deploy: v5 is D4c-0b). A new schema step
// APPENDS a sixth entry and adds a NEW pin here (for the first six entries); it never changes this one.
describe('the shipped migration entries are pinned', () => {
  const SHIPPED_ENTRIES = 5;
  const SHIPPED_SHA256 = '9b70027a9df5f2dcf48fe0cc2f870efdae2419881f6445fd06efabf4223b7ce9';
  async function sha256Hex(text: string): Promise<string> {
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
    return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
  }

  it('the first five entries (v1 to v5) hash to the pinned value, so none of them has been edited', async () => {
    expect(MIGRATIONS.length).toBeGreaterThanOrEqual(SHIPPED_ENTRIES);
    expect(await sha256Hex(JSON.stringify(MIGRATIONS.slice(0, SHIPPED_ENTRIES)))).toBe(SHIPPED_SHA256);
  });

  it('the hash changes with any character of an entry (the pin has teeth), and it covers steps given as objects', async () => {
    const entries = JSON.parse(JSON.stringify(MIGRATIONS.slice(0, SHIPPED_ENTRIES))) as string[][];
    const pinned = await sha256Hex(JSON.stringify(entries));
    expect(pinned).toBe(await sha256Hex(JSON.stringify(MIGRATIONS.slice(0, SHIPPED_ENTRIES))));
    const v3 = entries[2]!;
    const first = v3[0]!;
    v3[0] = `${first.slice(0, 1)}${first.slice(1, 2) === first.slice(1, 2).toUpperCase() ? first.slice(1, 2).toLowerCase() : first.slice(1, 2).toUpperCase()}${first.slice(2)}`;
    expect(await sha256Hex(JSON.stringify(entries))).not.toBe(pinned);
    expect(JSON.stringify(MIGRATIONS[4])).toContain('mail_remove_to');
  });
});

// The same rule for the SIX entries of schema v6 (Run 2 deploy S1a): this pin is new, the one above stays as it was (so the
// first five entries are pinned twice, once alone and once with v6). The next schema step appends a seventh entry and adds
// a NEW pin for the first seven; it changes neither of these.
describe('the shipped migration entries are pinned (six entries, v1 to v6)', () => {
  const SHIPPED_ENTRIES_V6 = 6;
  const SHIPPED_SHA256_V6 = '19e92636cce9bd4d9e8453cceaa0c908ab5d5e6cb81a138212798842f40b87c8';
  async function sha256Hex(text: string): Promise<string> {
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
    return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
  }

  it('the first six entries (v1 to v6) hash to the pinned value, so none of them has been edited', async () => {
    expect(MIGRATIONS.length).toBeGreaterThanOrEqual(SHIPPED_ENTRIES_V6);
    expect(await sha256Hex(JSON.stringify(MIGRATIONS.slice(0, SHIPPED_ENTRIES_V6)))).toBe(SHIPPED_SHA256_V6);
  });

  it('the hash changes with any character of the v6 entry (the pin has teeth), including the object steps', async () => {
    const entries = JSON.parse(JSON.stringify(MIGRATIONS.slice(0, SHIPPED_ENTRIES_V6))) as (string | { checkTable: [string, unknown[][]] })[][];
    const pinned = await sha256Hex(JSON.stringify(entries));
    expect(pinned).toBe(await sha256Hex(JSON.stringify(MIGRATIONS.slice(0, SHIPPED_ENTRIES_V6))));
    const check = entries[5]!.find((s) => typeof s !== 'string') as { checkTable: [string, unknown[][]] };
    check.checkTable[1][1]![2] = 0;   // `at` nullable instead of NOT NULL
    expect(await sha256Hex(JSON.stringify(entries))).not.toBe(pinned);
  });
});
