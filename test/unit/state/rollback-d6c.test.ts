// The S1a rollback rehearsal on REAL Durable Object storage (schema v6, Run 2; GATEWAY-DESIGN §13.3, SEC-91): one store
// goes v5 -> v6 -> opened by a schema-5 reader (the one-step rollback to D6c) -> v6 again, and a pre-existing table of the
// same name with another shape makes the v6 open fail closed without advancing the version.
//
// Technique (as migration-compat.test.ts and rollback-d3.test.ts): `runInDurableObject` hands us the object's own storage.
// A v5 store (as D6c leaves it) is made from a fresh v6 store by dropping the two v6 tables and writing version 5 (min_reader
// 3 stays, as v4 wrote it). "The D6c code opens the store" is its constructor's migrateSchema with the first five migrations
// (MIGRATIONS.slice(0, 5), pinned unchanged by migration-compat.test.ts), run in one transaction as the constructor does;
// D6c's methods are the current class's methods minus the ten S1a added (none of the others changed in S1a), so the reads
// and writes below that use only those methods are the ones D6c makes. The real-build rehearsal (D6c 992ff92 <-> S1a)
// is test/e2e/rollback-rehearsal.sh. `evictDurableObject` makes the next call construct the current class again.
import { evictDurableObject, runInDurableObject } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';
import type { CardIndexEntry } from '../../../src/core/state';
import { MIGRATIONS, migrateSchema, SCHEMA_VERSION, type MigrationStep, type TableColumn } from '../../../src/state/bridge-state';
import { makeReal, reinstallClock, type Subject } from './helpers';

type Row = Record<string, SqlStorageValue>;
type Dump = Record<string, Row[]>;
type Migrations = readonly (readonly MigrationStep[])[];

const V6_TABLES = ['sealed_secrets', 'settings_revs'];
/** [name, type, notnull, dflt_value, pk] of every column, in order: the exact shape the v6 statements create. */
const V6_COLUMNS: Record<string, TableColumn[]> = {
  settings_revs: [['rev', 'INTEGER', 0, null, 1], ['at', 'INTEGER', 1, null, 0], ['doc', 'TEXT', 1, null, 0], ['summary', 'TEXT', 1, null, 0],
    ['undo_of', 'INTEGER', 0, null, 0]],
  sealed_secrets: [['name', 'TEXT', 0, null, 1], ['sealed', 'TEXT', 1, null, 0], ['at', 'INTEGER', 1, null, 0]],
};
const V5_CODE: Migrations = MIGRATIONS.slice(0, 5);
const META_V5 = [{ k: 'min_reader', v: 3 }, { k: 'version', v: 5 }];
const META_V6 = [{ k: 'min_reader', v: 3 }, { k: 'version', v: 6 }];
const SCHEMA_META_CREATE = 'CREATE TABLE IF NOT EXISTS schema_meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL)';
const SCHEMA_META_READ = `SELECT k, v FROM schema_meta WHERE k IN ('version', 'min_reader')`;
const SEALED = `s1.${'A'.repeat(16)}.${'B'.repeat(40)}`;
const DOC = '{"v":1,"sections":{}}';
const COL = '/123/carddavhome/card/';
const entry = (href: string): CardIndexEntry => ({ href: `${COL}${href}`, etag: '"e1"', summaryJson: '{"v":1}' });

// ----- helpers ---------------------------------------------------------------------------------------------------------

function tables(st: DurableObjectState): string[] {
  return st.storage.sql.exec<{ name: string }>(`SELECT name FROM sqlite_master WHERE type = 'table'
    AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' AND name NOT LIKE '\\_cf\\_%' ESCAPE '\\' ORDER BY name`).toArray().map((r) => r.name);
}

function columns(st: DurableObjectState, table: string): TableColumn[] {
  return st.storage.sql.exec<{ name: string; type: string; notnull: number; dflt_value: string | null; pk: number }>(
    'SELECT name, type, "notnull", dflt_value, pk FROM pragma_table_info(?) ORDER BY cid', table).toArray()
    .map((c): TableColumn => [c.name, c.type, c.notnull as 0 | 1, c.dflt_value, c.pk]);
}

/** Every user table, each ordered by its primary key (BLOBs as hex). */
function dump(st: DurableObjectState): Dump {
  const out: Dump = {};
  for (const t of tables(st)) {
    const pk = st.storage.sql.exec<{ name: string }>('SELECT name FROM pragma_table_info(?) WHERE pk > 0 ORDER BY pk', t).toArray().map((c) => c.name);
    out[t] = st.storage.sql.exec<Row>(`SELECT * FROM "${t}" ORDER BY ${pk.length > 0 ? pk.map((c) => `"${c}"`).join(', ') : 'rowid'}`).toArray()
      .map((r) => Object.fromEntries(Object.entries(r).map(([k, v]) => [k, v instanceof ArrayBuffer ? `blob:${[...new Uint8Array(v)].map((b) => b.toString(16).padStart(2, '0')).join('')}` : v])));
  }
  return out;
}

/** The dump without schema_meta and without the v6 tables (what the v5 schema holds). */
function asV5(d: Dump): Dump {
  return Object.fromEntries(Object.entries(d).filter(([t]) => t !== 'schema_meta' && !V6_TABLES.includes(t)));
}

function meta(st: DurableObjectState): Row[] {
  return st.storage.sql.exec<Row>('SELECT k, v FROM schema_meta ORDER BY k').toArray();
}

function setMeta(st: DurableObjectState, rows: Record<string, number>): void {
  st.storage.sql.exec('DELETE FROM schema_meta');
  for (const [k, v] of Object.entries(rows)) st.storage.sql.exec('INSERT INTO schema_meta (k, v) VALUES (?, ?)', k, v);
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

/** Code version `migrations.length` opening the store: migrateSchema in one transaction, as the constructor does. */
function openAs(st: DurableObjectState, migrations: Migrations, sql: SqlStorage = st.storage.sql): void {
  st.storage.transactionSync(() => migrateSchema(sql, migrations));
}

/** Takes the store back to exactly what D6c leaves: no v6 table, version 5, min_reader 3. */
function toV5(st: DurableObjectState): void {
  for (const t of V6_TABLES) st.storage.sql.exec(`DROP TABLE ${t}`);
  setMeta(st, { version: 5, min_reader: 3 });
}

function inObject<R>(s: Subject, fn: (st: DurableObjectState) => R | Promise<R>): Promise<R> {
  return runInDurableObject(s.stub!, (_instance, st) => fn(st));
}

/** Evicts the instance, so the next call constructs the CURRENT class on the same storage (and re-installs the clock). */
async function reopenCurrent(s: Subject): Promise<void> {
  await evictDurableObject(s.stub!);
  await reinstallClock(s);
}

async function rejection(p: Promise<unknown>): Promise<unknown> {
  return p.then(() => undefined, (e: unknown) => e);
}

/** A v5 store (as D6c leaves it). The live instance (already constructed) keeps serving it until the next eviction, so the
 *  calls made before `reopenCurrent` run on the v5 schema; the next construction migrates it. */
async function v5Store(): Promise<Subject> {
  const s = await makeReal();
  await inObject(s, (st) => toV5(st));
  return s;
}

// ----- the rehearsal -------------------------------------------------------------------------------------------------------

describe('v5 -> v6 -> v5 reader -> v6 on one store (S1a, rollback to D6c)', () => {
  it('the shipped code is schema v6; v6 is two guarded creates, two shape checks and min_reader 3, and its checks name the real shapes', () => {
    expect(SCHEMA_VERSION).toBe(6);
    const v6 = MIGRATIONS[5]!;
    expect(v6).toHaveLength(5);
    expect(v6[0]).toMatch(/^CREATE TABLE IF NOT EXISTS settings_revs \(/);
    expect(v6[1]).toEqual({ checkTable: ['settings_revs', V6_COLUMNS.settings_revs] });
    expect(v6[2]).toMatch(/^CREATE TABLE IF NOT EXISTS sealed_secrets \(/);
    expect(v6[3]).toEqual({ checkTable: ['sealed_secrets', V6_COLUMNS.sealed_secrets] });
    expect(v6[4]).toBe(`INSERT INTO schema_meta (k, v) VALUES ('min_reader', 3) ON CONFLICT (k) DO NOTHING`);
  });

  it('(a) D6c writes on v5; (b) S1a opens it and adds only the two tables; (c) a v5 reader reopens the v6 store; (d) S1a again', async () => {
    const s = await v5Store();
    const st = s.state;

    // (a) The D6c code on its own v5 store (methods D6c has).
    await inObject(s, (sto) => {
      expect(meta(sto)).toEqual(META_V5);
      for (const t of V6_TABLES) expect(tables(sto)).not.toContain(t);
    });
    await st.setMailRemoveDefault('trash');
    await st.setOAuthClientId('client-1');
    const link = await st.linkPut('work', 'microsoft', 'owner@work.example', SEALED, ['offline_access']);
    await st.noteAuthFor('work', 'failed', 'fp');
    await st.cardIndex2Apply('work', COL, [entry('A.vcf')], []);
    await st.countQuota('send@a:work', 2);
    await st.cachePut('c:work:imap:folders', '["INBOX"]', 3600);
    await st.recordAudit({ cid: 'audit-d6c', tool: 'mail_send', outcome: 'ok', targets: [], decision: null, account: 'work' });
    const a = await inObject(s, (sto) => dump(sto));

    // (b) The current code opens it: v6 runs once, additively.
    await reopenCurrent(s);
    const b = await inObject(s, (sto) => {
      expect(meta(sto)).toEqual(META_V6);
      expect(tables(sto)).toEqual([...Object.keys(a), ...V6_TABLES].sort());
      for (const [t, cols] of Object.entries(V6_COLUMNS)) expect(columns(sto, t), t).toEqual(cols);
      const d = dump(sto);
      for (const t of V6_TABLES) expect(d[t], t).toEqual([]);
      // Every pre-existing table is exactly as D6c left it.
      expect(asV5(d)).toEqual(asV5(a));
      return d;
    });
    expect(await st.storageStats()).toMatchObject({ schemaVersion: 6, minReader: 3, codeVersion: 6 });
    expect(await st.getMailRemoveDefault()).toBe('trash');
    expect(await st.linkGet('work')).toMatchObject({ linkId: link.linkId, sealed: SEALED });
    // The current code writes v6 rows, for (c) and (d).
    expect(await st.settingsApply(0, DOC, 'first', null)).toMatchObject({ ok: true, rev: 1 });
    await st.secretPut('app:google', SEALED);
    expect(await st.linkScopesSet('work', link.linkId, ['offline_access', 'openid'])).toBe(true);
    void b;

    // (c) The v5 code (a one-step rollback to D6c) opens the v6 store: allowed by min_reader 3, it executes nothing beyond
    // reading schema_meta and writes nothing; then D6c-era reads and writes work and leave the v6 rows alone.
    const c = await inObject(s, (sto) => {
      const r = recording(sto.storage.sql);
      openAs(sto, V5_CODE, r.sql);
      expect(r.statements).toEqual([SCHEMA_META_CREATE, SCHEMA_META_READ]);
      expect(r.rowsWritten()).toBe(0);
      expect(meta(sto)).toEqual(META_V6);
      return dump(sto);
    });
    expect(c.settings_revs).toHaveLength(1);
    expect(c.sealed_secrets).toHaveLength(1);
    await st.setKillSwitch(true);
    await st.countQuota('send@a:work', 1);
    await st.linkRotate('work', link.linkId, `s1.${'C'.repeat(16)}.${'D'.repeat(40)}`);
    await st.recordAudit({ cid: 'audit-rollback', tool: 'mail_send', outcome: 'ok', targets: [], decision: null });
    await st.linkDelete('work', link.linkId);
    const cAfter = await inObject(s, (sto) => {
      const d = dump(sto);
      // The v6 tables are exactly as S1a left them: the v5 code never reads or writes them.
      for (const t of V6_TABLES) expect(d[t], t).toEqual(c[t]);
      expect(meta(sto)).toEqual(META_V6);
      return d;
    });

    // (d) Forward again through the real constructor: equal version, nothing runs, every row is still there.
    await reopenCurrent(s);
    await inObject(s, (sto) => {
      expect(meta(sto)).toEqual(META_V6);
      expect(dump(sto)).toEqual(cAfter);
      const r = recording(sto.storage.sql);
      openAs(sto, MIGRATIONS, r.sql);
      expect(r.statements).toHaveLength(2);
      expect(r.rowsWritten()).toBe(0);
    });
    expect(await st.settingsGet(-1)).toMatchObject({ rev: 1, doc: DOC });
    expect(await st.secretGet('app:google')).toMatchObject({ sealed: SEALED });
    expect(await st.secretList()).toEqual([{ name: 'app:google', at: expect.any(Number) }]);
    expect(await st.linkGet('work')).toBeNull();
    expect((await st.getControl()).killSwitch).toBe(true);
    expect((await st.countQuota('send@a:work', 0)).used).toBe(3);
    expect(await st.storageStats()).toMatchObject({ schemaVersion: 6, minReader: 3, codeVersion: 6 });
  });

  it('a version row forced back to 5 under a v6 store re-runs v6 cleanly (no-op creates, passing checks), keeping every row', async () => {
    const s = await makeReal();
    await s.state.settingsApply(0, DOC, 'kept', null);
    await s.state.secretPut('tool:weather', SEALED);
    const before = await inObject(s, (st) => {
      st.storage.sql.exec(`UPDATE schema_meta SET v = 5 WHERE k = 'version'`);
      return dump(st);
    });
    await inObject(s, (st) => {
      const r = recording(st.storage.sql);
      openAs(st, MIGRATIONS, r.sql);
      expect(r.statements.some((q) => q.startsWith('ALTER') || q.startsWith('DROP') || q.startsWith('DELETE') || q.startsWith('UPDATE'))).toBe(false);
      expect(meta(st)).toEqual(META_V6);
      expect({ ...dump(st), schema_meta: [] }).toEqual({ ...before, schema_meta: [] });
      st.storage.sql.exec(`UPDATE schema_meta SET v = 5 WHERE k = 'version'`);
    });
    // Then through the real constructor.
    await reopenCurrent(s);
    await inObject(s, (st) => expect(meta(st)).toEqual(META_V6));
    expect(await s.state.settingsRevision(1)).toMatchObject({ summary: 'kept' });
    expect(await s.state.secretList()).toEqual([{ name: 'tool:weather', at: expect.any(Number) }]);
  });

  it('a v6 store whose min_reader row is missing gets 3 (never 6), so the v5 code still opens it', async () => {
    const s = await makeReal();
    await inObject(s, (st) => {
      toV5(st);
      setMeta(st, { version: 5 });
      openAs(st, MIGRATIONS);
      expect(meta(st)).toEqual(META_V6);
      const r = recording(st.storage.sql);
      openAs(st, V5_CODE, r.sql);
      openAs(st, MIGRATIONS.slice(0, 3), r.sql);
      expect(r.rowsWritten()).toBe(0);
    });
  });

  it('a failing step after the v6 creates rolls the whole open back: no v6 table, version 5, the v5 code still opens', async () => {
    const s = await makeReal();
    await inObject(s, (st) => {
      toV5(st);
      const before = dump(st);
      const bad: Migrations = [...V5_CODE, [...MIGRATIONS[5]!, 'INSERT INTO no_such_table (x) VALUES (1)']];
      expect(() => openAs(st, bad)).toThrow();
      expect(dump(st)).toEqual(before);
      for (const t of V6_TABLES) expect(tables(st)).not.toContain(t);
      expect(meta(st)).toEqual(META_V5);
      openAs(st, V5_CODE);
      expect(meta(st)).toEqual(META_V5);
    });
  });
});

describe('the v6 shape checks fail closed on a pre-existing table of the same name with another shape', () => {
  /** Same-named tables of another shape, each created on a v5 store before the v6 open (simulated) is attempted. */
  const odd: readonly (readonly [string, string])[] = [
    ['fewer columns', 'CREATE TABLE settings_revs (rev INTEGER PRIMARY KEY, doc TEXT)'],
    ['another type', 'CREATE TABLE settings_revs (rev INTEGER PRIMARY KEY, at INTEGER NOT NULL, doc BLOB NOT NULL, summary TEXT NOT NULL, undo_of INTEGER)'],
    ['NOT NULL missing', 'CREATE TABLE settings_revs (rev INTEGER PRIMARY KEY, at INTEGER, doc TEXT NOT NULL, summary TEXT NOT NULL, undo_of INTEGER)'],
    ['a default', 'CREATE TABLE settings_revs (rev INTEGER PRIMARY KEY, at INTEGER NOT NULL DEFAULT 0, doc TEXT NOT NULL, summary TEXT NOT NULL, undo_of INTEGER)'],
    ['an extra column', 'CREATE TABLE settings_revs (rev INTEGER PRIMARY KEY, at INTEGER NOT NULL, doc TEXT NOT NULL, summary TEXT NOT NULL, undo_of INTEGER, x TEXT)'],
    ['columns reordered', 'CREATE TABLE settings_revs (rev INTEGER PRIMARY KEY, doc TEXT NOT NULL, at INTEGER NOT NULL, summary TEXT NOT NULL, undo_of INTEGER)'],
    ['another primary key', 'CREATE TABLE sealed_secrets (name TEXT, sealed TEXT NOT NULL, at INTEGER NOT NULL, PRIMARY KEY (name, at))'],
    ['no primary key', 'CREATE TABLE sealed_secrets (name TEXT, sealed TEXT NOT NULL, at INTEGER NOT NULL)'],
    ['a column renamed', 'CREATE TABLE sealed_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, at INTEGER NOT NULL)'],
  ];

  it.each(odd)('%s: the open throws, writes nothing, leaves the odd table as it was and the version at 5', async (_label, create) => {
    const s = await makeReal();
    await inObject(s, (st) => {
      toV5(st);
      st.storage.sql.exec(create);
      const before = dump(st);
      expect(() => openAs(st, MIGRATIONS)).toThrow(/has an unexpected shape/);
      expect(dump(st)).toEqual(before);
      expect(meta(st)).toEqual(META_V5);
      // Not half-applied: the OTHER v6 table is not there either, unless it was the odd one.
      expect(tables(st).filter((t) => V6_TABLES.includes(t))).toHaveLength(1);
      // The v5 code still opens the store (it never looks at the v6 tables).
      const r = recording(st.storage.sql);
      openAs(st, V5_CODE, r.sql);
      expect(r.rowsWritten()).toBe(0);
    });
  });

  it('a view of the same name is refused too', async () => {
    const s = await makeReal();
    await inObject(s, (st) => {
      toV5(st);
      st.storage.sql.exec(`CREATE VIEW sealed_secrets AS SELECT 'app:x' AS name, 's1.A' AS sealed, 0 AS at`);
      expect(() => openAs(st, MIGRATIONS)).toThrow();
      expect(meta(st)).toEqual(META_V5);
      expect(tables(st)).not.toContain('settings_revs');
      st.storage.sql.exec('DROP VIEW sealed_secrets');
    });
  });

  it('through the real constructor: the store refuses to open, and every call fails the same way (fail closed)', async () => {
    const s = await makeReal();
    await inObject(s, (st) => {
      toV5(st);
      st.storage.sql.exec('CREATE TABLE settings_revs (rev INTEGER PRIMARY KEY, doc TEXT)');
    });
    await evictDurableObject(s.stub!);
    expect(String(await rejection(s.state.getControl()))).toMatch(/settings_revs has an unexpected shape/);
    // Not once only: every later call fails the same way (passkey sign-in included), as for any failing open.
    expect(String(await rejection(s.state.getEnrollment()))).toMatch(/settings_revs has an unexpected shape/);
  });

  it('simulated: once the odd table is removed, the same store opens at v6 with every row kept', async () => {
    const s = await makeReal();
    await s.state.setOAuthClientId('kept');
    await inObject(s, (st) => {
      toV5(st);
      st.storage.sql.exec('CREATE TABLE settings_revs (rev INTEGER PRIMARY KEY, doc TEXT)');
      expect(() => openAs(st, MIGRATIONS)).toThrow(/settings_revs has an unexpected shape/);
      expect(meta(st)).toEqual(META_V5);
      expect(tables(st)).not.toContain('sealed_secrets');
      const before = asV5(dump(st));
      st.storage.sql.exec('DROP TABLE settings_revs');
      openAs(st, MIGRATIONS);
      expect(meta(st)).toEqual(META_V6);
      for (const [t, cols] of Object.entries(V6_COLUMNS)) expect(columns(st, t), t).toEqual(cols);
      expect(asV5(dump(st))).toEqual(before);
      expect(st.storage.sql.exec('SELECT oauth_client_id FROM control').toArray()).toEqual([{ oauth_client_id: 'kept' }]);
    });
  });

  it('the check step itself: an invalid table name is an invalid migration step; a missing table is a mismatch', async () => {
    const s = await makeReal();
    await inObject(s, (st) => {
      const extra = (step: MigrationStep): Migrations => [...MIGRATIONS, [step]];
      expect(() => openAs(st, extra({ checkTable: ['links; DROP TABLE audit', []] }))).toThrow(/invalid migration step/);
      expect(() => openAs(st, extra({ checkTable: ['no_such_table', []] }))).toThrow(/no_such_table has an unexpected shape/);
      expect(() => openAs(st, extra({ checkTable: ['sealed_secrets', V6_COLUMNS.settings_revs!] }))).toThrow(/has an unexpected shape/);
      openAs(st, extra({ checkTable: ['sealed_secrets', V6_COLUMNS.sealed_secrets!] }));
      expect(meta(st)).toEqual([{ k: 'min_reader', v: 3 }, { k: 'version', v: SCHEMA_VERSION + 1 }]);
      expect(tables(st)).toContain('audit');
    });
  });
});
