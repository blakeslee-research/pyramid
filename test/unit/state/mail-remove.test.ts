// The removed-mail preference (schema v5, deploy D4c-0b; owner decisions 43-44): `control.mail_remove_to`, read by
// getMailRemoveDefault and set by setMailRemoveDefault. Nothing under src/ calls either method in this deploy (the scan
// rule in test/security/source-scan.test.ts pins that); their first callers ship in D4c-0c. The behaviour runs on BOTH the
// real Durable Object and FakeState; the storage checks (column shape, eviction, a raw stored value) on the real one.
import { evictDurableObject, runInDurableObject } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';
import type { MailRemoveTarget } from '../../../src/core/state';
import { SCHEMA_VERSION } from '../../../src/state/bridge-state';
import { describeBoth, expectInvalid, makeFake, makeReal, reinstallClock, sql, type Subject } from './helpers';

/** Every value the setter must refuse (case variants, empty, junk and non-strings). */
const INVALID: readonly unknown[] = ['Trash', 'ARCHIVE', '', 'junk', null, undefined, 1, true, {}, ['trash']];

/** The exact keys getControl returned before schema v5; v5 must not add one. */
const CONTROL_KEYS = ['circuit', 'connectArmedUntil', 'grantsNotBefore', 'hasCredentials', 'killSwitch', 'oauthClientId'];

type ControlRow = Record<string, SqlStorageValue>;

/** Real only: the whole control row, as stored. */
async function controlRow(s: Subject): Promise<ControlRow> {
  const rows = await sql<ControlRow>(s, 'SELECT * FROM control');
  expect(rows).toHaveLength(1);
  return rows[0]!;
}

/** Real only: writes a raw value into the column (white-box: a value the setter would never store). */
async function storeRaw(s: Subject, value: string): Promise<void> {
  await runInDurableObject(s.stub!, (_instance, st) => { st.storage.sql.exec('UPDATE control SET mail_remove_to = ? WHERE id = 1', value); });
}

describeBoth('the removed-mail preference', (make) => {
  it('defaults to archive', async () => {
    const { state } = await make();
    expect(await state.getMailRemoveDefault()).toBe('archive');
  });

  it('round-trips to trash and back', async () => {
    const { state } = await make();
    await state.setMailRemoveDefault('trash');
    expect(await state.getMailRemoveDefault()).toBe('trash');
    await state.setMailRemoveDefault('trash');   // idempotent
    expect(await state.getMailRemoveDefault()).toBe('trash');
    await state.setMailRemoveDefault('archive');
    expect(await state.getMailRemoveDefault()).toBe('archive');
  });

  it.each(INVALID.map((v) => [JSON.stringify(v) ?? 'undefined', v]))('refuses %s as an invalid argument `to` and leaves the value unchanged', async (_label, v) => {
    const { state } = await make();
    for (const kept of ['trash', 'archive'] as const) {
      await state.setMailRemoveDefault(kept);
      const e: unknown = await state.setMailRemoveDefault(v as MailRemoveTarget).then(() => undefined, (x: unknown) => x);
      await expectInvalid(Promise.reject(e));
      expect((e as Error).message).toMatch(/: invalid argument to$/);
      expect(await state.getMailRemoveDefault()).toBe(kept);
    }
  });

  it('does not change getControl: the same keys, the same values, whatever the preference', async () => {
    const { state } = await make();
    const before = await state.getControl();
    expect(Object.keys(before).sort()).toEqual(CONTROL_KEYS);
    await state.setMailRemoveDefault('trash');
    expect(await state.getControl()).toEqual(before);
    await state.setMailRemoveDefault('archive');
    expect(await state.getControl()).toEqual(before);
  });

  it('reports schema v6 with min_reader 3 in storageStats', async () => {
    const { state } = await make();
    expect(SCHEMA_VERSION).toBe(6);
    expect(await state.storageStats()).toMatchObject({ schemaVersion: 6, minReader: 3, codeVersion: 6 });
  });
});

describe('the removed-mail preference: storage (real Durable Object)', () => {
  it('the column is exactly TEXT NOT NULL DEFAULT \'archive\', added last to control, with no CHECK constraint', async () => {
    const s = await makeReal();
    const cols = await sql<{ name: string; type: string; notnull: number; dflt_value: string | null; pk: number }>(s,
      'SELECT name, type, "notnull", dflt_value, pk FROM pragma_table_info(?) ORDER BY cid', 'control');
    expect(cols.map((c) => [c.name, c.type, c.notnull, c.dflt_value, c.pk]).at(-1)).toEqual(['mail_remove_to', 'TEXT', 1, "'archive'", 0]);
    expect(cols.filter((c) => c.name === 'mail_remove_to')).toHaveLength(1);
    const [table] = await sql<{ sql: string }>(s, `SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'control'`);
    expect(table!.sql).not.toMatch(/mail_remove_to[^,]*CHECK/i);
    expect(await controlRow(s)).toMatchObject({ mail_remove_to: 'archive' });
  });

  it('survives eviction (the next instance reads the stored value)', async () => {
    const s = await makeReal();
    await s.state.setMailRemoveDefault('trash');
    await evictDurableObject(s.stub!);
    await reinstallClock(s);
    expect(await s.state.getMailRemoveDefault()).toBe('trash');
    expect(await controlRow(s)).toMatchObject({ mail_remove_to: 'trash' });
    await s.state.setMailRemoveDefault('archive');
    await evictDurableObject(s.stub!);
    expect(await s.state.getMailRemoveDefault()).toBe('archive');
  });

  it('the setter writes only its own column; a refused value writes nothing at all', async () => {
    const s = await makeReal();
    await s.state.setKillSwitch(true);
    await s.state.setOAuthClientId('client-1');
    const before = await controlRow(s);
    await s.state.setMailRemoveDefault('trash');
    expect(await controlRow(s)).toEqual({ ...before, mail_remove_to: 'trash' });
    const set = await controlRow(s);
    for (const v of INVALID) {
      await expectInvalid(s.state.setMailRemoveDefault(v as MailRemoveTarget));
      expect(await controlRow(s), String(v)).toEqual(set);
    }
  });

  it.each(['junk', 'Trash', 'TRASH', ' trash', 'trash ', '', 'archive'])('a raw stored %j reads as archive', async (raw) => {
    const s = await makeReal();
    await storeRaw(s, raw);
    expect(await s.state.getMailRemoveDefault()).toBe('archive');
    expect(await controlRow(s)).toMatchObject({ mail_remove_to: raw });   // the read never rewrites it
    await s.state.setMailRemoveDefault('trash');
    expect(await s.state.getMailRemoveDefault()).toBe('trash');
  });

  it('the real object and the fake agree on every outcome', async () => {
    const outcomes = async (s: Subject): Promise<unknown[]> => {
      const out: unknown[] = [await s.state.getMailRemoveDefault()];
      for (const v of ['trash', ...INVALID, 'archive', 'trash']) {
        out.push(await s.state.setMailRemoveDefault(v as MailRemoveTarget).then(() => 'ok', (e: unknown) => String((e as Error).message).replace(/^[a-z-]+: /, '')));
        out.push(await s.state.getMailRemoveDefault());
      }
      out.push(Object.keys(await s.state.getControl()).sort());
      const st = await s.state.storageStats();
      out.push([st.schemaVersion, st.minReader, st.codeVersion]);
      return out;
    };
    const real = await outcomes(await makeReal());
    expect(real).toEqual(await outcomes(makeFake()));
    expect(real.at(-1)).toEqual([6, 3, 6]);
  });
});
