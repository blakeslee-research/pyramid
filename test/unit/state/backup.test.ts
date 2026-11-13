// Backups (SEC-47): the previous ICS/VCF body, ≤ 1,000,000 chars, kept 30 days, listed newest first.
import { describe, expect, it } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import { LIMITS } from '../../../src/core/limits';
import type { BackupKind } from '../../../src/core/state';
import { SCHEMA_VERSION } from '../../../src/state/bridge-state';
import { count, DAY, describeBoth, expectInvalid, makeReal, seedBackupBytes, sql } from './helpers';

type In = { cid: string; kind: BackupKind; target: string; op: 'update' | 'delete'; body: string };
const ICS = 'BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nSUMMARY:Lunch – café ☕\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n';
const b = (over: Partial<In> = {}): In => ({ cid: 'cid-1', kind: 'event', target: 'e1.abcd', op: 'update', body: ICS, ...over });
const utf8Len = (s: string): number => new TextEncoder().encode(s).byteLength;

describeBoth('backup (SEC-47)', (make) => {
  it('stores a body and returns it with its metadata', async () => {
    const { state, clock } = await make();
    const id = await state.putBackup(b());
    expect(id).toBe(1);
    expect(await state.getBackup(id)).toEqual({
      meta: { id, at: clock.now(), cid: 'cid-1', kind: 'event', target: 'e1.abcd', op: 'update', bytes: utf8Len(ICS) },
      body: ICS,
    });
    expect(await state.getBackup(999)).toBeNull();
  });

  it('lists metadata newest first with increasing ids', async () => {
    const { state, clock } = await make();
    const a = await state.putBackup(b());
    clock.advance(1000);
    const c = await state.putBackup(b({ kind: 'contact', target: 'c1.wxyz', op: 'delete', body: 'BEGIN:VCARD\r\nEND:VCARD\r\n' }));
    expect(c).toBeGreaterThan(a);
    const list = await state.listBackups(10);
    expect(list.map((m) => m.id)).toEqual([c, a]);
    expect(list[0]).toEqual({ id: c, at: clock.now(), cid: 'cid-1', kind: 'contact', target: 'c1.wxyz', op: 'delete', bytes: 24 });
    expect(list[0]).not.toHaveProperty('body');
    expect(await state.listBackups(1)).toHaveLength(1);
  });

  it('round-trips a 1,000,000-char multi-byte body exactly (surrogate pairs included)', async () => {
    const { state } = await make();
    // 3 bytes per char for '€'; emoji pairs land on every possible chunk boundary parity.
    const body = ('€'.repeat(199_999) + '\u{1F600}').repeat(5);
    expect(body.length).toBe(1_000_005);
    const exact = body.slice(0, 999_999) + 'x';
    expect(exact.length).toBe(1_000_000);
    const id = await state.putBackup(b({ body: exact }));
    const got = await state.getBackup(id);
    expect(got!.body.length).toBe(exact.length);
    expect(got!.body === exact).toBe(true);
    expect(got!.meta.bytes).toBe(utf8Len(exact));
  });

  it('stores an empty body', async () => {
    const { state } = await make();
    const id = await state.putBackup(b({ body: '' }));
    expect(await state.getBackup(id)).toMatchObject({ body: '', meta: { bytes: 0 } });
  });

  it('keeps backups for 30 days', async () => {
    const { state, clock } = await make();
    const old = await state.putBackup(b());
    clock.advance(DAY);
    const recent = await state.putBackup(b());
    clock.advance(29 * DAY - 1);
    expect((await state.listBackups(500)).map((m) => m.id)).toEqual([recent, old]);
    clock.advance(1);
    expect(await state.getBackup(old)).toBeNull();
    expect((await state.listBackups(500)).map((m) => m.id)).toEqual([recent]);
    expect((await state.getBackup(recent))!.body).toBe(ICS);
  });

  it('validates arguments', async () => {
    const { state } = await make();
    await expectInvalid(state.putBackup(null as unknown as In));
    await expectInvalid(state.putBackup(b({ body: 'x'.repeat(1_000_001) })));
    await expectInvalid(state.putBackup(b({ kind: 'mail' as BackupKind })));
    await expectInvalid(state.putBackup(b({ op: 'create' as 'update' })));
    await expectInvalid(state.putBackup(b({ target: '' })));
    await expectInvalid(state.putBackup(b({ target: 't'.repeat(2049) })));
    await expectInvalid(state.putBackup(b({ cid: '' })));
    await expectInvalid(state.putBackup(b({ body: 5 as unknown as string })));
    await expectInvalid(state.listBackups(501));
    await expectInvalid(state.getBackup(-1));
    await expectInvalid(state.getBackup(1.5));
    expect(await state.listBackups(500)).toEqual([]);
  });
});

describeBoth('backup storage bound (stored bodies ≤ LIMITS.backupMaxTotalBytes)', (make) => {
  it('stores a backup up to the bound exactly, refuses one beyond it (nothing stored), and accepts again once retention frees room', async () => {
    const s = await make();
    const { state, clock } = s;
    expect(LIMITS.backupMaxTotalBytes).toBe(1_000_000_000);
    await seedBackupBytes(s, LIMITS.backupMaxTotalBytes - 10, clock.now());
    const fits = await state.putBackup(b({ body: 'x'.repeat(10) }));
    expect((await state.storageStats()).backupBytes).toBe(LIMITS.backupMaxTotalBytes);
    const before = await state.listBackups(500);
    const e: unknown = await state.putBackup(b({ body: 'y' })).then(() => undefined, (err: unknown) => err);
    expect(e).toBeInstanceOf(Error);
    expect(e).not.toBeInstanceOf(BridgeError);
    expect(String((e as Error).message)).toMatch(/backup store full/);
    expect(await state.listBackups(500)).toEqual(before);
    expect((await state.storageStats()).backups).toBe(2);
    // The refusal used no id: the next stored backup takes the next one.
    clock.advance(31 * DAY);
    expect(await state.putBackup(b({ body: 'z' }))).toBe(fits + 1);
    expect(await state.storageStats()).toMatchObject({ backups: 1, backupBytes: 1 });
  });

  it('an empty body is never refused for size below the bound', async () => {
    const s = await make();
    await seedBackupBytes(s, LIMITS.backupMaxTotalBytes, s.clock.now());
    expect(await s.state.putBackup(b({ body: '' }))).toBeGreaterThan(0);
  });
});

describeBoth('storageStats', (make) => {
  it('reports the audit rows, the backups and their bytes against the bounds, after pruning expired rows', async () => {
    const { state, clock } = await make();
    expect(await state.storageStats()).toEqual({
      auditRows: 0, auditMaxRows: 100_000, backups: 0, backupBytes: 0, backupMaxBytes: 1_000_000_000,
      schemaVersion: SCHEMA_VERSION, minReader: 3, codeVersion: SCHEMA_VERSION,
    });
    await state.recordAudit({ cid: 'c', tool: 'contacts_delete', outcome: 'ok', targets: [], decision: null });
    await state.recordAudit({ cid: 'd', tool: 'contacts_delete', outcome: 'ok', targets: [], decision: null });
    await state.putBackup(b());
    await state.putBackup(b({ body: 'abc' }));
    expect(await state.storageStats()).toEqual({
      auditRows: 2, auditMaxRows: 100_000, backups: 2, backupBytes: utf8Len(ICS) + 3, backupMaxBytes: 1_000_000_000,
      schemaVersion: SCHEMA_VERSION, minReader: 3, codeVersion: SCHEMA_VERSION,
    });
    clock.advance(30 * DAY);
    expect(await state.storageStats()).toMatchObject({ auditRows: 0, backups: 0, backupBytes: 0 });
  });
});

describeBoth('backup account (schema v4)', (make) => {
  it('absent, null and icloud store no account, so their metadata is exactly as before', async () => {
    const { state, clock } = await make();
    const meta = (id: number) => ({ id, at: clock.now(), cid: 'cid-1', kind: 'event', target: 'e1.abcd', op: 'update', bytes: utf8Len(ICS) });
    const a = await state.putBackup(b());
    const n = await state.putBackup({ ...b(), account: null });
    const i = await state.putBackup({ ...b(), account: 'icloud' });
    for (const id of [a, n, i]) {
      const got = await state.getBackup(id);
      expect(got).toEqual({ meta: meta(id), body: ICS });
      expect(Object.keys(got!.meta)).toEqual(['id', 'at', 'cid', 'kind', 'target', 'op', 'bytes']);
    }
    expect(await state.listBackups(10)).toEqual([meta(i), meta(n), meta(a)]);
  });

  it('another account id is stored and reported', async () => {
    const { state, clock } = await make();
    const legacy = await state.putBackup(b());
    const id = await state.putBackup({ ...b({ kind: 'contact', target: 'c1.x' }), account: 'gmail-2' });
    const m = { id, at: clock.now(), cid: 'cid-1', kind: 'contact', target: 'c1.x', op: 'update', bytes: utf8Len(ICS), account: 'gmail-2' };
    expect(await state.getBackup(id)).toEqual({ meta: m, body: ICS });
    expect((await state.listBackups(10)).map((x) => x.account)).toEqual(['gmail-2', undefined]);
    expect(await state.getBackup(legacy)).not.toHaveProperty('meta.account');
  });

  it('refuses an invalid account (nothing stored, no id used)', async () => {
    const { state } = await make();
    for (const account of ['', 'Gmail', 'x', `a${'b'.repeat(31)}`, '1abc', 'icloud ', 5, {}, true]) {
      await expectInvalid(state.putBackup({ ...b(), account: account as string }));
    }
    expect(await state.listBackups(500)).toEqual([]);
    expect(await state.putBackup(b())).toBe(1);
  });
});

describe('backup (real object only)', () => {
  it('a backup without an account stores NULL in the account column', async () => {
    const s = await makeReal();
    await s.state.putBackup(b());
    await s.state.putBackup({ ...b(), account: 'icloud' });
    await s.state.putBackup({ ...b(), account: 'm365' });
    expect(await sql(s, 'SELECT id, account FROM backups ORDER BY id')).toEqual([
      { id: 1, account: null }, { id: 2, account: null }, { id: 3, account: 'm365' },
    ]);
  });

  it('never reuses an id after retention deletes every backup', async () => {
    const s = await makeReal();
    const first = await s.state.putBackup(b());
    s.clock.advance(31 * DAY);
    expect(await s.state.listBackups(10)).toEqual([]);
    expect(await count(s, 'backup_chunks')).toBe(0);
    const next = await s.state.putBackup(b());
    expect(next).toBe(first + 1);
    expect(await s.state.getBackup(first)).toBeNull();
  });

  it('chunks large bodies below the SQLite row limit', async () => {
    const s = await makeReal();
    await s.state.putBackup(b({ body: '€'.repeat(1_000_000) }));
    expect(await count(s, 'backup_chunks')).toBe(5);
  });
});
