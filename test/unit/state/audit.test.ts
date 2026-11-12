// Audit trail (SEC-48): ids, outcome and decision only (never content); newest first; kept 30 days.
import { describe, expect, it } from 'vitest';
import { LIMITS } from '../../../src/core/limits';
import type { AuditEntry } from '../../../src/core/state';
import { DAY, describeBoth, expectInvalid, hasAuditCid, makeReal, seedAudit, sql } from './helpers';

type In = Omit<AuditEntry, 'at'>;
const rec = (over: Partial<In> = {}): In => ({ cid: 'cid-1', tool: 'mail_send', outcome: 'ok', targets: ['m1.x.1.2'], decision: 'send', ...over });

describeBoth('audit (SEC-48)', (make) => {
  it('records entries and lists them newest first', async () => {
    const { state, clock } = await make();
    const t0 = clock.now();
    await state.recordAudit(rec({ cid: 'a' }));
    clock.advance(1000);
    await state.recordAudit(rec({ cid: 'b', tool: 'contacts_delete', outcome: 'daily_cap_reached', targets: [], decision: null }));
    clock.advance(1000);
    await state.recordAudit(rec({ cid: 'c', outcome: 'gate_refused', targets: ['e1.abcd', 'b7'], decision: 'refused:participants_not_allowlisted' }));
    expect(await state.listAudit(10)).toEqual([
      { at: t0 + 2000, cid: 'c', tool: 'mail_send', outcome: 'gate_refused', targets: ['e1.abcd', 'b7'], decision: 'refused:participants_not_allowlisted' },
      { at: t0 + 1000, cid: 'b', tool: 'contacts_delete', outcome: 'daily_cap_reached', targets: [], decision: null },
      { at: t0, cid: 'a', tool: 'mail_send', outcome: 'ok', targets: ['m1.x.1.2'], decision: 'send' },
    ]);
    expect((await state.listAudit(2)).map((e) => e.cid)).toEqual(['c', 'b']);
    expect(await state.listAudit(0)).toEqual([]);
  });

  it('keeps entries for 30 days', async () => {
    const { state, clock } = await make();
    await state.recordAudit(rec({ cid: 'old' }));
    clock.advance(10 * DAY);
    await state.recordAudit(rec({ cid: 'new' }));
    clock.advance(20 * DAY - 1);
    expect((await state.listAudit(500)).map((e) => e.cid)).toEqual(['new', 'old']);
    clock.advance(1);
    expect((await state.listAudit(500)).map((e) => e.cid)).toEqual(['new']);
  });

  it('accepts the maximum sizes', async () => {
    const { state } = await make();
    const e = rec({ cid: 'c'.repeat(512), tool: 't'.repeat(512), targets: Array.from({ length: 50 }, () => 'x'.repeat(2048)), decision: 'd'.repeat(64) });
    await state.recordAudit(e);
    expect((await state.listAudit(1))[0]).toMatchObject(e);
  });

  it('validates arguments', async () => {
    const { state } = await make();
    await expectInvalid(state.recordAudit(null as unknown as In));
    await expectInvalid(state.recordAudit(rec({ cid: '' })));
    await expectInvalid(state.recordAudit(rec({ tool: 't'.repeat(513) })));
    await expectInvalid(state.recordAudit(rec({ outcome: 'exploded' as 'ok' })));
    await expectInvalid(state.recordAudit(rec({ outcome: 'toString' as 'ok' })));
    await expectInvalid(state.recordAudit(rec({ targets: Array.from({ length: 51 }, () => 'x') })));
    await expectInvalid(state.recordAudit(rec({ targets: ['x'.repeat(2049)] })));
    await expectInvalid(state.recordAudit(rec({ targets: [''] })));
    await expectInvalid(state.recordAudit(rec({ targets: 'x' as unknown as string[] })));
    await expectInvalid(state.recordAudit(rec({ decision: 'd'.repeat(65) })));
    await expectInvalid(state.recordAudit(rec({ decision: '' })));
    await expectInvalid(state.listAudit(501));
    await expectInvalid(state.listAudit(-1));
    await expectInvalid(state.listAudit(2.5));
    expect(await state.listAudit(500)).toEqual([]);
  });
});

describeBoth('audit storage bound (at most LIMITS.auditMaxRows rows, oldest dropped)', (make) => {
  it('keeps the newest 100,000 rows: each new row beyond the bound drops the oldest', async () => {
    const s = await make();
    expect(LIMITS.auditMaxRows).toBe(100_000);
    await seedAudit(s, LIMITS.auditMaxRows, s.clock.now() - 1000);
    expect((await s.state.storageStats()).auditRows).toBe(100_000);
    await s.state.recordAudit(rec({ cid: 'newest-1' }));
    expect((await s.state.storageStats()).auditRows).toBe(100_000);
    expect(await hasAuditCid(s, 'seed-0')).toBe(false);
    expect(await hasAuditCid(s, 'seed-1')).toBe(true);
    await s.state.recordAudit(rec({ cid: 'newest-2' }));
    expect((await s.state.storageStats()).auditRows).toBe(100_000);
    expect(await hasAuditCid(s, 'seed-1')).toBe(false);
    expect((await s.state.listAudit(2)).map((e) => e.cid)).toEqual(['newest-2', 'newest-1']);
  });

  it('below the bound nothing is dropped', async () => {
    const s = await make();
    await seedAudit(s, 10, s.clock.now());
    await s.state.recordAudit(rec({ cid: 'x' }));
    expect((await s.state.storageStats()).auditRows).toBe(11);
    expect(await hasAuditCid(s, 'seed-0')).toBe(true);
  });
});

describe('audit (real object only)', () => {
  it('stores exactly the audit fields, nothing else', async () => {
    const s = await makeReal();
    await s.state.recordAudit(rec());
    const cols = await sql<{ name: string }>(s, `SELECT name FROM pragma_table_info('audit') ORDER BY cid`);
    // `account` was added by schema v4 (nullable; NULL for the legacy alias icloud).
    expect(cols.map((c) => c.name)).toEqual(['seq', 'at', 'cid', 'tool', 'outcome', 'targets', 'decision', 'account']);
    expect(await sql(s, 'SELECT cid, tool, outcome, targets, decision, account FROM audit')).toEqual([
      { cid: 'cid-1', tool: 'mail_send', outcome: 'ok', targets: '["m1.x.1.2"]', decision: 'send', account: null },
    ]);
  });

  it('stores NULL for absent, null and icloud, and another account id as given', async () => {
    const s = await makeReal();
    await s.state.recordAudit(rec({ cid: 'a' }));
    await s.state.recordAudit({ ...rec({ cid: 'b' }), account: null });
    await s.state.recordAudit({ ...rec({ cid: 'c' }), account: 'icloud' });
    await s.state.recordAudit({ ...rec({ cid: 'd' }), account: 'm365' });
    expect(await sql(s, 'SELECT cid, account FROM audit ORDER BY seq')).toEqual([
      { cid: 'a', account: null }, { cid: 'b', account: null }, { cid: 'c', account: null }, { cid: 'd', account: 'm365' },
    ]);
  });
});

describeBoth('audit account (schema v4)', (make) => {
  it('absent, null and icloud record no account, so their entries are exactly as before', async () => {
    const { state, clock } = await make();
    const t = clock.now();
    await state.recordAudit(rec({ cid: 'a' }));
    await state.recordAudit({ ...rec({ cid: 'b' }), account: null });
    await state.recordAudit({ ...rec({ cid: 'c' }), account: 'icloud' });
    const list = await state.listAudit(10);
    expect(list).toEqual(['c', 'b', 'a'].map((cid) => ({ at: t, cid, tool: 'mail_send', outcome: 'ok', targets: ['m1.x.1.2'], decision: 'send' })));
    for (const e of list) expect(Object.keys(e)).toEqual(['at', 'cid', 'tool', 'outcome', 'targets', 'decision']);
  });

  it('another account id is recorded and listed', async () => {
    const { state, clock } = await make();
    await state.recordAudit(rec({ cid: 'legacy' }));
    await state.recordAudit({ ...rec({ cid: 'work' }), account: 'gmail-2' });
    expect(await state.listAudit(10)).toEqual([
      { at: clock.now(), cid: 'work', tool: 'mail_send', outcome: 'ok', targets: ['m1.x.1.2'], decision: 'send', account: 'gmail-2' },
      { at: clock.now(), cid: 'legacy', tool: 'mail_send', outcome: 'ok', targets: ['m1.x.1.2'], decision: 'send' },
    ]);
  });

  it('refuses an invalid account and records nothing', async () => {
    const { state } = await make();
    for (const account of ['', 'M365', 'x', `a${'b'.repeat(31)}`, '1abc', 'icloud ', 'a_b', 5, {}, false]) {
      await expectInvalid(state.recordAudit({ ...rec(), account: account as string }));
    }
    expect(await state.listAudit(500)).toEqual([]);
  });
});
