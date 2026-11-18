// The per-account purge (schema v6 addition, Run 2 deploy S1a; no caller until S1b): one transaction deletes exactly the
// named account's links and circuits rows, its card_index2 rows, its quota rows (`<action>@a:<account>` and
// `imap-logins@a:<account>`, every window) and its cache rows (`c:<account>:…`), and returns how many of each it deleted.
// Nothing of another account (including one whose id starts with the same letters, or a TAG of the same name), nothing of
// `icloud` (refused outright), and nothing global is touched. Every shared case runs against the real object and the fake.
import { describe, expect, it } from 'vitest';
import type { BridgeStateApi, CardIndexEntry } from '../../../src/core/state';
import { accountCachePrefix, accountQuotaKeys } from '../../../src/state/state-keys';
import { DAY, describeBoth, expectInvalid, makeReal, sql, type Subject } from './helpers';

const SEALED = `s1.${'A'.repeat(16)}.${'B'.repeat(40)}`;
const COL = '/123/carddavhome/card/';
const entry = (href: string): CardIndexEntry => ({ href: `${COL}${href}`, etag: '"e1"', summaryJson: '{"v":1}' });

/** What one account holds after `seed`, read through the API only. */
async function holdings(state: BridgeStateApi, account: string): Promise<Record<string, unknown>> {
  const legacy = account === 'icloud';
  return {
    link: legacy ? null : await state.linkGet(account),
    health: (await state.healthFor([account]))[0],
    index: await state.cardIndex2Get(account, COL),
    send: (await state.countQuota(legacy ? 'send' : `send@a:${account}`, 0)).used,
    drafts: (await state.countQuota(legacy ? 'drafts' : `drafts@a:${account}`, 0)).used,
    logins: (await state.consumeQuota(legacy ? 'imap-logins' : `imap-logins@a:${account}`, 0, 100, 'minute')).used,
    cache: legacy ? await state.cacheGet('mail:folders') : await state.cacheGet(`c:${account}:imap:folders`),
  };
}

/**
 * Rows for `work` (the account purged below), for `work-2` (an id that starts with the same letters), for `other`, for
 * `icloud` (the legacy alias, bare keys), for the TAG `work` and the global scope. `work` gets two quota rows of `send` (the
 * day before and today), one of `drafts` and one of the per-minute login quota: four quota rows; two cache rows; two index
 * rows. Everything but yesterday's `send@a:work` row is written today, so the reads in `holdings` see it.
 */
async function seed(s: Subject): Promise<void> {
  const { state, clock } = s;
  // `send@a:work` on two UTC days: two rows of one key (yesterday 2, today 3).
  await state.countQuota('send@a:work', 2);
  clock.advance(DAY);
  await state.countQuota('send@a:work', 3);
  for (const a of ['work', 'work-2', 'work2', 'my-work', 'wor', 'other']) {
    await state.linkPut(a, 'microsoft', `${a}@corp.example`, SEALED, ['offline_access']);
    await state.noteAuthFor(a, a === 'work' ? 'failed' : 'ok', `fp-${a}`);
    await state.cardIndex2Apply(a, COL, a === 'work' ? [entry('A.vcf'), entry('B.vcf')] : [entry('C.vcf')], []);
    await state.cachePut(`c:${a}:imap:folders`, `["INBOX-${a}"]`, 3600);
    await state.countQuota(`drafts@a:${a}`, 1);
    await state.consumeQuota(`imap-logins@a:${a}`, 1, 20, 'minute');
  }
  await state.cachePut('c:work:graph:delta-token', 'opaque', 3600);
  await state.cachePut('caps:work', 'probe', 3600);
  await state.noteAuthFor('icloud', 'ok', 'fp-icloud');
  await state.cardIndex2Apply('icloud', COL, [entry('I.vcf')], []);
  await state.cachePut('mail:folders', '["INBOX"]', 3600);
  for (const k of ['send', 'drafts', 'send@g', 'send@t:work', 'send@a:work-2', 'send@a:other']) await state.countQuota(k as 'send', 1);
  await state.consumeQuota('imap-logins', 1, 20, 'minute');
  // Idempotency rows (`<tool>:<account>:<key>`; `icloud`'s are `<tool>:<key>`): two of `work` (one finished with a stored result),
  // and one each of `work-2`, `other` and `icloud` under the same client key.
  for (const [key, tool] of [['mail_send:work:key00001', 'mail_send'], ['calendar_create_event:work:key00002', 'calendar_create_event'],
    ['mail_send:work-2:key00001', 'mail_send'], ['mail_send:my-work:key00001', 'mail_send'], ['mail_send:other:key00001', 'mail_send'],
    ['mail_send:key00001', 'mail_send']] as const) {
    await state.idemBegin(key, tool, 'fp');
  }
  await state.idemFinish('mail_send:work:key00001', 'done', '{"sent":true}');
  // Sealed secrets: two of `work` (`acct:work`, `acct:work:smtp`), and look-alikes that must stay: ids that start with it (work2,
  // work-2), end with it (my-work) or are a prefix of it (wor), a secret of `wor` whose own name mentions work, other accounts'
  // and the other namespaces.
  for (const n of ['acct:work', 'acct:work:smtp', 'acct:work2', 'acct:work-2', 'acct:work-2:smtp', 'acct:my-work', 'acct:wor',
    'acct:wor:work', 'acct:other', 'app:work', 'tool:work']) await state.secretPut(n, SEALED);
}

describeBoth('accountPurge (schema v6)', (make) => {
  it('deletes exactly the named account\'s rows, in every table, and returns the counts', async () => {
    const s = await make();
    await seed(s);
    const before = {
      work2: await holdings(s.state, 'work-2'), other: await holdings(s.state, 'other'), icloud: await holdings(s.state, 'icloud'),
      // Ids that start with `work`, end with it or are a prefix of it keep every row.
      overlaps: [await holdings(s.state, 'work2'), await holdings(s.state, 'my-work'), await holdings(s.state, 'wor')],
    };
    expect(before.icloud).toMatchObject({ send: 1, drafts: 1, logins: 1, cache: '["INBOX"]' });
    expect(await holdings(s.state, 'work')).toMatchObject({ send: 3, drafts: 1, logins: 1, cache: '["INBOX-work"]' });

    expect(await s.state.accountPurge('work')).toEqual({ links: 1, circuits: 1, index: 2, quotas: 4, cache: 2, idempotency: 2, secrets: 2 });

    // The account is gone everywhere: no link, a fresh (closed, no history) health row, no index, zero counters, no cache.
    expect(await holdings(s.state, 'work')).toEqual({
      link: null, health: { account: 'work', circuit: { open: false, consecutiveFailures: 0, openedAt: null }, lastOkAt: null, lastErrorCode: null, lastErrorAt: null },
      index: [], send: 0, drafts: 0, logins: 0, cache: null,
    });
    expect(await s.state.cacheGet('c:work:graph:delta-token')).toBeNull();
    // Nothing else changed: the look-alike account, another account, icloud, the tag `work`, the global scope, capability probes.
    expect(await holdings(s.state, 'work-2')).toEqual(before.work2);
    expect(await holdings(s.state, 'other')).toEqual(before.other);
    expect(await holdings(s.state, 'icloud')).toEqual(before.icloud);
    expect([await holdings(s.state, 'work2'), await holdings(s.state, 'my-work'), await holdings(s.state, 'wor')]).toEqual(before.overlaps);
    // Sealed secrets: `acct:work` and `acct:work:smtp` are gone; `work2`'s, `work-2`'s, `my-work`'s, `wor`'s, `other`'s and the
    // `app:` and `tool:` secrets named work stay (a shorter id's prefix and a longer id's name never match).
    expect((await s.state.secretList()).map((x) => x.name)).toEqual([
      'acct:my-work', 'acct:other', 'acct:wor', 'acct:wor:work', 'acct:work-2', 'acct:work-2:smtp', 'acct:work2', 'app:work', 'tool:work',
    ]);
    expect(await s.state.secretGet('acct:work')).toBeNull();
    expect(await s.state.secretGet('acct:work:smtp')).toBeNull();
    expect(await s.state.cardIndexGet(COL)).toEqual([entry('I.vcf')]);
    expect((await s.state.countQuota('send@t:work', 0)).used).toBe(1);
    expect((await s.state.countQuota('send@g', 0)).used).toBe(1);
    expect((await s.state.countQuota('send@a:work-2', 0)).used).toBe(1);
    expect(await s.state.cacheGet('caps:work')).toBe('probe');
    expect((await s.state.linkList()).map((l) => l.account)).toEqual(['my-work', 'other', 'wor', 'work-2', 'work2']);
    // Idempotency: the purged account's rows are gone (the same key and tool now begins a NEW call, not a replay of the stored
    // result), while another account's and `icloud`'s rows are intact.
    expect(await s.state.idemBegin('mail_send:work-2:key00001', 'mail_send', 'fp')).toEqual({ state: 'in_progress' });
    expect(await s.state.idemBegin('mail_send:my-work:key00001', 'mail_send', 'fp')).toEqual({ state: 'in_progress' });
    expect(await s.state.idemBegin('mail_send:other:key00001', 'mail_send', 'fp')).toEqual({ state: 'in_progress' });
    expect(await s.state.idemBegin('mail_send:key00001', 'mail_send', 'fp')).toEqual({ state: 'in_progress' });
    expect(await s.state.idemBegin('mail_send:work:key00001', 'mail_send', 'fp')).toEqual({ state: 'new' });
    expect(await s.state.idemBegin('calendar_create_event:work:key00002', 'calendar_create_event', 'fp')).toEqual({ state: 'new' });
  });

  it('a second purge, or a purge of an account that never held anything, deletes nothing and returns zeros', async () => {
    const s = await make();
    await seed(s);
    await s.state.accountPurge('work');
    const zero = { links: 0, circuits: 0, index: 0, quotas: 0, cache: 0, idempotency: 0, secrets: 0 };
    expect(await s.state.accountPurge('work')).toEqual(zero);
    expect(await s.state.accountPurge('never-seen')).toEqual(zero);
    expect((await s.state.linkList()).map((l) => l.account)).toEqual(['my-work', 'other', 'wor', 'work-2', 'work2']);
  });

  it('the purged account can be used again from scratch', async () => {
    const s = await make();
    await seed(s);
    await s.state.accountPurge('work');
    const l = await s.state.linkPut('work', 'google', 'new@corp.example', SEALED, ['openid']);
    expect(await s.state.linkGet('work')).toMatchObject({ linkId: l.linkId, address: 'new@corp.example' });
    expect((await s.state.countQuota('send@a:work', 1)).used).toBe(1);
    expect(await s.state.accountPurge('work')).toEqual({ links: 1, circuits: 0, index: 0, quotas: 1, cache: 0, idempotency: 0, secrets: 0 });
  });

  it('refuses icloud and any id the config schema would not accept, and then deletes nothing', async () => {
    const s = await make();
    await seed(s);
    const snapshot = async (): Promise<unknown> => ({
      work: await holdings(s.state, 'work'), icloud: await holdings(s.state, 'icloud'), links: await s.state.linkList(),
    });
    const before = await snapshot();
    for (const bad of ['icloud', '', 'w', 'Work', 'wo_rk', 'wo%k', 'c:work', 'work:', 'work@a', '-work', `w${'x'.repeat(31)}`, ' work']) {
      await expectInvalid(s.state.accountPurge(bad));
    }
    for (const bad of [null, undefined, 1, {}, ['work']]) await expectInvalid(s.state.accountPurge(bad as unknown as string));
    expect(await snapshot()).toEqual(before);
  });
});

describe('accountPurge: storage (real object)', () => {
  it('deletes exactly the rows it counts, in one transaction; leases, audit and backup rows are kept', async () => {
    const s = await makeReal();
    await seed(s);
    expect(await s.state.acquireLease('imap@work', 'holder', 60_000, 2)).toEqual({ granted: true });
    await s.state.recordAudit({ cid: 'c1', tool: 'mail_send', outcome: 'ok', targets: [], decision: null, account: 'work' });
    await s.state.putBackup({ cid: 'c2', kind: 'contact', target: 'k1.x', op: 'update', body: 'BEGIN:VCARD', account: 'work' });
    const n = async (q: string, ...b: unknown[]): Promise<number> => (await sql<{ n: number }>(s, q, ...b))[0]!.n;
    const keys = accountQuotaKeys('work');
    const inKeys = `key IN (${keys.map(() => '?').join(', ')})`;
    const prefix = accountCachePrefix('work');
    const totals = async (): Promise<Record<string, number>> => ({
      links: await n('SELECT count(*) AS n FROM links'), circuits: await n('SELECT count(*) AS n FROM circuits'),
      index: await n('SELECT count(*) AS n FROM card_index2'), quotas: await n('SELECT count(*) AS n FROM quotas'),
      cache: await n('SELECT count(*) AS n FROM cache'),
      idempotency: await n('SELECT count(*) AS n FROM idem'),
      secrets: await n('SELECT count(*) AS n FROM sealed_secrets'),
    });
    expect(await n(`SELECT count(*) AS n FROM quotas WHERE ${inKeys}`, ...keys)).toBe(4);
    expect(await n('SELECT count(*) AS n FROM cache WHERE substr(key, 1, ?) = ?', prefix.length, prefix)).toBe(2);
    const before = await totals();
    const counts = await s.state.accountPurge('work');
    const after = await totals();
    for (const k of Object.keys(before)) expect(before[k]! - after[k]!, k).toBe(counts[k as keyof typeof counts]);
    expect(await n(`SELECT count(*) AS n FROM quotas WHERE ${inKeys}`, ...keys)).toBe(0);
    expect(await n("SELECT count(*) AS n FROM cache WHERE key LIKE 'c:work%'")).toBe(2);   // c:work-2:… and c:work2:… stay
    expect(await n("SELECT count(*) AS n FROM circuits WHERE account = 'icloud'")).toBe(1);
    expect(await n("SELECT count(*) AS n FROM leases WHERE kind = 'imap@work'")).toBe(1);
    expect(await n("SELECT count(*) AS n FROM idem WHERE key LIKE '%work%'")).toBe(2);   // only mail_send:work-2:… and mail_send:my-work:… stay
    expect(await n("SELECT count(*) AS n FROM sealed_secrets WHERE name LIKE 'acct:work%'")).toBe(3);   // acct:work-2, acct:work-2:smtp, acct:work2 stay
    expect(await n("SELECT count(*) AS n FROM sealed_secrets WHERE name IN ('acct:work', 'acct:work:smtp')")).toBe(0);
    expect(await n("SELECT count(*) AS n FROM audit WHERE account = 'work'")).toBe(1);
    expect(await n("SELECT count(*) AS n FROM backups WHERE account = 'work'")).toBe(1);
  });

  it('the panel\'s usage read (consumeQuotas, amount 0, no limit) writes no row and refuses nothing, on the real tables', async () => {
    const s = await makeReal();
    const rows = async (): Promise<number> => (await sql<{ n: number }>(s, 'SELECT count(*) AS n FROM quotas'))[0]!.n;
    expect(await rows()).toBe(0);
    const read = (): { key: 'send@a:work' | 'send@g'; amount: number; limit: null }[] => [
      { key: 'send@a:work', amount: 0, limit: null }, { key: 'send@g', amount: 0, limit: null }];
    expect(await s.state.consumeQuotas(read())).toEqual({ allowed: true, used: [0, 0] });
    expect(await rows()).toBe(0);   // a read of a counter that was never written creates no row
    await s.state.countQuota('send@a:work', 2);
    expect(await rows()).toBe(1);
    expect(await s.state.consumeQuotas(read())).toEqual({ allowed: true, used: [2, 0] });
    expect(await rows()).toBe(1);
    s.clock.advance(DAY);   // the day rolls over: a read neither writes nor deletes the old day's row
    expect(await s.state.consumeQuotas(read())).toEqual({ allowed: true, used: [0, 0] });
    expect(await rows()).toBe(1);
  });

  it('the key helpers name exactly the account\'s own quota keys and cache prefix, and refuse icloud and invalid ids', () => {
    expect(accountQuotaKeys('work')).toEqual([
      'send@a:work', 'drafts@a:work', 'mail-updates@a:work', 'mail-trash@a:work', 'calendar-writes@a:work', 'contact-writes@a:work',
      'deletes@a:work', 'imap-logins@a:work',
    ]);
    expect(accountCachePrefix('work')).toBe('c:work:');
    for (const bad of ['icloud', '', 'W', 'w', 'wo_rk', 1, null]) {
      expect(() => accountQuotaKeys(bad as string), String(bad)).toThrow(/invalid key input/);
      expect(() => accountCachePrefix(bad as string), String(bad)).toThrow(/invalid key input/);
    }
  });
});
