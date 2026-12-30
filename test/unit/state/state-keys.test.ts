// The Durable Object's key validators (GATEWAY-DESIGN §8.4, §13.5; GATEWAY-CONTRACTS C§2.4, C§11): accept and reject
// matrices for every form, today's keys for `icloud`, and every built key passing its validator.
import { describe, expect, it } from 'vitest';
import type { OAuthProvider } from '../../../src/config/connectors';
import { AccountIdZ, OAuthAppZ, QUOTA_ACTIONS as SCHEMA_QUOTA_ACTIONS } from '../../../src/config/schema';
import {
  accountQuotaKeys, CACHE_KEY_RE, isAccountId, isCacheKey, isDailyQuotaKey, isLeaseKind, isQuotaKey, isSuffixAccount, isWebToolId,
  LEGACY_CACHE_KEYS, LEGACY_LEASE_KINDS, LEGACY_QUOTA_KEYS, LINK_PROVIDERS, QUOTA_ACTIONS, quotaKeyFor, storageKeyFor, WEB_CALLS, WEB_MINUTE,
} from '../../../src/state/state-keys';

const LONG_TAG = `t${'a'.repeat(23)}`;          // 24 chars: the longest tag
const LONG_ACCOUNT = `a${'b'.repeat(30)}`;      // 31 chars: the longest account id
const NON_STRINGS: readonly unknown[] = [undefined, null, 0, 1, true, {}, [], ['send'], Symbol.iterator];

describe('the quota-action list', () => {
  it('equals the config schema list, in order', () => {
    expect([...QUOTA_ACTIONS]).toEqual([...SCHEMA_QUOTA_ACTIONS]);
    expect([...LEGACY_QUOTA_KEYS]).toEqual([...SCHEMA_QUOTA_ACTIONS, 'imap-logins']);
  });
});

describe('isQuotaKey', () => {
  it("accepts today's bare keys in either window (as today)", () => {
    for (const k of LEGACY_QUOTA_KEYS) for (const w of ['utc-day', 'minute']) expect(isQuotaKey(k, w), `${k} ${w}`).toBe(true);
  });

  it('accepts scoped daily keys in the UTC-day window only', () => {
    for (const a of QUOTA_ACTIONS) {
      for (const k of [`${a}@g`, `${a}@t:work`, `${a}@t:x`, `${a}@t:${LONG_TAG}`, `${a}@t:a-1`, `${a}@a:m365`, `${a}@a:${LONG_ACCOUNT}`, `${a}@a:gmail-2`]) {
        expect(isQuotaKey(k, 'utc-day'), k).toBe(true);
        expect(isQuotaKey(k, 'minute'), k).toBe(false);
      }
    }
  });

  it('accepts scoped login keys in the minute window only', () => {
    for (const k of ['imap-logins@a:m365', `imap-logins@a:${LONG_ACCOUNT}`]) {
      expect(isQuotaKey(k, 'minute'), k).toBe(true);
      expect(isQuotaKey(k, 'utc-day'), k).toBe(false);
    }
  });

  it('rejects icloud-suffixed keys (they would split today\'s counter), bad scopes, over-length names and unknown windows', () => {
    const bad = [
      'send@a:icloud', 'imap-logins@a:icloud', 'deletes@a:icloud', 'sends', 'send ', ' send', 'SEND', 'send@', 'send@x', 'send@G',
      'send@g ', 'send@t:', 'send@t:Work', 'send@t:1x', `send@t:${LONG_TAG}a`, 'send@t:a_b', 'send@a:', 'send@a:x', `send@a:${LONG_ACCOUNT}c`,
      'send@a:M365', 'send@a:1abc', 'send@g@g', 'send@t:work@g', 'imap-logins@g', 'imap-logins@t:work', 'imap-logins@a:', '@g', 'g',
      'imap-login', 'imap-logins@a:m365 ', 'send\u0000@g', '', 'send@a:m365\n', 'drafts@a:m365@a:gmail',
    ];
    for (const k of bad) for (const w of ['utc-day', 'minute']) expect(isQuotaKey(k, w), `${JSON.stringify(k)} ${w}`).toBe(false);
    for (const w of ['hour', '', 'UTC-DAY', undefined, null, 1]) expect(isQuotaKey('send', w)).toBe(false);
    for (const k of NON_STRINGS) expect(isQuotaKey(k, 'utc-day')).toBe(false);
  });
});

describe('isDailyQuotaKey (countQuota, consumeQuotas)', () => {
  it('accepts the daily actions, bare and scoped', () => {
    for (const a of QUOTA_ACTIONS) for (const k of [a, `${a}@g`, `${a}@t:work`, `${a}@a:m365`]) expect(isDailyQuotaKey(k), k).toBe(true);
  });
  it('rejects every login key, icloud-suffixed keys and junk', () => {
    for (const k of ['imap-logins', 'imap-logins@a:m365', 'send@a:icloud', 'sends', 'send@x', '', 'send@t:', ...NON_STRINGS]) {
      expect(isDailyQuotaKey(k), String(k)).toBe(false);
    }
  });
});

describe('isLeaseKind', () => {
  it('accepts imap, smtp and the per-account kinds', () => {
    for (const k of ['imap', 'smtp', 'imap@m365', 'smtp@gmail', `imap@${LONG_ACCOUNT}`, 'smtp@a-b']) expect(isLeaseKind(k), k).toBe(true);
  });
  it('rejects icloud-suffixed kinds (icloud keeps the bare pool), other services and malformed accounts', () => {
    for (const k of ['imap@icloud', 'smtp@icloud', 'caldav', 'IMAP', 'imap@', 'imap@x', `imap@${LONG_ACCOUNT}c`, 'imap@M365', 'imap@a:m365',
      'pop@m365', '@m365', 'imap@m365@x', 'imap ', '', ...NON_STRINGS]) {
      expect(isLeaseKind(k), String(k)).toBe(false);
    }
  });
});

describe('isCacheKey', () => {
  it("accepts today's keys, capability probes and per-account connector caches", () => {
    for (const k of [...LEGACY_CACHE_KEYS, 'caps:m365:mail', `caps:${'a'.repeat(80)}`, 'caps:x-1:2', 'c:m365:graph-mail:folders',
      `c:${LONG_ACCOUNT}:${'c'.repeat(31)}:${'k'.repeat(64)}`, 'c:gmail:gmail-mail:labels:v_1']) {
      expect(isCacheKey(k), k).toBe(true);
    }
  });
  it('rejects everything else', () => {
    for (const k of ['dav:other', 'mail:folders ', 'MAIL:FOLDERS', 'caps:', `caps:${'a'.repeat(81)}`, 'caps:A', 'caps:a b', 'c:m365:graph-mail:',
      'c:m365::x', 'c::x:y', 'c:x:y:z', 'c:1ab:x:y', `c:m365:${'c'.repeat(32)}:k`, `c:m365:x:${'k'.repeat(65)}`, 'c:m365:x:K', 'c:m365:x:a/b',
      'c:m365:x_y:k', 'x', '', ...NON_STRINGS]) {
      expect(isCacheKey(k), String(k)).toBe(false);
    }
    expect(CACHE_KEY_RE.flags).toBe('');
  });
});

describe('quotaKeyFor and storageKeyFor', () => {
  it("storageKeyFor('icloud', …) returns today's keys", () => {
    for (const a of QUOTA_ACTIONS) expect(storageKeyFor('icloud', { quota: a })).toBe(a);
    expect(storageKeyFor('icloud', { lease: 'imap' })).toBe('imap');
    expect(storageKeyFor('icloud', { lease: 'smtp' })).toBe('smtp');
    expect(storageKeyFor('icloud', { logins: true })).toBe('imap-logins');
    for (const k of LEGACY_CACHE_KEYS) expect(storageKeyFor('icloud', { cache: k })).toBe(k);
    expect(storageKeyFor('icloud', { idem: { tool: 'mail_send', key: 'k-1' } })).toBe('mail_send:k-1');
  });

  it('other accounts get suffixed keys (GATEWAY-CONTRACTS C§11 table)', () => {
    expect(storageKeyFor('m365', { quota: 'send' })).toBe('send@a:m365');
    expect(storageKeyFor('m365', { lease: 'imap' })).toBe('imap@m365');
    expect(storageKeyFor('m365', { logins: true })).toBe('imap-logins@a:m365');
    expect(storageKeyFor('m365', { cache: 'graph-mail:folders' })).toBe('c:m365:graph-mail:folders');
    expect(storageKeyFor('m365', { cache: 'mail:folders' })).toBe('c:m365:mail:folders');
    expect(storageKeyFor('gmail', { idem: { tool: 'mail_send', key: 'k' } })).toBe('mail_send:gmail:k');
  });

  it('quotaKeyFor maps every scope (§8.4); account icloud is the bare alias', () => {
    expect(quotaKeyFor('global', 'send')).toBe('send@g');
    expect(quotaKeyFor('tag:work', 'drafts')).toBe('drafts@t:work');
    expect(quotaKeyFor('account:m365', 'deletes')).toBe('deletes@a:m365');
    expect(quotaKeyFor('account:icloud', 'deletes')).toBe('deletes');
  });

  it('refuses inputs that would not validate', () => {
    for (const f of [
      () => quotaKeyFor('tag:Work', 'send'), () => quotaKeyFor('account:x', 'send'), () => quotaKeyFor('global', 'imap-logins' as 'send'),
      () => quotaKeyFor('other' as 'global', 'send'), () => storageKeyFor('M365', { quota: 'send' }), () => storageKeyFor('m365', { cache: 'BAD' }),
      () => storageKeyFor('m365', { lease: 'pop' as 'imap' }), () => storageKeyFor('icloud', { cache: 'x' }),
    ]) {
      expect(f).toThrow(/state-keys/);
    }
  });

  it('every key the two builders produce passes its validator', () => {
    const accounts = ['icloud', 'm365', 'gmail', 'fastmail', LONG_ACCOUNT];
    const tags = ['personal', 'work', 'x', LONG_TAG];
    for (const a of QUOTA_ACTIONS) {
      for (const scope of ['global' as const, ...tags.map((t) => `tag:${t}` as const), ...accounts.map((x) => `account:${x}` as const)]) {
        expect(isDailyQuotaKey(quotaKeyFor(scope, a))).toBe(true);
        expect(isQuotaKey(quotaKeyFor(scope, a), 'utc-day')).toBe(true);
      }
      for (const acct of accounts) expect(isDailyQuotaKey(storageKeyFor(acct, { quota: a }))).toBe(true);
    }
    for (const acct of accounts) {
      for (const lease of LEGACY_LEASE_KINDS) expect(isLeaseKind(storageKeyFor(acct, { lease }))).toBe(true);
      expect(isQuotaKey(storageKeyFor(acct, { logins: true }), 'minute')).toBe(true);
      for (const cache of ['mail:folders', 'dav:caldav', 'graph-mail:folders', 'imap:caps']) {
        if (acct === 'icloud' && !(LEGACY_CACHE_KEYS as readonly string[]).includes(cache) && !/^[a-z0-9-]{1,31}:/.test(cache)) continue;
        expect(isCacheKey(storageKeyFor(acct, { cache }))).toBe(true);
      }
    }
  });
});

describe('isAccountId and LINK_PROVIDERS (schema v4)', () => {
  it('isAccountId accepts exactly what the config schema AccountIdZ accepts, icloud included', () => {
    const samples = ['icloud', 'm365', 'gmail', 'gmail-2', 'ab', LONG_ACCOUNT, `${LONG_ACCOUNT}c`, 'a', '1abc', 'M365', 'a_b', 'a b', '-ab',
      'ab-', 'icloud ', ' icloud', 'ICLOUD', '', 'a\n', 'ä-b', 'fastmail'];
    for (const a of samples) expect(isAccountId(a), JSON.stringify(a)).toBe(AccountIdZ.safeParse(a).success);
    expect(isAccountId('icloud')).toBe(true);
    // The suffix validator still refuses icloud (unchanged): only the per-account v4 methods take it.
    expect(isSuffixAccount('icloud')).toBe(false);
    for (const a of samples) if (a !== 'icloud') expect(isSuffixAccount(a), JSON.stringify(a)).toBe(isAccountId(a));
    for (const v of NON_STRINGS) expect(isAccountId(v)).toBe(false);
  });

  it('LINK_PROVIDERS equals the config schema OAuth providers, in order', () => {
    expect([...LINK_PROVIDERS]).toEqual(['microsoft', 'google']);
    expect(OAuthAppZ.options.map((o) => o.shape.provider.value)).toEqual([...LINK_PROVIDERS]);
    const pinned: readonly OAuthProvider[] = LINK_PROVIDERS;
    expect(pinned).toHaveLength(2);
  });
});

// S3 (decision 108): the grammar of the web-tool counters ships one deploy before S4 writes them (SEC-105, readers first). A web
// tool id is `[a-z][a-z0-9_-]{1,40}` (2 to 41 characters), assigned once by S4 and never changed on a rename.
describe('the web quota keys (S3 grammar, no writer until S4)', () => {
  const LONG_ID = `w${'a'.repeat(40)}`;          // 41 characters: the longest id
  const IDS = ['ab', 'w1', 'search-web', 'fetch_page', 'a-b_c-9', LONG_ID];
  const BAD_IDS = ['', 'a', `${LONG_ID}a`, 'A1', 'aB', '1ab', '-ab', '_ab', 'a.b', 'a b', 'a:b', 'a/b', 'a@b', 'ab\n', ' ab', 'ab ', 'ä-b', 'ab\u0000'];

  it('the names and the id grammar', () => {
    expect(WEB_CALLS).toBe('web-calls');
    expect(WEB_MINUTE).toBe('web-minute');
    for (const id of IDS) expect(isWebToolId(id), id).toBe(true);
    for (const id of [...BAD_IDS, ...NON_STRINGS]) expect(isWebToolId(id), String(id)).toBe(false);
  });

  it('web-calls@g and web-calls@w:<id> are per-UTC-day keys: UTC-day window and the daily validator only', () => {
    for (const k of ['web-calls@g', ...IDS.map((id) => `web-calls@w:${id}`)]) {
      expect(isQuotaKey(k, 'utc-day'), k).toBe(true);
      expect(isQuotaKey(k, 'minute'), k).toBe(false);
      expect(isDailyQuotaKey(k), k).toBe(true);
    }
  });

  it('web-minute@w:<id> is a per-minute key: minute window only, never a daily key', () => {
    for (const k of IDS.map((id) => `web-minute@w:${id}`)) {
      expect(isQuotaKey(k, 'minute'), k).toBe(true);
      expect(isQuotaKey(k, 'utc-day'), k).toBe(false);
      expect(isDailyQuotaKey(k), k).toBe(false);
    }
  });

  it('refuses a missing or malformed id, a wrong scope letter, the other window and look-alike names, in both windows', () => {
    const bad = [
      ...BAD_IDS.map((id) => `web-calls@w:${id}`), ...BAD_IDS.map((id) => `web-minute@w:${id}`),
      // no scope, a wrong scope letter, a tag or account scope (only `w:<id>` and the global `@g` exist for web keys)
      'web-calls', 'web-calls@', 'web-calls@w', 'web-calls@t:ab', 'web-calls@t:work', 'web-calls@a:m365', 'web-calls@a:ab', 'web-calls@x:ab',
      'web-calls@W:ab', 'web-calls@G', 'web-calls@g ', 'web-calls@g@g', 'web-calls@g:ab', 'web-calls@w:ab@g', 'web-calls@w:ab@w:cd',
      'web-minute', 'web-minute@', 'web-minute@g', 'web-minute@t:ab', 'web-minute@a:m365', 'web-minute@x:ab', 'web-minute@w', 'web-minute@w:ab@g',
      // other names, case, a daily action with a web scope, a web action with a legacy scope
      'WEB-CALLS@g', 'Web-Calls@w:ab', 'web_calls@g', 'web-call@g', 'web-calls-x@g', 'web@g', 'web-minutes@w:ab',
      'send@w:ab', 'imap-logins@w:ab', 'web-calls@a:icloud', 'web-minute@a:icloud', '@w:ab', 'w:ab',
    ];
    for (const k of bad) {
      for (const w of ['utc-day', 'minute']) expect(isQuotaKey(k, w), `${JSON.stringify(k)} ${w}`).toBe(false);
      expect(isDailyQuotaKey(k), JSON.stringify(k)).toBe(false);
    }
    // the right key in the wrong window, and an unknown window, stay refused
    expect(isQuotaKey('web-calls@g', 'minute')).toBe(false);
    expect(isQuotaKey('web-calls@w:ab', 'minute')).toBe(false);
    expect(isQuotaKey('web-minute@w:ab', 'utc-day')).toBe(false);
    for (const w of ['hour', '', 'UTC-DAY', undefined, null, 1]) {
      expect(isQuotaKey('web-calls@g', w)).toBe(false);
      expect(isQuotaKey('web-minute@w:ab', w)).toBe(false);
    }
    for (const k of NON_STRINGS) { expect(isQuotaKey(k, 'utc-day')).toBe(false); expect(isDailyQuotaKey(k)).toBe(false); }
  });

  it("the widening leaves today's keys, the builders and the per-account purge list exactly as they were", () => {
    expect([...LEGACY_QUOTA_KEYS]).toEqual([...QUOTA_ACTIONS, 'imap-logins']);
    for (const k of LEGACY_QUOTA_KEYS) for (const w of ['utc-day', 'minute']) expect(isQuotaKey(k, w), `${k} ${w}`).toBe(true);
    // accountPurge deletes exactly these rows of one account; a web key belongs to no account, expires with its window and needs no row
    expect(accountQuotaKeys('m365')).toEqual([...QUOTA_ACTIONS.map((a) => `${a}@a:m365`), 'imap-logins@a:m365']);
    expect(accountQuotaKeys('m365').some((k) => k.startsWith('web-'))).toBe(false);
    // no builder makes a web key: storageKeyFor and quotaKeyFor still take only the daily actions and the login quota
    for (const a of QUOTA_ACTIONS) expect(quotaKeyFor('global', a).startsWith('web-')).toBe(false);
    expect(() => quotaKeyFor('global', 'web-calls' as 'send')).toThrow(/state-keys/);
    expect(() => storageKeyFor('m365', { quota: 'web-calls' as 'send' })).toThrow(/state-keys/);
  });
});
