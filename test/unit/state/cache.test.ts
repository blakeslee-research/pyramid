// DAV home / mail folder cache: fixed keys, TTL, value ≤ 524,288 chars.
import { expect, it } from 'vitest';
import type { CacheKey } from '../../../src/core/state';
import { describeBoth, expectInvalid } from './helpers';

describeBoth('cache', (make) => {
  it('puts, gets, overwrites and deletes', async () => {
    const { state } = await make();
    expect(await state.cacheGet('dav:caldav')).toBeNull();
    await state.cachePut('dav:caldav', '{"home":1}', 86_400);
    expect(await state.cacheGet('dav:caldav')).toBe('{"home":1}');
    await state.cachePut('dav:caldav', '{"home":2}', 86_400);
    expect(await state.cacheGet('dav:caldav')).toBe('{"home":2}');
    expect(await state.cacheGet('dav:carddav')).toBeNull();
    await state.cacheDelete('dav:caldav');
    expect(await state.cacheGet('dav:caldav')).toBeNull();
    await state.cacheDelete('mail:folders');   // idempotent
  });

  it('expires at its TTL', async () => {
    const { state, clock } = await make();
    await state.cachePut('mail:folders', '[]', 600);
    clock.advance(599_999);
    expect(await state.cacheGet('mail:folders')).toBe('[]');
    clock.advance(1);
    expect(await state.cacheGet('mail:folders')).toBeNull();
  });

  it('stores empty and maximum-size values exactly', async () => {
    const { state } = await make();
    await state.cachePut('dav:carddav', '', 60);
    expect(await state.cacheGet('dav:carddav')).toBe('');
    const big = 'é€'.repeat(262_144);   // 524,288 chars, multi-byte in UTF-8
    await state.cachePut('dav:carddav', big, 60);
    expect(await state.cacheGet('dav:carddav')).toBe(big);
  });

  it('validates arguments', async () => {
    const { state } = await make();
    await expectInvalid(state.cachePut('other' as CacheKey, 'v', 60));
    await expectInvalid(state.cachePut('dav:caldav', 'v'.repeat(524_289), 60));
    await expectInvalid(state.cachePut('dav:caldav', 'v', 0));
    await expectInvalid(state.cachePut('dav:caldav', 'v', 1.5));
    await expectInvalid(state.cachePut('dav:caldav', 7 as unknown as string, 60));
    await expectInvalid(state.cacheGet('x' as CacheKey));
    await expectInvalid(state.cacheDelete('x' as CacheKey));
    expect(await state.cacheGet('dav:caldav')).toBeNull();
  });
});

// D2 (GATEWAY-CONTRACTS C§2.4): the capability-probe and per-account connector-cache prefixes are accepted.
describeBoth('cache: widened keys (D2)', (make) => {
  it('stores caps: and c:<account>:<connector>: keys separately from today\'s keys', async () => {
    const { state } = await make();
    await state.cachePut('caps:m365:mail', 'p', 60);
    await state.cachePut('c:m365:graph-mail:folders', 'f', 60);
    await state.cachePut('mail:folders', 'today', 60);
    expect(await state.cacheGet('caps:m365:mail')).toBe('p');
    expect(await state.cacheGet('c:m365:graph-mail:folders')).toBe('f');
    expect(await state.cacheGet('mail:folders')).toBe('today');
    await state.cacheDelete('c:m365:graph-mail:folders');
    expect(await state.cacheGet('c:m365:graph-mail:folders')).toBeNull();
    expect(await state.cacheGet('caps:m365:mail')).toBe('p');
  });

  it('refuses keys outside the pattern', async () => {
    const { state } = await make();
    for (const k of ['caps:', 'caps:A', `caps:${'a'.repeat(81)}`, 'c:m365:x:', 'c:x:y:z', 'c:m365:graph-mail:K', 'dav:other']) {
      await expectInvalid(state.cachePut(k as CacheKey, 'v', 60));
      await expectInvalid(state.cacheGet(k as CacheKey));
      await expectInvalid(state.cacheDelete(k as CacheKey));
    }
  });
});
