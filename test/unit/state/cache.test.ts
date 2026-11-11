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
