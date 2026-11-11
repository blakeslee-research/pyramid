// WebCrypto helpers (DESIGN §5.1): digests, tokens, constant-time compare (HMAC with a fresh key), strict base64url.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { b64urlDecode, b64urlEncode, randomToken, sha256Hex, timingSafeEqualStr } from '../../../src/core/crypto';

afterEach(() => {
  vi.restoreAllMocks();
});

describe('sha256Hex', () => {
  it('matches known vectors for strings and bytes', async () => {
    expect(await sha256Hex('')).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    expect(await sha256Hex('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    expect(await sha256Hex(new TextEncoder().encode('abc'))).toBe(await sha256Hex('abc'));
    expect(await sha256Hex('é')).toBe(await sha256Hex(new Uint8Array([0xc3, 0xa9])));
  });

  it('hashes exactly the bytes of a subarray view (not its whole buffer)', async () => {
    const buf = new Uint8Array([1, 97, 98, 99, 2]);
    expect(await sha256Hex(buf.subarray(1, 4))).toBe(await sha256Hex('abc'));
  });
});

describe('randomToken', () => {
  it('is base64url of the requested length, unique', () => {
    expect(randomToken()).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(randomToken(9)).toMatch(/^[A-Za-z0-9_-]{12}$/);
    expect(randomToken(16)).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(b64urlDecode(randomToken(32))).toHaveLength(32);
    const s = new Set(Array.from({ length: 500 }, () => randomToken(16)));
    expect(s.size).toBe(500);
  });

  it('uses the CSPRNG', () => {
    const spy = vi.spyOn(crypto, 'getRandomValues');
    randomToken(8);
    expect(spy).toHaveBeenCalledTimes(1);
  });

  it.each([0, -1, 1.5, Number.NaN, 1025, '8' as unknown as number])('rejects byte count %j', (n) => {
    expect(() => randomToken(n)).toThrow(RangeError);
  });
});

describe('timingSafeEqualStr', () => {
  it('compares by value', async () => {
    expect(await timingSafeEqualStr('abc', 'abc')).toBe(true);
    expect(await timingSafeEqualStr('', '')).toBe(true);
    expect(await timingSafeEqualStr('abc', 'abd')).toBe(false);
    expect(await timingSafeEqualStr('abc', 'abcd')).toBe(false);
    expect(await timingSafeEqualStr('abc', '')).toBe(false);
    expect(await timingSafeEqualStr('é', 'é')).toBe(false);
    const long = 'x'.repeat(10_000);
    expect(await timingSafeEqualStr(long, long)).toBe(true);
    expect(await timingSafeEqualStr(long, `${long.slice(1)}y`)).toBe(false);
  });

  it('does not confuse inputs whose JS string forms collide only by truncation or prefix', async () => {
    expect(await timingSafeEqualStr('token', 'token\u0000')).toBe(false);
    expect(await timingSafeEqualStr('a'.repeat(64), 'a'.repeat(65))).toBe(false);
  });

  it('HMACs both inputs with a fresh random key per call and compares fixed-length digests', async () => {
    const imp = vi.spyOn(crypto.subtle, 'importKey');
    const sign = vi.spyOn(crypto.subtle, 'sign');
    await timingSafeEqualStr('a', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb');
    await timingSafeEqualStr('a', 'a');
    expect(imp).toHaveBeenCalledTimes(2);
    const k1 = imp.mock.calls[0]![1] as Uint8Array;
    const k2 = imp.mock.calls[1]![1] as Uint8Array;
    expect(k1).toHaveLength(32);
    expect(Buffer.from(k1).equals(Buffer.from(k2))).toBe(false);
    expect(imp.mock.calls[0]![2]).toEqual({ name: 'HMAC', hash: 'SHA-256' });
    expect(sign).toHaveBeenCalledTimes(4);
  });

  it('coerces non-strings via String() rather than throwing', async () => {
    expect(await timingSafeEqualStr(1 as unknown as string, '1')).toBe(true);
    expect(await timingSafeEqualStr(undefined as unknown as string, 'undefined')).toBe(true);
  });
});

describe('base64url', () => {
  it('round-trips bytes of every length and matches standard base64 without padding', () => {
    for (let n = 0; n < 70; n++) {
      const b = new Uint8Array(n).map((_v, i) => (i * 37 + n) & 0xff);
      const s = b64urlEncode(b);
      expect(s).toMatch(/^[A-Za-z0-9_-]*$/);
      expect(s).toBe(Buffer.from(b).toString('base64url'));
      expect([...b64urlDecode(s)]).toEqual([...b]);
    }
  });

  it('encodes strings as UTF-8', () => {
    expect(b64urlEncode('é/?')).toBe(Buffer.from('é/?', 'utf8').toString('base64url'));
    expect(b64urlEncode('\u{1f642}')).toBe('8J-Zgg');
  });

  it.each([
    'A', 'AAAAA', 'AA==', 'AB=', 'A+B/', 'AB CD', 'AB\nCD', 'é', 'AB.C', '%41', 'AQ\u0000', 'AB', 'AAB', 'AC', 'AAC',
  ])('strictly rejects malformed or non-canonical input %j', (s) => {
    // 'AB', 'AAB', 'AC', 'AAC' carry non-zero trailing bits → not the canonical encoding of any byte string.
    expect(() => b64urlDecode(s)).toThrow(TypeError);
  });

  it('accepts the canonical encodings of 1 and 2 bytes', () => {
    expect([...b64urlDecode('AA')]).toEqual([0]);
    expect([...b64urlDecode('AAA')]).toEqual([0, 0]);
    expect([...b64urlDecode('_w')]).toEqual([255]);
    expect([...b64urlDecode('')]).toEqual([]);
  });

  it('rejects non-strings', () => {
    expect(() => b64urlDecode(undefined as unknown as string)).toThrow(TypeError);
    expect(() => b64urlDecode(['AA'] as unknown as string)).toThrow(TypeError);
  });
});
