// normalizeAddress (DESIGN §6.9): the single address normalizer behind every allowlist decision. It must never
// turn a string whose real delivery address differs from an allowlisted one into that allowlisted address.
import { describe, expect, it } from 'vitest';
import { normalizeAddress } from '../../../src/core/address';

describe('normalizeAddress: accepted forms', () => {
  it.each([
    ['friend@example.org', 'friend@example.org'],
    ['Friend@Example.ORG', 'friend@example.org'],
    ['  friend@example.org  ', 'friend@example.org'],
    ['\tfriend@example.org\r\n', 'friend@example.org'],
    ['mailto:friend@example.org', 'friend@example.org'],
    ['MAILTO:Friend@example.org', 'friend@example.org'],
    ['MailTo:friend@example.org', 'friend@example.org'],
    ['first.last+tag@sub.example.co.uk', 'first.last+tag@sub.example.co.uk'],
    ["o'brien@example.org", "o'brien@example.org"],
    ['a!#$%&*+/=?^_`{|}~-@example.org', 'a!#$%&*+/=?^_`{|}~-@example.org'],
    ['x@a-b.example', 'x@a-b.example'],
    ['x@1.2.3.4', 'x@1.2.3.4'], // dotted labels; matches the §6.9 pattern (an exact-match allowlist decides)
  ])('%j → %j', (input, out) => {
    expect(normalizeAddress(input)).toBe(out);
  });

  it('is idempotent and its output always re-normalizes to itself', () => {
    for (const s of ['Friend@Example.ORG', ' mailto:x@y.zz ', 'a+b@c.de']) {
      const n = normalizeAddress(s)!;
      expect(normalizeAddress(n)).toBe(n);
    }
  });

  it('keeps plus-addressing and dots significant (exact addresses, no provider-specific folding)', () => {
    expect(normalizeAddress('friend+x@example.org')).not.toBe(normalizeAddress('friend@example.org'));
    expect(normalizeAddress('f.riend@example.org')).not.toBe(normalizeAddress('friend@example.org'));
  });

  it('accepts exactly 64-char local parts, 63-char labels and 254-char totals', () => {
    const local = 'a'.repeat(64);
    expect(normalizeAddress(`${local}@example.org`)).toBe(`${local}@example.org`);
    const label = 'b'.repeat(63);
    expect(normalizeAddress(`x@${label}.org`)).toBe(`x@${label}.org`);
    const domain = `${'c'.repeat(63)}.${'d'.repeat(63)}.${'e'.repeat(63)}.${'f'.repeat(60)}`;
    const addr = `x@${domain}`;
    expect(addr.length).toBe(254);
    expect(normalizeAddress(addr)).toBe(addr);
  });
});

describe('normalizeAddress: rejected forms (never a different, allowlisted address)', () => {
  it.each([
    // display names and angle brackets
    '"friend@example.org" <evil@x.com>', 'Friend <friend@example.org>', '<friend@example.org>', 'friend@example.org <evil@x.com>',
    'evil@x.com <friend@example.org>', '"friend@example.org"', '<evil@x.com>friend@example.org',
    // multiple addresses / groups / lists
    'friend@example.org,evil@x.com', 'friend@example.org;evil@x.com', 'friend@example.org evil@x.com', 'friends: friend@example.org;',
    'undisclosed-recipients:;', 'friend@example.org, ',
    // quoted local parts, comments, source routes, bang paths, domain literals
    '"friend"@example.org', '"evil@x.com"@example.org', 'friend(comment)@example.org', 'friend@example.org(evil@x.com)',
    '@x.com:friend@example.org', '@evil.com,@x.com:friend@example.org', 'friend@[127.0.0.1]', 'friend@[IPv6:::1]', 'host!friend',
    'evil.com!friend@example.org!x', 'friend@example.org@evil.com', 'friend@@example.org',
    // trailing dots, spaces, controls inside
    'friend@example.org.', 'friend@.example.org', 'friend@example..org', 'friend@-example.org', 'friend@example-.org',
    'friend @example.org', 'friend@ example.org', 'friend@exa mple.org', 'friend\r\n@example.org', 'friend@example.org\r\nBcc: evil@x.com',
    'friend@example.org\u0000', 'friend\u0000@example.org', 'friend@example.org\u200B', 'fri\u200Bend@example.org',
    'friend\u00AD@example.org', 'friend@example.org\u202E',
    // Unicode confusables and IDN (ASCII only; no punycode conversion)
    'friend@exаmple.org', 'friеnd@example.org', 'friend@ｅxample.org', 'friend\uFF20example.org', 'friend@example\u3002org',
    'fri\u212Aend@example.org', '\u212Aate@example.org', 'friend@example.orġ', 'ﬁnd@example.org', 'friend@bücher.example',
    // structural
    '', ' ', 'mailto:', 'friend', '@example.org', 'friend@', 'friend@localhost', 'friend@example', 'mailto:mailto:friend@example.org',
    'mailto: friend@example.org', 'friend%40example.org',
  ])('%j → null', (input) => {
    expect(normalizeAddress(input)).toBeNull();
  });

  it('rejects over-long parts and totals', () => {
    expect(normalizeAddress(`${'a'.repeat(65)}@example.org`)).toBeNull();
    expect(normalizeAddress(`x@${'b'.repeat(64)}.org`)).toBeNull();
    const domain = `${'c'.repeat(63)}.${'d'.repeat(63)}.${'e'.repeat(63)}.${'f'.repeat(61)}`;
    expect(`x@${domain}`.length).toBe(255);
    expect(normalizeAddress(`x@${domain}`)).toBeNull();
  });

  it('rejects pathological lengths quickly', () => {
    const t0 = Date.now();
    expect(normalizeAddress(`${'a'.repeat(1_000_000)}@example.org`)).toBeNull();
    expect(normalizeAddress(`x@${'a.'.repeat(500_000)}org`)).toBeNull();
    expect(normalizeAddress(`${'a-'.repeat(200_000)}`)).toBeNull();
    expect(Date.now() - t0).toBeLessThan(2_000);
  });

  it('rejects non-strings', () => {
    for (const v of [null, undefined, 42, {}, ['friend@example.org'], { toString: () => 'friend@example.org' }]) {
      expect(normalizeAddress(v as unknown as string)).toBeNull();
    }
  });

  it('treats a percent-encoded prefix as a literal, different address (never decoded onto another)', () => {
    expect(normalizeAddress('mailto%3Afriend@example.org')).toBe('mailto%3afriend@example.org');
  });

  it('does not let Unicode case mapping manufacture an ASCII address', () => {
    // 'K' (KELVIN SIGN) lowercases to ASCII 'k'; it must be rejected, not folded onto kate@example.org.
    expect('\u212A'.toLowerCase()).toBe('k');
    expect(normalizeAddress('\u212Aate@example.org')).toBeNull();
    expect(normalizeAddress('KATE@example.org')).toBe('kate@example.org');
  });
});
