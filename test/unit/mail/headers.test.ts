// MIME header utilities (DESIGN §9.3; SEC-19, SEC-44).
import PostalMime from 'postal-mime';
import { describe, expect, it } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import {
  bareAddresses, encodeWords, formatAddressHeader, formatDate, formatHeader, isMessageId, needsEncoding, newMessageId,
  safeDisplayName, sanitizeHeaderValue, validMessageId, validMessageIdList, type HeaderName,
} from '../../../src/protocols/mime/headers';

describe('sanitizeHeaderValue', () => {
  it('turns every C0/C1 control (CR, LF, NUL, TAB, DEL, NEL) and U+2028/9 into a space, collapses and trims', () => {
    expect(sanitizeHeaderValue('a\r\nBcc: evil@x')).toBe('a Bcc: evil@x');
    expect(sanitizeHeaderValue('  a\0b\tc\u007fd\u0085e\u2028f\u2029g  ')).toBe('a b c d e f g');
    expect(sanitizeHeaderValue('\r\n\r\n')).toBe('');
    expect(sanitizeHeaderValue(undefined)).toBe('');
    expect(sanitizeHeaderValue(42)).toBe('');
  });

  it('caps at 998 chars without splitting a surrogate pair', () => {
    expect(sanitizeHeaderValue('x'.repeat(2000))).toHaveLength(998);
    const s = sanitizeHeaderValue(`${'x'.repeat(997)}😀tail`);
    expect(s).toBe('x'.repeat(997));
  });

  it('is idempotent', () => {
    const once = sanitizeHeaderValue(' a \r\n\tb ');
    expect(sanitizeHeaderValue(once)).toBe(once);
  });
});

describe('Message-ID validation', () => {
  it('accepts the §9.3 syntax only', () => {
    expect(validMessageId('<abc.123@example.org>')).toBe('<abc.123@example.org>');
    expect(validMessageId('  <abc@example.org>  ')).toBe('<abc@example.org>');
    for (const bad of [
      'abc@example.org', '<abc>', '<a b@example.org>', '<a@b\r\nBcc: x@y>', '<a<b@c>', '<a@b>>', '<@b>', '<a@>',
      `<${'a'.repeat(251)}@b>`, '<a@b>\0', '<ä@b>', '<a@b> <c@d>', null, undefined, 7,
    ]) {
      expect(validMessageId(bad)).toBeNull();
    }
    expect(isMessageId(`<${'a'.repeat(250)}@${'b'.repeat(250)}>`)).toBe(true);
  });

  it('keeps only valid References tokens, de-duplicated, the last 20', () => {
    expect(validMessageIdList('<a@x> junk <b c@x> <c@x>\r\nBcc: evil@x <d@x>')).toEqual(['<a@x>', '<c@x>', '<d@x>']);
    expect(validMessageIdList('<a@x> <b@x> <a@x>')).toEqual(['<b@x>', '<a@x>']);
    const many = Array.from({ length: 30 }, (_, i) => `<m${i}@x>`).join(' ');
    const kept = validMessageIdList(many);
    expect(kept).toHaveLength(20);
    expect(kept[0]).toBe('<m10@x>');
    expect(kept[19]).toBe('<m29@x>');
    expect(validMessageIdList(['<a@x>', 5, '<bad>'])).toEqual(['<a@x>']);
    expect(validMessageIdList(null)).toEqual([]);
  });

  it('generates <uuid@domain> ids and refuses a bad domain', () => {
    const id = newMessageId('icloud.com', '0E6C4B1A-0000-4000-8000-000000000001');
    expect(id).toBe('<0E6C4B1A-0000-4000-8000-000000000001@icloud.com>');
    expect(isMessageId(newMessageId('icloud.com'))).toBe(true);
    expect(() => newMessageId('icloud.com>\r\nBcc: x')).toThrow(BridgeError);
  });
});

describe('RFC 2047 encoding and folding', () => {
  it('encodes non-ASCII into ≤ 75-char UTF-8 B-words that never split a code point and decode back', async () => {
    const text = 'Grüße 😀 '.repeat(20) + '日本語のテキスト';
    const words = encodeWords(text);
    expect(words.length).toBeGreaterThan(1);
    for (const w of words) {
      expect(w.length).toBeLessThanOrEqual(75);
      expect(w).toMatch(/^=\?UTF-8\?B\?[A-Za-z0-9+/]+=*\?=$/);
      const bytes = Uint8Array.from(atob(w.slice(10, -2)), (c) => c.charCodeAt(0));
      expect(() => new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(bytes)).not.toThrow();
    }
    const header = formatHeader('Subject', text, 'text');
    const parsed = await PostalMime.parse(`${header}\r\nbody`);
    expect(parsed.subject).toBe(text.trim());
  });

  it('decides when unstructured text needs encoding', () => {
    expect(needsEncoding('plain ascii subject')).toBe(false);
    expect(needsEncoding('café')).toBe(true);
    expect(needsEncoding('looks like =?UTF-8?B?QmNjOg==?= a word')).toBe(true);
    expect(needsEncoding(`a ${'x'.repeat(80)}`)).toBe(true);
  });

  it('folds long ASCII values at spaces with lines ≤ 78 and keeps the value when unfolded', async () => {
    const value = Array.from({ length: 40 }, (_, i) => `word${i}`).join(' ');
    const h = formatHeader('Subject', value, 'text');
    const lines = h.split('\r\n');
    expect(lines.at(-1)).toBe('');
    for (const l of lines.slice(0, -1)) expect(l.length).toBeLessThanOrEqual(78);
    expect(lines.slice(1, -1).every((l) => l.startsWith(' '))).toBe(true);
    expect((await PostalMime.parse(`${h}\r\nx`)).subject).toBe(value);
  });

  it('a header value can never produce a second header line', async () => {
    const h = formatHeader('Subject', 'x\r\nBcc: evil@attacker.example\r\n\r\nbody', 'text');
    expect(h.split('\r\n').filter((l) => /^\S/.test(l))).toHaveLength(1);
    const parsed = await PostalMime.parse(`${h}\r\nbody`);
    expect(parsed.bcc).toBeUndefined();
    expect(parsed.headers.map((x) => x.key)).toEqual(['subject']);
  });

  it('encodes an ASCII value containing a literal encoded word so it is shown literally', async () => {
    const tricky = `=?UTF-8?B?${btoa('x\r\nBcc: evil@x')}?=`;
    const h = formatHeader('Subject', tricky, 'text');
    expect(h).not.toContain(tricky);
    expect((await PostalMime.parse(`${h}\r\nx`)).subject).toBe(tricky);
  });

  it('structured values must be printable ASCII and header names are fixed', () => {
    expect(() => formatHeader('References', '<ä@x>', 'structured')).toThrow(BridgeError);
    expect(() => formatHeader('X-Evil' as HeaderName, 'x', 'text')).toThrow(BridgeError);
    expect(() => formatHeader('Bcc\r\nX' as HeaderName, 'x', 'text')).toThrow(BridgeError);
    expect(formatHeader('MIME-Version', '1.0', 'structured')).toBe('MIME-Version: 1.0\r\n');
  });
});

describe('addresses', () => {
  it('formats address headers bare (never a display name) and rejects anything else', () => {
    expect(formatAddressHeader('To', ['Friend@Example.org', 'b@example.org'])).toBe('To: friend@example.org, b@example.org\r\n');
    expect(() => formatAddressHeader('To', ['"Friend" <friend@example.org>'])).toThrow(BridgeError);
    expect(() => formatAddressHeader('To', ['friend@example.org\r\nBcc: evil@x'])).toThrow(BridgeError);
    expect(() => formatAddressHeader('To', [])).toThrow(BridgeError);
    const many = Array.from({ length: 50 }, (_, i) => `recipient${i}@example.org`);
    const h = formatAddressHeader('Cc', many);
    for (const l of h.split('\r\n')) expect(l.length).toBeLessThanOrEqual(78);
  });

  it('never cuts an address list: every recipient is named, whole, however long the field gets', () => {
    for (const many of [
      Array.from({ length: 50 }, (_, i) => `person.number${i}@example.com`),
      Array.from({ length: 50 }, (_, i) => `${'long-local-part-'.repeat(3)}${i}@${'sub.'.repeat(20)}example.com`),
    ]) {
      const h = formatAddressHeader('To', many);
      expect(h.slice(3).replace(/\r\n/g, '').split(',').map((a) => a.trim())).toEqual(many);
      for (const l of h.split('\r\n')) expect(l.length).toBeLessThanOrEqual(998);
    }
  });

  it('never cuts a Message-ID list: written whole, and the newest ids are kept when it is read', () => {
    const ids = Array.from({ length: 30 }, (_, i) => `<${'x'.repeat(50)}${i}@mail.example.com>`);
    expect(formatHeader('References', ids.join(' '), 'structured').slice(11).trim().split(/\s+/)).toEqual(ids);
    expect(validMessageIdList(ids.join(' '))).toEqual(ids.slice(-20));
    // A hostile value: only whole ids from its end, in bounded work.
    const huge = `${'<a@b> '.repeat(20_000)}${ids.join(' ')}`;
    expect(validMessageIdList(huge)).toEqual(ids.slice(-20));
  });

  it('bareAddresses normalizes, drops invalid entries and display-name forms, de-duplicates', () => {
    expect(bareAddresses(['A@x.example', 'a@x.example', 'Bob <b@x.example>', 'mailto:c@x.example', 7, 'nope'])).toEqual(['a@x.example', 'c@x.example']);
    expect(bareAddresses(undefined)).toEqual([]);
  });

  it('drops deceptive display names that could pose as an address', () => {
    expect(safeDisplayName('friend@example.org')).toBeNull();
    expect(safeDisplayName('"friend@example.org"')).toBeNull();
    expect(safeDisplayName('owner＠icloud.com')).toBeNull();
    expect(safeDisplayName('Ann\r\nBcc: x')).toBe('Ann Bcc: x');
    expect(safeDisplayName('   ')).toBeNull();
    expect(safeDisplayName('Jürgen Müller')).toBe('Jürgen Müller');
    expect(safeDisplayName('n'.repeat(300))).toHaveLength(200);
  });
});

describe('formatDate', () => {
  it('writes RFC 5322 dates in UTC', () => {
    expect(formatDate(Date.UTC(2026, 10, 11, 9, 5, 3))).toBe('Wed, 11 Nov 2026 09:05:03 +0000');
    expect(formatDate(0)).toBe('Thu, 1 Jan 1970 00:00:00 +0000');
    expect(() => formatDate(Number.NaN)).toThrow(BridgeError);
  });
});
