// Opaque ids and cursors (DESIGN §6.2): exact patterns, round trips, forgery and tamper resistance, canonical JSON.
import { describe, expect, it } from 'vitest';
import { b64urlEncode } from '../../../src/core/crypto';
import { BridgeError } from '../../../src/core/errors';
import {
  canonicalJson, decodeCursor, decodeMessageId, decodePathId, encodeCursor, encodeMessageId, encodePathId, ID_PATTERNS, queryHash,
  type CursorState,
} from '../../../src/core/ids';

function expectInvalid(fn: () => unknown, field: string): void {
  let err: unknown;
  try { fn(); } catch (e) { err = e; }
  expect(err).toBeInstanceOf(BridgeError);
  expect((err as BridgeError).code).toBe('invalid_input');
  expect((err as BridgeError).detail).toEqual({ field });
}

function expectInternal(fn: () => unknown): void {
  let err: unknown;
  try { fn(); } catch (e) { err = e; }
  expect(err).toBeInstanceOf(BridgeError);
  expect((err as BridgeError).code).toBe('internal');
}

describe('ID_PATTERNS', () => {
  it('are exactly the §6.2 expressions', () => {
    expect(ID_PATTERNS.message.source).toBe('^m1\\.[A-Za-z0-9_-]{1,700}\\.[1-9]\\d{0,9}\\.[1-9]\\d{0,9}$');
    expect(ID_PATTERNS.calendar.source).toBe('^k1\\.[A-Za-z0-9_-]{4,1400}$');
    expect(ID_PATTERNS.event.source).toBe('^e1\\.[A-Za-z0-9_-]{4,1400}$');
    expect(ID_PATTERNS.contact.source).toBe('^c1\\.[A-Za-z0-9_-]{4,1400}$');
    expect(ID_PATTERNS.cursor.source).toBe('^p1\\.[A-Za-z0-9_-]{4,8192}$');
    for (const re of Object.values(ID_PATTERNS)) expect(re.flags).toBe('');
  });
});

describe('message ids', () => {
  it('round-trips mailbox (UTF-8), uidValidity and uid', () => {
    for (const [mb, uv, uid] of [['INBOX', 1, 1], ['Sent Messages', 4294967295, 4294967295], ['Ordner/Ünter 日本', 12345, 9], ['a.b.c', 7, 8]] as const) {
      const id = encodeMessageId(mb, uv, uid);
      expect(id).toMatch(ID_PATTERNS.message);
      expect(id).toBe(`m1.${b64urlEncode(mb)}.${uv}.${uid}`);
      expect(decodeMessageId(id)).toEqual({ mailbox: mb, uidValidity: uv, uid });
    }
  });

  it('refuses to encode invalid parts', () => {
    for (const [mb, uv, uid] of [['', 1, 1], ['INBOX', 0, 1], ['INBOX', 1, 0], ['INBOX', 4294967296, 1], ['INBOX', 1, 1.5], ['INBOX', -1, 1],
      ['INBOX', Number.NaN, 1], [undefined, 1, 1], ['x'.repeat(600), 1, 1]] as const) {
      expectInternal(() => encodeMessageId(mb as unknown as string, uv, uid));
    }
  });

  const good = encodeMessageId('INBOX', 5, 6);
  const mb = good.split('.')[1]!;

  it.each([
    ['uid > 2^32-1', `m1.${mb}.5.4294967296`], ['uidValidity > 2^32-1', `m1.${mb}.9999999999.6`], ['zero uid', `m1.${mb}.5.0`],
    ['leading zero', `m1.${mb}.05.6`], ['negative', `m1.${mb}.-5.6`], ['11 digits', `m1.${mb}.12345678901.6`], ['extra part', `${good}.7`],
    ['missing part', `m1.${mb}.5`], ['wrong prefix', `m2.${mb}.5.6`], ['uppercase prefix', `M1.${mb}.5.6`], ['padding', `m1.${mb}=.5.6`],
    ['standard base64 chars', `m1.${mb}+/.5.6`], ['empty mailbox', 'm1..5.6'], ['non-canonical b64', 'm1.SV.5.6'],
    ['invalid UTF-8', `m1.${b64urlEncode(new Uint8Array([0xff, 0xfe]))}.5.6`], ['overlong UTF-8', `m1.${b64urlEncode(new Uint8Array([0xc0, 0xaf]))}.5.6`],
    ['lone surrogate (CESU)', `m1.${b64urlEncode(new Uint8Array([0xed, 0xa0, 0x80]))}.5.6`], ['whitespace', ` ${good}`], ['trailing newline', `${good}\n`],
    ['too long', `m1.${'A'.repeat(701)}.5.6`], ['decimal', `m1.${mb}.5.6.0`], ['exponent', `m1.${mb}.5e1.6`],
  ])('rejects %s with invalid_input{field:id}', (_l, id) => {
    expectInvalid(() => decodeMessageId(id), 'id');
  });

  it('rejects non-strings', () => {
    expectInvalid(() => decodeMessageId(undefined as unknown as string), 'id');
    expectInvalid(() => decodeMessageId({ toString: () => good } as unknown as string), 'id');
  });

  it('a BOM in the mailbox bytes is preserved, not silently stripped', () => {
    const id = encodeMessageId('\uFEFFINBOX', 1, 1);
    expect(decodeMessageId(id).mailbox).toBe('\uFEFFINBOX');
  });
});

describe('path ids', () => {
  it.each([['k1', '/123/calendars/home/', 'calendarId'], ['e1', '/123/calendars/home/a%20b.ics', 'eventId'], ['c1', '/123/carddavhome/card/X.vcf', 'id']] as const)(
    '%s round-trips the exact path and rejects tampering with field %s', (kind, path, field) => {
      const id = encodePathId(kind, path);
      expect(id).toBe(`${kind}.${b64urlEncode(path)}`);
      expect(decodePathId(kind, id)).toBe(path);
      const other = kind === 'k1' ? 'e1' : 'k1';
      expectInvalid(() => decodePathId(kind, `${other}${id.slice(2)}`), field);
      expectInvalid(() => decodePathId(kind, `${id}=`), field);
      expectInvalid(() => decodePathId(kind, `${kind}.abc`), field);
      expectInvalid(() => decodePathId(kind, `${kind}.${'A'.repeat(1401)}`), field);
      expectInvalid(() => decodePathId(kind, `${kind}.${b64urlEncode(new Uint8Array([0xff, 0xff, 0xff]))}`), field);
      expectInvalid(() => decodePathId(kind, `${kind}.L2FAB`), field); // length ≡ 1 (mod 4)
      expect(decodePathId(kind, `${kind}.L2FiYQ`)).toBe('/aba');
      expectInvalid(() => decodePathId(kind, `${kind}.L2FiYR`), field); // same bytes, non-canonical trailing bits
    },
  );

  it('decodes any well-formed path verbatim (shape only; dav/href.ts validates it)', () => {
    for (const p of ['/a/../b/', '%2e%2e', 'https://evil.tld/x', '\u0000']) {
      const kind = 'e1';
      const id = `${kind}.${b64urlEncode(p.padEnd(3, '_'))}`;
      if (ID_PATTERNS.event.test(id)) expect(decodePathId(kind, id)).toBe(p.padEnd(3, '_'));
    }
  });

  it('refuses to encode an empty path, an unknown kind or one too long for the pattern', () => {
    expectInternal(() => encodePathId('k1', ''));
    expectInternal(() => encodePathId('x1' as 'k1', '/a/'));
    expectInternal(() => encodePathId('k1', `/${'a'.repeat(1100)}/`));
  });

  it('decodePathId with an unknown or inherited kind fails closed with a BridgeError', () => {
    expectInvalid(() => decodePathId('x1' as 'k1', 'x1.AAAA'), 'id');
    for (const k of ['__proto__', 'toString', 'constructor', 'hasOwnProperty']) {
      expectInvalid(() => decodePathId(k as 'k1', 'k1.L2Fi'), 'id');
      expectInternal(() => encodePathId(k as 'k1', '/a/'));
    }
  });
});

describe('cursors', () => {
  const q = '0123456789abcdef';

  it('round-trips mail and offset cursors', () => {
    const mail: CursorState = { k: 'mail', q, f: 'INBOX', uv: 7, u: 100 };
    const c = encodeCursor(mail);
    expect(c).toMatch(ID_PATTERNS.cursor);
    expect(c.startsWith('p1.')).toBe(true);
    expect(decodeCursor(c, 'mail', q)).toEqual(mail);
    for (const k of ['cal', 'card'] as const) expect(decodeCursor(encodeCursor({ k, q, o: 40 }), k, q)).toEqual({ k, q, o: 40 });
  });

  const enc = (o: unknown): string => `p1.${b64urlEncode(JSON.stringify(o))}`;

  it.each([
    ['kind mismatch', enc({ k: 'cal', q, o: 1 }), 'card', q],
    ['query mismatch', enc({ k: 'cal', q, o: 1 }), 'cal', 'fedcba9876543210'],
    ['q not 16 hex', enc({ k: 'cal', q: 'XYZ', o: 1 }), 'cal', 'XYZ'],
    ['negative offset', enc({ k: 'cal', q, o: -1 }), 'cal', q],
    ['fractional offset', enc({ k: 'cal', q, o: 1.5 }), 'cal', q],
    ['huge offset', enc({ k: 'cal', q, o: 1_000_001 }), 'cal', q],
    ['string offset', enc({ k: 'cal', q, o: '1' }), 'cal', q],
    ['extra field', enc({ k: 'cal', q, o: 1, x: 1 }), 'cal', q],
    ['__proto__ field', `p1.${b64urlEncode(`{"k":"cal","q":"${q}","o":1,"__proto__":{"o":2}}`)}`, 'cal', q],
    ['missing field', enc({ k: 'mail', q, f: 'INBOX', uv: 1 }), 'mail', q],
    ['mail uid 0', enc({ k: 'mail', q, f: 'INBOX', uv: 1, u: 0 }), 'mail', q],
    ['mail uid > 2^32-1', enc({ k: 'mail', q, f: 'INBOX', uv: 1, u: 4294967296 }), 'mail', q],
    ['mail uv string', enc({ k: 'mail', q, f: 'INBOX', uv: '1', u: 2 }), 'mail', q],
    ['mail folder CRLF', enc({ k: 'mail', q, f: 'INBOX\r\nA1 DELETE INBOX', uv: 1, u: 2 }), 'mail', q],
    ['mail folder NUL', enc({ k: 'mail', q, f: 'IN\u0000BOX', uv: 1, u: 2 }), 'mail', q],
    ['mail folder empty', enc({ k: 'mail', q, f: '', uv: 1, u: 2 }), 'mail', q],
    ['mail folder too long', enc({ k: 'mail', q, f: 'x'.repeat(1001), uv: 1, u: 2 }), 'mail', q],
    ['array', enc([1, 2]), 'cal', q],
    ['null', enc(null), 'cal', q],
    ['not JSON', `p1.${b64urlEncode('{k:cal}')}`, 'cal', q],
    ['invalid UTF-8', `p1.${b64urlEncode(new Uint8Array([0x7b, 0xff, 0x7d, 0x20]))}`, 'cal', q],
    ['wrong prefix', `p2.${enc({ k: 'cal', q, o: 1 }).slice(3)}`, 'cal', q],
    ['too long', `p1.${'A'.repeat(8193)}`, 'cal', q],
    ['padding', `${enc({ k: 'cal', q, o: 1 })}=`, 'cal', q],
  ])('rejects %s with invalid_input{field:cursor}', (_l, c, kind, hash) => {
    expectInvalid(() => decodeCursor(c, kind as 'cal', hash), 'cursor');
  });

  it('encodes and decodes every folder name decodeCursor accepts, however wide its characters (up to 1000 units)', () => {
    const astral = String.fromCodePoint(0x1f4c1);                      // 2 UTF-16 units, 4 UTF-8 bytes
    const ctl = String.fromCharCode(1);                                // escaped by JSON as 6 bytes
    const lone = String.fromCharCode(0xd800);                          // a lone surrogate: 6 bytes escaped
    const names = [
      '日'.repeat(1000), '日'.repeat(450), '日'.repeat(673), '日'.repeat(674), astral.repeat(500), ctl.repeat(1000), lone.repeat(1000),
      '"'.repeat(1000), '\\'.repeat(1000), 'x'.repeat(1000), 'é'.repeat(1000), `INBOX/${'日'.repeat(994)}`,
    ];
    for (const f of names) {
      const mail: CursorState = { k: 'mail', q, f, uv: 4294967295, u: 4294967295 };
      const c = encodeCursor(mail);
      expect(c, `${f.length} units`).toMatch(ID_PATTERNS.cursor);
      expect(decodeCursor(c, 'mail', q)).toEqual(mail);
    }
  });

  it('a mail folder name over 1000 UTF-16 units is a typed invalid_input{field:cursor}, never internal', () => {
    for (const f of ['x'.repeat(1001), '日'.repeat(1001), String.fromCodePoint(0x1f4c1).repeat(501), String.fromCharCode(1).repeat(2000)]) {
      expectInvalid(() => encodeCursor({ k: 'mail', q, f, uv: 1, u: 1 }), 'cursor');
    }
  });

  it('keeps a valid-today cursor decodable and byte-identical (the format did not change)', () => {
    const c = encodeCursor({ k: 'mail', q, f: 'INBOX', uv: 7, u: 100 });
    expect(c).toBe(`p1.${b64urlEncode(`{"k":"mail","q":"${q}","f":"INBOX","uv":7,"u":100}`)}`);
    expect(decodeCursor(c, 'mail', q)).toEqual({ k: 'mail', q, f: 'INBOX', uv: 7, u: 100 });
  });
});

describe('canonicalJson and queryHash', () => {
  it('sorts keys recursively, drops undefined/functions/symbols, maps undefined array items to null', () => {
    expect(canonicalJson({ b: 1, a: { d: [3, undefined, { z: 1, y: 2 }], c: undefined, f: () => 1 } })).toBe('{"a":{"d":[3,null,{"y":2,"z":1}]},"b":1}');
  });

  it('is independent of key insertion order and stable across calls', () => {
    const a = canonicalJson({ x: 1, y: [1, 2], z: { b: 'b', a: 'a' } });
    const b = canonicalJson({ z: { a: 'a', b: 'b' }, y: [1, 2], x: 1 });
    expect(a).toBe(b);
    expect(canonicalJson({ x: 1, y: [1, 2], z: { b: 'b', a: 'a' } })).toBe(a);
  });

  it('keeps array order significant', () => {
    expect(canonicalJson([1, 2])).not.toBe(canonicalJson([2, 1]));
  });

  it('omits only top-level keys', () => {
    expect(canonicalJson({ cursor: 'c', limit: 5, q: { cursor: 'inner' } }, ['cursor', 'limit'])).toBe('{"q":{"cursor":"inner"}}');
  });

  it('handles primitives and undefined', () => {
    expect(canonicalJson(undefined)).toBe('null');
    expect(canonicalJson('x')).toBe('"x"');
    expect(canonicalJson(null)).toBe('null');
  });

  it('queryHash is 16 hex, ignores cursor and limit, and distinguishes everything else', async () => {
    const h = await queryHash({ folder: 'INBOX', text: 'x', limit: 20, cursor: 'p1.abcd' });
    expect(h).toMatch(/^[0-9a-f]{16}$/);
    expect(await queryHash({ text: 'x', folder: 'INBOX' })).toBe(h);
    expect(await queryHash({ folder: 'INBOX', text: 'y' })).not.toBe(h);
    expect(await queryHash({ folder: 'INBOX', text: 'x', unreadOnly: false })).not.toBe(h);
    expect(await queryHash({ folder: 'INBOX', text: 'x', unreadOnly: undefined })).toBe(h);
  });

  it('a cursor issued for one query cannot be replayed against another', async () => {
    const h1 = await queryHash({ calendarIds: ['k1.AAAA'], text: 'a' });
    const h2 = await queryHash({ calendarIds: ['k1.BBBB'], text: 'a' });
    const c = encodeCursor({ k: 'cal', q: h1, o: 10 });
    expect(decodeCursor(c, 'cal', h1).o).toBe(10);
    expectInvalid(() => decodeCursor(c, 'cal', h2), 'cursor');
  });
});

// D6a: the decoders use the built-ins captured at load (src/core/intrinsics.ts), not the live globals. With the live
// built-ins they call replaced by stubs that throw, every decoder still answers exactly as before. The stubs are installed
// and removed synchronously (nothing but the decoders runs while they are in place); the assertions run after.
import { cursorKindOf, decodeGmailMessageId, decodeM365MessageId, encodeGmailMessageId, encodeM365MessageId, messageAccount } from '../../../src/core/ids';

describe('decoding does not use the live built-ins', () => {
  it('every decoder answers as before while JSON.parse, Number.isInteger, RegExp exec/test, TextDecoder, decodeURIComponent, Object.keys and Array.isArray throw', () => {
    const h = '0123456789abcdef';
    const message = encodeMessageId('INBOX', 7, 9);
    const m365 = encodeM365MessageId('AAMkAGI2THVSAAA=');
    const gmail = encodeGmailMessageId('18c3f0a1b2c4d5e6');
    const event = encodePathId('e1', '/cal/home/ev1.ics');
    const mailCursor = encodeCursor({ k: 'mail', q: h, f: 'INBOX', uv: 3, u: 5 });
    const calCursor = encodeCursor({ k: 'cal', q: h, o: 10 });
    const run = (): unknown[] => {
      const out: unknown[] = [
        decodeMessageId(message), messageAccount(message), messageAccount(m365), messageAccount(gmail), messageAccount('nope'),
        decodeM365MessageId(m365), decodeGmailMessageId(gmail), decodePathId('e1', event),
        cursorKindOf(mailCursor), cursorKindOf(calCursor), cursorKindOf('p1.AAAA'),
        decodeCursor(mailCursor, 'mail', h), decodeCursor(calCursor, 'cal', h),
      ];
      for (const bad of [() => decodeMessageId('m1.x'), () => decodeCursor(mailCursor, 'cal', h), () => decodeGmailMessageId('mg1.zz')]) {
        try { bad(); out.push('no error'); } catch (e) { out.push((e as BridgeError).code); }
      }
      return out;
    };
    const baseline = run();
    const G = globalThis as unknown as Record<string, unknown>;
    const targets: readonly (readonly [object, string])[] = [
      [JSON, 'parse'], [Number, 'isInteger'], [RegExp.prototype, 'exec'], [RegExp.prototype, 'test'], [TextDecoder.prototype, 'decode'],
      [G, 'TextDecoder'], [G, 'decodeURIComponent'], [Object, 'keys'], [Array, 'isArray'],
    ];
    const thrower = (): never => { throw new Error('stubbed built-in used'); };
    const saved = targets.map(([o, k]) => Object.getOwnPropertyDescriptor(o, k));
    let stubbed: unknown[] = [];
    let stubsThrow = 0;
    let failure: unknown = null;
    try {
      targets.forEach(([o, k]) => Object.defineProperty(o, k, { value: thrower, writable: true, configurable: true }));
      try { JSON.parse('1'); } catch { stubsThrow++; }
      try { Number.isInteger(1); } catch { stubsThrow++; }
      try { /a/.test('a'); } catch { stubsThrow++; }
      try { Object.keys({}); } catch { stubsThrow++; }
      stubbed = run();
    } catch (e) {
      failure = e;
    } finally {
      targets.forEach(([o, k], i) => { const d = saved[i]; if (d !== undefined) Object.defineProperty(o, k, d); });
    }
    expect(failure).toBeNull();
    expect(stubsThrow).toBe(4);
    expect(stubbed).toEqual(baseline);
    expect(baseline[0]).toEqual({ mailbox: 'INBOX', uidValidity: 7, uid: 9 });
  });
});
