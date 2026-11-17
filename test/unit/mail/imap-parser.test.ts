// IMAP response reader/parser (DESIGN §9.1 "Parser", "Search"): tokens, codes, FETCH items, the streaming top-K
// SEARCH parse, and robustness (truncation, oversized lines/literals/responses, nesting, token floods, timeouts).
import { describe, expect, it } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import { LIMITS } from '../../../src/core/limits';
import { StreamReader } from '../../../src/core/transport';
import {
  classifyLine, fetchItems, literalMarker, MAX_LITERALS, normalizeFetchKey, parseResponse, parseSearchData, readResponse,
  tokenBytes, tokenCount, tokenText, tokenUint32, TopK, type ImapResponse, type RawResponse, type ReadResponseOptions, type Token,
} from '../../../src/protocols/imap/parser';
import { prng, SEARCH_100K, searchFixture } from '../../fixtures/mail/imap/search';
import { HEADER_LUNCH, MESSAGE_LUNCH, wire } from '../../fixtures/mail/imap/messages';

const enc = new TextEncoder();
const dec = new TextDecoder();

function raw(...lines: string[]): RawResponse {
  return { lines: lines.map((l) => enc.encode(l)), literals: [] };
}

function rawLit(parts: (string | { lit: string })[]): RawResponse {
  const lines: Uint8Array[] = [];
  const literals: Uint8Array[] = [];
  let cur = '';
  for (const p of parts) {
    if (typeof p === 'string') {
      cur += p;
    } else {
      const b = enc.encode(p.lit);
      lines.push(enc.encode(`${cur}{${b.byteLength}}`));
      literals.push(b);
      cur = '';
    }
  }
  lines.push(enc.encode(cur));
  return { lines, literals };
}

function failure(f: () => unknown): { code: string; detail: unknown } {
  try {
    f();
  } catch (e) {
    expect(e).toBeInstanceOf(BridgeError);
    return { code: (e as BridgeError).code, detail: (e as BridgeError).detail };
  }
  throw new Error('expected a BridgeError');
}

async function failureAsync(p: Promise<unknown>): Promise<{ code: string; detail: unknown }> {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(BridgeError);
    return { code: (e as BridgeError).code, detail: (e as BridgeError).detail };
  }
  throw new Error('expected a BridgeError');
}

const MALFORMED = { code: 'upstream_unavailable', detail: { reason: 'malformed_response' } };

/** A StreamReader over fixed chunks; the stream ends after them unless `open`. */
function readerOf(chunks: (string | Uint8Array)[], open = false): StreamReader {
  const rs = new ReadableStream<Uint8Array>({
    start(c) {
      for (const ch of chunks) c.enqueue(typeof ch === 'string' ? enc.encode(ch) : ch);
      if (!open) c.close();
    },
  });
  return new StreamReader(rs, { maxLineBytes: LIMITS.imapMaxLineBytes });
}

function opts(over: Partial<ReadResponseOptions> = {}): ReadResponseOptions {
  return {
    deadlineAt: Date.now() + 2_000, maxLineBytes: LIMITS.imapMaxLineBytes, maxLiteralBytes: LIMITS.imapMaxLiteralBytes,
    maxResponseBytes: LIMITS.imapMaxResponseBytes, ...over,
  };
}

function text(t: Token | undefined): string | null {
  return tokenText(t);
}

describe('parseResponse: status responses and codes', () => {
  it('parses tagged OK/NO/BAD with response codes', () => {
    const ok = parseResponse(raw('a1 OK [CAPABILITY IMAP4rev1 LITERAL+ AUTH=PLAIN SASL-IR] Logged in'));
    expect(ok).toMatchObject({ tag: 'a1', kind: 'OK', code: { name: 'CAPABILITY' } });
    expect(ok.code!.args.map(text)).toEqual(['IMAP4rev1', 'LITERAL+', 'AUTH=PLAIN', 'SASL-IR']);
    expect(parseResponse(raw('a2 NO [AUTHENTICATIONFAILED] Authentication failed.'))).toMatchObject({
      tag: 'a2', kind: 'NO', code: { name: 'AUTHENTICATIONFAILED', args: [] },
    });
    expect(parseResponse(raw('a3 bad Command unknown'))).toEqual({ tag: 'a3', kind: 'BAD', data: [] });
    expect(parseResponse(raw('a4 OK'))).toEqual({ tag: 'a4', kind: 'OK', data: [] });
  });

  it('parses untagged status codes with arguments', () => {
    const uv = parseResponse(raw('* OK [UIDVALIDITY 3857529045] UIDs valid'));
    expect(uv).toMatchObject({ tag: '*', kind: 'OK', code: { name: 'UIDVALIDITY' } });
    expect(tokenUint32(uv.code!.args[0])).toBe(3_857_529_045);
    const copy = parseResponse(raw('* OK [COPYUID 38505 304,319:320 3956:3958] Done'));
    expect(copy.code!.args.map(text)).toEqual(['38505', '304,319:320', '3956:3958']);
    const pf = parseResponse(raw('* OK [PERMANENTFLAGS (\\Deleted \\Seen \\*)] Limited'));
    expect(pf.code!.args[0]).toMatchObject({ type: 'list' });
    expect(parseResponse(raw('a5 OK [READ-WRITE] EXAMINE completed')).code).toEqual({ name: 'READ-WRITE', args: [] });
    expect(parseResponse(raw('* BYE [UNAVAILABLE] shutting down'))).toMatchObject({ kind: 'BYE', code: { name: 'UNAVAILABLE' } });
    expect(parseResponse(raw('* PREAUTH welcome'))).toMatchObject({ kind: 'PREAUTH' });
  });

  it('keeps a code with unparseable arguments by name only, and never treats status text as data', () => {
    expect(parseResponse(raw('* OK [XWEIRD "unterminated] text')).code).toEqual({ name: 'XWEIRD', args: [] });
    expect(parseResponse(raw('a6 NO [ALERT] text with {5} and (parens'))).toMatchObject({ kind: 'NO', code: { name: 'ALERT' } });
    expect(parseResponse(raw('* OK no code here [x]')).code).toBeUndefined();
  });

  it('parses continuations', () => {
    expect(parseResponse(raw('+ Ready for literal data'))).toEqual({ tag: '+', kind: 'OTHER', data: [] });
    expect(parseResponse(raw('+'))).toEqual({ tag: '+', kind: 'OTHER', data: [] });
  });

  it('rejects a malformed tagged response', () => {
    expect(failure(() => parseResponse(raw('a1 FOO bar')))).toEqual(MALFORMED);
    expect(failure(() => parseResponse(raw('')))).toEqual(MALFORMED);
    expect(failure(() => parseResponse(raw(' a1 OK')))).toEqual(MALFORMED);
  });
});

describe('parseResponse: untagged data', () => {
  it('parses numbered responses', () => {
    expect(parseResponse(raw('* 23 EXISTS'))).toEqual({ tag: '*', kind: 'EXISTS', num: 23, data: [] });
    expect(parseResponse(raw('* 3 EXPUNGE'))).toEqual({ tag: '*', kind: 'EXPUNGE', num: 3, data: [] });
    expect(parseResponse(raw('* 2 RECENT'))).toEqual({ tag: '*', kind: 'OTHER', num: 2, keyword: 'RECENT', data: [] });
  });

  it('parses CAPABILITY, LIST, STATUS, FLAGS and ignores unknown responses without tokenizing them', () => {
    expect(parseResponse(raw('* CAPABILITY IMAP4rev1 MOVE')).data.map(text)).toEqual(['IMAP4rev1', 'MOVE']);
    const list = parseResponse(raw('* LIST (\\HasNoChildren \\Sent) "/" "Sent Messages"'));
    expect(list.kind).toBe('LIST');
    expect(list.data[0]).toEqual({ type: 'list', items: [{ type: 'atom', value: '\\HasNoChildren' }, { type: 'atom', value: '\\Sent' }] });
    expect(text(list.data[1])).toBe('/');
    expect(text(list.data[2])).toBe('Sent Messages');
    const nilDelim = parseResponse(raw('* LIST (\\Noselect) NIL ""'));
    expect(nilDelim.data[1]).toEqual({ type: 'nil' });
    const st = parseResponse(raw('* STATUS INBOX (MESSAGES 231 UNSEEN 3 UIDVALIDITY 1)'));
    expect(st.kind).toBe('STATUS');
    expect(st.data[1]).toMatchObject({ type: 'list' });
    expect(parseResponse(raw('* FLAGS (\\Seen $Junk)')).kind).toBe('FLAGS');
    expect(parseResponse(raw('* ENABLED CONDSTORE'))).toEqual({ tag: '*', kind: 'OTHER', keyword: 'ENABLED', data: [] });
    expect(parseResponse(raw('* ID ("name" "x" ((( unbalanced'))).toEqual({ tag: '*', kind: 'OTHER', keyword: 'ID', data: [] });
    expect(parseResponse(raw('* SEARCH 1 2 3'))).toEqual({ tag: '*', kind: 'SEARCH', data: [] });
  });

  it('tokenizes atoms, numbers (raw kept), NIL, quoted escapes and literals', () => {
    const r = parseResponse(rawLit(['* LIST (\\X) "\\\\" ', { lit: 'Sent "Things"' }, '']));
    expect(text(r.data[1])).toBe('\\');
    expect(r.data[2]).toMatchObject({ type: 'string', literal: true });
    expect(text(r.data[2])).toBe('Sent "Things"');
    const s = parseResponse(raw('* STATUS 007 (MESSAGES 0 UIDVALIDITY 4294967295 X nil Y "a\\"b\\\\c")'));
    expect(s.data[0]).toEqual({ type: 'number', value: 7, raw: '007' });
    const list = s.data[1];
    if (list?.type !== 'list') throw new Error('expected a list');
    const items: readonly Token[] = list.items;
    expect(tokenCount(items[1])).toBe(0);
    expect(tokenUint32(items[1])).toBeNull();
    expect(tokenUint32(items[3])).toBe(4_294_967_295);
    expect(items[5]).toEqual({ type: 'nil' });
    expect(text(items[7])).toBe('a"b\\c');
  });

  it('keeps sections with spaces, quotes and partial origins as one atom; [Gmail]-style names stay atoms', () => {
    const r = parseResponse(rawLit([
      '* 12 FETCH (UID 34 BODY[HEADER.FIELDS ("FROM" "TO")] ', { lit: 'From: a\r\n\r\n' }, ' BODY[]<0> ', { lit: 'xyz' }, ')',
    ]));
    const items = fetchItems(r.data)!;
    expect([...items.keys()]).toEqual(['UID', 'BODY[HEADER]', 'BODY[]']);
    const l = parseResponse(raw('* LIST () "/" [Gmail]/Sent'));
    expect(text(l.data[2])).toBe('[Gmail]/Sent');
    const lone = parseResponse(raw('* LIST () "/" foo[bar'));
    expect(text(lone.data[2])).toBe('foo[bar');
  });

  it.each([
    ['* LIST (\\X "/" "unterminated', 'an unterminated quoted string'],
    ['* 1 FETCH (UID 1 FLAGS (\\Seen)', 'an unbalanced "("'],
    ['* 1 FETCH (UID 1))', 'an extra ")"'],
    ['* 1 FETCH (UID 1 {5) ', 'a stray "{"'],
    ['* 1 FETCH (UID 1 BODY[] {3})', 'a literal marker that does not end the line'],
    ['* 1 FETCH (UID \u0001)', 'a control character in an atom'],
    ['* 1 FETCH UID 1', 'FETCH data that is not one list'],
    ['* 99999999999 EXISTS', 'an 11-digit message number'],
    [`* 1 FETCH ${'('.repeat(40)}${')'.repeat(40)}`, 'nesting deeper than 32'],
    [`* FLAGS (${'x '.repeat(10_001)})`, 'more than 10,000 tokens'],
  ])('rejects %j (%s)', (line) => {
    expect(failure(() => parseResponse(raw(line)))).toEqual(MALFORMED);
  });

  it('accepts nesting up to the limit', () => {
    expect(parseResponse(raw(`* 1 FETCH ${'('.repeat(31)}${')'.repeat(31)}`)).kind).toBe('FETCH');
  });

  it('rejects a literal whose payload length differs from its marker', () => {
    const bad: RawResponse = { lines: [enc.encode('* 1 FETCH (BODY[] {5}'), enc.encode(')')], literals: [enc.encode('abc')] };
    expect(failure(() => parseResponse(bad))).toEqual(MALFORMED);
  });
});

describe('FETCH items', () => {
  it.each([
    ['uid', 'UID'],
    ['BODY[HEADER.FIELDS (FROM TO CC)]', 'BODY[HEADER]'],
    ['body[header.fields.not (x)]', 'BODY[HEADER]'],
    ['BODY[]<0>', 'BODY[]'],
    ['BODY.PEEK[]<0.2097152>', 'BODY[]'],
    ['BODY[1.MIME]', 'BODY[1.MIME]'],
    ['RFC822.SIZE', 'RFC822.SIZE'],
  ])('normalizes %j → %j', (name, key) => {
    expect(normalizeFetchKey(name)).toBe(key);
  });

  it('reads pairs until the first non-atom name (a malformed tail is dropped)', () => {
    const r = parseResponse(raw('* 1 FETCH (UID 9 RFC822.SIZE 120 "oops" 5 FLAGS (\\Seen))'));
    const items = fetchItems(r.data)!;
    expect([...items.keys()]).toEqual(['UID', 'RFC822.SIZE']);
    expect(fetchItems([])).toBeNull();
    expect(fetchItems([{ type: 'atom', value: 'x' }])).toBeNull();
  });

  it('token helpers return null for the wrong types', () => {
    expect(tokenBytes(undefined)).toBeNull();
    expect(tokenBytes({ type: 'nil' })).toBeNull();
    expect(dec.decode(tokenBytes({ type: 'atom', value: 'ab' })!)).toBe('ab');
    expect(tokenCount({ type: 'atom', value: '5' })).toBeNull();
    expect(tokenUint32({ type: 'number', value: 0, raw: '0' })).toBeNull();
    expect(tokenUint32({ type: 'number', value: 4_294_967_296, raw: '4294967296' })).toBeNull();
    expect(text({ type: 'list', items: [] })).toBeNull();
  });
});

describe('TopK and SEARCH data', () => {
  it('keeps exactly the k highest distinct numbers (random input)', () => {
    const rnd = prng(99);
    const values = Array.from({ length: 20_000 }, () => 1 + Math.floor(rnd() * 50_000));
    const top = new TopK(21);
    for (const v of values) top.push(v);
    const expected = [...new Set(values)].sort((a, b) => b - a).slice(0, 21);
    expect(top.descending()).toEqual(expected);
    expect(top.seen).toBe(20_000);
    expect(top.size).toBe(21);
  });

  it('ignores duplicates and handles k = 1 and short inputs', () => {
    const one = new TopK(1);
    for (const v of [5, 9, 9, 2]) one.push(v);
    expect(one.descending()).toEqual([9]);
    const few = new TopK(10);
    for (const v of [3, 1, 3, 2]) few.push(v);
    expect(few.descending()).toEqual([3, 2, 1]);
    expect(() => new TopK(0)).toThrow(BridgeError);
    expect(() => new TopK(10_002)).toThrow(BridgeError);
  });

  it('streams numbers from the line bytes, tolerating spacing and a MODSEQ suffix', () => {
    const sink = new TopK(5);
    const line = enc.encode('* SEARCH  10 3   7 (MODSEQ 917162500)');
    expect(parseSearchData(line, 8, sink)).toBe(true);
    expect(sink.descending()).toEqual([10, 7, 3]);
    const empty = new TopK(5);
    expect(parseSearchData(enc.encode('* SEARCH'), 8, empty)).toBe(true);
    expect(parseSearchData(enc.encode('* SEARCH '), 8, empty)).toBe(true);
    expect(empty.size).toBe(0);
  });

  it.each([
    ['* SEARCH 1 2 x', 'a letter'],
    ['* SEARCH 1 0 2', 'UID 0'],
    ['* SEARCH 4294967296', 'a UID above 2^32-1'],
    ['* SEARCH 12345678901', 'an 11-digit number'],
    ['* SEARCH 1,2', 'a comma'],
    ['* SEARCH 1 -2', 'a minus sign'],
    ['* SEARCH 5(MODSEQ 1)', 'a group glued to a number'],
  ])('reports %j as malformed (%s)', (line) => {
    expect(parseSearchData(enc.encode(line), 8, new TopK(5))).toBe(false);
  });

  it('parses the 100,000-UID fixture under the cap with the correct top K', () => {
    const line = enc.encode(SEARCH_100K.line);
    expect(line.byteLength).toBeGreaterThan(LIMITS.imapMaxLineBytes);
    expect(line.byteLength).toBeLessThan(LIMITS.imapSearchMaxLineBytes);
    const sink = new TopK(21);
    expect(parseSearchData(line, 8, sink)).toBe(true);
    const expected = [...SEARCH_100K.uids].sort((a, b) => b - a).slice(0, 21);
    expect(sink.descending()).toEqual(expected);
    expect(sink.seen).toBe(100_000);
  });
});

describe('classifyLine / literalMarker', () => {
  it.each([
    ['+ go ahead', 'continuation', true],
    ['* OK [CAPABILITY X] hi {5}', 'status', true],
    ['* bye now', 'status', true],
    ['a1 OK done {5}', 'status', false],
    ['a1 no', 'status', false],
    ['* SEARCH 1 2', 'search', true],
    ['* search', 'search', true],
    ['* SEARCHES 1', 'data', true],
    ['* 1 FETCH (BODY[] {5}', 'data', true],
    ['* LIST () "/" {5}', 'data', true],
    ['a1 FETCH x', 'data', false],
  ])('%j → %s', (line, type, untagged) => {
    expect(classifyLine(enc.encode(line))).toMatchObject({ type, untagged });
  });

  it.each([
    ['x {5}', 5], ['x {5+}', 5], ['{0}', 0], ['x {4294967296}', 4_294_967_296], ['x {}', -1], ['x {5', -1], ['x 5}', -1],
    ['x {12345678901}', -1], ['x {5}+', -1], ['x {+5}', -1], ['}', -1],
  ])('literalMarker(%j) = %d', (line, n) => {
    expect(literalMarker(enc.encode(line))).toBe(n);
  });
});

describe('readResponse (streaming, limits, robustness)', () => {
  it('reads a FETCH whose literals arrive one byte at a time', async () => {
    const data = wire('* 1 FETCH (UID 5 BODY[HEADER.FIELDS (FROM)] ', { literal: HEADER_LUNCH }, ' BODY[]<0> ', { literal: MESSAGE_LUNCH }, ')');
    const chunks = Array.from(data, (b) => new Uint8Array([b]));
    const reader = readerOf(chunks);
    const { response, bytes } = await readResponse(reader, opts());
    expect(bytes).toBe(data.byteLength);
    const items = fetchItems(response.data)!;
    expect(dec.decode(tokenBytes(items.get('BODY[HEADER]'))!)).toBe(HEADER_LUNCH);
    expect(dec.decode(tokenBytes(items.get('BODY[]'))!)).toBe(MESSAGE_LUNCH);
  });

  it('does not treat a trailing {n} in status text as a literal', async () => {
    const reader = readerOf(['* OK [ALERT] look {5}\r\n', 'a1 OK done\r\n']);
    expect((await readResponse(reader, opts())).response).toMatchObject({ tag: '*', kind: 'OK' });
    expect((await readResponse(reader, opts())).response).toMatchObject({ tag: 'a1', kind: 'OK' });
  });

  it('returns a malformed untagged response in sync with the stream, and ignores a blank line', async () => {
    const reader = readerOf(['* 1 FETCH (UID 1 FLAGS (\\Seen)\r\n', '\r\n', 'a1 OK done\r\n']);
    expect((await readResponse(reader, opts())).response).toEqual({ tag: '*', kind: 'OTHER', data: [], malformed: true });
    expect((await readResponse(reader, opts())).response).toMatchObject({ malformed: true });
    expect((await readResponse(reader, opts())).response).toMatchObject({ tag: 'a1', kind: 'OK' });
  });

  it('throws on a malformed tagged response', async () => {
    expect(await failureAsync(readResponse(readerOf(['a1 MAYBE\r\n']), opts()))).toEqual(MALFORMED);
  });

  it('rejects a line over 64 KiB (too_large{line_too_long})', async () => {
    const long = `* OK ${'x'.repeat(LIMITS.imapMaxLineBytes)}\r\n`;
    expect(await failureAsync(readResponse(readerOf([long]), opts()))).toEqual({ code: 'too_large', detail: { reason: 'line_too_long' } });
  });

  it('lets only an expected SEARCH line use the search cap', async () => {
    const big = searchFixture(20_000, 'ascending');
    expect(big.line.length).toBeGreaterThan(LIMITS.imapMaxLineBytes);
    const sink = new TopK(3);
    const search = { sink, maxLineBytes: LIMITS.imapSearchMaxLineBytes };
    const r = await readResponse(readerOf([`${big.line}\r\n`]), opts({ search }));
    expect(r.response).toMatchObject({ kind: 'SEARCH' });
    expect(sink.descending()).toEqual([...big.uids].slice(-3).reverse());
    // Without an outstanding search the same line is too long.
    expect(await failureAsync(readResponse(readerOf([`${big.line}\r\n`]), opts()))).toEqual({ code: 'too_large', detail: { reason: 'line_too_long' } });
    // During a search, any other long line keeps the normal cap.
    const longFetch = `* 1 FETCH (FLAGS (${'x'.repeat(70_000)}))\r\n`;
    expect(await failureAsync(readResponse(readerOf([longFetch]), opts({ search })))).toEqual({ code: 'too_large', detail: { reason: 'line_too_long' } });
  });

  it('rejects a SEARCH line over the search cap as too_large{search_result}', async () => {
    const sink = new TopK(3);
    const line = `* SEARCH ${'1 '.repeat(600)}\r\n`;
    const r = readResponse(readerOf([line]), opts({ search: { sink, maxLineBytes: 1_000 }, maxLineBytes: 100 }));
    expect(await failureAsync(r)).toEqual({ code: 'too_large', detail: { reason: 'search_result' } });
  });

  it('marks malformed SEARCH data without throwing', async () => {
    const r = await readResponse(readerOf(['* SEARCH 1 2 three\r\n']), opts({ search: { sink: new TopK(3), maxLineBytes: 1_000 } }));
    expect(r.response).toMatchObject({ kind: 'SEARCH', malformed: true });
  });

  it('rejects an oversized literal before reading any of it', async () => {
    // The stream stays open and holds no literal bytes: reading them would time out instead.
    const reader = readerOf(['* 1 FETCH (BODY[] {999999999}\r\n'], true);
    const started = Date.now();
    expect(await failureAsync(readResponse(reader, opts({ deadlineAt: Date.now() + 5_000 })))).toEqual({
      code: 'too_large', detail: { reason: 'literal_too_large' },
    });
    expect(Date.now() - started).toBeLessThan(1_000);
  });

  it('caps one response across several literals (too_large{response_too_large})', async () => {
    const lit = 'x'.repeat(400);
    const data = wire('* 1 FETCH (A ', { literal: lit }, ' B ', { literal: lit }, ' C ', { literal: lit }, ')');
    const o = opts({ maxResponseBytes: 1_000 });
    expect(await failureAsync(readResponse(readerOf([data]), o))).toEqual({ code: 'too_large', detail: { reason: 'response_too_large' } });
  });

  it(`caps the number of literals per response at ${MAX_LITERALS}`, async () => {
    const pieces: (string | { literal: string })[] = ['* 1 FETCH ('];
    for (let i = 0; i <= MAX_LITERALS; i++) pieces.push(`X${i} `, { literal: 'a' }, ' ');
    pieces.push(')');
    expect(await failureAsync(readResponse(readerOf([wire(...pieces)]), opts()))).toEqual({
      code: 'too_large', detail: { reason: 'response_too_large' },
    });
  });

  it('reports truncated input (EOF mid-line, mid-literal, before the continuation) as upstream_unavailable', async () => {
    expect(await failureAsync(readResponse(readerOf(['* OK partial']), opts()))).toEqual({ code: 'upstream_unavailable', detail: { reason: 'eof' } });
    expect(await failureAsync(readResponse(readerOf(['* 1 FETCH (BODY[] {10}\r\n01234']), opts()))).toEqual({
      code: 'upstream_unavailable', detail: { reason: 'eof' },
    });
    expect(await failureAsync(readResponse(readerOf(['* 1 FETCH (BODY[] {3}\r\nabc']), opts()))).toEqual({
      code: 'upstream_unavailable', detail: { reason: 'eof' },
    });
    expect(await failureAsync(readResponse(readerOf([]), opts()))).toEqual({ code: 'upstream_unavailable', detail: { reason: 'eof' } });
  });

  it('never waits past the deadline (a silent server → timeout)', async () => {
    const reader = readerOf(['* 1 FETCH (BODY[] {10}\r\n0123'], true);
    const started = Date.now();
    expect(await failureAsync(readResponse(reader, opts({ deadlineAt: Date.now() + 50 })))).toEqual({
      code: 'upstream_unavailable', detail: { reason: 'timeout' },
    });
    expect(Date.now() - started).toBeLessThan(1_000);
    const silent = readerOf([], true);
    expect(await failureAsync(readResponse(silent, opts({ deadlineAt: Date.now() - 1 })))).toEqual({
      code: 'upstream_unavailable', detail: { reason: 'timeout' },
    });
  });

  it('counts every byte consumed', async () => {
    const reader = readerOf(['* 5 EXISTS\r\n', 'a1 OK [READ-WRITE] done\r\n']);
    const a = await readResponse(reader, opts());
    const b = await readResponse(reader, opts());
    expect(a.bytes).toBe('* 5 EXISTS\r\n'.length);
    expect(b.bytes).toBe('a1 OK [READ-WRITE] done\r\n'.length);
    expect((b.response as ImapResponse).code).toEqual({ name: 'READ-WRITE', args: [] });
  });
});
