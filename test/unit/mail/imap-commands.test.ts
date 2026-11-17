// IMAP command builders and quoting (DESIGN §9.1 "Quoting", "Search", "Flags", "Move", "Append"; SEC-25, SEC-21).
import { describe, expect, it } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import {
  astring, buildAppend, buildAuthenticatePlain, buildCapability, buildExamine, buildList, buildLogout, buildSelect,
  buildStatus, buildUidCopy, buildUidExpunge, buildUidFetchBody, buildUidFetchSize, buildUidFetchSummaries, buildUidMove,
  buildUidSearch, buildUidStoreDeleted, buildUidStoreFlags, imapDate, isAtom, mailbox, plainInitialResponse, quoted,
  renderCommand, uidSet, type CommandPart, type SearchCriteria,
} from '../../../src/protocols/imap/commands';
import { prng } from '../../fixtures/mail/imap/search';

const enc = new TextEncoder();
const dec = new TextDecoder();
const ATOM_RULE = /^[A-Za-z0-9!#$&'+,./:;<=>?@^_`|~-]+$/;

function err(f: () => unknown): { code: string; detail: unknown } {
  try {
    f();
  } catch (e) {
    expect(e).toBeInstanceOf(BridgeError);
    return { code: (e as BridgeError).code, detail: (e as BridgeError).detail };
  }
  throw new Error('expected a BridgeError');
}

/** Renders like the client does (with or without LITERAL+) and returns the segments as strings. */
function wire(parts: readonly CommandPart[], literalPlus = false, tag = 'a1'): string[] {
  return renderCommand(tag, parts, () => literalPlus).map((s) => dec.decode(s));
}

describe('astring', () => {
  it.each([
    ['INBOX', 'INBOX'],
    ['alice@example.org', 'alice@example.org'],
    ["a!#$&'+,./:;<=>?@^_`|~-z", "a!#$&'+,./:;<=>?@^_`|~-z"],
    ['&AMQ-rger', '&AMQ-rger'],
    ['Sent Messages', '"Sent Messages"'],
    ['50%off', '"50%off"'],
    ['star*', '"star*"'],
    ['*', '"*"'],
    ['%', '"%"'],
    ['(x)', '"(x)"'],
    ['{5}', '"{5}"'],
    ['a]b', '"a]b"'],
    ['[Gmail]', '"[Gmail]"'],
    ['a"b\\c', '"a\\"b\\\\c"'],
    ['', '""'],
    ['NIL', '"NIL"'],
    ['nil', '"nil"'],
    ['Nil', '"Nil"'],
    ['tab\there', 'literal'],
    ['Grüße', 'literal'],
  ])('%j → %s', (input, expected) => {
    const p = astring(input);
    if (expected === 'literal') {
      expect(typeof p).toBe('object');
      expect(dec.decode((p as { literal: Uint8Array }).literal)).toBe(input);
    } else {
      expect(p).toBe(expected);
    }
  });

  it('rejects CR, LF and NUL (invalid_input with a field, internal without)', () => {
    for (const bad of ['a\rb', 'a\nb', 'a\u0000b', '\r\n', 'x\r\nA1 LOGOUT']) {
      expect(err(() => astring(bad, 'subject'))).toEqual({ code: 'invalid_input', detail: { field: 'subject' } });
      expect(err(() => astring(bad))).toEqual({ code: 'internal', detail: {} });
    }
  });

  it('keeps its invariants over 3,000 random strings (fuzz)', () => {
    const rnd = prng(7);
    const alphabet = ['a', 'Z', '0', ' ', '%', '*', '(', ')', '{', '}', '"', '\\', ']', '[', '&', '-', '+', 'N', 'I', 'L',
      'é', '日', '\t', '\r', '\n', '\u0000', '\u007f', '\u0085', '💌'];
    for (let i = 0; i < 3_000; i++) {
      const len = Math.floor(rnd() * 12);
      let s = '';
      for (let k = 0; k < len; k++) s += alphabet[Math.floor(rnd() * alphabet.length)]!;
      if (/[\r\n\u0000]/.test(s)) {
        expect(() => astring(s, 'text')).toThrow(BridgeError);
        continue;
      }
      const p = astring(s, 'text');
      if (typeof p === 'string' && p.startsWith('"')) {
        expect(p).toMatch(/^"(?:[^"\\\r\n]|\\["\\])*"$/);
        expect(p.slice(1, -1).replace(/\\(["\\])/g, '$1')).toBe(s);
      } else if (typeof p === 'string') {
        expect(p).toMatch(ATOM_RULE);
        expect(p).toBe(s);
        expect(p.toUpperCase()).not.toBe('NIL');
      } else {
        expect(s).not.toMatch(/^[\x20-\x7e]*$/);
        expect(dec.decode(p.literal)).toBe(s);
      }
      const rendered = wire(['X ', p]).join('');
      // Outside literal payloads, the only CR/LF bytes are the literal markers' and the final CRLF.
      const withoutLiteral = typeof p === 'string' ? rendered : rendered.replace(dec.decode(p.literal), '');
      expect(withoutLiteral.replace(/\{\d+\}\r\n/g, '').replace(/\r\n$/, '')).not.toMatch(/[\r\n\u0000]/);
    }
  });

  it('quoted() refuses anything but printable ASCII', () => {
    expect(quoted('a b')).toBe('"a b"');
    expect(err(() => quoted('é'))).toEqual({ code: 'internal', detail: {} });
    expect(isAtom('NIL')).toBe(false);
    expect(isAtom('a*')).toBe(false);
    expect(isAtom('a%')).toBe(false);
  });
});

describe('mailbox names', () => {
  it.each([
    ['INBOX', 'INBOX'],
    ['inbox', 'INBOX'],
    ['Inbox', 'INBOX'],
    ['Sent Messages', '"Sent Messages"'],
    ['Drafts', 'Drafts'],
    ['Ärger', '&AMQ-rger'],
    ['~peter/mail/台北/日本語', '~peter/mail/&U,BTFw-/&ZeVnLIqe-'],
    ['Work*', '"Work*"'],
    ['Work%', '"Work%"'],
    ['NIL', '"NIL"'],
    ['Tom & Jerry', '"Tom &- Jerry"'],
    ['say "hi"', '"say \\"hi\\""'],
  ])('%j → %s', (name, expected) => {
    expect(mailbox(name)).toBe(expected);
  });

  it('rejects empty names, controls and lone surrogates with invalid_input{field:folder}', () => {
    for (const bad of ['', 'a\rb', 'a\nb', 'a\u0000b', 'a\tb', 'a\u0085b', 'a\u001bb', 'x\ud800', 'x'.repeat(2_049)]) {
      expect(err(() => mailbox(bad))).toEqual({ code: 'invalid_input', detail: { field: 'folder' } });
    }
  });
});

describe('UID sets and dates', () => {
  it('sorts, de-duplicates and compresses', () => {
    expect(uidSet([3, 1, 2, 7, 7, 9, 10])).toBe('1:3,7,9:10');
    expect(uidSet([42])).toBe('42');
    expect(uidSet([4_294_967_295, 1])).toBe('1,4294967295');
  });

  it('rejects anything that is not a positive 32-bit integer', () => {
    const bad: unknown[] = [[], [0], [-1], [1.5], [Number.NaN], [Number.POSITIVE_INFINITY], [4_294_967_296], ['5'], ['1:*'],
      [1, '2\r\nA1 LOGOUT'], Array.from({ length: 1_001 }, (_, i) => i + 1)];
    for (const b of bad) expect(err(() => uidSet(b as number[]))).toEqual({ code: 'internal', detail: {} });
  });

  it('converts YYYY-MM-DD to dd-Mon-yyyy and validates the calendar date', () => {
    expect(imapDate('2026-11-01', 'since')).toBe('01-Nov-2026');
    expect(imapDate('2024-02-29', 'since')).toBe('29-Feb-2024');
    expect(imapDate('2000-02-29', 'before')).toBe('29-Feb-2000');
    for (const bad of ['2026-02-29', '1900-02-29', '2026-13-01', '2026-00-10', '2026-04-31', '2026-1-01', '01-Nov-2026',
      '2026-11-01T00:00', '2026-11-01\r\nX', ' 2026-11-01', '0000-01-01']) {
      expect(err(() => imapDate(bad, 'before'))).toEqual({ code: 'invalid_input', detail: { field: 'before' } });
    }
  });
});

describe('UID SEARCH', () => {
  it('sends ALL without criteria', () => {
    expect(wire(buildUidSearch({}))).toEqual(['a1 UID SEARCH ALL\r\n']);
  });

  it('builds every criterion in a fixed order', () => {
    const c: SearchCriteria = {
      since: '2026-11-01', before: '2026-11-10', from: 'alice@example.org', to: 'Bob Smith', subject: 'Lunch?', text: 'x',
      unseen: true, flagged: true, uidBelow: 501,
    };
    expect(wire(buildUidSearch(c))).toEqual([
      'a1 UID SEARCH UID 1:500 SINCE 01-Nov-2026 BEFORE 10-Nov-2026 FROM alice@example.org TO "Bob Smith" SUBJECT Lunch? TEXT x UNSEEN FLAGGED\r\n',
    ]);
  });

  it('uses CHARSET UTF-8 and a literal for non-ASCII terms (synchronizing or LITERAL+)', () => {
    const parts = buildUidSearch({ subject: 'Grüße', unseen: true });
    expect(parts).toEqual(['UID SEARCH CHARSET UTF-8 SUBJECT ', { literal: enc.encode('Grüße') }, ' UNSEEN']);
    expect(wire(parts)).toEqual(['a1 UID SEARCH CHARSET UTF-8 SUBJECT {7}\r\n', 'Grüße UNSEEN\r\n']);
    expect(wire(parts, true)).toEqual(['a1 UID SEARCH CHARSET UTF-8 SUBJECT {7+}\r\nGrüße UNSEEN\r\n']);
  });

  it('quotes wildcards and omits blank terms and false flags', () => {
    expect(wire(buildUidSearch({ from: '*', to: '%', subject: '   ', unseen: false, flagged: false }))).toEqual([
      'a1 UID SEARCH FROM "*" TO "%"\r\n',
    ]);
  });

  it('rejects a cursor below 2 and non-boolean flags', () => {
    expect(err(() => buildUidSearch({ uidBelow: 1 }))).toEqual({ code: 'internal', detail: {} });
    expect(err(() => buildUidSearch({ unseen: 'yes' as unknown as boolean }))).toEqual({ code: 'internal', detail: {} });
  });
});

describe('fetch, store, copy, move, uid expunge, append', () => {
  it('fetches only with BODY.PEEK and never BODYSTRUCTURE', () => {
    expect(wire(buildUidFetchSummaries([9, 4, 5], 16_384))).toEqual([
      'a1 UID FETCH 4:5,9 (UID FLAGS RFC822.SIZE INTERNALDATE BODY.PEEK[HEADER.FIELDS (FROM TO CC SUBJECT DATE MESSAGE-ID CONTENT-TYPE)] BODY.PEEK[]<0.16384>)\r\n',
    ]);
    expect(wire(buildUidFetchSummaries([4]))).toEqual([
      'a1 UID FETCH 4 (UID FLAGS RFC822.SIZE INTERNALDATE BODY.PEEK[HEADER.FIELDS (FROM TO CC SUBJECT DATE MESSAGE-ID CONTENT-TYPE)])\r\n',
    ]);
    expect(wire(buildUidFetchSize(77))).toEqual(['a1 UID FETCH 77 (UID RFC822.SIZE)\r\n']);
    expect(wire(buildUidFetchBody(77))).toEqual(['a1 UID FETCH 77 (UID BODY.PEEK[])\r\n']);
    expect(wire(buildUidFetchBody(77, 2_097_152))).toEqual(['a1 UID FETCH 77 (UID BODY.PEEK[]<0.2097152>)\r\n']);
    for (const b of [buildUidFetchSummaries([1], 1), buildUidFetchSize(1), buildUidFetchBody(1), buildUidFetchBody(1, 5)]) {
      const s = wire(b).join('');
      expect(s).not.toMatch(/BODYSTRUCTURE|RFC822\.TEXT|RFC822\.HEADER|BODY\[/);
    }
  });

  it('stores only \\Seen and \\Flagged with FLAGS.SILENT', () => {
    expect(wire(buildUidStoreFlags([7, 5], '+', ['\\Seen']))).toEqual(['a1 UID STORE 5,7 +FLAGS.SILENT (\\Seen)\r\n']);
    expect(wire(buildUidStoreFlags([5], '-', ['\\Seen', '\\Flagged', '\\Seen']))).toEqual([
      'a1 UID STORE 5 -FLAGS.SILENT (\\Seen \\Flagged)\r\n',
    ]);
    expect(wire(buildUidStoreDeleted([5, 6]))).toEqual(['a1 UID STORE 5:6 +FLAGS.SILENT (\\Deleted)\r\n']);
  });

  it('copies, moves and expunges by explicit UID set only', () => {
    expect(wire(buildUidCopy([5, 7], 'Deleted Messages'))).toEqual(['a1 UID COPY 5,7 "Deleted Messages"\r\n']);
    expect(wire(buildUidMove([5], 'Archive'))).toEqual(['a1 UID MOVE 5 Archive\r\n']);
    expect(wire(buildUidExpunge([7, 5]))).toEqual(['a1 UID EXPUNGE 5,7\r\n']);
  });

  it('appends with a synchronizing literal, or {n+} under LITERAL+', () => {
    const msg = enc.encode('Subject: hi\r\n\r\nbody\r\n');
    const parts = buildAppend('Sent Messages', ['\\Seen'], msg);
    expect(wire(parts)).toEqual([`a1 APPEND "Sent Messages" (\\Seen) {${msg.byteLength}}\r\n`, 'Subject: hi\r\n\r\nbody\r\n\r\n']);
    expect(wire(buildAppend('Drafts', ['\\Seen', '\\Draft'], msg), true)).toEqual([
      `a1 APPEND Drafts (\\Seen \\Draft) {${msg.byteLength}+}\r\nSubject: hi\r\n\r\nbody\r\n\r\n`,
    ]);
    expect(wire(buildAppend('Drafts', [], msg), true)[0]).toMatch(/^a1 APPEND Drafts \{\d+\+\}\r\n/);
  });

  it('builds the session commands', () => {
    expect(wire(buildCapability())).toEqual(['a1 CAPABILITY\r\n']);
    expect(wire(buildLogout())).toEqual(['a1 LOGOUT\r\n']);
    expect(wire(buildList(false))).toEqual(['a1 LIST "" "*"\r\n']);
    expect(wire(buildList(true))).toEqual(['a1 LIST "" "*" RETURN (SPECIAL-USE)\r\n']);
    expect(wire(buildStatus('Sent Messages'))).toEqual(['a1 STATUS "Sent Messages" (MESSAGES UNSEEN UIDVALIDITY)\r\n']);
    expect(wire(buildSelect('inbox'))).toEqual(['a1 SELECT INBOX\r\n']);
    expect(wire(buildExamine('Ärger'))).toEqual(['a1 EXAMINE &AMQ-rger\r\n']);
    expect(wire(buildAuthenticatePlain(null))).toEqual(['a1 AUTHENTICATE PLAIN\r\n']);
    expect(wire(buildAuthenticatePlain('AG93bmVyAHB3'))).toEqual(['a1 AUTHENTICATE PLAIN AG93bmVyAHB3\r\n']);
  });

  it('encodes SASL PLAIN credentials as base64("\\0user\\0password") (UTF-8)', () => {
    expect(plainInitialResponse('owner@icloud.com', 'pw')).toBe(btoa('\u0000owner@icloud.com\u0000pw'));
    const ir = plainInitialResponse('u', 'pässwörd\r\nA1 LOGOUT');
    expect(ir).toMatch(/^[A-Za-z0-9+/]+=*$/);
    expect(Buffer.from(ir, 'base64').toString('utf8')).toBe('\u0000u\u0000pässwörd\r\nA1 LOGOUT');
  });
});

describe('injection: every command argument', () => {
  const INJECTIONS = ['x\r\nA1 DELETE INBOX', 'x\rA1 LOGOUT', 'x\nA1 LOGOUT', 'x\u0000y'];
  const MSG = enc.encode('Subject: x\r\n\r\nbody\r\n');

  const mailboxArgs: [string, (v: string) => unknown][] = [
    ['STATUS mailbox', (v) => buildStatus(v)],
    ['SELECT mailbox', (v) => buildSelect(v)],
    ['EXAMINE mailbox', (v) => buildExamine(v)],
    ['UID COPY destination', (v) => buildUidCopy([1], v)],
    ['UID MOVE destination', (v) => buildUidMove([1], v)],
    ['APPEND mailbox', (v) => buildAppend(v, ['\\Seen'], MSG)],
  ];
  it.each(mailboxArgs)('%s: CR/LF/NUL (and other controls) → invalid_input{field:folder}', (_name, build) => {
    for (const v of [...INJECTIONS, 'x\u0085y', 'x\u001by']) {
      expect(err(() => build(v))).toEqual({ code: 'invalid_input', detail: { field: 'folder' } });
    }
  });

  it.each(['from', 'to', 'subject', 'text'] as const)('UID SEARCH %s: CR/LF/NUL → invalid_input{field}', (field) => {
    for (const v of INJECTIONS) expect(err(() => buildUidSearch({ [field]: v }))).toEqual({ code: 'invalid_input', detail: { field } });
    expect(err(() => buildUidSearch({ [field]: 'x'.repeat(1_001) }))).toEqual({ code: 'invalid_input', detail: { field } });
    expect(err(() => buildUidSearch({ [field]: 7 as unknown as string }))).toEqual({ code: 'invalid_input', detail: { field } });
  });

  it.each(['since', 'before'] as const)('UID SEARCH %s: anything but a real YYYY-MM-DD → invalid_input{field}', (field) => {
    for (const v of ['2026-11-01\r\nA1 LOGOUT', '2026-11-01 UNSEEN', 'ALL', '2026-11-01)']) {
      expect(err(() => buildUidSearch({ [field]: v }))).toEqual({ code: 'invalid_input', detail: { field } });
    }
  });

  it('UID SEARCH cursor: only an integer ≥ 2', () => {
    for (const v of [0, 1, -5, 1.5, Number.NaN, '7' as unknown as number, '1:*' as unknown as number, 4_294_967_296]) {
      expect(err(() => buildUidSearch({ uidBelow: v }))).toEqual({ code: 'internal', detail: {} });
    }
  });

  const uidArgs: [string, (u: number[]) => unknown][] = [
    ['UID FETCH (listing)', (u) => buildUidFetchSummaries(u)],
    ['UID FETCH (size)', (u) => buildUidFetchSize(u[0]!)],
    ['UID FETCH (body)', (u) => buildUidFetchBody(u[0]!)],
    ['UID STORE flags', (u) => buildUidStoreFlags(u, '+', ['\\Seen'])],
    ['UID STORE deleted', (u) => buildUidStoreDeleted(u)],
    ['UID COPY', (u) => buildUidCopy(u, 'Archive')],
    ['UID MOVE', (u) => buildUidMove(u, 'Archive')],
    ['UID EXPUNGE', (u) => buildUidExpunge(u)],
  ];
  it.each(uidArgs)('%s: UIDs must be positive 32-bit integers', (_name, build) => {
    for (const v of [[0], [-1], [2.5], [Number.NaN], [4_294_967_296], ['1:*'], ['1\r\nA1 LOGOUT'], ['*']]) {
      expect(err(() => build(v as number[]))).toEqual({ code: 'internal', detail: {} });
    }
  });

  it('partial-fetch lengths must be positive integers', () => {
    for (const v of [0, -1, 1.5, Number.NaN, '16384' as unknown as number, 2 ** 40]) {
      expect(err(() => buildUidFetchSummaries([1], v))).toEqual({ code: 'internal', detail: {} });
      expect(err(() => buildUidFetchBody(1, v))).toEqual({ code: 'internal', detail: {} });
    }
  });

  it('flags come from fixed allowlists; the store operator is + or -', () => {
    for (const f of ['\\Deleted', '\\Seen) UID EXPUNGE 1:*', '\\Draft', 'NotJunk', '\\Seen\r\n']) {
      expect(err(() => buildUidStoreFlags([1], '+', [f as '\\Seen']))).toEqual({ code: 'internal', detail: {} });
    }
    expect(err(() => buildUidStoreFlags([1], '+', []))).toEqual({ code: 'internal', detail: {} });
    expect(err(() => buildUidStoreFlags([1], '=' as '+', ['\\Seen']))).toEqual({ code: 'internal', detail: {} });
    for (const f of ['\\Deleted', '\\Flagged', '\\Seen)', 'x\r\n']) {
      expect(err(() => buildAppend('Drafts', [f as '\\Seen'], MSG))).toEqual({ code: 'internal', detail: {} });
    }
  });

  it('APPEND message: non-empty and free of NUL (a literal cannot carry NUL)', () => {
    expect(err(() => buildAppend('Drafts', ['\\Seen'], new Uint8Array(0)))).toEqual({ code: 'internal', detail: {} });
    expect(err(() => buildAppend('Drafts', ['\\Seen'], enc.encode('a\u0000b')))).toEqual({ code: 'internal', detail: {} });
    expect(err(() => buildAppend('Drafts', ['\\Seen'], 'text' as unknown as Uint8Array))).toEqual({ code: 'internal', detail: {} });
  });

  it('AUTHENTICATE: credentials with NUL or empty → internal (never echoed); the line is base64 only', () => {
    const secret = 'secret-value-123';
    for (const [u, p] of [['u\u0000x', secret], ['u', `${secret}\u0000`], ['', secret], ['u', '']]) {
      const e = err(() => plainInitialResponse(u!, p!));
      expect(e).toEqual({ code: 'internal', detail: {} });
      expect(JSON.stringify(e)).not.toContain(secret);
    }
    for (const v of ['abc\r\nA1 LOGOUT', 'a b', 'abc\u0000']) {
      expect(err(() => buildAuthenticatePlain(v))).toEqual({ code: 'internal', detail: {} });
    }
  });

  it('renderCommand: tags and text parts are checked (printable ASCII only)', () => {
    for (const tag of ['a1 X', 'a1\r\n', '', 'a'.repeat(17), '*', '+']) {
      expect(err(() => renderCommand(tag, ['NOOP'], () => false))).toEqual({ code: 'internal', detail: {} });
    }
    for (const text of ['NOOP\r\nA1 LOGOUT', 'X\u0000', 'é', 'X\t']) {
      expect(err(() => renderCommand('a1', [text], () => false))).toEqual({ code: 'internal', detail: {} });
    }
    expect(err(() => renderCommand('a1', [], () => false))).toEqual({ code: 'internal', detail: {} });
    expect(err(() => renderCommand('a1', [{ literal: 'x' } as unknown as CommandPart], () => false))).toEqual({ code: 'internal', detail: {} });
  });

  it('a hostile search term can only ever become one literal of the announced length', () => {
    const hostile = 'ü"\\) UID EXPUNGE 1:* ({99}';
    const segs = wire(buildUidSearch({ subject: hostile }));
    expect(segs[0]).toBe(`a1 UID SEARCH CHARSET UTF-8 SUBJECT {${enc.encode(hostile).byteLength}}\r\n`);
    expect(segs[1]).toBe(`${hostile}\r\n`);
  });
});
