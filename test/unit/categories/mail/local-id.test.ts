// src/protocols/imap/local-id.ts (D4c-mail plan §2.3 "Container identity", §2.5, §2.11 A-M8; GATEWAY-CONTRACTS C§1): the
// IMAP local ids and search positions. The oracle is today's code, src/core/ids.ts, driven with a table (ids recorded in
// the equivalence golden) and with a seeded random generator of mailbox names: every message id and mail cursor today's
// code can produce goes through these functions and comes back byte for byte, every input today's decoders refuse is
// refused, container ids agree with today's sameFolder, and nothing is ever thrown or echoed. Test inputs with
// characters outside printable ASCII are built from numeric code points.
import { describe, expect, it } from 'vitest';
import { b64urlEncode } from '../../../../src/core/crypto';
import { BridgeError } from '../../../../src/core/errors';
import { decodeCursor, decodeMessageId, encodeCursor, encodeMessageId, queryHash } from '../../../../src/core/ids';
import { sameFolder } from '../../../../src/protocols/imap/folders';
import * as localId from '../../../../src/protocols/imap/local-id';
import {
  canonicalMailbox, mailboxLocalOfMessage, packImapPosition, packMailboxLocal, packMessageLocal, unpackImapPosition, unpackMailboxLocal,
  unpackMessageLocal,
} from '../../../../src/protocols/imap/local-id';
import { prng } from '../../../fixtures/mail/imap/search';
import { BASE_CORE, importsOf, resolveSpec, SAFE_PROTOCOLS, SRC_FILES, stripSource, valueImportClosure } from '../../../security/scan-lib';

const FILE = 'src/protocols/imap/local-id.ts';
const CANARY = 'zz-local-id-canary-41c7';
const cp = (...points: number[]): string => String.fromCodePoint(...points);
/** A lone surrogate code unit (fromCodePoint refuses none of these, but fromCharCode is the plain form). */
const unit = (u: number): string => String.fromCharCode(u);
const UINT32_MAX = 4_294_967_295;

/** Today's encodeMessageId, or null where it throws. */
function todayEncode(mailbox: unknown, uv: unknown, uid: unknown): string | null {
  try {
    return encodeMessageId(mailbox as string, uv as number, uid as number);
  } catch (e) {
    expect(e).toBeInstanceOf(BridgeError);
    return null;
  }
}
/** Today's decodeMessageId, or null where it throws. */
function todayDecode(id: string): { mailbox: string; uidValidity: number; uid: number } | null {
  try {
    return decodeMessageId(id);
  } catch (e) {
    expect(e).toBeInstanceOf(BridgeError);
    expect((e as BridgeError).code).toBe('invalid_input');
    return null;
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// The seeded generator of mailbox names

const ASCII = ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~';
/** Pieces a name is assembled from: printable ASCII, modified UTF-7 lookalikes and escapes, hierarchy separators,
 *  non-ASCII letters and marks, astral characters, a byte-order mark, C0 and C1 controls (today's encoder accepts them). */
const PIECES: readonly string[] = [
  ...ASCII.split(''), '&-', '&AMQ-', '&ZeVnLIqe-', '&AMQ-rger', '/', '.', '//', 'INBOX/', 'Projects/2026', 'Sent Messages',
  cp(0xe4), cp(0xdf), cp(0xc4), cp(0x6f22), cp(0x5b57), cp(0x0436), cp(0x0301), cp(0x2603), cp(0x1f600), cp(0x10348),
  cp(0xfeff), cp(0x01), cp(0x7f), cp(0x85),
];
const INBOX_SPELLINGS: readonly string[] = ['INBOX', 'inbox', 'Inbox', 'iNbOx', `${cp(0x131)}nbox`, `INBO${cp(0x58)}`, 'INBOX '];

function randomName(rnd: () => number): string {
  const kind = Math.floor(rnd() * 10);
  if (kind === 0) return INBOX_SPELLINGS[Math.floor(rnd() * INBOX_SPELLINGS.length)]!;
  if (kind === 1) {
    // Long names around the id boundary (525 UTF-8 bytes → 700 base64url characters) and the LocalId boundary (750).
    const lengths = [523, 524, 525, 526, 700, 749, 750, 751, 1000];
    const n = lengths[Math.floor(rnd() * lengths.length)]!;
    const fill = rnd() < 0.5 ? 'a' : cp(0xe4);
    return fill.repeat(fill === 'a' ? n : Math.floor(n / 2)) + (rnd() < 0.5 ? 'b' : '');
  }
  let s = '';
  const n = 1 + Math.floor(rnd() * 24);
  for (let i = 0; i < n; i++) s += PIECES[Math.floor(rnd() * PIECES.length)];
  return s;
}

function randomUint(rnd: () => number): number {
  const r = rnd();
  if (r < 0.1) return [0, 1, 2, UINT32_MAX, UINT32_MAX + 1, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY][Math.floor(rnd() * 9)]!;
  return 1 + Math.floor(rnd() * UINT32_MAX);
}

const SAMPLES = 4_000;

// ---------------------------------------------------------------------------------------------------------------------

describe('local-id: a connector-safe protocol module', () => {
  it('value-imports only core/crypto, core/intrinsics and ./folders (nothing else, not even types), and its whole value closure stays inside what a connector may share', () => {
    const src = SRC_FILES.get(FILE)!;
    const refs = importsOf(stripSource(src).noComments).map((r) => `${resolveSpec(FILE, r.spec)}|${r.typeOnly ? 'type' : 'value'}`).sort();
    expect(refs).toEqual(['src/core/crypto|value', 'src/core/intrinsics|value', 'src/protocols/imap/folders|value']);   // D6a: + the captured built-ins
    const closure = [...valueImportClosure(SRC_FILES, FILE).modules.keys()];
    for (const m of closure) expect(BASE_CORE.has(m) || m.startsWith('src/protocols/'), m).toBe(true);
    expect(SAFE_PROTOCOLS.has('src/protocols/imap/local-id')).toBe(true);
  });

  it('exports functions only (no regular expression, table or other object)', () => {
    expect(Object.keys(localId).sort()).toEqual([
      'canonicalMailbox', 'mailboxLocalOfMessage', 'packImapPosition', 'packMailboxLocal', 'packMessageLocal', 'unpackImapPosition',
      'unpackMailboxLocal', 'unpackMessageLocal',
    ]);
    for (const [k, v] of Object.entries(localId)) expect(typeof v, k).toBe('function');
  });
});

describe('local-id: message local ids are the payload of today\'s message ids, byte for byte', () => {
  // Ids recorded in test/fixtures/equivalence/d3-golden.json (mail.search, mail.update_move, mail.update_trash, mail.draft).
  const RECORDED: readonly (readonly [mailbox: string, uv: number, uid: number, id: string])[] = [
    ['INBOX', 1_700_000_001, 5, 'm1.SU5CT1g.1700000001.5'],
    ['INBOX', 1_700_000_001, 7, 'm1.SU5CT1g.1700000001.7'],
    ['Archive', 300, 22, 'm1.QXJjaGl2ZQ.300.22'],
    ['Deleted Messages', 1_700_000_099, 41, 'm1.RGVsZXRlZCBNZXNzYWdlcw.1700000099.41'],
    ['Drafts', 33, 4, 'm1.RHJhZnRz.33.4'],
  ];

  it('the recorded ids: `m1.` + packMessageLocal is today\'s id, and unpackMessageLocal is today\'s decode', () => {
    for (const [mailbox, uv, uid, id] of RECORDED) {
      const local = packMessageLocal(mailbox, uv, uid);
      expect(`m1.${local}`).toBe(id);
      expect(encodeMessageId(mailbox, uv, uid)).toBe(id);
      expect(unpackMessageLocal(id.slice(3))).toEqual({ mailbox, uidValidity: uv, uid });
      expect(unpackMessageLocal(id.slice(3))).toEqual(decodeMessageId(id));
    }
  });

  it(`${SAMPLES} seeded random mailboxes, UIDVALIDITYs and UIDs: packed exactly where today's encoder succeeds, to the same bytes`, () => {
    const rnd = prng(20261113);
    let packed = 0;
    let refused = 0;
    for (let i = 0; i < SAMPLES; i++) {
      const mailbox = randomName(rnd);
      const uv = randomUint(rnd);
      const uid = randomUint(rnd);
      const today = todayEncode(mailbox, uv, uid);
      const mine = packMessageLocal(mailbox, uv, uid);
      expect(mine === null ? null : `m1.${mine}`, JSON.stringify([mailbox.length, uv, uid])).toBe(today);
      if (today === null) {
        refused++;
        continue;
      }
      packed++;
      expect(unpackMessageLocal(mine!)).toEqual(todayDecode(today));
    }
    // The generator reaches both sides of every boundary.
    expect(packed).toBeGreaterThan(SAMPLES / 2);
    expect(refused).toBeGreaterThan(SAMPLES / 20);
  });

  it('the boundaries: 525 UTF-8 bytes of mailbox fit an id (700 base64url characters), 526 do not; UIDs and UIDVALIDITYs 1..2^32-1', () => {
    expect(packMessageLocal('a'.repeat(525), 1, 1)).toBe(`${b64urlEncode('a'.repeat(525))}.1.1`);
    expect(b64urlEncode('a'.repeat(525)).length).toBe(700);
    expect(packMessageLocal('a'.repeat(526), 1, 1)).toBeNull();
    expect(packMessageLocal(cp(0xe4).repeat(262) + 'a', 1, 1)).not.toBeNull();
    expect(packMessageLocal(cp(0xe4).repeat(263), 1, 1)).toBeNull();
    expect(packMessageLocal('INBOX', UINT32_MAX, UINT32_MAX)).toBe(`SU5CT1g.${UINT32_MAX}.${UINT32_MAX}`);
    for (const bad of [0, -1, UINT32_MAX + 1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(packMessageLocal('INBOX', bad, 1)).toBeNull();
      expect(packMessageLocal('INBOX', 1, bad)).toBeNull();
    }
    expect(packMessageLocal('', 1, 1)).toBeNull();
  });

  it('the mailbox is kept as the id spells it: `inbox` and `INBOX` are different message ids, as today', () => {
    expect(packMessageLocal('inbox', 1, 2)).toBe(`${b64urlEncode('inbox')}.1.2`);
    expect(packMessageLocal('inbox', 1, 2)).not.toBe(packMessageLocal('INBOX', 1, 2));
    expect(`m1.${packMessageLocal('inbox', 1, 2)}`).toBe(encodeMessageId('inbox', 1, 2));
    // A lone surrogate is encoded as today's encoder does (U+FFFD's bytes), and decodes as today's decoder does.
    const lone = `a${unit(0xd800)}`;
    expect(`m1.${packMessageLocal(lone, 1, 2)}`).toBe(encodeMessageId(lone, 1, 2));
    expect(unpackMessageLocal(packMessageLocal(lone, 1, 2)!)).toEqual(decodeMessageId(encodeMessageId(lone, 1, 2)));
  });

  it('every string today\'s decoder refuses is refused, and every one it accepts decodes the same (seeded random and crafted)', () => {
    const rnd = prng(424242);
    const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_..+/=:%0123456789';
    const crafted = [
      '', '.', '..', 'SU5CT1g', 'SU5CT1g.1', 'SU5CT1g.1.', 'SU5CT1g..1', 'SU5CT1g.01.1', 'SU5CT1g.1.01', 'SU5CT1g.0.1', 'SU5CT1g.1.0',
      'SU5CT1g.12345678901.1', `SU5CT1g.${UINT32_MAX + 1}.1`, `SU5CT1g.1.${UINT32_MAX + 1}`, 'SU5CT1g.1.1.1', 'SU5CT1h.1.1', 'SR.1.1',
      'S.1.1', '_w.1.1', '_-8.1.1', 'SU5+T1g.1.1', 'SU5/T1g.1.1', 'SU5CT1g=.1.1', 'SU5CT1g.1.1 ', ' SU5CT1g.1.1', 'SU5CT1g.1.1\n',
      'm1.SU5CT1g.1.1', `${'A'.repeat(701)}.1.1`, `${'Q'.repeat(700)}.1.1`, 'AA.1.1', `${b64urlEncode(cp(0xfeff, 0x61))}.1.1`,
      `${b64urlEncode(cp(0xef, 0xbb))}.1.1`,
    ];
    const randoms: string[] = [];
    for (let i = 0; i < SAMPLES; i++) {
      let s = '';
      const n = Math.floor(rnd() * 24);
      for (let j = 0; j < n; j++) s += ALPHABET[Math.floor(rnd() * ALPHABET.length)];
      randoms.push(s);
    }
    let accepted = 0;
    for (const s of [...crafted, ...randoms]) {
      const today = todayDecode(`m1.${s}`);
      expect(unpackMessageLocal(s), JSON.stringify(s)).toEqual(today);
      if (today !== null) accepted++;
    }
    expect(accepted).toBeGreaterThan(0);
  });
});

describe('local-id: container local ids agree with today\'s sameFolder', () => {
  it('a container local id is base64url of the canonical name (INBOX in capitals for any spelling of it)', () => {
    expect(packMailboxLocal('INBOX')).toBe('SU5CT1g');
    for (const s of ['inbox', 'Inbox', 'iNbOx', `${cp(0x131)}nbox`]) {
      expect(canonicalMailbox(s)).toBe('INBOX');
      expect(packMailboxLocal(s)).toBe('SU5CT1g');
    }
    expect(packMailboxLocal('Archive')).toBe('QXJjaGl2ZQ');
    expect(packMailboxLocal('archive')).not.toBe(packMailboxLocal('Archive'));
    expect(canonicalMailbox('INBOX ')).toBe('INBOX ');
    expect(packMailboxLocal(`${cp(0xc4)}rger`)).toBe(b64urlEncode(`${cp(0xc4)}rger`));
  });

  it(`${SAMPLES} seeded random pairs: packMailboxLocal(a) === packMailboxLocal(b) exactly when sameFolder(a, b)`, () => {
    const rnd = prng(7);
    let same = 0;
    for (let i = 0; i < SAMPLES; i++) {
      const a = randomName(rnd);
      const pick = rnd();
      // A pair that is equal, an INBOX pair, a case variant, or an unrelated name.
      const b = pick < 0.25 ? a : pick < 0.45 ? INBOX_SPELLINGS[Math.floor(rnd() * INBOX_SPELLINGS.length)]! : pick < 0.6 ? a.toLowerCase() : randomName(rnd);
      const la = packMailboxLocal(a);
      const lb = packMailboxLocal(b);
      if (la === null || lb === null) continue;
      expect(la === lb, JSON.stringify([a.slice(0, 40), b.slice(0, 40)])).toBe(sameFolder(a, b));
      if (la === lb) same++;
      expect(unpackMailboxLocal(la)).toBe(canonicalMailbox(a));
    }
    expect(same).toBeGreaterThan(SAMPLES / 10);
  });

  it('a cursor\'s folder check by container id equals today\'s sameFolder(cursor.f, mailbox), whatever the cursor holds', () => {
    const rnd = prng(99);
    for (let i = 0; i < SAMPLES; i++) {
      const mailbox = randomName(rnd);
      if (packMailboxLocal(mailbox) === null) continue;   // the resolved mailbox is a view name: well-formed, at most 525 bytes
      const f = rnd() < 0.3 ? mailbox : rnd() < 0.5 ? INBOX_SPELLINGS[Math.floor(rnd() * INBOX_SPELLINGS.length)]! : rnd() < 0.5 ? `${mailbox}${unit(0xd800)}` : randomName(rnd);
      const byId = packMailboxLocal(f) !== null && packMailboxLocal(f) === packMailboxLocal(mailbox);
      expect(byId).toBe(sameFolder(f, mailbox));
    }
  });

  it('refuses what cannot be a container: not a string, empty, a lone surrogate, or longer than a LocalId (750 UTF-8 bytes)', () => {
    for (const bad of ['', `a${unit(0xd800)}`, `${unit(0xdc00)}a`, `a${unit(0xdbff)}`, 'a'.repeat(751), cp(0x6f22).repeat(251)]) expect(packMailboxLocal(bad)).toBeNull();
    for (const bad of [null, undefined, 1, {}, [], Symbol('x')]) expect(packMailboxLocal(bad as unknown as string)).toBeNull();
    expect(packMailboxLocal('a'.repeat(750))!.length).toBe(1000);
    expect(packMailboxLocal(cp(0x6f22).repeat(250))!.length).toBe(1000);
  });

  it('unpackMailboxLocal accepts exactly what packMailboxLocal produces (seeded random base64url, and crafted refusals)', () => {
    const rnd = prng(31337);
    const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    let accepted = 0;
    for (let i = 0; i < SAMPLES; i++) {
      let s = '';
      const n = 1 + Math.floor(rnd() * 16);
      for (let j = 0; j < n; j++) s += B64[Math.floor(rnd() * B64.length)];
      const name = unpackMailboxLocal(s);
      if (name === null) continue;
      accepted++;
      expect(packMailboxLocal(name)).toBe(s);
    }
    expect(accepted).toBeGreaterThan(50);
    for (const bad of [
      '', 'aW5ib3g', b64urlEncode('Inbox'), 'SR', 'S', '_w', 'SU5CT1g=', 'SU5+T1g', 'SU5/T1g', 'SU5CT1g.', 'A'.repeat(1001), b64urlEncode(cp(0x00) + 'x').slice(0, 1),
    ]) expect(unpackMailboxLocal(bad), bad).toBeNull();
    expect(unpackMailboxLocal('SU5CT1g')).toBe('INBOX');
    // A byte-order mark is a character of the name, kept (today's decoder settings).
    expect(unpackMailboxLocal(b64urlEncode(`${cp(0xfeff)}x`))).toBe(`${cp(0xfeff)}x`);
  });

  it('the container of a message: canonical, so a message id that spells inbox in lower case belongs to INBOX', () => {
    expect(mailboxLocalOfMessage('SU5CT1g.1700000001.5')).toBe('SU5CT1g');
    expect(mailboxLocalOfMessage(packMessageLocal('inbox', 1, 2)!)).toBe('SU5CT1g');
    expect(mailboxLocalOfMessage('QXJjaGl2ZQ.300.22')).toBe(packMailboxLocal('Archive'));
    expect(mailboxLocalOfMessage('nonsense')).toBeNull();
    // For a canonical mailbox, the message id's mailbox part IS the container local id.
    const rnd = prng(5);
    for (let i = 0; i < 500; i++) {
      const name = canonicalMailbox(randomName(rnd));
      const m = packMessageLocal(name, 9, 9);
      const c = packMailboxLocal(name);
      if (m === null || c === null) continue;
      expect(m.split('.')[0]).toBe(c);
      expect(mailboxLocalOfMessage(m)).toBe(c);
    }
  });
});

describe('local-id: search positions are today\'s mail cursor fields (A-M8)', () => {
  it(`${SAMPLES / 4} seeded random cursors: decode → position → today's encoder gives back the same cursor bytes`, async () => {
    const qh = await queryHash({ folder: 'INBOX', from: 'x' });
    const rnd = prng(2468);
    for (let i = 0; i < SAMPLES / 4; i++) {
      let f = randomName(rnd).split('').filter((ch) => ch !== cp(0x00) && ch !== cp(0x0d) && ch !== cp(0x0a)).join('').slice(0, 1000);
      if (f.length === 0) f = 'INBOX';
      const uv = 1 + Math.floor(rnd() * UINT32_MAX);
      const u = 1 + Math.floor(rnd() * UINT32_MAX);
      const cursor = encodeCursor({ k: 'mail', q: qh, f, uv, u });
      const c = decodeCursor(cursor, 'mail', qh);
      const pos = packImapPosition(String(c.f), Number(c.uv), Number(c.u));
      expect(pos).toEqual({ f, uv, u });
      expect(Object.keys(pos!)).toEqual(['f', 'uv', 'u']);
      expect(encodeCursor({ k: 'mail', q: qh, f: pos!.f, uv: pos!.uv, u: pos!.u })).toBe(cursor);
      const back = unpackImapPosition(JSON.parse(JSON.stringify(pos)));
      expect(back).toEqual(pos);
    }
  });

  it('a position is refused exactly where today\'s cursor decoder refuses the same fields', async () => {
    const qh = await queryHash({ folder: 'INBOX' });
    const rnd = prng(1357);
    const fs = ['INBOX', '', 'a'.repeat(1000), 'a'.repeat(1001), `a${cp(0x00)}b`, 'a\rb', 'a\nb', `a${cp(0x09)}b`, `a${cp(0x85)}b`, `${cp(0xe4)}rger`, `a${unit(0xd800)}`];
    const nums = [1, 2, UINT32_MAX, 0, -1, UINT32_MAX + 1, 1.5];
    for (let i = 0; i < 600; i++) {
      const f = fs[Math.floor(rnd() * fs.length)]!;
      const uv = nums[Math.floor(rnd() * nums.length)]!;
      const u = nums[Math.floor(rnd() * nums.length)]!;
      const raw = `p1.${b64urlEncode(JSON.stringify({ k: 'mail', q: qh, f, uv, u }))}`;
      let today: boolean;
      try {
        decodeCursor(raw, 'mail', qh);
        today = true;
      } catch (e) {
        expect(e).toBeInstanceOf(BridgeError);
        today = false;
      }
      expect(packImapPosition(f, uv, u) !== null, JSON.stringify([f.length, uv, u])).toBe(today);
    }
  });

  it('unpackImapPosition copies a plain position and refuses anything else, running no getter', () => {
    const p = { f: 'INBOX', uv: 7, u: 9 };
    const copy = unpackImapPosition(p);
    expect(copy).toEqual(p);
    expect(copy).not.toBe(p);
    expect(unpackImapPosition(Object.assign(Object.create(null) as object, p))).toEqual(p);
    let runs = 0;
    const getter = { uv: 7, u: 9 } as Record<string, unknown>;
    Object.defineProperty(getter, 'f', { enumerable: true, get: () => { runs++; return 'INBOX'; } });
    const bads: unknown[] = [
      getter, { ...p, x: 1 }, { f: 'INBOX', uv: 7 }, { ...p, uv: '7' }, { ...p, f: '' }, { ...p, u: 0 }, Object.assign(Object.create({ z: 1 }) as object, p),
      [p.f, p.uv, p.u], null, 'INBOX', 7, { ...p, [Symbol('s')]: 1 }, Object.defineProperty({ ...p }, 'hidden', { enumerable: false, value: 1 }),
    ];
    bads.forEach((bad, i) => expect(unpackImapPosition(bad), `case ${i}`).toBeNull());
    expect(runs).toBe(0);
  });
});

describe('local-id: nothing is thrown, nothing is echoed, no hook of a value runs', () => {
  it('every function answers null (or a canonical name) for hostile input, and calls none of its hooks', () => {
    let calls = 0;
    const hook = (): string => { calls++; return CANARY; };
    const hostile: unknown[] = [
      { toString: hook }, { valueOf: hook }, { [Symbol.toPrimitive]: hook }, { toJSON: hook }, { then: hook }, Object.defineProperty({}, 'length', { get: hook }),
      [CANARY], null, undefined, -42, Symbol(CANARY), 10n, () => CANARY, CANARY.repeat(10_000),
    ];
    for (const v of hostile) {
      for (const f of [
        () => packMessageLocal(v as string, 1, 1), () => packMessageLocal('INBOX', v as number, 1), () => packMessageLocal('INBOX', 1, v as number),
        () => unpackMessageLocal(v as string), () => packMailboxLocal(v as string), () => unpackMailboxLocal(v as string),
        () => mailboxLocalOfMessage(v as string), () => packImapPosition(v as string, 1, 1), () => packImapPosition('INBOX', v as number, 1),
        () => unpackImapPosition(v),
      ]) {
        let out: unknown = 'not run';
        expect(() => { out = f(); }).not.toThrow();
        // The long canary string is too long for every form, so every answer is null: nothing of the input comes back.
        expect(out).toBeNull();
      }
    }
    expect(calls).toBe(0);
  });
});

// D6a: the decoders use the built-ins captured at load (src/core/intrinsics.ts), not the live globals. With the live
// built-ins they call replaced by stubs that throw, every decoder answers exactly as before (the stubs are installed and
// removed synchronously; the assertions run after).
describe('local-id: decoding does not use the live built-ins', () => {
  it('answers as before while Number.isInteger, RegExp exec/test, TextDecoder, Object.keys/getPrototypeOf/getOwnPropertyNames/getOwnPropertySymbols/getOwnPropertyDescriptor and Array.isArray throw', () => {
    const message = packMessageLocal('Archive/2024', 7, 9)!;
    const mailbox = packMailboxLocal('INBOX')!;
    const position = { f: 'INBOX', uv: 3, u: 5 };
    const run = (): unknown[] => [
      unpackMessageLocal(message), unpackMessageLocal('not.valid'), unpackMailboxLocal(mailbox), unpackMailboxLocal('!!'), mailboxLocalOfMessage(message),
      unpackImapPosition(position), unpackImapPosition([]), unpackImapPosition({ f: 'INBOX', uv: 0, u: 1 }), unpackImapPosition(Object.create(null)),
    ];
    const baseline = run();
    const G = globalThis as unknown as Record<string, unknown>;
    const targets: readonly (readonly [object, string])[] = [
      [Number, 'isInteger'], [RegExp.prototype, 'exec'], [RegExp.prototype, 'test'], [TextDecoder.prototype, 'decode'], [G, 'TextDecoder'],
      [Object, 'keys'], [Object, 'getPrototypeOf'], [Object, 'getOwnPropertyNames'], [Object, 'getOwnPropertySymbols'],
      [Object, 'getOwnPropertyDescriptor'], [Array, 'isArray'],
    ];
    const thrower = (): never => { throw new Error('stubbed built-in used'); };
    const saved = targets.map(([o, k]) => Object.getOwnPropertyDescriptor(o, k));
    let stubbed: unknown[] = [];
    let stubsThrow = 0;
    let failure: unknown = null;
    try {
      targets.forEach(([o, k]) => Object.defineProperty(o, k, { value: thrower, writable: true, configurable: true }));
      try { Number.isInteger(1); } catch { stubsThrow++; }
      try { /a/.test('a'); } catch { stubsThrow++; }
      try { Array.isArray([]); } catch { stubsThrow++; }
      stubbed = run();
    } catch (e) {
      failure = e;
    } finally {
      targets.forEach(([o, k], i) => { const d = saved[i]; if (d !== undefined) Object.defineProperty(o, k, d); });
    }
    expect(failure).toBeNull();
    expect(stubsThrow).toBe(3);
    expect(stubbed).toEqual(baseline);
    expect(baseline[0]).toEqual({ mailbox: 'Archive/2024', uidValidity: 7, uid: 9 });
    expect(baseline[4]).toBe(packMailboxLocal('Archive/2024'));
  });
});
