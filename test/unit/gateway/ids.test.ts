// The v2 global-id decoder (src/gateway/ids.ts; GATEWAY-DESIGN §9.4, GATEWAY-CONTRACTS C§1, D4c-mail plan §2.5): the forms
// it accepts are FIXED NOW (the next tool surface must emit exactly these), every other value is refused, and the legacy
// form it maps to is exactly today's id for the same item.
//
// The forms, for reference:
//   m2.icloud.<b64url(L)>  L = `<b64url(mailbox)>.<uv>.<uid>` (today's m1. payload)   -> m1.L
//   m2.m365.<b64url(G)>    G = the Graph message id                                  -> mo1.<b64url(G)>
//   m2.gmail.<b64url(H)>   H = the Gmail message id (lowercase hex)                  -> mg1.H
//   f2.icloud.<b64url(C)>  C = b64url(utf8 canonical mailbox name)                   -> the canonical mailbox name
import { describe, expect, it } from 'vitest';
import { mailModule } from '../../../src/categories/mail/module';
import { b64urlEncode } from '../../../src/core/crypto';
import { encodeGmailMessageId, encodeM365MessageId, encodeMessageId, ID_PATTERNS } from '../../../src/core/ids';
import {
  decodeGlobalId, legacyFolderFromV2, legacyFromV2, legacyMessageIdFromV2, V2_FOLDER_ACCOUNTS, V2_ID_KINDS, V2_MESSAGE_ACCOUNTS,
  type GlobalIdParts,
} from '../../../src/gateway/ids';
import { MailAccountKindZ, MailAccountZ } from '../../../src/mcp/schemas';
import { canonicalMailbox, packMailboxLocal, packMessageLocal } from '../../../src/protocols/imap/local-id';

const cp = (...cps: number[]): string => String.fromCodePoint(...cps);
const enc = (s: string): string => b64urlEncode(s);
const bytesEnc = (b: number[]): string => b64urlEncode(new Uint8Array(b));

/** The v2 form of a legacy message id (what the next tool surface will emit for the same item). */
function v2OfLegacy(legacy: string): string {
  if (legacy.startsWith('m1.')) return `m2.icloud.${enc(legacy.slice(3))}`;
  if (legacy.startsWith('mo1.')) return `m2.m365.${legacy.slice(4)}`;
  if (legacy.startsWith('mg1.')) return `m2.gmail.${enc(legacy.slice(4))}`;
  throw new Error('not a legacy message id');
}
/** The v2 form of an iCloud folder (null where the name has no container local id). */
function v2OfFolder(name: string): string | null {
  const local = packMailboxLocal(name);
  return local === null ? null : `f2.icloud.${enc(local)}`;
}

/** mulberry32: a small seeded generator, so a failure reproduces from the printed seed. */
function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Pieces of mailbox names: ASCII, separators, Latin-1, a combining mark, CJK, an astral emoji, modified UTF-7 spellings. */
const PIECES: readonly string[] = [
  'a', 'Z', '0', ' ', '/', '.', '-', '_', '&', '&-', '&AOk-', '&ZeVnLIqe-', 'Sent Messages', 'Archive', 'INBOX', 'inbox', 'InBoX',
  cp(0xe9), cp(0xdf), cp(0x301), cp(0x4e2d), cp(0x6587), cp(0x1f600), cp(0x10348), cp(0x7e), cp(0x2f), cp(0x2e),
];

function randomMailbox(r: () => number): string {
  const mode = r();
  if (mode < 0.05) return ['INBOX', 'inbox', 'Inbox', 'iNbOx'][Math.floor(r() * 4)]!;
  if (mode < 0.1) return 'a'.repeat(525); // the longest mailbox an m1. id carries (700 base64url characters)
  if (mode < 0.13) return cp(0x4e2d).repeat(175); // 525 UTF-8 bytes of CJK
  if (mode < 0.15) return `${'b'.repeat(523)}${cp(0xe9)}`; // 525 bytes ending in a two-byte character
  const n = 1 + Math.floor(r() * 30);
  let s = '';
  for (let i = 0; i < n; i++) s += PIECES[Math.floor(r() * PIECES.length)]!;
  return s;
}
const randomUint32 = (r: () => number): number => (r() < 0.1 ? [1, 4_294_967_295, 1_000_000_000][Math.floor(r() * 3)]! : 1 + Math.floor(r() * 4_294_967_295));

describe('the kinds, accounts and their sources', () => {
  it('the kind letters are the mail category module\'s id kinds', () => {
    expect(V2_ID_KINDS).toEqual({ message: mailModule.idKinds.message!.letter, folder: mailModule.idKinds.folder!.letter });
    expect(V2_ID_KINDS).toEqual({ message: 'm', folder: 'f' });
    expect(Object.isFrozen(V2_ID_KINDS)).toBe(true);
  });

  it('messages may name every mail account KIND the tools serve; folders only icloud in this step', () => {
    expect([...V2_MESSAGE_ACCOUNTS].sort()).toEqual([...MailAccountKindZ.options].sort());
    // Run 2 S2: an account is any account reference (its kind comes from its binding, never its name).
    expect(MailAccountZ.safeParse('work').success && MailAccountZ.safeParse('school-2').success).toBe(true);
    expect(MailAccountZ.safeParse('Work').success || MailAccountZ.safeParse('w').success).toBe(false);
    expect(V2_FOLDER_ACCOUNTS).toEqual(['icloud']);
    expect(Object.isFrozen(V2_MESSAGE_ACCOUNTS) && Object.isFrozen(V2_FOLDER_ACCOUNTS)).toBe(true);
  });
});

describe('accept table: every kind and account, and the legacy form it maps to', () => {
  const icloudLegacy = encodeMessageId('INBOX', 1700000000, 42);
  const nested = encodeMessageId('Projects/2026/Q4', 7, 4_294_967_295);
  const utf8 = encodeMessageId(`Re${cp(0xe7)}us ${cp(0x1f600)}`, 3, 9);
  const graph = encodeM365MessageId('AAMkAGI2THVSAAA=');
  const graphSlash = encodeM365MessageId('AAMk/AGI2+THVS==');
  const gmail = encodeGmailMessageId('18c2f0a1b2c3d4e5');
  const cases: [string, string, GlobalIdParts['account'], string][] = [
    ['icloud INBOX', icloudLegacy, 'icloud', icloudLegacy],
    ['icloud nested, max uid', nested, 'icloud', nested],
    ['icloud non-ASCII', utf8, 'icloud', utf8],
    ['m365', graph, 'm365', graph],
    ['m365 with / + =', graphSlash, 'm365', graphSlash],
    ['gmail', gmail, 'gmail', gmail],
  ];
  for (const [label, legacy, account, expected] of cases) {
    it(`message ${label}`, () => {
      const v2 = v2OfLegacy(legacy);
      const p = decodeGlobalId(v2);
      expect(p).not.toBeNull();
      expect(p!.kind).toBe('message');
      expect(p!.account).toBe(account);
      expect(Object.isFrozen(p)).toBe(true);
      expect(legacyFromV2(p!)).toBe(expected);
      expect(legacyMessageIdFromV2(v2, 'any')).toBe(expected);
      expect(legacyMessageIdFromV2(v2, 'icloud')).toBe(account === 'icloud' ? expected : null);
      expect(legacyFolderFromV2(v2)).toBeNull();
    });
  }

  it('the icloud message local id is today\'s m1. payload and the gmail local id is the hex id', () => {
    expect(decodeGlobalId(v2OfLegacy(icloudLegacy))!.local).toBe(packMessageLocal('INBOX', 1700000000, 42));
    expect(decodeGlobalId(v2OfLegacy(graph))!.local).toBe('AAMkAGI2THVSAAA=');
    expect(decodeGlobalId(v2OfLegacy(gmail))!.local).toBe('18c2f0a1b2c3d4e5');
    expect(v2OfLegacy(icloudLegacy)).toBe(`m2.icloud.${enc('SU5CT1g.1700000000.42')}`);
  });

  const folders: [string, string][] = [
    ['INBOX', 'INBOX'], ['inbox (canonical INBOX)', 'inbox'], ['Archive', 'Archive'], ['Sent Messages', 'Sent Messages'],
    ['nested', 'Clients/Acme'], ['non-ASCII', `Entw${cp(0xfc)}rfe ${cp(0x4e2d)}`], ['astral', cp(0x1f4c1)], ['modified UTF-7 spelling', '&AOk-t&AOk-'],
  ];
  for (const [label, name] of folders) {
    it(`folder ${label}`, () => {
      const v2 = v2OfFolder(name)!;
      const p = decodeGlobalId(v2);
      expect(p).toEqual({ kind: 'folder', account: 'icloud', local: packMailboxLocal(name) });
      expect(legacyFromV2(p!)).toBe(canonicalMailbox(name));
      expect(legacyFolderFromV2(v2)).toBe(canonicalMailbox(name));
      expect(legacyMessageIdFromV2(v2, 'any')).toBeNull();
    });
  }
});

describe('refuse table', () => {
  const L = packMessageLocal('INBOX', 1700000000, 42)!;
  const P = enc(L);
  const FL = packMailboxLocal('Archive')!;
  const ALPHA = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  /** A valid payload of 15 characters: its last character carries 2 unused low bits. */
  const P15 = enc(packMessageLocal('INBOX', 1, 2)!);
  const STRAY = `${P15.slice(0, -1)}${ALPHA[ALPHA.indexOf(P15[P15.length - 1]!) | 1]}`;
  /** A valid payload containing a url-safe character (an IMAP local id never yields one; a Graph id with `~` at offset 2
   *  does), and the same bytes in the standard alphabet. */
  const URLSAFE = enc('AA~AGI2THVSAAA');
  const STANDARD = URLSAFE.replace(/-/g, '+').replace(/_/g, '/');
  const refused: [string, unknown][] = [
    ['stray trailing bits on a valid payload', `m2.icloud.${STRAY}`], ['standard alphabet for a valid payload', `m2.m365.${STANDARD}`],
    ['not a string', 42], ['null', null], ['an object', { kind: 'message' }], ['empty', ''],
    ['legacy m1', `m1.${L}`], ['legacy mo1', encodeM365MessageId('AAMkAGI2THVSAAA=')], ['legacy mg1', 'mg1.18c2f0a1b2c3d4e5'],
    ['p2 cursor', 'p2.abcdefghijklmnopqrstuv'], ['p1 cursor', 'p1.abcdef'],
    ['version 1 with an account', `m1.icloud.${P}`], ['version 3', `m3.icloud.${P}`],
    ['upper-case letter', `M2.icloud.${P}`], ['calendar letter', `k2.icloud.${P}`], ['event letter', `e2.icloud.${P}`], ['contact letter', `c2.icloud.${P}`],
    ['unknown account', `m2.work.${P}`], ['upper-case account', `m2.ICLOUD.${P}`], ['unknown account icloud2', `m2.icloud2.${P}`],
    ['lookalike account', `m2.icl${cp(0x43e)}ud.${P}`], ['no account', `m2..${P}`], ['one-letter account', `m2.i.${P}`],
    ['missing payload', 'm2.icloud.'], ['one-char payload', 'm2.icloud.A'], ['payload over 1336', `m2.icloud.${'A'.repeat(1337)}`],
    ['trailing dot', `m2.icloud.${P}.`], ['extra segment', `m2.icloud.${P}.x`], ['leading space', ` m2.icloud.${P}`],
    ['trailing LF', `m2.icloud.${P}${cp(10)}`], ['NUL inside', `m2.icloud.${P.slice(0, 4)}${cp(0)}${P.slice(4)}`],
    ['padding', `m2.icloud.${P}=`], ['double padding', `m2.icloud.${P}==`], ['standard alphabet +', `m2.icloud.${P.slice(0, -1)}+`],
    ['standard alphabet /', `m2.icloud.${P.slice(0, -1)}/`], ['length 1 mod 4', `m2.icloud.${P}A`],
    ['invalid UTF-8', `m2.icloud.${bytesEnc([0xff, 0xfe, 0x2e, 0x31])}`], ['overlong UTF-8', `m2.icloud.${bytesEnc([0xc0, 0xae, 0x31, 0x2e, 0x31])}`],
    ['UTF-8 BOM before the local', `m2.icloud.${bytesEnc([0xef, 0xbb, 0xbf, ...new TextEncoder().encode(L)])}`],
    ['local: uid 0', `m2.icloud.${enc('SU5CT1g.1.0')}`], ['local: uid validity 0', `m2.icloud.${enc('SU5CT1g.0.1')}`],
    ['local: uid over 2^32-1', `m2.icloud.${enc('SU5CT1g.1.4294967296')}`], ['local: leading zero', `m2.icloud.${enc('SU5CT1g.01.1')}`],
    ['local: empty mailbox', `m2.icloud.${enc('.1.1')}`], ['local: mailbox not base64url', `m2.icloud.${enc('SU5C+1g.1.1')}`],
    ['local: mailbox invalid UTF-8', `m2.icloud.${enc(`${bytesEnc([0xff])}.1.1`)}`], ['local: legacy id inside', `m2.icloud.${enc(`m1.${L}`)}`],
    ['local: mailbox over 700', `m2.icloud.${enc(`${'A'.repeat(701)}.1.1`)}`],
    ['gmail: upper-case hex', `m2.gmail.${enc('18C2F0A1B2C3D4E5')}`], ['gmail: 5 hex', `m2.gmail.${enc('18c2f')}`], ['gmail: 33 hex', `m2.gmail.${enc('a'.repeat(33))}`],
    ['gmail: legacy inside', `m2.gmail.${enc('mg1.18c2f0a1b2c3d4e5')}`],
    ['m365: space', `m2.m365.${enc('AAMk AGI2')}`], ['m365: control', `m2.m365.${enc(`AAMk${cp(9)}AGI2`)}`], ['m365: non-ASCII', `m2.m365.${enc(`AAMk${cp(0xe9)}AGI2`)}`],
    ['m365: over 512', `m2.m365.${enc('A'.repeat(513))}`], ['m365: too short for mo1 (5 bytes)', `m2.m365.${enc('AAMkA')}`],
    ['folder: linked m365', `f2.m365.${enc('wk:inbox')}`], ['folder: linked gmail', `f2.gmail.${enc('label:INBOX')}`], ['folder: linked gmail all', `f2.gmail.${enc('all')}`],
    ['folder: name, not its local', `f2.icloud.${enc('Archive')}`], ['folder: INBOX spelled inbox', `f2.icloud.${enc(enc('inbox'))}`],
    ['folder: empty payload', `f2.icloud.${enc('')}`], ['folder: surrogate bytes (CESU-8)', `f2.icloud.${enc(bytesEnc([0xed, 0xa0, 0x80]))}`],
    ['folder: local over 1000', `f2.icloud.${enc(enc('x'.repeat(751)))}`],
    ['folder kind with a message local', `f2.icloud.${P}`], ['message kind with a folder local', `m2.icloud.${enc(FL)}`],
  ];
  for (const [label, value] of refused) {
    it(label, () => {
      expect(decodeGlobalId(value)).toBeNull();
      expect(legacyMessageIdFromV2(value, 'any')).toBeNull();
      expect(legacyMessageIdFromV2(value, 'icloud')).toBeNull();
      expect(legacyFolderFromV2(value)).toBeNull();
    });
  }

  it('the table has teeth: each refusal is one change away from an accepted id', () => {
    expect(decodeGlobalId(`m2.icloud.${P}`)).not.toBeNull();
    expect(P15.length % 4).toBe(3);
    expect(decodeGlobalId(`m2.icloud.${P15}`)).not.toBeNull();
    expect(decodeGlobalId(`m2.m365.${URLSAFE}`)).not.toBeNull();
    expect(STANDARD).not.toBe(URLSAFE);
    expect(decodeGlobalId(`f2.icloud.${enc(FL)}`)).not.toBeNull();
    expect(decodeGlobalId(`m2.gmail.${enc('18c2f0')}`)).not.toBeNull();
    expect(decodeGlobalId(`m2.m365.${enc('AAMkAG')}`)).not.toBeNull();
    expect(refused.length).toBeGreaterThanOrEqual(60);
  });

  it('every letter other than m and f, and every version other than 2, is refused', () => {
    for (let c = 0x61; c <= 0x7a; c++) {
      const l = cp(c);
      const expectOk = l === 'm' || l === 'f';
      const v = l === 'f' ? `f2.icloud.${enc(FL)}` : `${l}2.icloud.${P}`;
      expect(decodeGlobalId(v) !== null, l).toBe(expectOk);
    }
    for (let d = 0; d <= 9; d++) expect(decodeGlobalId(`m${d}.icloud.${P}`) !== null).toBe(d === 2);
  });

  it('legacyFromV2 refuses parts it did not produce in a valid shape', () => {
    const bad: unknown[] = [
      null, 'm2', {}, { kind: 'message', account: 'icloud' }, { kind: 'message', account: 'icloud', local: 5 },
      { kind: 'cursor', account: 'icloud', local: L }, { kind: 'message', account: 'work', local: L },
      { kind: 'folder', account: 'm365', local: 'wk:inbox' }, { kind: 'message', account: 'icloud', local: 'SU5CT1g.0.1' },
      { kind: 'message', account: 'gmail', local: 'XYZ' }, { kind: 'folder', account: 'icloud', local: enc('inbox') },
    ];
    for (const b of bad) expect(legacyFromV2(b as GlobalIdParts), JSON.stringify(b)).toBeNull();
  });
});

describe('seeded properties', () => {
  const SEED = 0x5eed2026;

  it('icloud messages: the v2 id built from a legacy id\'s payload maps back to that exact legacy id (4,000 cases)', () => {
    const r = rng(SEED);
    let checked = 0;
    let tooLong = 0;
    for (let i = 0; i < 4000; i++) {
      const mailbox = randomMailbox(r);
      const uv = randomUint32(r);
      const uid = randomUint32(r);
      let legacy: string;
      try {
        legacy = encodeMessageId(mailbox, uv, uid);
      } catch {
        tooLong++;
        expect(packMessageLocal(mailbox, uv, uid), `seed ${SEED} case ${i}`).toBeNull();
        continue;
      }
      const v2 = v2OfLegacy(legacy);
      const p = decodeGlobalId(v2);
      expect(p, `seed ${SEED} case ${i}`).toEqual({ kind: 'message', account: 'icloud', local: legacy.slice(3) });
      expect(legacyMessageIdFromV2(v2, 'icloud')).toBe(legacy);
      expect(legacyMessageIdFromV2(v2, 'any')).toBe(legacy);
      checked++;
    }
    expect(checked).toBeGreaterThan(3500);
    expect(tooLong).toBeLessThan(500);
  });

  it('folders: the v2 id of a name maps to its canonical name, INBOX in any case to INBOX (4,000 cases, up to 750 bytes)', () => {
    const r = rng(SEED + 1);
    let checked = 0;
    for (let i = 0; i < 4000; i++) {
      const name = r() < 0.05 ? cp(0x1f600).repeat(187) + 'ab' : randomMailbox(r); // 750 bytes at the cap
      const v2 = v2OfFolder(name);
      if (v2 === null) continue;
      expect(legacyFolderFromV2(v2), `seed ${SEED + 1} case ${i}`).toBe(canonicalMailbox(name));
      if (name.toUpperCase() === 'INBOX') expect(legacyFolderFromV2(v2)).toBe('INBOX');
      checked++;
    }
    expect(checked).toBeGreaterThan(3500);
    expect(legacyFolderFromV2(v2OfFolder('x'.repeat(750))!)).toBe('x'.repeat(750));
    expect(v2OfFolder('x'.repeat(751))).toBeNull();
  });

  it('linked messages: random Graph and Gmail ids map to today\'s mo1. and mg1. ids (2,000 cases each)', () => {
    const r = rng(SEED + 2);
    const printable = (): string => cp(0x21 + Math.floor(r() * 94));
    for (let i = 0; i < 2000; i++) {
      const n = 6 + Math.floor(r() * 507);
      let g = '';
      for (let j = 0; j < n; j++) g += printable();
      const legacy = encodeM365MessageId(g);
      expect(legacyMessageIdFromV2(v2OfLegacy(legacy), 'any'), `seed ${SEED + 2} case ${i}`).toBe(legacy);
      expect(legacyMessageIdFromV2(v2OfLegacy(legacy), 'icloud')).toBeNull();
      let h = '';
      const hn = 6 + Math.floor(r() * 27);
      for (let j = 0; j < hn; j++) h += '0123456789abcdef'[Math.floor(r() * 16)];
      const gl = encodeGmailMessageId(h);
      expect(legacyMessageIdFromV2(v2OfLegacy(gl), 'any')).toBe(gl);
    }
  });

  it('non-canonical encodings of an accepted payload are refused (stray trailing bits, padding, other alphabet)', () => {
    const r = rng(SEED + 3);
    const ALPHA = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    let strays = 0;
    for (let i = 0; i < 1000; i++) {
      const legacy = encodeMessageId(randomMailbox(r).slice(0, 60) || 'x', randomUint32(r), randomUint32(r));
      const v2 = v2OfLegacy(legacy);
      const payload = v2.slice('m2.icloud.'.length);
      expect(decodeGlobalId(`m2.icloud.${payload}=`)).toBeNull();
      if (/[-_]/.test(payload)) expect(decodeGlobalId(`m2.icloud.${payload.replace(/-/g, '+').replace(/_/g, '/')}`)).toBeNull();
      const rem = payload.length % 4;
      if (rem !== 0) {
        // Same bytes, but one of the unused low bits of the last character set: a second spelling of the same id.
        const last = ALPHA.indexOf(payload[payload.length - 1]!);
        const spare = rem === 2 ? 0x0f : 0x03;
        const alt = ALPHA[(last & ~spare) | ((last & spare) ^ 1)]!;
        expect(decodeGlobalId(`m2.icloud.${payload.slice(0, -1)}${alt}`), `seed ${SEED + 3} case ${i}`).toBeNull();
        strays++;
      }
    }
    expect(strays).toBeGreaterThan(300);
  });

  it('no input throws, and anything accepted is exactly a legacy form (20,000 random strings)', () => {
    const r = rng(SEED + 4);
    const ALPH = 'mfkpce2.icloudm365gmailABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=+/ ';
    const L = enc(packMessageLocal('INBOX', 5, 6)!);
    for (let i = 0; i < 20000; i++) {
      let s: string;
      const mode = r();
      if (mode < 0.3) {
        s = `${['m', 'f', 'k'][Math.floor(r() * 3)]}2.${['icloud', 'm365', 'gmail', 'x'][Math.floor(r() * 4)]}.`;
        const n = Math.floor(r() * 40);
        for (let j = 0; j < n; j++) s += ALPH[Math.floor(r() * ALPH.length)];
      } else if (mode < 0.5) {
        // Mutate one character of a valid id.
        const v = `m2.icloud.${L}`;
        const k = Math.floor(r() * v.length);
        s = v.slice(0, k) + cp(Math.floor(r() * 0x2ff)) + v.slice(k + 1);
      } else {
        s = '';
        const n = Math.floor(r() * 60);
        for (let j = 0; j < n; j++) s += cp(Math.floor(r() * 0xd7ff));
      }
      let a: string | null = null;
      let b: string | null = null;
      let c: GlobalIdParts | null = null;
      expect(() => { a = legacyMessageIdFromV2(s, 'any'); b = legacyFolderFromV2(s); c = decodeGlobalId(s); }).not.toThrow();
      if (a !== null) expect(ID_PATTERNS.anyMessage.test(a)).toBe(true);
      if (b !== null) expect(packMailboxLocal(b)).not.toBeNull();
      if (c !== null) expect(legacyFromV2(c)).not.toBeNull();
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// Second-format calendar and event ids, decoded on input only (src/gateway/ids.ts, the calendar section):
//   k2.icloud.<b64url(P)>  P = a calendar collection path   -> k1.<b64url(P)>  (today's calendar id of P, the same payload)
//   e2.icloud.<b64url(P)>  P = an event resource path        -> e1.<b64url(P)>  (today's event id of P, the same payload)
// The payload grammar is today's k1./e1. one (so every length cap is today's); the path must pass the DAV path rules and
// end as its kind must ('/' for a calendar, '.ics' in any letter case for an event); only the icloud account; nothing else
// decodes, nothing throws. decodeGlobalId stays the mail decoder.
import { calendarModule } from '../../../src/categories/calendar/module';
import { k1ToK2Icloud } from '../../../src/config/load';
import { decodePathId as calDecodePath, encodePathId as calEncodePath } from '../../../src/core/ids';
import { legacyCalendarIdFromV2, legacyEventIdFromV2, V2_CALENDAR_ID_KINDS } from '../../../src/gateway/ids';
import { isValidPath as calValidPath } from '../../../src/protocols/dav/href';

describe('second-format calendar and event ids (input only)', () => {
  const HOME = '/123/calendars/home/';
  const EV = `${HOME}E2.ics`;
  const k2 = (path: string): string => `k2.icloud.${enc(path)}`;
  const e2 = (path: string): string => `e2.icloud.${enc(path)}`;
  /** The longest path a first-format id holds: 1,050 bytes (a payload of 1,400 base64url characters). */
  const LONGEST_CAL = `/${'c'.repeat(1048)}/`;
  const LONGEST_EV = `/${'e'.repeat(1045)}.ics`;

  it('the kind letters are the calendar category module\'s id kinds', () => {
    expect(V2_CALENDAR_ID_KINDS).toEqual({ calendar: calendarModule.idKinds.calendar!.letter, event: calendarModule.idKinds.event!.letter });
    expect(V2_CALENDAR_ID_KINDS).toEqual({ calendar: 'k', event: 'e' });
    expect(Object.isFrozen(V2_CALENDAR_ID_KINDS)).toBe(true);
  });

  const calendars: readonly [string, string][] = [
    ['the home calendar', HOME], ['a calendar whose name holds @', '/123/calendars/a@b/'], ['the same name escaped', '/123/calendars/a%40b/'],
    ['the characters a path may hold', '/1/calendars/A-z_0.9~x+y=z,w:v/'], ['an escaped non-ASCII byte', '/123/calendars/caf%E9/'],
    ['the longest a first-format id holds', LONGEST_CAL],
  ];
  it.each(calendars)('calendar: %s maps to today\'s k1. id of the same path', (_l, path) => {
    const legacy = legacyCalendarIdFromV2(k2(path));
    expect(legacy).toBe(calEncodePath('k1', path));
    expect(legacy).toBe(`k1.${enc(path)}`);
    expect(ID_PATTERNS.calendar.test(legacy!)).toBe(true);
    expect(calDecodePath('k1', legacy!)).toBe(path);
    expect(legacyEventIdFromV2(k2(path))).toBeNull();
  });

  const events: readonly [string, string][] = [
    ['a plain event', EV], ['an upper-case extension', `${HOME}X.ICS`], ['an escaped space', `${HOME}a%20b.ics`], ['in the @ calendar', '/123/calendars/a@b/E3.ics'],
    ['a bridge-created name', `${HOME}ABCDEF01-2345-4678-9ABC-000000000001.ics`], ['the longest a first-format id holds', LONGEST_EV],
  ];
  it.each(events)('event: %s maps to today\'s e1. id of the same path', (_l, path) => {
    const legacy = legacyEventIdFromV2(e2(path));
    expect(legacy).toBe(calEncodePath('e1', path));
    expect(legacy).toBe(`e1.${enc(path)}`);
    expect(ID_PATTERNS.event.test(legacy!)).toBe(true);
    expect(calDecodePath('e1', legacy!)).toBe(path);
    expect(legacyCalendarIdFromV2(e2(path))).toBeNull();
  });

  it('the payload is today\'s: one byte past the longest path is refused, as today\'s id cannot hold it', () => {
    expect(enc(LONGEST_CAL)).toHaveLength(1400);
    expect(enc(LONGEST_EV)).toHaveLength(1400);
    expect(legacyCalendarIdFromV2(k2(`/${'c'.repeat(1049)}/`))).toBeNull();
    expect(legacyEventIdFromV2(e2(`/${'e'.repeat(1046)}.ics`))).toBeNull();
    expect(() => calEncodePath('k1', `/${'c'.repeat(1049)}/`)).toThrow();
  });

  it('the configuration model\'s own second-format spelling (k1ToK2Icloud) decodes back to the first-format id', () => {
    for (const [, path] of calendars) expect(legacyCalendarIdFromV2(k1ToK2Icloud(calEncodePath('k1', path)))).toBe(calEncodePath('k1', path));
  });

  const P = enc(HOME);
  const PE = enc(EV);
  const refused: readonly [string, unknown][] = [
    ['another account (m365)', `k2.m365.${P}`], ['another account (gmail)', `e2.gmail.${PE}`], ['an unknown account', `k2.work.${P}`],
    ['the account in upper case', `k2.ICLOUD.${P}`], ['a longer account name', `e2.icloud2.${PE}`], ['no account', `k2..${P}`],
    ['version 1 with an account', `k1.icloud.${P}`], ['version 3', `e3.icloud.${PE}`], ['the kind in upper case', `K2.icloud.${P}`],
    ['the first-format id itself', `k1.${P}`], ['a first-format event id itself', `e1.${PE}`], ['the contact letter', `c2.icloud.${enc('/123/contacts/x.vcf')}`],
    ['the message letter', `m2.icloud.${PE}`], ['the folder letter', `f2.icloud.${P}`],
    ['an empty payload', 'k2.icloud.'], ['a two-character payload (the path "/")', `k2.icloud.${enc('/')}`], ['a payload over 1,400', `k2.icloud.${'A'.repeat(1401)}`],
    ['padding', `k2.icloud.${P}=`], ['the standard alphabet', `e2.icloud.${PE.slice(0, -1)}+`], ['a slash in the payload', `e2.icloud.${PE.slice(0, -1)}/`],
    ['stray trailing bits (the same bytes otherwise)', `k2.icloud.${enc('/1/calendars/ab/').slice(0, -1)}x`], ['invalid UTF-8', `e2.icloud.${bytesEnc([0x2f, 0xff, 0x2e, 0x69, 0x63, 0x73])}`],
    ['a byte-order mark before the path', `k2.icloud.${bytesEnc([0xef, 0xbb, 0xbf, ...new TextEncoder().encode(HOME)])}`],
    ['a NUL inside the path', `e2.icloud.${enc(`${HOME}a${cp(0)}.ics`)}`], ['a leading space', ` k2.icloud.${P}`], ['a trailing LF', `k2.icloud.${P}${cp(10)}`],
    ['a trailing dot', `k2.icloud.${P}.`], ['an extra segment', `e2.icloud.${PE}.x`],
    ['a path without its leading slash', `k2.icloud.${enc(HOME.slice(1))}`], ['a doubled slash', `k2.icloud.${enc('/123//calendars/home/')}`],
    ['a dot-dot segment', `e2.icloud.${enc('/123/calendars/../home/x.ics')}`], ['a dot segment', `e2.icloud.${enc('/123/calendars/./x.ics')}`],
    ['a trailing dot-dot', `k2.icloud.${enc('/123/calendars/..')}`], ['an escaped slash', `e2.icloud.${enc('/123/calendars/a%2Fb.ics')}`],
    ['an escaped dot', `k2.icloud.${enc('/123/%2e%2e/home/')}`], ['an escaped backslash', `e2.icloud.${enc('/123/calendars/a%5cb.ics')}`],
    ['a backslash', `e2.icloud.${enc('/123/calendars/a\\b.ics')}`], ['a query', `e2.icloud.${enc('/123/calendars/home/x.ics?a=1')}`],
    ['a fragment', `e2.icloud.${enc('/123/calendars/home/x.ics#a')}`], ['a space', `e2.icloud.${enc('/123/calendars/home/a b.ics')}`],
    ['a non-ASCII character', `k2.icloud.${enc(`/123/calendars/caf${cp(0xe9)}/`)}`], ['a percent without two hex digits', `k2.icloud.${enc('/123/calendars/a%zz/')}`],
    ['a calendar path without its trailing slash', `k2.icloud.${enc('/123/calendars/home')}`], ['a calendar path ending .ics', `k2.icloud.${enc(EV)}`],
    ['an event path ending with a slash', `e2.icloud.${enc(HOME)}`], ['an event path not ending .ics', `e2.icloud.${enc(`${HOME}x.txt`)}`],
    ['an event path ending .ics/', `e2.icloud.${enc(`${HOME}x.ics/`)}`], ['an event path ending .icsx', `e2.icloud.${enc(`${HOME}x.icsx`)}`],
    ['not a string', 42], ['null', null], ['undefined', undefined], ['an object', { kind: 'calendar' }], ['an array holding an id', [k2(HOME)]],
  ];
  it.each(refused)('refused: %s', (_l, value) => {
    expect(legacyCalendarIdFromV2(value)).toBeNull();
    expect(legacyEventIdFromV2(value)).toBeNull();
  });

  it('the refuse table has teeth: its near misses are accepted', () => {
    expect(legacyCalendarIdFromV2(`k2.icloud.${P}`)).not.toBeNull();
    expect(legacyEventIdFromV2(`e2.icloud.${PE}`)).not.toBeNull();
    expect(legacyCalendarIdFromV2(`k2.icloud.${enc('/1/calendars/ab/')}`)).not.toBeNull();
    expect(enc('/1/calendars/ab/').endsWith('w')).toBe(true); // 'w' and 'x' differ in an unused low bit only
    expect(legacyCalendarIdFromV2(`k2.icloud.${enc('/123/calendars/caf%E9/')}`)).not.toBeNull();
    expect(legacyEventIdFromV2(`e2.icloud.${enc(`${HOME}x.ICS`)}`)).not.toBeNull();
    expect(calValidPath('/123/calendars/a%2Fb.ics')).toBe(false);
    expect(refused.length).toBeGreaterThanOrEqual(50);
  });

  it('decodeGlobalId still decodes the mail kinds only: an accepted calendar or event id is not a mail id', () => {
    for (const v of [k2(HOME), e2(EV)]) {
      expect(decodeGlobalId(v)).toBeNull();
      expect(legacyMessageIdFromV2(v, 'any')).toBeNull();
      expect(legacyFolderFromV2(v)).toBeNull();
    }
  });

  it('seeded: the second-format id of any valid path maps back to that path\'s first-format id, and only for its own kind (4,000 cases)', () => {
    const r = rng(SEED_CAL);
    const SEG = 'abcXYZ019._~@+=,:-';
    const ESC = ['%40', '%20', '%E9', '%7e', '%41', '%25'];
    let long = 0;
    let accepted = 0;
    for (let i = 0; i < 4000; i++) {
      const parts: string[] = [];
      const n = 1 + Math.floor(r() * 5);
      for (let j = 0; j < n; j++) {
        let s = '';
        const m = 1 + Math.floor(r() * (r() < 0.05 ? 400 : 12));
        for (let k = 0; k < m; k++) s += r() < 0.1 ? ESC[Math.floor(r() * ESC.length)]! : SEG[Math.floor(r() * SEG.length)]!;
        parts.push(s);
      }
      // One case in ten lands near the cap: a path of 1,040 to 1,060 bytes (a payload on either side of 1,400).
      if (r() < 0.1) parts.push('f'.repeat(Math.max(1, 1040 + Math.floor(r() * 21) - parts.join('/').length - 3)));
      const calPath = `/${parts.join('/')}/`;
      const evPath = `/${parts.join('/')}.${r() < 0.5 ? 'ics' : 'ICS'}`;
      for (const [path, fn, other, kind] of [[calPath, legacyCalendarIdFromV2, legacyEventIdFromV2, 'k1'], [evPath, legacyEventIdFromV2, legacyCalendarIdFromV2, 'e1']] as const) {
        const v2 = `${kind === 'k1' ? 'k' : 'e'}2.icloud.${enc(path)}`;
        if (!calValidPath(path)) {
          expect(fn(v2), path).toBeNull();
          continue;
        }
        if (enc(path).length > 1400) {
          long++;
          expect(fn(v2)).toBeNull();
          continue;
        }
        expect(fn(v2), path).toBe(calEncodePath(kind, path));
        expect(other(v2)).toBeNull();
        accepted++;
      }
    }
    expect(long).toBeGreaterThan(50);
    expect(accepted).toBeGreaterThan(4000);
  });

  it('no input throws, and anything accepted is today\'s first-format id of a valid path (10,000 random strings)', () => {
    const r = rng(SEED_CAL + 1);
    const ALPH = 'ke2.icloudm365ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=+/ ';
    for (let i = 0; i < 10000; i++) {
      let s = r() < 0.5 ? `${['k', 'e'][Math.floor(r() * 2)]}2.icloud.` : '';
      if (r() < 0.3) s += enc(`/${['123/calendars/home/', 'a/', ''][Math.floor(r() * 3)]}${['x.ics', '', 'y/'][Math.floor(r() * 3)]}`);
      const n = Math.floor(r() * 30);
      for (let j = 0; j < n; j++) s += ALPH[Math.floor(r() * ALPH.length)];
      let a: string | null = null;
      let b: string | null = null;
      expect(() => { a = legacyCalendarIdFromV2(s); b = legacyEventIdFromV2(s); }).not.toThrow();
      if (a !== null) expect(calValidPath(calDecodePath('k1', a))).toBe(true);
      if (b !== null) expect(calValidPath(calDecodePath('e1', b))).toBe(true);
    }
  });
});
const SEED_CAL = 0x5eedca1e;

// =====================================================================================================================
// Second-format contact ids (input only): `c2.icloud.<b64url(path)>` → today's `c1.` id of the same path. The same strictness
// as the calendar twin above (exact prefix, icloud only, today's payload grammar, canonical base64url, valid UTF-8, the DAV
// path rules, the first-format id decoding back to the path), with the ending of a card, '.vcf' in any letter case.
import { contactsModule } from '../../../src/categories/contacts/module';
import { legacyContactIdFromV2, V2_CONTACT_ID_KINDS } from '../../../src/gateway/ids';

describe('second-format contact ids (input only)', () => {
  const BOOK = '/123/carddavhome/card/';
  const c2 = (path: string): string => `c2.icloud.${enc(path)}`;
  const LONGEST = `/${'c'.repeat(1045)}.vcf`;

  it('the kind letter is the contacts category module\'s id kind', () => {
    expect(V2_CONTACT_ID_KINDS).toEqual({ contact: contactsModule.idKinds.contact!.letter });
    expect(V2_CONTACT_ID_KINDS).toEqual({ contact: 'c' });
    expect(Object.isFrozen(V2_CONTACT_ID_KINDS)).toBe(true);
  });

  const cards: readonly [string, string][] = [
    ['a plain card', `${BOOK}C2.vcf`], ['an upper-case extension', `${BOOK}X.VCF`], ['an escaped space', `${BOOK}a%20b.vcf`], ['a bridge-created name', `${BOOK}ABCDEF01-2345-4678-9ABC-000000000001.vcf`],
    ['an escaped non-ASCII byte', `${BOOK}caf%E9.vcf`], ['the longest a first-format id holds', LONGEST],
  ];
  it.each(cards)('%s maps to today\'s c1. id of the same path', (_l, path) => {
    const legacy = legacyContactIdFromV2(c2(path));
    expect(legacy).toBe(calEncodePath('c1', path));
    expect(legacy).toBe(`c1.${enc(path)}`);
    expect(ID_PATTERNS.contact.test(legacy!)).toBe(true);
    expect(calDecodePath('c1', legacy!)).toBe(path);
    expect(legacyCalendarIdFromV2(c2(path))).toBeNull();
    expect(legacyEventIdFromV2(c2(path))).toBeNull();
  });

  it('refuses everything else, and never throws', () => {
    expect(enc(LONGEST)).toHaveLength(1400);
    const refused: unknown[] = [
      c2(`/${'c'.repeat(1046)}.vcf`), `c2.m365.${enc(`${BOOK}a.vcf`)}`, `c2.gmail.${enc(`${BOOK}a.vcf`)}`, c2(`${BOOK}a.txt`), c2(BOOK), c2(`${BOOK}../a.vcf`),
      c2(`${BOOK}a.vcf`.slice(1)), `${c2(`${BOOK}a.vcf`)}=`, `${c2(`${BOOK}a.vcf`)}.`, `C2.icloud.${enc(`${BOOK}a.vcf`)}`, `c2.ICLOUD.${enc(`${BOOK}a.vcf`)}`,
      'c2.icloud.!!!!', 'c2.icloud.', 'c2.icloud.abc', `e2.icloud.${enc(`${BOOK}a.vcf`)}`, `k2.icloud.${enc(`${BOOK}a.vcf`)}`, `c1.${enc(`${BOOK}a.vcf`)}`,
      '', 5, null, undefined, {}, [], 'c2.icloud.'.padEnd(5000, 'A'),
    ];
    for (const v of refused) {
      let r: string | null = 'unset';
      expect(() => { r = legacyContactIdFromV2(v); }, String(v)).not.toThrow();
      expect(r, String(v).slice(0, 60)).toBeNull();
    }
  });
});

// =====================================================================================================================
// D6b: the second format at the tool boundary, BOTH directions (encodeGlobalId / decodeGlobalIdOf, plan §1), the generic
// grammar (payload 2..1400, folders of the linked accounts), isLegacyFormat (SEC-107: old ids are refused in tool input)
// and translateStoredV1 (SEC-107: stored rows only, `icloud` only). The expected second-format text is built by this
// file's own helpers (v2OfLegacy, v2OfFolder, the `<letter>2.<account>.<payload>` spelling), never by the encoder.
import { BridgeError } from '../../../src/core/errors';
import {
  decodeGlobalIdOf, decodeGlobalIdParts, encodeGlobalId, GLOBAL_ID_LETTERS, globalIdAccount, isLegacyFormat, translateStoredV1,
  type GlobalIdKind,
} from '../../../src/gateway/ids';

const SEED_D6B = 0x5eedd6b0;

function expectInternal(f: () => unknown): void {
  let e: unknown = null;
  try {
    f();
  } catch (err) {
    e = err;
  }
  expect(e).toBeInstanceOf(BridgeError);
  expect((e as BridgeError).code).toBe('internal');
  expect((e as BridgeError).detail).toEqual({});
}

describe('D6b: the kind letters of the two-way mapping', () => {
  it('are the category modules\' id kinds, frozen', () => {
    expect(GLOBAL_ID_LETTERS).toEqual({
      message: mailModule.idKinds.message!.letter, folder: mailModule.idKinds.folder!.letter,
      calendar: calendarModule.idKinds.calendar!.letter, event: calendarModule.idKinds.event!.letter, contact: contactsModule.idKinds.contact!.letter,
    });
    expect(GLOBAL_ID_LETTERS).toEqual({ message: 'm', folder: 'f', calendar: 'k', event: 'e', contact: 'c' });
    expect(Object.isFrozen(GLOBAL_ID_LETTERS)).toBe(true);
  });
});

describe('D6b: encoder/decoder bijection over the legacy corpora', () => {
  const roundTrip = (kind: GlobalIdKind, account: string, legacy: string, expected: string, back: string = legacy): void => {
    const v2 = encodeGlobalId(kind, account, legacy);
    expect(v2, `${kind} ${account}`).toBe(expected);
    expect(decodeGlobalIdOf(kind, v2)).toEqual({ account, legacy: back });
  };

  it('icloud messages: every m1. id of the seeded corpus (4,000 cases) ↔ m2.icloud, the same as the input-only decoder', () => {
    const r = rng(SEED_D6B);
    let checked = 0;
    for (let i = 0; i < 4000; i++) {
      let legacy: string;
      try {
        legacy = encodeMessageId(randomMailbox(r), randomUint32(r), randomUint32(r));
      } catch {
        continue;
      }
      roundTrip('message', 'icloud', legacy, v2OfLegacy(legacy));
      expect(legacyMessageIdFromV2(v2OfLegacy(legacy), 'icloud')).toBe(legacy);
      expect(decodeGlobalIdParts('message', v2OfLegacy(legacy))).toEqual({ account: 'icloud', local: legacy.slice(3), legacy });
      checked++;
    }
    expect(checked).toBeGreaterThan(3500);
  });

  it('linked messages: Graph and Gmail ids (2,000 each) ↔ m2.m365 / m2.gmail; never under another account', () => {
    const r = rng(SEED_D6B + 1);
    for (let i = 0; i < 2000; i++) {
      let g = '';
      const n = 6 + Math.floor(r() * 507);
      for (let j = 0; j < n; j++) g += cp(0x21 + Math.floor(r() * 94));
      const mo = encodeM365MessageId(g);
      roundTrip('message', 'm365', mo, v2OfLegacy(mo));
      let h = '';
      const hn = 6 + Math.floor(r() * 27);
      for (let j = 0; j < hn; j++) h += '0123456789abcdef'[Math.floor(r() * 16)];
      const mg = encodeGmailMessageId(h);
      roundTrip('message', 'gmail', mg, v2OfLegacy(mg));
      expectInternal(() => encodeGlobalId('message', 'icloud', mo));
      expectInternal(() => encodeGlobalId('message', 'm365', mg));
    }
  });

  it('icloud folders: every name of the corpus (4,000) ↔ f2.icloud of its packed local; INBOX in any case encodes as INBOX', () => {
    const r = rng(SEED_D6B + 2);
    let checked = 0;
    for (let i = 0; i < 4000; i++) {
      const name = randomMailbox(r);
      const v2 = v2OfFolder(name);
      if (v2 === null) {
        expectInternal(() => encodeGlobalId('folder', 'icloud', name));
        continue;
      }
      roundTrip('folder', 'icloud', name, v2, canonicalMailbox(name));
      expect(legacyFolderFromV2(v2)).toBe(canonicalMailbox(name));
      expect(decodeGlobalIdParts('folder', v2)?.local).toBe(packMailboxLocal(name));
      checked++;
    }
    expect(checked).toBeGreaterThan(3500);
    expect(encodeGlobalId('folder', 'icloud', 'inbox')).toBe(encodeGlobalId('folder', 'icloud', 'INBOX'));
  });

  it('linked folders (new in D6b): a container local (printable ASCII, 1..1000) ↔ f2.m365 / f2.gmail; the local is the legacy form', () => {
    const r = rng(SEED_D6B + 3);
    for (let i = 0; i < 1000; i++) {
      const n = 1 + Math.floor(r() * (r() < 0.05 ? 1000 : 60));
      let local = '';
      for (let j = 0; j < n; j++) local += cp(0x21 + Math.floor(r() * 94));
      for (const account of ['m365', 'gmail']) {
        roundTrip('folder', account, local, `f2.${account}.${enc(local)}`);
        expect(decodeGlobalIdParts('folder', `f2.${account}.${enc(local)}`)).toEqual({ account, local, legacy: local });
      }
    }
    for (const local of ['SENT', 'DRAFT', 'wk:sentitems', 'wk:recoverableitemsdeletions', '*', 'x'.repeat(1000)]) {
      roundTrip('folder', 'gmail', local, `f2.gmail.${enc(local)}`);
    }
    for (const bad of ['', 'a b', 'x'.repeat(1001), cp(0xe9), 'tab\there']) {
      expectInternal(() => encodeGlobalId('folder', 'm365', bad));
      expect(decodeGlobalIdOf('folder', `f2.m365.${enc(bad)}`)).toBeNull();
    }
  });

  it('calendar, event and contact ids ↔ <k|e|c>2.<account>.<the same payload>, for icloud and for any other account id', () => {
    const r = rng(SEED_D6B + 4);
    const SEG = 'abcXYZ019._~@+=,:-';
    let checked = 0;
    for (let i = 0; i < 2000; i++) {
      const parts: string[] = [];
      const n = 1 + Math.floor(r() * 4);
      for (let j = 0; j < n; j++) {
        let s = '';
        const m = 1 + Math.floor(r() * 12);
        for (let k = 0; k < m; k++) s += SEG[Math.floor(r() * SEG.length)]!;
        parts.push(s);
      }
      const base = `/${parts.join('/')}`;
      const cases: readonly [GlobalIdKind, 'k1' | 'e1' | 'c1', string][] = [['calendar', 'k1', `${base}/`], ['event', 'e1', `${base}.ics`], ['contact', 'c1', `${base}.vcf`]];
      for (const [kind, prefix, path] of cases) {
        if (!calValidPath(path)) continue;
        const legacy = calEncodePath(prefix, path);
        for (const account of ['icloud', 'work-cal']) {
          roundTrip(kind, account, legacy, `${GLOBAL_ID_LETTERS[kind]}2.${account}.${legacy.slice(3)}`);
          expect(decodeGlobalIdParts(kind, `${GLOBAL_ID_LETTERS[kind]}2.${account}.${legacy.slice(3)}`)?.local).toBe(path);
        }
        checked++;
      }
    }
    expect(checked).toBeGreaterThan(5000);
    // The icloud forms are exactly what the input-only decoders accept.
    const k1 = calEncodePath('k1', '/123/calendars/home/');
    expect(legacyCalendarIdFromV2(encodeGlobalId('calendar', 'icloud', k1))).toBe(k1);
    const e1 = calEncodePath('e1', '/123/calendars/home/E.ics');
    expect(legacyEventIdFromV2(encodeGlobalId('event', 'icloud', e1))).toBe(e1);
    const c1 = calEncodePath('c1', '/123/carddavhome/card/C.vcf');
    expect(legacyContactIdFromV2(encodeGlobalId('contact', 'icloud', c1))).toBe(c1);
  });

  it('the encoder refuses what it cannot map with a bare internal error (never echoing the value)', () => {
    expectInternal(() => encodeGlobalId('message', 'icloud', 'not-an-id'));
    expectInternal(() => encodeGlobalId('message', 'zork', encodeMessageId('INBOX', 1, 1)));
    expectInternal(() => encodeGlobalId('message', 'icloud', 'm1.!!.1.1'));
    expectInternal(() => encodeGlobalId('calendar', 'icloud', calEncodePath('e1', '/a/b.ics')));
    expectInternal(() => encodeGlobalId('event', 'icloud', calEncodePath('e1', '/a/b/')));          // an event path must end in .ics
    expectInternal(() => encodeGlobalId('calendar', 'Bad Account', calEncodePath('k1', '/a/')));
    expectInternal(() => encodeGlobalId('folder', 'zork', 'INBOX'));
    expectInternal(() => encodeGlobalId('nope' as GlobalIdKind, 'icloud', 'x'));
    expectInternal(() => encodeGlobalId('message', 'icloud', 5 as unknown as string));
  });

  it('decodeGlobalIdOf agrees with the input-only decoders on random strings and never throws (20,000)', () => {
    const r = rng(SEED_D6B + 5);
    const ALPH = 'mfkec2.icloudm365gmailABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=+/ ';
    for (let i = 0; i < 20000; i++) {
      let s = r() < 0.5 ? `${'mfkec'[Math.floor(r() * 5)]}2.${['icloud', 'm365', 'gmail', 'work'][Math.floor(r() * 4)]}.` : '';
      if (r() < 0.3) s += enc(['SU5CT1g.1.2', 'INBOX', 'SU5CT1g', '/a/b.ics', '/a/', '/c/d.vcf', 'abcdef12'][Math.floor(r() * 7)]!);
      const n = Math.floor(r() * 20);
      for (let j = 0; j < n; j++) s += ALPH[Math.floor(r() * ALPH.length)];
      for (const kind of ['message', 'folder', 'calendar', 'event', 'contact'] as const) {
        let d: { account: string; legacy: string } | null = null;
        expect(() => { d = decodeGlobalIdOf(kind, s); }).not.toThrow();
        if (d === null) continue;
        const got = d as { account: string; legacy: string };
        expect(encodeGlobalId(kind, got.account, got.legacy)).toBe(s);
        if (got.account === 'icloud') {
          const old = kind === 'message' ? legacyMessageIdFromV2(s, 'any') : kind === 'folder' ? legacyFolderFromV2(s)
            : kind === 'calendar' ? legacyCalendarIdFromV2(s) : kind === 'event' ? legacyEventIdFromV2(s) : legacyContactIdFromV2(s);
          expect(old).toBe(got.legacy);
        }
      }
    }
  });
});

describe('D6b: the generic grammar pin', () => {
  it('payload 2..1400 base64url characters; account [a-z][a-z0-9-]{1,30}; letters m f k e c; version 2', () => {
    expect(globalIdAccount(`k2.icloud.${'A'.repeat(1400)}`)).toBe('icloud');
    expect(globalIdAccount(`k2.icloud.${'A'.repeat(1401)}`)).toBeNull();
    expect(globalIdAccount('m2.icloud.AB')).toBe('icloud');
    expect(globalIdAccount('m2.icloud.A')).toBeNull();
    expect(globalIdAccount(`f2.${'a'.repeat(31)}.AAAA`)).toBe('a'.repeat(31));
    expect(globalIdAccount(`f2.${'a'.repeat(32)}.AAAA`)).toBeNull();
    for (const bad of ['x2.icloud.AAAA', 'm3.icloud.AAAA', 'M2.icloud.AAAA', 'm2.Icloud.AAAA', 'm2.1cloud.AAAA', 'm2.i.AAAA', 'm2.icloud.AA=A',
      'm2.icloud', 'p2.AAAAAAAAAAAAAAAAAAAAAA', '', ' m2.icloud.AAAA', 'm2.icloud.AAAA\n']) {
      expect(globalIdAccount(bad), bad).toBeNull();
    }
    expect(globalIdAccount(5)).toBeNull();
    expect(globalIdAccount(`m2.icloud.${'A'.repeat(5000)}`)).toBeNull();
    // The calendar and contact forms reach the full 1,400 (the C§1 amendment); a mail payload stays within its local cap.
    const longest = `/${'c'.repeat(1048)}/`;
    expect(decodeGlobalIdOf('calendar', `k2.work.${enc(longest)}`)).toEqual({ account: 'work', legacy: `k1.${enc(longest)}` });
  });
});

describe('D6b: isLegacyFormat (SEC-107)', () => {
  it('is true for every first-format id and the p1. cursor, and for nothing else', () => {
    const legacy = [
      encodeMessageId('INBOX', 1712, 4411), encodeM365MessageId('AAMkAGI2'), encodeGmailMessageId('18c2f0a1b2'),
      calEncodePath('k1', '/123/calendars/home/'), calEncodePath('e1', '/123/calendars/home/E.ics'), calEncodePath('c1', '/1/card/C.vcf'),
      `p1.${enc('{"k":"mail","q":"0123456789abcdef","f":"INBOX","uv":1,"u":2}')}`,
    ];
    for (const v of legacy) expect(isLegacyFormat(v), v).toBe(true);
    const other: unknown[] = [
      v2OfLegacy(encodeMessageId('INBOX', 1712, 4411)), v2OfFolder('INBOX'), 'p2.AAAAAAAAAAAAAAAAAAAAAA', 'INBOX', 'Sent Messages', 'm1.', 'k1.abc',
      'm1 .x', 'M1.SU5CT1g.1.2', '', null, undefined, 5, {}, ['m1.SU5CT1g.1.2'],
    ];
    for (const v of other) expect(isLegacyFormat(v), String(v)).toBe(false);
  });
});

describe('D6b: translateStoredV1 (SEC-107: stored data, icloud only)', () => {
  it('maps first-format iCloud ids to their second format', () => {
    const m1 = encodeMessageId('INBOX', 1712, 4411);
    expect(translateStoredV1(m1)).toBe('m2.icloud.U1U1Q1QxZy4xNzEyLjQ0MTE');   // the D§9.4 worked example
    expect(translateStoredV1(m1)).toBe(v2OfLegacy(m1));
    const k1 = calEncodePath('k1', '/123/calendars/home/');
    expect(translateStoredV1(k1)).toBe(`k2.icloud.${k1.slice(3)}`);
    const e1 = calEncodePath('e1', '/123/calendars/home/E.ics');
    expect(translateStoredV1(e1)).toBe(`e2.icloud.${e1.slice(3)}`);
    const c1 = calEncodePath('c1', '/1/card/C.vcf');
    expect(translateStoredV1(c1)).toBe(`c2.icloud.${c1.slice(3)}`);
  });

  it('leaves everything else unchanged: linked ids, names, second-format and malformed values; it is idempotent', () => {
    const unchanged = [
      encodeM365MessageId('AAMkAGI2'), encodeGmailMessageId('18c2f0a1b2'), 'INBOX', 'Sent Messages', '', 'm1.', 'm1.!!.1.1',
      `k1.${enc('/no/trailing/slash')}`, `e1.${enc('/a/b/')}`, v2OfLegacy(encodeMessageId('INBOX', 1, 2)), 'k2.icloud.AAAA', 'p1.AAAA',
      `c1.${enc('/a/b.ics')}`, 'some text m1.SU5CT1g.1.2',
    ];
    for (const v of unchanged) expect(translateStoredV1(v), v).toBe(v);
    const r = rng(SEED_D6B + 6);
    for (let i = 0; i < 500; i++) {
      let legacy: string;
      try {
        legacy = encodeMessageId(randomMailbox(r), randomUint32(r), randomUint32(r));
      } catch {
        continue;
      }
      const once = translateStoredV1(legacy);
      expect(decodeGlobalIdOf('message', once)).toEqual({ account: 'icloud', legacy });
      expect(translateStoredV1(once)).toBe(once);
    }
  });

  it('never throws, whatever it is given', () => {
    for (const v of [null, undefined, 5, {}, 'm1.' + 'A'.repeat(10_000)]) expect(() => translateStoredV1(v as string)).not.toThrow();
  });
});

// =====================================================================================================================
// Run 2 S2: the first form of a mail id is chosen by the account's KIND (its mail binding's provider), never by its name

import { kindByName, type AccountKindOf } from '../../../src/gateway/ids';

describe('Run 2 S2: the account-kind resolver', () => {
  const GRAPH_ID = 'AAMkAGI2THVSAAA=';
  const GMAIL_ID = '18c2f0a1b2c3d4e5';
  const kinds: Record<string, 'icloud' | 'm365' | 'gmail'> = { icloud: 'icloud', work: 'm365', 'school-2': 'm365', home: 'gmail', gmail: 'm365', m365: 'gmail' };
  const kindOf: AccountKindOf = (a) => kinds[a] ?? null;

  it('kindByName reads only the three accounts of before S2', () => {
    expect([kindByName('icloud'), kindByName('m365'), kindByName('gmail'), kindByName('work')]).toEqual(['icloud', 'm365', 'gmail', null]);
  });

  it('any number of accounts per kind: each encodes and decodes its ids in its kind\'s first form, and only under its own name', () => {
    const mo1 = encodeM365MessageId(GRAPH_ID);
    const mg1 = encodeGmailMessageId(GMAIL_ID);
    for (const a of ['work', 'school-2', 'gmail']) {
      const v2 = encodeGlobalId('message', a, mo1, kindOf);
      expect(v2).toBe(`m2.${a}.${mo1.slice(4)}`);
      expect(decodeGlobalIdOf('message', v2, kindOf)).toEqual({ account: a, legacy: mo1 });
      expect(decodeGlobalId(v2, kindOf)).toEqual({ kind: 'message', account: a, local: GRAPH_ID });
      expect(legacyMessageIdFromV2(v2, 'any', kindOf)).toBe(mo1);
      expect(legacyMessageIdFromV2(v2, 'icloud', kindOf)).toBeNull();
      // A Gmail id is not a Microsoft account's id.
      expect(() => encodeGlobalId('message', a, mg1, kindOf)).toThrow(BridgeError);
    }
    for (const a of ['home', 'm365']) {
      const v2 = encodeGlobalId('message', a, mg1, kindOf);
      expect(decodeGlobalIdOf('message', v2, kindOf)).toEqual({ account: a, legacy: mg1 });
      expect(() => encodeGlobalId('message', a, mo1, kindOf)).toThrow(BridgeError);
    }
    // The NAME is never the kind: `gmail` is a Microsoft account here, `m365` a Google one. A Gmail id (16 hex digits) is
    // also a well-formed Graph id (Graph's id class is any printable text of 1 to 512 characters), so under `gmail` it
    // decodes as a MICROSOFT id (mo1.), never as a Gmail one; a Graph id is never a Gmail id, so under `m365` it is null.
    expect(decodeGlobalIdOf('message', `m2.gmail.${enc(GMAIL_ID)}`, kindOf)).toEqual({ account: 'gmail', legacy: encodeM365MessageId(GMAIL_ID) });
    expect(decodeGlobalIdOf('message', `m2.m365.${enc(GRAPH_ID)}`, kindOf)).toBeNull();
    expect(decodeGlobalIdOf('message', `m2.gmail.${enc(GMAIL_ID)}`)).toEqual({ account: 'gmail', legacy: mg1 });
  });

  it('folders of a REST account: the container local, under any account of a REST kind; an account without a kind decodes nothing', () => {
    for (const a of ['work', 'home']) {
      const v2 = encodeGlobalId('folder', a, 'id:AQMkInbox', kindOf);
      expect(decodeGlobalIdParts('folder', v2, kindOf)).toEqual({ account: a, local: 'id:AQMkInbox', legacy: 'id:AQMkInbox' });
    }
    expect(decodeGlobalIdOf('folder', `f2.nobody.${enc('id:AQMkInbox')}`, kindOf)).toBeNull();
    expect(decodeGlobalIdOf('message', `m2.nobody.${enc(GMAIL_ID)}`, kindOf)).toBeNull();
    expect(() => encodeGlobalId('message', 'nobody', encodeGmailMessageId(GMAIL_ID), kindOf)).toThrow(BridgeError);
    // Calendar, event and contact ids need no kind (their first form is account-free).
    const k1 = calEncodePath('k1', '/1/calendars/home/');
    expect(decodeGlobalIdOf('calendar', encodeGlobalId('calendar', 'nobody', k1, kindOf), kindOf)).toEqual({ account: 'nobody', legacy: k1 });
  });

  it('a resolver that throws or answers anything else is no kind (nothing throws)', () => {
    const bad: AccountKindOf = () => { throw new Error('boom'); };
    const odd = (() => 'imap') as unknown as AccountKindOf;
    const v2 = `m2.work.${encodeM365MessageId(GRAPH_ID).slice(4)}`;
    for (const k of [bad, odd]) {
      expect(decodeGlobalId(v2, k)).toBeNull();
      expect(decodeGlobalIdOf('message', v2, k)).toBeNull();
      expect(() => encodeGlobalId('message', 'work', encodeM365MessageId(GRAPH_ID), k)).toThrow(BridgeError);
    }
  });
});
