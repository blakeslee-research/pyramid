// src/protocols/mailrest/gmail.ts against the replaced Gmail code (src/linked/gmail.ts at commit 20dd784). That code's pure
// helpers were private, and this suite runs in workerd (no eval), so they are COPIED below between two marker lines; until
// S2 the copy was pinned to the bytes of a frozen copy of the old service, which S2 retires, so the copy is now the pinned
// literal reference. The old code's exported constants are literals below. What lived inline in the old service (the
// label filter, the counts, the id page, the query terms, the request paths) is pinned in
// test/unit/connectors/gmail-mail-unit.test.ts and by the seven linked recordings. Seeded property tests cover query
// building and encoding, the JSON readers and the part walk; body decoding with and without padding and with invalid input;
// the rebuilt-header filter is tied to synthesizeAndParse on generated lists. S2 adds the write builders.
import { describe, expect, it } from 'vitest';
import { b64urlDecode } from '../../../src/core/crypto';
import { decodeCursor, queryHash } from '../../../src/core/ids';
import type { MailFlags } from '../../../src/core/services';
import { parseJsonObject } from '../../../src/gateway/oauth/access';
import * as live from '../../../src/categories/mail/entry';
import { searchArgs, searchHashInput, synthesizeAndParse } from '../../../src/protocols/mailrest/common';
import * as G from '../../../src/protocols/mailrest/gmail';
/** The replaced code's exported values (src/linked/gmail.ts at 20dd784), as literals since S2 retired its frozen copy. */
const oracle = Object.freeze({
  GMAIL_ROLE_LABELS: Object.freeze({ inbox: 'INBOX', sent: 'SENT', drafts: 'DRAFT', trash: 'TRASH', junk: 'SPAM' } as const),
  ALL_MAIL: 'All Mail',
});

// ----- BEGIN verbatim copy of the replaced code's private helpers (src/linked/gmail.ts at 20dd784) -----
/** System labels shown as folders; the rest (UNREAD, CHAT, CATEGORY_*) are views, not places. */
const LISTED_SYSTEM: ReadonlySet<string> = new Set(['INBOX', 'SENT', 'DRAFT', 'SPAM', 'TRASH', 'STARRED', 'IMPORTANT']);
const LABEL_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const PAGE_TOKEN_RE = /^[A-Za-z0-9_-]{1,512}$/;
const GMAIL_ID_RE = /^[0-9a-f]{6,32}$/;
const META_HEADERS = ['From', 'To', 'Cc', 'Subject', 'Date', 'Message-ID', 'Content-Type'];
/** Folder name in mail_get: the first of these labels the message has, else All Mail. */
const LOCATION_ORDER = ['INBOX', 'SENT', 'DRAFT', 'SPAM', 'TRASH'];

const enc = encodeURIComponent;
const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v);
const str = (v: unknown): string | null => (typeof v === 'string' ? v : null);

interface Label { id: string; name: string; type: string }

function flagsOf(labelIds: readonly string[]): MailFlags {
  return { seen: !labelIds.includes('UNREAD'), flagged: labelIds.includes('STARRED'), answered: false, draft: labelIds.includes('DRAFT') };
}

function labelIdsOf(m: Record<string, unknown>): string[] {
  return Array.isArray(m.labelIds) ? m.labelIds.filter((x): x is string => typeof x === 'string') : [];
}

function internalIso(v: unknown): string | null {
  const n = Number(v);
  return Number.isSafeInteger(n) && n > 0 ? new Date(n).toISOString() : null;
}

function sizeEstimate(v: unknown): number | null {
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : null;
}

/** Gmail sends base64url, sometimes padded. */
function decodeGmailB64(s: unknown): Uint8Array | null {
  if (typeof s !== 'string') return null;
  try {
    return b64urlDecode(s.replace(/=+$/, ''));
  } catch {
    return null;
  }
}

function headerList(payload: unknown): { name: string; value: string }[] {
  if (!isObj(payload) || !Array.isArray(payload.headers)) return [];
  return payload.headers.filter(isObj).map((h) => ({ name: str(h.name) ?? '', value: str(h.value) ?? '' })).slice(0, 500);
}

/** The listing header block (CRLF-joined, values single-line) for parseHeaderFields. */
function headerBlock(headers: readonly { name: string; value: string }[]): Uint8Array {
  const lines = headers
    .filter((h) => /^[A-Za-z][A-Za-z0-9-]{0,40}$/.test(h.name))
    .map((h) => `${h.name}: ${h.value.replace(/[\r\n\u0000]+/g, ' ').slice(0, 8000)}`);
  return new TextEncoder().encode(lines.join('\r\n'));
}

interface WalkResult {
  html: { data: Uint8Array; charset: string | undefined } | null;
  text: { data: Uint8Array; charset: string | undefined } | null;
  attachments: { filename: string | null; mimeType: string; sizeBytes: number; inline: boolean }[];
}

/** format=full: the first text/html and text/plain body parts, and the attachment parts (bounded walk). */
function walkParts(payload: unknown): WalkResult {
  const out: WalkResult = { html: null, text: null, attachments: [] };
  let visited = 0;
  const visit = (part: unknown, depth: number): void => {
    if (!isObj(part) || depth > 20 || ++visited > 500) return;
    const mimeType = (str(part.mimeType) ?? '').toLowerCase();
    const filename = str(part.filename) ?? '';
    const body = isObj(part.body) ? part.body : {};
    const headers = headerList(part);
    const ct = headers.find((h) => h.name.toLowerCase() === 'content-type')?.value ?? '';
    const charset = /charset\s*=\s*"?([A-Za-z0-9._:-]{1,40})"?/i.exec(ct)?.[1];
    const disposition = (headers.find((h) => h.name.toLowerCase() === 'content-disposition')?.value ?? '').toLowerCase();
    if (filename !== '' || typeof body.attachmentId === 'string') {
      out.attachments.push({ filename: filename === '' ? null : filename, mimeType, sizeBytes: typeof body.size === 'number' ? body.size : 0, inline: disposition.startsWith('inline') });
    } else if ((mimeType === 'text/html' || mimeType === 'text/plain') && typeof body.data === 'string') {
      const data = decodeGmailB64(body.data);
      const slot = mimeType === 'text/html' ? 'html' : 'text';
      if (data !== null && out[slot] === null) out[slot] = { data, charset };
    }
    if (Array.isArray(part.parts)) for (const p of part.parts) visit(p, depth + 1);
  };
  visit(payload, 0);
  return out;
}

// ----- END verbatim copy -----

// ---------------------------------------------------------------------------------------------------------------------
// Seeded randomness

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
type R = () => number;
const int = (r: R, lo: number, hi: number): number => lo + Math.floor(r() * (hi - lo + 1));
const pick = <T>(r: R, xs: readonly T[]): T => xs[int(r, 0, xs.length - 1)]!;
/** Characters a query or a header may hold: ASCII punctuation that matters to the encoders, letters, and non-ASCII. */
const CHARS: readonly string[] = [
  ...'aZ09 _-.~!*\'()"\\&%+=/?#@:;,<>[]{}|^`$', String.fromCodePoint(0xe9), String.fromCodePoint(0x4e2d), String.fromCodePoint(0x1f600),
  String.fromCodePoint(0x3000), String.fromCodePoint(0xa0),
];
const CONTROL: readonly string[] = [String.fromCodePoint(0), '\r', '\n', '\t', String.fromCodePoint(0x1f), String.fromCodePoint(0x85)];
const text = (r: R, max: number, alphabet: readonly string[] = CHARS): string => Array.from({ length: int(r, 0, max) }, () => pick(r, alphabet)).join('');
const hex = (r: R, n: number): string => Array.from({ length: n }, () => '0123456789abcdef'[int(r, 0, 15)]).join('');
const b64u = (bytes: Uint8Array, pad: boolean): string => {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  const s = btoa(bin).replace(/\+/g, '-').replace(/\//g, '_');
  return pad ? s : s.replace(/=+$/, '');
};
const randomBytes = (r: R, n: number): Uint8Array => Uint8Array.from({ length: n }, () => int(r, 0, 255));

/** A random JSON-ish value of the shapes Gmail answers carry (and the odd ones it should not). */
function junk(r: R, depth = 0): unknown {
  const k = int(r, 0, depth > 2 ? 5 : 8);
  if (k === 0) return null;
  if (k === 1) return int(r, -5, 5);
  if (k === 2) return text(r, 6);
  if (k === 3) return r() < 0.5;
  if (k === 4) return 1.5;
  if (k === 5) return '';
  if (k === 6) return Array.from({ length: int(r, 0, 3) }, () => junk(r, depth + 1));
  return Object.fromEntries(Array.from({ length: int(r, 0, 3) }, () => [pick(r, ['name', 'value', 'id', 'x']), junk(r, depth + 1)]));
}

function randomHeaders(r: R, n: number): unknown[] {
  const names = ['From', 'to', 'CC', 'Subject', 'Date', 'Message-ID', 'Content-Type', 'Content-Disposition', 'X-Evil', 'Reply-To', 'BCC', 'References',
    'In-Reply-To', 'bad name', '', '1x', 'A'.repeat(42), 'A'.repeat(41)];
  return Array.from({ length: n }, () => {
    const roll = r();
    if (roll < 0.05) return junk(r);
    const h: Record<string, unknown> = {};
    if (roll < 0.95) h.name = pick(r, names);
    else h.name = int(r, 0, 9);
    h.value = r() < 0.9 ? text(r, 12, [...CHARS, ...CONTROL]) : null;
    return h;
  });
}

function randomPart(r: R, depth: number): unknown {
  if (r() < 0.05) return junk(r);
  const mime = pick(r, ['text/plain', 'TEXT/HTML', 'text/html', 'multipart/mixed', 'application/pdf', 'image/png', undefined, 7]);
  const ct = pick(r, ['text/plain; charset="iso-8859-1"', 'text/html; CHARSET = utf-8', 'text/plain; charset=bad label!', 'x', undefined]);
  const headers: unknown[] = [];
  if (ct !== undefined) headers.push({ name: pick(r, ['Content-Type', 'content-type']), value: ct });
  if (r() < 0.3) headers.push({ name: 'Content-Disposition', value: pick(r, ['inline; x', 'ATTACHMENT', 'Inline']) });
  const body: Record<string, unknown> = {};
  if (r() < 0.6) body.data = r() < 0.8 ? b64u(randomBytes(r, int(r, 0, 20)), r() < 0.5) : pick(r, ['***', 'a', 12]);
  if (r() < 0.2) body.attachmentId = pick(r, ['ANG', 3]);
  if (r() < 0.3) body.size = pick(r, [10, 'n', -1, 2.5]);
  const part: Record<string, unknown> = { mimeType: mime, headers, body: r() < 0.9 ? body : 'nope' };
  if (r() < 0.3) part.filename = pick(r, ['', 'report.pdf', 5]);
  if (depth < 24 && r() < 0.5) part.parts = Array.from({ length: int(r, 0, 4) }, () => randomPart(r, depth + 1));
  return part;
}

// ---------------------------------------------------------------------------------------------------------------------

// The copy above is the pinned reference since S2 (its byte-for-byte tie to the frozen copy of the old service is retired
// with that copy).

describe('the verbatim copy and the constants', () => {
  it('GMAIL_ROLE_LABELS and ALL_MAIL deep-equal the replaced code\'s exports (literals); the facade re-exports the very same table; every export is frozen', () => {
    expect(G.GMAIL_ROLE_LABELS).toEqual(oracle.GMAIL_ROLE_LABELS);
    // src/linked/gmail.ts re-exports this module's constants: the facade's exports are the old code's values, and the
    // same object, not a copy.
    expect(live.GMAIL_ROLE_LABELS).toEqual(oracle.GMAIL_ROLE_LABELS);
    expect(Object.keys(live.GMAIL_ROLE_LABELS)).toEqual(Object.keys(oracle.GMAIL_ROLE_LABELS));
    expect(live.GMAIL_ROLE_LABELS).toBe(G.GMAIL_ROLE_LABELS);
    expect(Object.keys(G.GMAIL_ROLE_LABELS)).toEqual(Object.keys(oracle.GMAIL_ROLE_LABELS));
    expect(live.ALL_MAIL).toBe(oracle.ALL_MAIL);
    expect(G.ALL_MAIL).toBe(oracle.ALL_MAIL);
    expect(G.META_HEADERS).toEqual(META_HEADERS);
    expect(G.LOCATION_ORDER).toEqual(LOCATION_ORDER);
    expect(G.REBUILT_HEADER_NAMES).toEqual([
      'from', 'to', 'cc', 'bcc', 'reply-to', 'subject', 'date', 'message-id', 'in-reply-to', 'references', 'list-unsubscribe', 'list-unsubscribe-post',
    ]);
    for (const v of [G.GMAIL_ROLE_LABELS, G.META_HEADERS, G.LOCATION_ORDER, G.REBUILT_HEADER_NAMES]) expect(Object.isFrozen(v)).toBe(true);
    for (const [k, v] of Object.entries(G)) {
      const ok = typeof v === 'function' || typeof v === 'string' || typeof v === 'number' || (typeof v === 'object' && v !== null && Object.isFrozen(v) && !(v instanceof RegExp));
      expect(ok, k).toBe(true);
    }
  });

  it('predicates equal today\'s patterns and set; role and location helpers equal today\'s lookups', () => {
    const r = rng(1);
    const samples = ['INBOX', 'SENT', 'DRAFT', 'SPAM', 'TRASH', 'STARRED', 'IMPORTANT', 'UNREAD', 'CHAT', 'CATEGORY_SOCIAL', 'inbox', '', 'a'.repeat(128), 'a'.repeat(129),
      'a'.repeat(512), 'a'.repeat(513), '../evil', 'Label_7', 'ab cd', '18c2f0a1b2c3d4e5', 'ABCDEF', 'abcde', 'a'.repeat(32), 'a'.repeat(33), 'abcdeg'];
    for (let i = 0; i < 400; i++) samples.push(text(r, 8, [...'aAzZ09_-.~ ', 'f', 'e']), hex(r, int(r, 4, 34)));
    for (const s of samples) {
      expect(G.isListedSystem(s), s).toBe(LISTED_SYSTEM.has(s));
      expect(G.isLabelId(s), s).toBe(LABEL_ID_RE.test(s));
      expect(G.isPageToken(s), s).toBe(PAGE_TOKEN_RE.test(s));
      expect(G.isGmailId(s), s).toBe(GMAIL_ID_RE.test(s));
    }
    for (const v of [undefined, null, 5, {}, ['INBOX']]) {
      expect(G.isLabelId(v)).toBe(false);
      expect(G.isPageToken(v)).toBe(false);
      expect(G.isGmailId(v)).toBe(false);
    }
    const roleOf = new Map<string, string>(Object.entries(oracle.GMAIL_ROLE_LABELS).map(([role, id]) => [id!, role]));
    for (const s of samples) expect(G.roleOfLabel(s)).toBe(roleOf.get(s) ?? null);
    for (const role of ['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive', 'all', 'INBOX', 'spam', 'tostring', 'hasownproperty']) {
      expect(G.roleLabelOf(role), role).toBe((oracle.GMAIL_ROLE_LABELS as Record<string, string | undefined>)[role] ?? null);
    }
    // The inherited names today's plain lookup answered (with a function and an object): no role label now.
    expect(G.roleLabelOf('constructor')).toBeNull();
    expect(G.roleLabelOf('__proto__')).toBeNull();
    for (let i = 0; i < 300; i++) {
      const ids = Array.from({ length: int(r, 0, 6) }, () => pick(r, ['INBOX', 'SENT', 'DRAFT', 'SPAM', 'TRASH', 'STARRED', 'UNREAD', 'Label_1']));
      expect(G.locationOf(ids)).toBe(LOCATION_ORDER.find((l) => ids.includes(l)) ?? ALL_MAIL_COPY);
    }
  });
});

const ALL_MAIL_COPY = oracle.ALL_MAIL;

describe('the moved helpers equal today\'s on seeded inputs', () => {
  it('flagsOf, labelIdsOf, sizeEstimate, internalIso (with its RangeError), internalIsoOrNull', () => {
    const r = rng(2);
    const values: unknown[] = [0, 1, -1, 1.5, '1794400000000', 1794400000000, 8.64e15, 8.64e15 + 1, '9000000000000000', Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER + 2,
      '', ' 12 ', '0x10', 'abc', null, undefined, true, [5], {}, 1e21, '1e3'];
    for (let i = 0; i < 300; i++) values.push(int(r, -1e6, 1e13), String(int(r, 0, 1e13)), junk(r));
    for (const v of values) {
      expect(G.sizeEstimate(v)).toBe(sizeEstimate(v));
      let want: string | null | 'throws';
      try { want = internalIso(v); } catch (e) { expect(e).toBeInstanceOf(RangeError); want = 'throws'; }
      if (want === 'throws') {
        expect(() => G.internalIso(v)).toThrow(RangeError);
        expect(G.internalIsoOrNull(v)).toBeNull();
      } else {
        expect(G.internalIso(v)).toBe(want);
        expect(G.internalIsoOrNull(v)).toBe(want);
      }
    }
    for (let i = 0; i < 300; i++) {
      const m = { labelIds: r() < 0.9 ? Array.from({ length: int(r, 0, 6) }, () => pick(r, ['UNREAD', 'STARRED', 'DRAFT', 'INBOX', 3, null])) : junk(r) };
      expect(G.labelIdsOf(m)).toEqual(labelIdsOf(m));
      expect(G.flagsOf(G.labelIdsOf(m))).toEqual(flagsOf(labelIdsOf(m)));
    }
  });

  it('decodeGmailB64: padded and unpadded forms decode alike; invalid input → null; equals today\'s on seeded strings', () => {
    const r = rng(3);
    for (let n = 0; n < 40; n++) {
      const bytes = randomBytes(r, n);
      for (const pad of [true, false]) {
        const s = b64u(bytes, pad);
        expect(G.decodeGmailB64(s)).toEqual(bytes);
        expect(decodeGmailB64(s)).toEqual(bytes);
      }
      expect(G.decodeGmailB64(`${b64u(bytes, false)}===`)).toEqual(bytes);   // any run of trailing '=' is stripped, as today
    }
    expect(b64u(new Uint8Array([1]), true)).toBe('AQ==');
    expect(G.decodeGmailB64('AQ==')).toEqual(new Uint8Array([1]));
    expect(G.decodeGmailB64('AQI=')).toEqual(new Uint8Array([1, 2]));
    for (const bad of ['A', 'AQ=A', 'A+==', 'A/==', '*', ' AQ', 'AR', '=AQ', 5, null, undefined, {}]) {
      expect(G.decodeGmailB64(bad), String(bad)).toBeNull();
      expect(decodeGmailB64(bad)).toBeNull();
    }
    for (let i = 0; i < 500; i++) {
      const s = text(r, 12, [...'AQIDBwxyz09-_+/=*', ' ']);
      expect(G.decodeGmailB64(s), s).toEqual(decodeGmailB64(s));
    }
  });

  it('headerList, headerBlock, walkParts on seeded payloads (with controls, odd names, over 500 headers and parts, deep trees)', () => {
    const r = rng(4);
    for (let i = 0; i < 300; i++) {
      const payload = r() < 0.9 ? { headers: r() < 0.95 ? randomHeaders(r, int(r, 0, i % 50 === 0 ? 520 : 12)) : junk(r) } : junk(r);
      const mine = G.headerList(payload);
      expect(mine).toEqual(headerList(payload));
      expect(G.headerBlock(mine)).toEqual(headerBlock(headerList(payload)));
    }
    for (let i = 0; i < 300; i++) {
      const payload = i % 60 === 0 ? { parts: Array.from({ length: 600 }, () => ({ mimeType: 'image/png', filename: 'x' })) } : randomPart(r, 0);
      expect(G.walkParts(payload)).toEqual(walkParts(payload));
    }
    // A chain deeper than 20 levels: today's bound.
    let deep: Record<string, unknown> = { mimeType: 'text/plain', body: { data: b64u(new Uint8Array([65]), false) } };
    for (let d = 0; d < 25; d++) deep = { mimeType: 'multipart/mixed', parts: [deep] };
    expect(G.walkParts(deep)).toEqual(walkParts(deep));
    expect(G.walkParts(deep).text).toBeNull();
  });

  it('parseGmailJson equals the vault\'s parseJsonObject (non-fatal UTF-8, BOM, non-objects null)', () => {
    const r = rng(5);
    const cases: Uint8Array[] = ['{}', '[]', 'null', '1', '"s"', '{"a":1}', '{', '', ' {"a":[1,2]} ', '\ufeff{"b":2}'].map((s) => new TextEncoder().encode(s));
    cases.push(new Uint8Array([0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, 0xff, 0x22, 0x7d]), new Uint8Array([0xef, 0xbb, 0xbf, 0x7b, 0x7d]));
    for (let i = 0; i < 300; i++) cases.push(new TextEncoder().encode(JSON.stringify(junk(r))), randomBytes(r, int(r, 0, 8)));
    for (const b of cases) expect(G.parseGmailJson(b)).toEqual(parseJsonObject(b));
  });

  it('keptRebuiltHeaders: synthesizeAndParse gives the same message from the kept headers as from the full list', async () => {
    const r = rng(6);
    for (let i = 0; i < 60; i++) {
      const headers = G.headerList({ headers: randomHeaders(r, int(r, 0, i % 20 === 0 ? 450 : 15)) });
      const kept = G.keptRebuiltHeaders(headers);
      expect(kept.length).toBeLessThanOrEqual(200);
      expect(kept.every((h) => G.REBUILT_HEADER_NAMES.includes(h.name.toLowerCase()))).toBe(true);
      const body = r() < 0.5 ? null : { kind: pick(r, ['html', 'text'] as const), content: text(r, 20) };
      const full = await synthesizeAndParse({ headers, body, attachments: [], maxChars: 5000 });
      const pre = await synthesizeAndParse({ headers: kept, body, attachments: [], maxChars: 5000 });
      expect(pre).toEqual(full);
    }
    // More than 200 kept-set headers: the first 200, as synthesizeAndParse counts them.
    const many = Array.from({ length: 230 }, (_, i) => ({ name: i % 2 === 0 ? 'Subject' : 'X-Skip', value: `v${i}` }));
    expect(G.keptRebuiltHeaders(many).length).toBe(115);
    const lots = Array.from({ length: 230 }, (_, i) => ({ name: 'To', value: `a${i}@x.example` }));
    expect(G.keptRebuiltHeaders(lots)).toEqual(lots.slice(0, 200));
    // The List-Unsubscribe pair (in the provider's spelling) is kept, so the rebuilt message carries the unsubscribe field
    // exactly as synthesizeAndParse over the full list gives it.
    const listHeaders = [
      { name: 'From', value: 'news@list.example.org' }, { name: 'LIST-UNSUBSCRIBE', value: '<mailto:u@list.example.org>, <https://list.example.org/u?t=1>' },
      { name: 'List-Unsubscribe-Post', value: 'List-Unsubscribe=One-Click' }, { name: 'List-Id', value: '<l.list.example.org>' },
    ];
    expect(G.keptRebuiltHeaders(listHeaders).map((h) => h.name)).toEqual(['From', 'LIST-UNSUBSCRIBE', 'List-Unsubscribe-Post']);
    const fullList = await synthesizeAndParse({ headers: listHeaders, body: null, attachments: [], maxChars: 5000 });
    expect(fullList.unsubscribe).toEqual({ https: ['https://list.example.org/u?t=1'], mailto: [{ address: 'u@list.example.org', subject: null, body: null }], oneClick: true });
    expect(await synthesizeAndParse({ headers: G.keptRebuiltHeaders(listHeaders), body: null, attachments: [], maxChars: 5000 })).toEqual(fullList);
  });

  it('the request paths: labels, one label, metadata with today\'s header order, minimal, raw, full', () => {
    expect(G.GMAIL_LABELS_PATH).toBe('/gmail/v1/users/me/labels');
    expect(G.labelPath('Label_7')).toBe('/gmail/v1/users/me/labels/Label_7');
    expect(G.metadataPath('18c2f0a1b2c3d4e5')).toBe(`/gmail/v1/users/me/messages/18c2f0a1b2c3d4e5?format=metadata&${META_HEADERS.map((h) => `metadataHeaders=${enc(h)}`).join('&')}`);
    expect(G.messagePath('abcdef', 'minimal')).toBe('/gmail/v1/users/me/messages/abcdef?format=minimal');
    expect(G.messagePath('abcdef', 'raw')).toBe('/gmail/v1/users/me/messages/abcdef?format=raw');
    expect(G.messagePath('abcdef', 'full')).toBe('/gmail/v1/users/me/messages/abcdef?format=full');
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// S2 writes: the paths and canonical bodies of the modify, trash, draft and thread routes, with the closed label rules

describe('S2 write builders', () => {
  it('paths: modify, trash and the thread read are the message path\'s siblings; drafts is the collection', () => {
    expect(G.modifyPath('18c2f0a1b2c3d4e5')).toBe('/gmail/v1/users/me/messages/18c2f0a1b2c3d4e5/modify');
    expect(G.trashPath('18c2f0a1b2c3d4e5')).toBe('/gmail/v1/users/me/messages/18c2f0a1b2c3d4e5/trash');
    expect(G.threadPath('18c2f0a1b2c3d4e5')).toBe(G.messagePath('18c2f0a1b2c3d4e5', 'minimal'));
    expect(G.GMAIL_DRAFTS_PATH).toBe('/gmail/v1/users/me/drafts');
  });

  it('the label rules: INBOX, UNREAD, STARRED and Label_<1 to 20 digits> only; Sent, Drafts, Trash, Spam, Chat, Important never', () => {
    expect([...G.GMAIL_MODIFY_SYSTEM_LABELS]).toEqual(['INBOX', 'UNREAD', 'STARRED']);
    expect([...G.GMAIL_NEVER_MODIFIED_LABELS]).toEqual(['SENT', 'DRAFT', 'TRASH', 'SPAM', 'CHAT', 'IMPORTANT']);
    expect(G.GMAIL_MODIFY_MAX_PER_LIST).toBe(4);
    for (const l of ['INBOX', 'UNREAD', 'STARRED', 'Label_1', 'Label_12345678901234567890']) expect(G.isModifiableLabel(l), l).toBe(true);
    for (const l of [...G.GMAIL_NEVER_MODIFIED_LABELS, 'CATEGORY_SOCIAL', 'inbox', 'Label_', 'Label_x', 'Label_123456789012345678901', '', null, 7]) {
      expect(G.isModifiableLabel(l), String(l)).toBe(false);
    }
    // No label is both modifiable and never modified.
    for (const l of G.GMAIL_NEVER_MODIFIED_LABELS) expect(G.GMAIL_MODIFY_SYSTEM_LABELS).not.toContain(l);
  });

  it('modifyBody: canonical JSON, empty lists left out; null for nothing, a refused label, five in a list, a repeat or one label in both', () => {
    expect(G.modifyBody(['STARRED'], [])).toBe('{"addLabelIds":["STARRED"]}');
    expect(G.modifyBody([], ['INBOX'])).toBe('{"removeLabelIds":["INBOX"]}');
    expect(G.modifyBody(['Label_7'], ['INBOX'])).toBe('{"addLabelIds":["Label_7"],"removeLabelIds":["INBOX"]}');
    expect(G.modifyBody([], [])).toBeNull();
    expect(G.modifyBody(['SENT'], [])).toBeNull();
    expect(G.modifyBody([], ['DRAFT'])).toBeNull();
    expect(G.modifyBody(['INBOX', 'UNREAD', 'STARRED', 'Label_1', 'Label_2'], [])).toBeNull();
    expect(G.modifyBody(['INBOX', 'INBOX'], [])).toBeNull();
    expect(G.modifyBody(['INBOX'], ['INBOX'])).toBeNull();
  });

  it('draftBody: unpadded base64url of the bytes, threadId only when given; the readers of the answers', () => {
    const bytes = new TextEncoder().encode('Subject: Hi\r\n\r\nHello ~?>\r\n');
    const raw = Buffer.from(bytes).toString('base64url');
    expect(G.draftBody(bytes, null)).toBe(`{"message":{"raw":"${raw}"}}`);
    expect(G.draftBody(bytes, '18c2f0a1b2c3d4ff')).toBe(`{"message":{"raw":"${raw}","threadId":"18c2f0a1b2c3d4ff"}}`);
    expect(G.decodeGmailB64(raw)).toEqual(bytes);
    expect(G.threadIdOf({ id: 'a', threadId: '18c2f0a1b2c3d4ff' })).toBe('18c2f0a1b2c3d4ff');
    for (const b of [null, {}, { threadId: 'ABC123' }, { threadId: 7 }, { threadId: '12345' }]) expect(G.threadIdOf(b as never)).toBeNull();
    expect(G.draftMessageIdOf({ id: 'r-1', message: { id: '18c2f0a1b2c3d4e5' } })).toBe('18c2f0a1b2c3d4e5');
    for (const b of [null, { id: 'r-1' }, { message: null }, { message: { id: 'X' } }, { message: [] }]) expect(G.draftMessageIdOf(b as never)).toBeNull();
  });
});
