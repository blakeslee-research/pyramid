// The connector-safe Graph helpers (src/protocols/mailrest/graph.ts) against today's code (D4c-mail-3, GATEWAY-CONTRACTS C§21.1).
// Oracles, in order of strength:
//  - today's EXPORTED values: GRAPH_ROLE_FOLDERS and GRAPH_FOLDERS_MAX of the frozen copy test/oracle/linked-graph-head.ts
//    (src/linked/graph.ts now re-exports the helper module's own), and the vault's parseJsonObject (src/gateway/oauth/access.ts);
//  - today's SERVICE (the frozen copy) driven over FakeLinked with the real egress: the request paths it sends for searches,
//    listings and reads must equal the paths the helpers build;
//  - test-local copies of today's PRIVATE helpers (folderOf, nextPath, pageTokenOf, sizeOf, flagsOf, isoOrNull, kqlWords,
//    searchPath), each tied to the oracle's source text by its distinctive lines, compared over seeded random inputs.
import { beforeEach, describe, expect, it } from 'vitest';
import { b64urlDecode } from '../../../src/core/crypto';
import { parseJsonObject as vaultParseJsonObject } from '../../../src/gateway/oauth/access';
import { forgetLinkedAccessTokens } from '../../../src/linked/access';
import { GRAPH_FOLDERS_MAX as LIVE_FOLDERS_MAX, GRAPH_ROLE_FOLDERS as LIVE_ROLE_FOLDERS } from '../../../src/categories/mail/entry';
import { synthesizeAndParse, type SearchArgs } from '../../../src/protocols/mailrest/common';
import * as G from '../../../src/protocols/mailrest/graph';
import { createGraphMailService, GRAPH_FOLDERS_MAX as HEAD_FOLDERS_MAX, GRAPH_ROLE_FOLDERS as HEAD_ROLE_FOLDERS } from '../../oracle/linked-graph-head';
import { FakeLinked, json, LINKED_ENV, linkDirect } from '../../fakes/fake-linked';
import { createTestDeps } from '../../fakes/test-deps';

/** The frozen oracle's source text (its body is src/linked/graph.ts at 20dd784, pinned by test/unit/oracle/linked-heads.test.ts). */
const ORACLE_SRC: string = (import.meta.glob('/test/oracle/linked-graph-head.ts', { query: '?raw', import: 'default', eager: true }) as Record<string, string>)['/test/oracle/linked-graph-head.ts'] ?? '';

// ---------------------------------------------------------------------------------------------------------------------
// Seeded randomness and hostile inputs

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
const cp = (...codes: number[]): string => String.fromCodePoint(...codes);
/** Characters an id may hold that a path must not carry raw: separators, escapes, controls, space, non-ASCII, a lone surrogate. */
const HOSTILE = ['/', '\\', '?', '#', '%', '%2F', '%25', ' ', '.', '..', '+', '&', '=', ';', "'", '(', ')', '*', '!', '~', '@', ':', '$', ',',
  cp(0), cp(9), cp(10), cp(13), cp(0x7f), cp(0x85), cp(0xa0), cp(0xe9), cp(0x2028), cp(0x200b), cp(0xfeff), cp(0x1f600), cp(0x4e2d)];
function hostileString(r: () => number, max = 40): string {
  const n = Math.floor(r() * max);
  let s = '';
  for (let i = 0; i < n; i++) s += r() < 0.4 ? HOSTILE[Math.floor(r() * HOSTILE.length)]! : String.fromCharCode(33 + Math.floor(r() * 94));
  return s;
}
function printableId(r: () => number, min = 1, max = 60): string {
  const n = min + Math.floor(r() * (max - min + 1));
  let s = '';
  for (let i = 0; i < n; i++) s += String.fromCharCode(33 + Math.floor(r() * 94));
  return s;
}
function randomJson(r: () => number, depth = 0): unknown {
  const k = Math.floor(r() * (depth > 2 ? 6 : 9));
  switch (k) {
    case 0: return null;
    case 1: return r() < 0.5;
    case 2: return [0, -1, 1.5, 2048, 4194305, Number.MAX_SAFE_INTEGER + 2, 1e999, -0][Math.floor(r() * 8)];
    case 3: return ['', '228', ' 12 ', 'x', '2026-11-10T09:30:00Z', 'Integer 0xe08', ' integer 0x000E08 ', 'flagged', '-1', '1e3'][Math.floor(r() * 10)];
    case 4: return hostileString(r, 12);
    case 5: return undefined;
    case 6: return Array.from({ length: Math.floor(r() * 4) }, () => randomJson(r, depth + 1));
    default: {
      const keys = ['id', 'displayName', 'totalItemCount', 'unreadItemCount', 'childFolderCount', 'value', 'isRead', 'isDraft', 'flag',
        'flagStatus', 'singleValueExtendedProperties', 'emailAddress', 'name', 'address'];
      const o: Record<string, unknown> = {};
      for (let i = Math.floor(r() * 5); i > 0; i--) o[keys[Math.floor(r() * keys.length)]!] = randomJson(r, depth + 1);
      return o;
    }
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// Test-local copies of today's private helpers (src/linked/graph.ts at 20dd784), types stripped. TIE below.

const T_SKIPTOKEN_RE = /^st:[A-Za-z0-9._~%+/=!*'(),-]{1,4000}$/;
const T_SKIP_RE = /^sk:[1-9]\d{0,5}$/;
const T_FOLDER_REF_RE = /^(?:wk:[a-z]{4,12}|id:[!-~]{1,512})$/;
const T_SIZE_EXPAND = `$expand=singleValueExtendedProperties(${encodeURIComponent(`$filter=id eq '${'Integer 0x0E08'}'`)})`;
const T_LIST_SELECT = '$select=id,receivedDateTime,from,toRecipients,ccRecipients,subject,bodyPreview,isRead,isDraft,flag,hasAttachments';
const T_FOLDER_SELECT = '$select=id,displayName,totalItemCount,unreadItemCount,childFolderCount';
const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v);
function tFolderOf(v: unknown) {
  if (!isObj(v) || typeof v.id !== 'string' || typeof v.displayName !== 'string') return null;
  const n = (x: unknown): number | null => (typeof x === 'number' && Number.isInteger(x) && x >= 0 ? x : null);
  return { id: v.id, displayName: v.displayName, total: n(v.totalItemCount), unread: n(v.unreadItemCount), children: n(v.childFolderCount) ?? 0 };
}
function tNextPath(link: unknown): string | null {
  if (typeof link !== 'string') return null;
  try {
    const u = new URL(link);
    return u.protocol === 'https:' && u.hostname === 'graph.microsoft.com' ? u.pathname + u.search : null;
  } catch {
    return null;
  }
}
function tPageTokenOf(link: unknown): string | null {
  const p = tNextPath(link);
  if (p === null) return null;
  const q = new URL(`https://x${p}`).searchParams;
  const st = q.get('$skiptoken');
  if (st !== null) {
    const t = `st:${encodeURIComponent(st)}`;
    return T_SKIPTOKEN_RE.test(t) ? t : null;
  }
  const sk = q.get('$skip');
  return sk !== null && T_SKIP_RE.test(`sk:${sk}`) ? `sk:${sk}` : null;
}
function tSizeOf(m: Record<string, unknown>): number | null {
  const props = m.singleValueExtendedProperties;
  if (!Array.isArray(props)) return null;
  for (const p of props) {
    if (isObj(p) && typeof p.id === 'string' && /^integer\s+0x0*e08$/i.test(p.id.trim())) {
      const n = Number(p.value);
      return Number.isSafeInteger(n) && n >= 0 ? n : null;
    }
  }
  return null;
}
function tFlagsOf(m: Record<string, unknown>) {
  const flag = isObj(m.flag) ? m.flag.flagStatus : null;
  return { seen: m.isRead === true, flagged: flag === 'flagged', answered: false, draft: m.isDraft === true };
}
function tIsoOrNull(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const t = Date.parse(v);
  return Number.isFinite(t) ? new Date(t).toISOString() : null;
}
function tKqlWords(prefix: string, v: string): string[] {
  return v.replace(/[^\p{L}\p{N}@._+-]+/gu, ' ').trim().split(' ').filter((w) => w.length > 0).slice(0, 20).map((w) => `${prefix}${w}`);
}
function tSearchPath(urlPart: string, a: SearchArgs, pageToken: string | null): { path: string; clientFilter: boolean } {
  const enc = encodeURIComponent;
  const base = `/v1.0/me/mailFolders/${urlPart}/messages?${T_LIST_SELECT}&${T_SIZE_EXPAND}&$top=${a.limit}`;
  const page = pageToken === null ? '' : pageToken.startsWith('st:') ? `&$skiptoken=${pageToken.slice(3)}` : `&$skip=${pageToken.slice(3)}`;
  const words = [...tKqlWords('from:', a.from ?? ''), ...tKqlWords('to:', a.to ?? ''), ...tKqlWords('subject:', a.subject ?? ''), ...tKqlWords('', a.text ?? '')];
  if (words.length > 0) {
    if (a.since !== undefined) words.push(`received>=${a.since}`);
    if (a.before !== undefined) words.push(`received<${a.before}`);
    return { path: `${base}&$search=${enc(`"${words.join(' ')}"`)}${page}`, clientFilter: a.unreadOnly || a.flaggedOnly };
  }
  const f = [`receivedDateTime ge ${a.since !== undefined ? `${a.since}T00:00:00Z` : '1900-01-01T00:00:00Z'}`];
  if (a.before !== undefined) f.push(`receivedDateTime lt ${a.before}T00:00:00Z`);
  if (a.unreadOnly) f.push('isRead eq false');
  if (a.flaggedOnly) f.push("flag/flagStatus eq 'flagged'");
  return { path: `${base}&$filter=${enc(f.join(' and '))}&$orderby=${enc('receivedDateTime desc')}${page}`, clientFilter: false };
}

describe('the test-local copies are today\'s code (tied to the frozen oracle\'s text)', () => {
  it('every distinctive line of the copied helpers appears verbatim in test/oracle/linked-graph-head.ts', () => {
    for (const line of [
      "const SKIPTOKEN_RE = /^st:[A-Za-z0-9._~%+/=!*'(),-]{1,4000}$/;",
      'const SKIP_RE = /^sk:[1-9]\\d{0,5}$/;',
      'const FOLDER_REF_RE = /^(?:wk:[a-z]{4,12}|id:[!-~]{1,512})$/;',
      'const SIZE_PROP = "Integer 0x0E08";',
      "const SIZE_EXPAND = `$expand=singleValueExtendedProperties(${encodeURIComponent(`$filter=id eq '${SIZE_PROP}'`)})`;",
      `const LIST_SELECT = '${T_LIST_SELECT}';`,
      `const FOLDER_SELECT = '${T_FOLDER_SELECT}';`,
      "  if (!isObj(v) || typeof v.id !== 'string' || typeof v.displayName !== 'string') return null;",
      "  const n = (x: unknown): number | null => (typeof x === 'number' && Number.isInteger(x) && x >= 0 ? x : null);",
      '  return { id: v.id, displayName: v.displayName, total: n(v.totalItemCount), unread: n(v.unreadItemCount), children: n(v.childFolderCount) ?? 0 };',
      "    return u.protocol === 'https:' && u.hostname === 'graph.microsoft.com' ? u.pathname + u.search : null;",
      '  const q = new URL(`https://x${p}`).searchParams;',
      '    const t = `st:${enc(st)}`;',
      '  return sk !== null && SKIP_RE.test(`sk:${sk}`) ? `sk:${sk}` : null;',
      "    if (isObj(p) && typeof p.id === 'string' && /^integer\\s+0x0*e08$/i.test(p.id.trim())) {",
      '      return Number.isSafeInteger(n) && n >= 0 ? n : null;',
      "  return { seen: m.isRead === true, flagged: flag === 'flagged', answered: false, draft: m.isDraft === true };",
      '  return Number.isFinite(t) ? new Date(t).toISOString() : null;',
      "  return v.replace(/[^\\p{L}\\p{N}@._+-]+/gu, ' ').trim().split(' ').filter((w) => w.length > 0).slice(0, 20).map((w) => `${prefix}${w}`);",
      '    const base = `/v1.0/me/mailFolders/${urlPart}/messages?${LIST_SELECT}&${SIZE_EXPAND}&$top=${a.limit}`;',
      "    const page = pageToken === null ? '' : pageToken.startsWith('st:') ? `&$skiptoken=${pageToken.slice(3)}` : `&$skip=${pageToken.slice(3)}`;",
      "      if (a.since !== undefined) words.push(`received>=${a.since}`);",
      "      if (a.before !== undefined) words.push(`received<${a.before}`);",
      "      return { path: `${base}&$search=${enc(`\"${words.join(' ')}\"`)}${page}`, clientFilter: a.unreadOnly || a.flaggedOnly };",
      "    const f = [`receivedDateTime ge ${a.since !== undefined ? `${a.since}T00:00:00Z` : '1900-01-01T00:00:00Z'}`];",
      "    return { path: `${base}&$filter=${enc(f.join(' and '))}&$orderby=${enc('receivedDateTime desc')}${page}`, clientFilter: false };",
      // today's request templates (the path builders)
      "    const res = await api.get(`/v1.0/me/mailFolders/${GRAPH_ROLE_FOLDERS[role]}?$select=id,displayName`, { notFound: 'null' });",
      '    const m = await api.getJson(`/v1.0/me/messages/${enc(gid)}?$select=id,parentFolderId,receivedDateTime,isRead,isDraft,flag&${SIZE_EXPAND}`);',
      '        const f = await api.getJson(`/v1.0/me/mailFolders/${enc(parent)}?$select=displayName`);',
      "      const res = await api.get(`/v1.0/me/messages/${enc(gid)}/$value`, { maxBytes: LIMITS.fullParseMaxBytes });",
      '      const full = await api.getJson(`/v1.0/me/messages/${enc(gid)}?$select=internetMessageHeaders,subject,from,toRecipients,ccRecipients,bccRecipients,replyTo,internetMessageId,receivedDateTime,body`);',
      '      const atts = await api.getJson(`/v1.0/me/messages/${enc(gid)}/attachments?$select=name,contentType,size,isInline&$top=100`);',
      '      let path: string | null = `${base}?${FOLDER_SELECT}&$top=100`;',
      "        if (f.folder.children > 0) next.push(...await listLevel(`/v1.0/me/mailFolders/${enc(f.folder.id)}/childFolders`, f.path));",
      "    let frontier = await listLevel('/v1.0/me/mailFolders', '');",
      'const GRAPH_FOLDER_REQUESTS_MAX = 60;',
      'const FOLDER_DEPTH_MAX = 6;',
    ]) expect(ORACLE_SRC, line).toContain(line);
  });
});

// ---------------------------------------------------------------------------------------------------------------------

describe('constants equal today\'s', () => {
  it('the role table and the limits deep-equal the frozen oracle\'s exports; the facade re-exports the very same table', () => {
    expect(G.GRAPH_ROLE_FOLDERS).toEqual(HEAD_ROLE_FOLDERS);
    // src/linked/graph.ts re-exports this module's constants: the facade's exports are the old code's values, and the
    // same object, not a copy.
    expect(LIVE_ROLE_FOLDERS).toEqual(HEAD_ROLE_FOLDERS);
    expect(Object.keys(LIVE_ROLE_FOLDERS)).toEqual(Object.keys(HEAD_ROLE_FOLDERS));
    expect(LIVE_ROLE_FOLDERS).toBe(G.GRAPH_ROLE_FOLDERS);
    expect(Object.keys(G.GRAPH_ROLE_FOLDERS)).toEqual(Object.keys(HEAD_ROLE_FOLDERS));
    expect([...G.GRAPH_ROLES]).toEqual(Object.keys(HEAD_ROLE_FOLDERS));
    expect(G.GRAPH_FOLDERS_MAX).toBe(HEAD_FOLDERS_MAX);
    expect(LIVE_FOLDERS_MAX).toBe(HEAD_FOLDERS_MAX);
    expect(G.GRAPH_FOLDER_REQUESTS_MAX).toBe(60);
    expect(G.FOLDER_DEPTH_MAX).toBe(6);
    expect(G.SIZE_EXPAND).toBe(T_SIZE_EXPAND);
    expect(G.SIZE_EXPAND).toBe("$expand=singleValueExtendedProperties(%24filter%3Did%20eq%20'Integer%200x0E08')");
    expect(G.LIST_SELECT).toBe(T_LIST_SELECT);
    expect(G.FOLDER_SELECT).toBe(T_FOLDER_SELECT);
  });

  it('every export is a function, a primitive or deep-frozen plain data (no RegExp, Map or Set)', () => {
    const walk = (v: unknown, at: string): void => {
      if (v === null || typeof v !== 'object') return;
      expect(Object.isFrozen(v), at).toBe(true);
      expect(v instanceof RegExp || v instanceof Map || v instanceof Set, at).toBe(false);
      for (const [k, x] of Object.entries(v)) walk(x, `${at}.${k}`);
    };
    for (const [k, v] of Object.entries(G)) {
      expect(['function', 'string', 'number', 'object'], k).toContain(typeof v);
      walk(v, k);
    }
  });

  it('wellKnownName and roleKeyword follow the table and today\'s trim + lower-case rule', () => {
    for (const r of G.GRAPH_ROLES) expect(G.wellKnownName(r)).toBe(HEAD_ROLE_FOLDERS[r]);
    for (const x of ['Inbox', 'inbox ', 'outbox', 'sentitems', '', null, 1, 'constructor', 'toString']) expect(G.wellKnownName(x)).toBeNull();
    expect(G.roleKeyword('  INBOX ')).toBe('inbox');
    expect(G.roleKeyword('Trash')).toBe('trash');
    expect(G.roleKeyword('deleteditems')).toBeNull();
    expect(G.roleKeyword('in box')).toBeNull();
    expect(G.roleKeyword('toString')).toBeNull();
  });
});

describe('JSON readers equal today\'s over seeded random values', () => {
  it('parseJsonObject equals the vault\'s (non-fatal UTF-8, BOM stripped, arrays and scalars null)', () => {
    const enc = new TextEncoder();
    const fixed: Uint8Array[] = [
      enc.encode('{"a":1}'), enc.encode('[1]'), enc.encode('null'), enc.encode('"x"'), enc.encode('{'), new Uint8Array(),
      Uint8Array.of(0xef, 0xbb, 0xbf, ...enc.encode('{"bom":true}')), Uint8Array.of(...enc.encode('{"bad":"'), 0xff, 0xfe, ...enc.encode('"}')),
      enc.encode('{"n":1e999}'), enc.encode(' \n{"ws":1}\n '),
    ];
    const r = rng(11);
    for (let i = 0; i < 300; i++) {
      const v = randomJson(r);
      const s = JSON.stringify(v) ?? 'undefined';
      const b = enc.encode(s);
      if (r() < 0.2 && b.length > 0) b[Math.floor(r() * b.length)] = 0x80 + Math.floor(r() * 0x80);
      fixed.push(b);
    }
    for (const b of fixed) expect(G.parseJsonObject(b)).toEqual(vaultParseJsonObject(b));
    expect(G.parseJsonObject(fixed[6]!)).toEqual({ bom: true });
    expect(G.parseJsonObject(fixed[7]!)).toEqual({ bad: `${cp(0xfffd)}${cp(0xfffd)}` });
  });

  it('folderOf, sizeOf, flagsOf, isoOrNull equal today\'s', () => {
    const r = rng(23);
    for (let i = 0; i < 2000; i++) {
      const v = randomJson(r);
      expect(G.folderOf(v)).toEqual(tFolderOf(v));
      const m = isObj(v) ? v : { singleValueExtendedProperties: [v], flag: v, isRead: v };
      expect(G.sizeOf(m)).toEqual(tSizeOf(m));
      expect(G.flagsOf(m)).toEqual(tFlagsOf(m));
      expect(G.isoOrNull(v)).toEqual(tIsoOrNull(v));
    }
    // the cases that matter, explicitly
    expect(G.sizeOf({ singleValueExtendedProperties: [{ id: ' integer 0x000E08 ', value: '228' }] })).toBe(228);
    expect(G.sizeOf({ singleValueExtendedProperties: [{ id: 'Integer 0xe08', value: '-1' }, { id: 'Integer 0xe08', value: '5' }] })).toBeNull();
    expect(G.folderOf({ id: '', displayName: '' })).toEqual({ id: '', displayName: '', total: null, unread: null, children: 0 });
    expect(G.isoOrNull('2026-11-10T09:30:00Z')).toBe('2026-11-10T09:30:00.000Z');
  });

  it('kqlWords equals today\'s over hostile text', () => {
    const r = rng(37);
    for (let i = 0; i < 1000; i++) {
      const v = hostileString(r, 80);
      for (const p of ['', 'from:', 'to:', 'subject:']) expect(G.kqlWords(p, v)).toEqual(tKqlWords(p, v));
    }
  });

  it('raw addresses keep exactly what today\'s recipient() would hand structuredAddress (address a string)', () => {
    expect(G.rawAddressOf({ emailAddress: { name: 'Boss', address: 'Boss@Work.Example' } })).toEqual({ name: 'Boss', address: 'Boss@Work.Example' });
    expect(G.rawAddressOf({ emailAddress: { name: 7, address: 'a@b.example' } })).toEqual({ name: null, address: 'a@b.example' });
    for (const v of [null, {}, { emailAddress: null }, { emailAddress: [] }, { emailAddress: { address: 1 } }, 'x']) expect(G.rawAddressOf(v)).toBeNull();
    expect(G.rawAddressesOf([{ emailAddress: { address: 'a@b.example' } }, 3, { emailAddress: { name: 'n' } }, { emailAddress: { name: 'n', address: '' } }]))
      .toEqual([{ name: null, address: 'a@b.example' }, { name: 'n', address: '' }]);
    expect(G.rawAddressesOf({ length: 1 })).toEqual([]);
  });

  it('headerListOf is today\'s mapping (objects only, str ?? \'\')', () => {
    expect(G.headerListOf([{ name: 'From', value: 'x' }, null, 'h', { name: 1 }, { value: 'v' }])).toEqual([
      { name: 'From', value: 'x' }, { name: '', value: '' }, { name: '', value: 'v' },
    ]);
    expect(G.headerListOf(undefined)).toEqual([]);
  });

  it('keptHeaders is synthesizeAndParse\'s own selection: the rebuilt message is the same over the full and the kept list', async () => {
    const r = rng(41);
    const names = ['From', 'to', 'CC', 'Bcc', 'Reply-To', 'Subject', 'Date', 'Message-ID', 'In-Reply-To', 'References', 'Received', 'X-Evil', '', 'from ', 'Content-Type'];
    for (let i = 0; i < 25; i++) {
      const n = i === 0 ? 450 : Math.floor(r() * 30);
      const list = Array.from({ length: n }, (_, k) => ({ name: names[Math.floor(r() * names.length)]!, value: `${k} ${hostileString(r, 10)}` }));
      const kept = G.keptHeaders(list);
      expect(kept.length).toBeLessThanOrEqual(200);
      const full = await synthesizeAndParse({ headers: list, body: { kind: 'text', content: 'b' }, attachments: [], maxChars: 5000 });
      const pre = await synthesizeAndParse({ headers: kept, body: { kind: 'text', content: 'b' }, attachments: [], maxChars: 5000 });
      expect(pre).toEqual(full);
    }
    // The List-Unsubscribe pair is in the list (pinned), and kept in any spelling: the rebuilt message carries the field
    // exactly as synthesizeAndParse over the full list gives it.
    expect(G.SYNTH_HEADER_NAMES).toEqual([
      'from', 'to', 'cc', 'bcc', 'reply-to', 'subject', 'date', 'message-id', 'in-reply-to', 'references', 'list-unsubscribe', 'list-unsubscribe-post',
    ]);
    const listHeaders = [
      { name: 'From', value: 'news@list.example.org' }, { name: 'list-unsubscribe', value: '<mailto:u@list.example.org>, <https://list.example.org/u?t=1>' },
      { name: 'LIST-UNSUBSCRIBE-POST', value: 'List-Unsubscribe=One-Click' }, { name: 'X-Evil', value: 'dropped' },
    ];
    expect(G.keptHeaders(listHeaders).map((h) => h.name)).toEqual(['From', 'list-unsubscribe', 'LIST-UNSUBSCRIBE-POST']);
    const fullList = await synthesizeAndParse({ headers: listHeaders, body: null, attachments: [], maxChars: 5000 });
    expect(fullList.unsubscribe).toEqual({ https: ['https://list.example.org/u?t=1'], mailto: [{ address: 'u@list.example.org', subject: null, body: null }], oneClick: true });
    expect(await synthesizeAndParse({ headers: G.keptHeaders(listHeaders), body: null, attachments: [], maxChars: 5000 })).toEqual(fullList);
  });
});

describe('path building: today\'s templates and encoding, over hostile ids', () => {
  it('each builder equals today\'s template with encodeURIComponent of the raw id', () => {
    const r = rng(53);
    const enc = encodeURIComponent;
    for (let i = 0; i < 2000; i++) {
      const id = r() < 0.5 ? printableId(r, 1, 80) : hostileString(r, 30);
      let e: string;
      try {
        e = enc(id);
      } catch {
        // A lone surrogate: today's enc throws too (the call fails with internal); the builders throw the same.
        expect(() => G.messageMetaPath(id)).toThrow(URIError);
        continue;
      }
      expect(G.messageMetaPath(id)).toBe(`/v1.0/me/messages/${e}?$select=id,parentFolderId,receivedDateTime,isRead,isDraft,flag&${T_SIZE_EXPAND}`);
      expect(G.messageRawPath(id)).toBe(`/v1.0/me/messages/${e}/$value`);
      expect(G.messageFullPath(id)).toBe(`/v1.0/me/messages/${e}?$select=internetMessageHeaders,subject,from,toRecipients,ccRecipients,bccRecipients,replyTo,internetMessageId,receivedDateTime,body`);
      expect(G.attachmentsPath(id)).toBe(`/v1.0/me/messages/${e}/attachments?$select=name,contentType,size,isInline&$top=100`);
      expect(G.folderGetPath(id)).toBe(`/v1.0/me/mailFolders/${e}?$select=displayName`);
      expect(G.childFoldersBase(id)).toBe(`/v1.0/me/mailFolders/${e}/childFolders`);
      expect(G.folderPagePath(G.childFoldersBase(id))).toBe(`/v1.0/me/mailFolders/${e}/childFolders?${T_FOLDER_SELECT}&$top=100`);
      expect(G.folderUrlPart(id)).toBe(e);
      // The id stays one segment: no raw separator, and it decodes back to itself.
      expect(e).not.toMatch(/[/?#\\]/);
      expect(decodeURIComponent(e)).toBe(id);
    }
    // ids with a slash (the checker's encodedSlash change admits them end to end; here only the spelling)
    expect(G.messageRawPath('AAMk/x+y=')).toBe('/v1.0/me/messages/AAMk%2Fx%2By%3D/$value');
    expect(G.folderGetPath('.hidden')).toBe('/v1.0/me/mailFolders/.hidden?$select=displayName');
    expect(G.wellKnownPath('deleteditems')).toBe('/v1.0/me/mailFolders/deleteditems?$select=id,displayName');
    expect(G.folderPagePath(G.FOLDERS_BASE)).toBe(`/v1.0/me/mailFolders?${T_FOLDER_SELECT}&$top=100`);
  });

  it('searchPath equals today\'s over seeded random searches and page tokens', () => {
    const r = rng(67);
    const pick = <T>(xs: readonly T[]): T => xs[Math.floor(r() * xs.length)]!;
    for (let i = 0; i < 2000; i++) {
      const a: SearchArgs = { folder: 'x', unreadOnly: r() < 0.3, flaggedOnly: r() < 0.3, limit: 1 + Math.floor(r() * 50), includeSnippets: r() < 0.5 };
      for (const k of ['from', 'to', 'subject', 'text'] as const) if (r() < 0.3) a[k] = hostileString(r, 60);
      if (r() < 0.3) a.since = pick(['2026-11-01', '1999-01-31']);
      if (r() < 0.3) a.before = pick(['2026-12-01', '2027-02-28']);
      const token = pick([null, 'st:Zm9vYmFy%3D%3D', 'sk:20', 'st:a%3Bb', 'sk:999999']);
      const urlPart = pick(['inbox', 'deleteditems', encodeURIComponent(printableId(r)), encodeURIComponent(hostileString(r, 10).replace(/[\uD800-\uDFFF]/g, ''))]);
      expect(G.searchPath(urlPart, a, token)).toEqual(tSearchPath(urlPart, a, token));
    }
  });
});

describe('page tokens and the R3 rebuild', () => {
  const S = T_FOLDER_SELECT;
  const BASE = '/v1.0/me/mailFolders';
  const CHILD = '/v1.0/me/mailFolders/AQMkInbox/childFolders';

  it('nextPath and pageTokenOf equal today\'s over seeded random and hostile links', () => {
    const r = rng(79);
    const parts = ['https://graph.microsoft.com', 'https://GRAPH.microsoft.com:444', 'http://graph.microsoft.com', 'https://evil.example',
      'https://u:p@graph.microsoft.com', 'https://graph.microsoft.com.evil.example', 'graph.microsoft.com', ''];
    const paths = ['/v1.0/me/mailFolders', "/v1.0/me/mailFolders('AQMk')/childFolders", '/v1.0/users/victim/mailFolders', '/x', ''];
    const queries = ['?$skiptoken=AbC', '?%24skiptoken=AbC%2Bd', '?$skip=20', '?$skip=0', '?$skip=1234567', '?$skiptoken=', '?$top=100',
      '?$skiptoken=a;b=c', '?$skiptoken=x&$skip=5', `?$skiptoken=${'t'.repeat(4001)}`, '?$skiptoken=%00', '?$skiptoken=%ZZ', '?$skiptoken=a+b', ''];
    for (let i = 0; i < 1500; i++) {
      const link = r() < 0.1 ? randomJson(r) : `${parts[Math.floor(r() * parts.length)]}${paths[Math.floor(r() * paths.length)]}${queries[Math.floor(r() * queries.length)]}${r() < 0.1 ? '#frag' : ''}`;
      expect(G.nextPath(link)).toBe(tNextPath(link));
      expect(G.pageTokenOf(link)).toBe(tPageTokenOf(link));
    }
  });

  // [link, rebuilt on BASE, on CHILD]: never the link as given.
  const TABLE: readonly (readonly [unknown, string | null, string | null])[] = [
    ['https://graph.microsoft.com/v1.0/me/mailFolders?%24select=id&%24top=100&%24skiptoken=AbC%2Bd', `${BASE}?${S}&$top=100&$skiptoken=AbC%2Bd`, `${CHILD}?${S}&$top=100&$skiptoken=AbC%2Bd`],
    ["https://graph.microsoft.com/v1.0/me/mailFolders('AQMk')/childFolders?$skiptoken=t1", `${BASE}?${S}&$top=100&$skiptoken=t1`, `${CHILD}?${S}&$top=100&$skiptoken=t1`],
    ['https://graph.microsoft.com/v1.0/me/mailFolders?$skip=100', `${BASE}?${S}&$top=100&$skip=100`, `${CHILD}?${S}&$top=100&$skip=100`],
    ['https://graph.microsoft.com/v1.0/me/mailFolders?$skiptoken=a;b=c', `${BASE}?${S}&$top=100&$skiptoken=a%3Bb%3Dc`, `${CHILD}?${S}&$top=100&$skiptoken=a%3Bb%3Dc`],
    ['https://graph.microsoft.com/v1.0/me/mailFolders?$skiptoken=x&$skip=5', `${BASE}?${S}&$top=100&$skiptoken=x`, `${CHILD}?${S}&$top=100&$skiptoken=x`],
    ['https://graph.microsoft.com/v1.0/me/mailFolders?$skiptoken=first&$skiptoken=second', `${BASE}?${S}&$top=100&$skiptoken=first`, `${CHILD}?${S}&$top=100&$skiptoken=first`],
    ['https://graph.microsoft.com/v1.0/me/mailFolders?$top=100', null, null],
    ['https://graph.microsoft.com/v1.0/users/victim/mailFolders?$skiptoken=t', `${BASE}?${S}&$top=100&$skiptoken=t`, `${CHILD}?${S}&$top=100&$skiptoken=t`],
    ['https://evil.example/v1.0/me/mailFolders?$skiptoken=t', null, null],
    ['https://graph.microsoft.com.evil.example/v1.0/me/mailFolders?$skiptoken=t', null, null],
    ['http://graph.microsoft.com/v1.0/me/mailFolders?$skiptoken=t', null, null],
    ['not a url', null, null],
    ['/v1.0/me/mailFolders?$skiptoken=t', null, null],
    ['https://graph.microsoft.com:444/v1.0/me/mailFolders?$skiptoken=t', `${BASE}?${S}&$top=100&$skiptoken=t`, `${CHILD}?${S}&$top=100&$skiptoken=t`],
    ['https://GRAPH.microsoft.com/v1.0/me/mailFolders?$skiptoken=t', `${BASE}?${S}&$top=100&$skiptoken=t`, `${CHILD}?${S}&$top=100&$skiptoken=t`],
    // userinfo is ignored by the URL parser, as today's nextPath ignores it; it is never sent
    ['https://user:pass@graph.microsoft.com/v1.0/me/mailFolders?$skiptoken=t', `${BASE}?${S}&$top=100&$skiptoken=t`, `${CHILD}?${S}&$top=100&$skiptoken=t`],
    // an absolute URL inside the token is only a token: encoded, on our base
    ['https://graph.microsoft.com/v1.0/me/mailFolders?$skiptoken=https://evil.example/x?y=1', `${BASE}?${S}&$top=100&$skiptoken=https%3A%2F%2Fevil.example%2Fx%3Fy%3D1`, `${CHILD}?${S}&$top=100&$skiptoken=https%3A%2F%2Fevil.example%2Fx%3Fy%3D1`],
    // a fragment is not part of the query
    ['https://graph.microsoft.com/v1.0/me/mailFolders?$skiptoken=t#$skiptoken=evil', `${BASE}?${S}&$top=100&$skiptoken=t`, `${CHILD}?${S}&$top=100&$skiptoken=t`],
    ['https://graph.microsoft.com/v1.0/me/mailFolders#?$skiptoken=t', null, null],
    // control characters are encoded (the checker then refuses %00 in a query: fail closed)
    ['https://graph.microsoft.com/v1.0/me/mailFolders?$skiptoken=a%00b', `${BASE}?${S}&$top=100&$skiptoken=a%00b`, `${CHILD}?${S}&$top=100&$skiptoken=a%00b`],
    // percent-encoded separators stay encoded data; '+' is a space
    ['https://graph.microsoft.com/v1.0/me/mailFolders?$skiptoken=a%2Fb%26c%3Dd+e', `${BASE}?${S}&$top=100&$skiptoken=a%2Fb%26c%3Dd%20e`, `${CHILD}?${S}&$top=100&$skiptoken=a%2Fb%26c%3Dd%20e`],
    ['https://graph.microsoft.com/v1.0/me/mailFolders?%24skip=7', `${BASE}?${S}&$top=100&$skip=7`, `${CHILD}?${S}&$top=100&$skip=7`],
    ['https://graph.microsoft.com/v1.0/me/mailFolders?$skip=007', null, null],
    ['https://graph.microsoft.com/v1.0/me/mailFolders?$skip=1000000', null, null],
    ['https://graph.microsoft.com/v1.0/me/mailFolders?$skip=1%26$top=1', null, null],
    ['https://graph.microsoft.com/v1.0/me/mailFolders?$skiptoken=', `${BASE}?${S}&$top=100&$skiptoken=`, `${CHILD}?${S}&$top=100&$skiptoken=`],
    [undefined, null, null], [null, null, null], [42, null, null], [{ href: 'https://graph.microsoft.com/?$skip=1' }, null, null],
  ];

  it('rebuiltPagePath over the table: our base, our select and $top, the token encoded; anything else null', () => {
    for (const [link, onBase, onChild] of TABLE) {
      expect(G.rebuiltPagePath(BASE, link), String(link)).toBe(onBase);
      expect(G.rebuiltPagePath(CHILD, link), String(link)).toBe(onChild);
    }
  });

  it('an over-long token is rebuilt as is (the checker refuses the target past 8,191: C§18.2)', () => {
    const t = 'A'.repeat(9000);
    expect(G.rebuiltPagePath(BASE, `https://graph.microsoft.com/v1.0/me/mailFolders?$skiptoken=${t}`)).toBe(`${BASE}?${S}&$top=100&$skiptoken=${t}`);
  });

  it('over seeded random links: the result is null or starts with our base and the fixed query, and never contains the link\'s path', () => {
    const r = rng(97);
    for (let i = 0; i < 1500; i++) {
      const link = `https://graph.microsoft.com/${hostileString(r, 20)}?${r() < 0.5 ? '$skiptoken' : '%24skip'}=${hostileString(r, 20)}&${hostileString(r, 10)}`;
      const p = G.rebuiltPagePath(CHILD, link);
      if (p === null) continue;
      expect(p.startsWith(`${CHILD}?${S}&$top=100&$skip`)).toBe(true);
      const tail = p.slice(`${CHILD}?${S}&$top=100&`.length);
      expect(tail).toMatch(/^(?:\$skiptoken=[A-Za-z0-9\-_.!~*'()%]*|\$skip=[1-9]\d{0,5})$/);
    }
  });
});

describe('container locals (GATEWAY-CONTRACTS C§21.3, A-M12)', () => {
  it('id: for a printable id; ix: + b64url(UTF-8) otherwise when it fits; else null', () => {
    expect(G.listedLocal('AQMkInbox')).toBe('id:AQMkInbox');
    expect(G.listedLocal('x'.repeat(512))).toBe(`id:${'x'.repeat(512)}`);
    const r = rng(101);
    for (let i = 0; i < 500; i++) {
      const id = hostileString(r, 50);
      const local = G.listedLocal(id);
      if (/^[!-~]{1,512}$/.test(id)) { expect(local).toBe(`id:${id}`); continue; }
      let wellFormed = true;
      try { encodeURIComponent(id); } catch { wellFormed = false; }
      if (!wellFormed) { expect(local).toBeNull(); continue; }
      if (local === null) { expect(`ix:${'x'.repeat(Math.ceil((new TextEncoder().encode(id).length * 4) / 3))}`.length).toBeGreaterThan(1000); continue; }
      expect(local.startsWith('ix:')).toBe(true);
      expect(local).toMatch(/^[!-~]{1,1000}$/);
      expect(G.isFolderRef(local)).toBe(false);
      // ignoreBOM: a leading U+FEFF in the id is data (the default decoder would strip it)
      expect(new TextDecoder('utf-8', { ignoreBOM: true } as unknown as ConstructorParameters<typeof TextDecoder>[1]).decode(b64urlDecode(local.slice(3)))).toBe(id);
    }
    expect(G.listedLocal('')).toBe('ix:');
    expect(G.listedLocal(cp(0xe9).repeat(373))).toMatch(/^ix:/);        // 746 UTF-8 bytes → 995 + 3 characters
    expect(G.listedLocal(cp(0xe9).repeat(380))).toBeNull();             // 760 bytes → 1,014 characters
    expect(G.listedLocal('x'.repeat(513))).toMatch(/^ix:/);
    expect(G.listedLocal(`a${cp(0xd800)}b`)).toBeNull();
  });

  it('predicates are today\'s expressions', () => {
    const r = rng(103);
    for (let i = 0; i < 2000; i++) {
      const s = r() < 0.5 ? `${['st:', 'sk:', 'wk:', 'id:', ''][Math.floor(r() * 5)]}${hostileString(r, 12)}` : printableId(r, 0, 20);
      expect(G.isSkipToken(s)).toBe(T_SKIPTOKEN_RE.test(s));
      expect(G.isSkip(s)).toBe(T_SKIP_RE.test(s));
      expect(G.isFolderRef(s)).toBe(T_FOLDER_REF_RE.test(s));
      expect(G.isGraphId(s)).toBe(/^[!-~]{1,512}$/.test(s));
    }
    for (const v of [null, 1, {}, undefined]) expect([G.isSkipToken(v), G.isSkip(v), G.isFolderRef(v), G.isGraphId(v)]).toEqual([false, false, false, false]);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// Today's service (the frozen oracle) sends exactly the paths the helpers build

describe('the frozen oracle service sends the paths the helpers build', () => {
  beforeEach(() => forgetLinkedAccessTokens());

  async function oracleWorld(answer: (pathname: string, search: string) => Response) {
    const fake = new FakeLinked();
    const t = createTestDeps({ env: { ...LINKED_ENV }, fetch: fake.fetch });
    await linkDirect(t.env, t.state, fake, 'm365');
    fake.route('graph.microsoft.com', /^\/v1\.0\/me\/.+/, (r) => answer(r.url.pathname, r.url.search));
    const svc = createGraphMailService(t.deps, t.sctx);
    const graphPaths = (): string[] => t.egressCalls.filter((c) => c.kind === 'linked' && c.detail.startsWith('graph ')).map((c) => c.detail.slice(6));
    return { svc, graphPaths };
  }

  it('searches: the messages-list path equals searchPath for seeded random searches (role folder and path folder)', async () => {
    const r = rng(107);
    for (let i = 0; i < 12; i++) {
      const folderId = i % 2 === 0 ? null : `AQMk${printableId(r, 2, 10).replace(/[/?#%\\]/g, 'x')}`;
      const { svc, graphPaths } = await oracleWorld((pathname) => {
        if (pathname === '/v1.0/me/mailFolders/inbox') return json(200, { id: 'AQMkInbox', displayName: 'Inbox' });
        if (pathname === '/v1.0/me/mailFolders') return json(200, { value: [{ id: folderId ?? 'AQMkOther', displayName: 'Projects', childFolderCount: 0 }] });
        return json(200, { value: [] });
      });
      const q: Record<string, unknown> = { folder: folderId === null ? 'inbox' : 'projects', limit: 1 + Math.floor(r() * 50), includeSnippets: r() < 0.5 };
      if (r() < 0.5) q.unreadOnly = true;
      if (r() < 0.5) q.flaggedOnly = true;
      for (const k of ['from', 'to', 'subject', 'text']) if (r() < 0.4) q[k] = hostileString(r, 40).replace(/[\u0000-\u001f\u007f-\u009f\uD800-\uDFFF]/g, '').slice(0, 200);
      if (r() < 0.4) q.since = '2026-11-01';
      if (r() < 0.4) q.before = '2026-12-01';
      await svc.search(q as never);
      const sent = graphPaths();
      const a: SearchArgs = { folder: String(q.folder), unreadOnly: q.unreadOnly === true, flaggedOnly: q.flaggedOnly === true, limit: q.limit as number, includeSnippets: q.includeSnippets as boolean };
      for (const k of ['from', 'to', 'subject', 'text'] as const) { const v = (q[k] as string | undefined)?.trim(); if (v !== undefined && v.length > 0) a[k] = v; }
      if (q.since !== undefined) a.since = q.since as string;
      if (q.before !== undefined) a.before = q.before as string;
      const urlPart = folderId === null ? 'inbox' : G.folderUrlPart(folderId);
      expect(sent.at(-1)).toBe(G.searchPath(urlPart, a, null).path);
      expect(sent.at(0)).toBe(folderId === null ? G.wellKnownPath('inbox') : G.folderPagePath(G.FOLDERS_BASE));
    }
  });

  it('a listing and a read: the oracle\'s paths equal the builders\' (root, six well-knowns, children; meta, folder, $value)', async () => {
    const { svc, graphPaths } = await oracleWorld((pathname) => {
      if (pathname === '/v1.0/me/mailFolders') return json(200, { value: [{ id: 'A/B+C', displayName: 'Inbox', childFolderCount: 1 }] });
      if (pathname.endsWith('/childFolders')) return json(200, { value: [] });
      if (pathname.endsWith('/$value')) return new Response('Subject: x\r\n\r\nbody');
      if (pathname.startsWith('/v1.0/me/messages/')) return json(200, { id: 'm', parentFolderId: 'P=1' });
      if (/^\/v1\.0\/me\/mailFolders\/[a-z]+$/.test(pathname)) return json(404, {});
      return json(200, { displayName: 'Inbox' });
    });
    await svc.listFolders();
    expect(graphPaths()).toEqual([
      G.folderPagePath(G.FOLDERS_BASE), ...G.GRAPH_ROLES.map((r) => G.wellKnownPath(G.wellKnownName(r)!)), G.folderPagePath(G.childFoldersBase('A/B+C')),
    ]);
    const before = graphPaths().length;
    const { encodeM365MessageId } = await import('../../../src/core/ids');
    await svc.get(encodeM365MessageId('AAMk/q=='), { maxChars: 5000 });
    expect(graphPaths().slice(before)).toEqual([G.messageMetaPath('AAMk/q=='), G.folderGetPath('P=1'), G.messageRawPath('AAMk/q==')]);
  });
});
