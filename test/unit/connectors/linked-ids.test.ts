// D4c-mail-3 amendment A-M12 (GATEWAY-CONTRACTS C§21.3): the LocalId forms of the two linked connectors, fixed now because the next tool
// surface emits them inside v2 ids, and tied here to TODAY's code over a large seeded random space of provider ids:
//   graph-mail message   = the Graph id as Graph returned it; today's id is `mo1.` + b64url(local) (src/core/ids.ts
//                          encodeM365MessageId / decodeM365MessageId), and the v2 id `m2.m365.<b64url(local)>` maps to it
//                          (src/gateway/ids.ts, the input-only decoder);
//   graph-mail container = today's cursor folder reference: `wk:<well-known name>` or `id:<Graph folder id>`
//                          (src/linked/graph.ts resolveFolder, FOLDER_REF_RE), carried byte for byte by today's cursor
//                          (encodeCursor / decodeCursor, kind 'graph'); a folder id outside /^[!-~]{1,512}$/ gets
//                          `ix:` + b64url(UTF-8 id) when that is a LocalId, else none;
//   gmail-mail message   = the hex id; today's id is `mg1.` + local, and `m2.gmail.<b64url(local)>` maps to it;
//   gmail-mail container = the label id or `*` (All Mail): today's cursor `f` (src/linked/gmail.ts search, kind 'gmail').
//
// The mapping functions below are the connectors' own: the protocol modules' isGraphId and listedLocal
// (src/protocols/mailrest/graph.ts) and isGmailId and isLabelId (src/protocols/mailrest/gmail.ts), the functions both
// connectors build their locals with. Two forms the connectors write inline are restated: `wk:` + the well-known name
// (the Graph connector's roleContainer) and `*` for All Mail (the Gmail connector's ALL_MAIL_LOCAL). For the empty folder
// id the connectors answer `ix:` (the empty id's `ix:` form fits; C§21.3, A-M12), so that case expects `ix:`.
// The private regular expressions and the spellings of the reference forms are read from source text (not restated), so
// a change there turns this red. S2 retired the frozen copies of the old services this text was first read from; it is
// now the live protocol modules (src/protocols/mailrest/graph.ts and gmail.ts, which moved those expressions unchanged)
// and the live connectors. S2 adds the Gmail archive container's local, `~archive`, which is no label id, no cursor
// folder of either provider and never a search target.
import { describe, expect, it } from 'vitest';
import { b64urlDecode, b64urlEncode } from '../../../src/core/crypto';
import {
  decodeCursor, decodeGmailMessageId, decodeM365MessageId, encodeCursor, encodeGmailMessageId, encodeM365MessageId,
} from '../../../src/core/ids';
import { decodeGlobalId, legacyMessageIdFromV2 } from '../../../src/gateway/ids';
import { isLocalId } from '../../../src/gateway/kit';
import { GRAPH_ROLE_FOLDERS } from '../../../src/categories/mail/entry';
import { ALL_MAIL, GMAIL_ROLE_LABELS } from '../../../src/categories/mail/entry';
import { isGmailId, isLabelId } from '../../../src/protocols/mailrest/gmail';
import { isGraphId, listedLocal } from '../../../src/protocols/mailrest/graph';

// ---------------------------------------------------------------------------------------------------------------------
// The private rules, read from the live modules that hold them (see the header for why)

const SOURCES: Record<string, string> = {
  ...import.meta.glob('/src/protocols/mailrest/graph.ts', { query: '?raw', import: 'default', eager: true }),
  ...import.meta.glob('/src/protocols/mailrest/gmail.ts', { query: '?raw', import: 'default', eager: true }),
  ...import.meta.glob('/src/connectors/graph-mail/index.ts', { query: '?raw', import: 'default', eager: true }),
  ...import.meta.glob('/src/connectors/gmail-mail/index.ts', { query: '?raw', import: 'default', eager: true }),
  ...import.meta.glob('/src/core/ids.ts', { query: '?raw', import: 'default', eager: true }),
} as Record<string, string>;
function privateRegExp(file: string, name: string): RegExp {
  const m = new RegExp(`const ${name} = /(.+)/([a-z]*);`).exec(SOURCES[file] ?? '');
  if (m === null) throw new Error(`${name} not found in ${file}`);
  return new RegExp(m[1]!, m[2]);
}
const FOLDER_REF_RE = privateRegExp('/src/protocols/mailrest/graph.ts', 'FOLDER_REF_RE');
const GRAPH_ID_RE = privateRegExp('/src/core/ids.ts', 'GRAPH_ID_RE');
const GMAIL_ID_RE = privateRegExp('/src/protocols/mailrest/gmail.ts', 'GMAIL_ID_RE');
const LABEL_ID_RE = privateRegExp('/src/protocols/mailrest/gmail.ts', 'LABEL_ID_RE');

// ---------------------------------------------------------------------------------------------------------------------
// The connectors' mapping functions

/** graph-mail message LocalId: the Graph id itself when the connector accepts it (isGraphId); else none. */
function graphMessageLocal(graphId: string): string | null {
  return isGraphId(graphId) ? graphId : null;
}
/** graph-mail container LocalId: `wk:<name>` for a well-known folder (the connector's roleContainer writes it inline);
 *  else the connector's listedLocal: `id:<id>` for an id in [!-~]{1,512}, `ix:` + b64url(UTF-8 id) when that fits, else
 *  null (left out of listings). */
function graphContainerLocal(f: { readonly wellKnown: string } | { readonly id: string }): string | null {
  return 'wellKnown' in f ? `wk:${f.wellKnown}` : listedLocal(f.id);
}
/** gmail-mail message LocalId: the hex id, when the connector accepts it (isGmailId). */
function gmailMessageLocal(hex: string): string | null {
  return isGmailId(hex) ? hex : null;
}
/** gmail-mail container LocalId: the label id when the connector accepts it (isLabelId), or `*` for All Mail (labelId
 *  null; the connector's ALL_MAIL_LOCAL). */
function gmailContainerLocal(labelId: string | null): string | null {
  if (labelId === null) return '*';
  return isLabelId(labelId) ? labelId : null;
}
/** The v2 message id the next tool surface will emit for a local id of `account`. */
const v2Message = (account: 'm365' | 'gmail', local: string): string => `m2.${account}.${b64urlEncode(local)}`;

// ---------------------------------------------------------------------------------------------------------------------
// A seeded generator (mulberry32), so every run sees the same space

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
const PRINTABLE = Array.from({ length: 0x7e - 0x21 + 1 }, (_, i) => String.fromCharCode(0x21 + i)).join('');
const HEX = '0123456789abcdef';
const LABEL_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-';
/** Lengths biased to the edges: 1..8, the cap's neighbourhood, and uniform in between. */
function length(r: () => number, min: number, max: number): number {
  const x = r();
  if (x < 0.25) return min + Math.floor(r() * Math.min(8, max - min + 1));
  if (x < 0.4) return Math.max(min, max - Math.floor(r() * 4));
  return min + Math.floor(r() * (max - min + 1));
}
function word(r: () => number, alphabet: string, n: number): string {
  let s = '';
  for (let i = 0; i < n; i++) s += alphabet[Math.floor(r() * alphabet.length)]!;
  return s;
}
/** Graph-like ids: base64-ish with the characters Graph is known to use, plus the whole printable range at random. */
function graphId(r: () => number): string {
  const n = length(r, 1, 512);
  return r() < 0.5 ? word(r, PRINTABLE, n) : word(r, 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=/+', n);
}

const N = 20_000;
const QH = '0123456789abcdef';

describe('A-M12: graph-mail message LocalIds are the Graph ids, and today\'s `mo1.` ids and the v2 decoder agree byte for byte', () => {
  it(`${N} seeded ids over [!-~]{1,512} (and the edge characters / + = % \\ . ' ( ) * ! ~ with a leading dot)`, () => {
    const r = rng(0x5eed_0001);
    const edge = ['/', '+', '=', '%', '\\', '.', "'", '(', ')', '*', '!', '~'].map((c) => `.${c}AAMkAGI2${c}`);
    let encodable = 0;
    let short = 0;
    for (const id of [...edge, ...Array.from({ length: N }, () => graphId(r))]) {
      expect(GRAPH_ID_RE.test(id)).toBe(true);
      const local = graphMessageLocal(id);
      expect(local).toBe(id);
      // Today: ids whose base64url is shorter than 8 characters (1 to 5 bytes) have no `mo1.` id at all.
      let legacy: string | null;
      try { legacy = encodeM365MessageId(id); } catch { legacy = null; }
      const viaV2 = legacyMessageIdFromV2(v2Message('m365', local!), 'any');
      expect(viaV2, id).toBe(legacy);
      if (legacy === null) {
        short++;
        expect(id.length).toBeLessThanOrEqual(5);
        expect(decodeGlobalId(v2Message('m365', local!))).toBeNull();
        continue;
      }
      encodable++;
      expect(legacy).toBe(`mo1.${b64urlEncode(local!)}`);
      expect(decodeM365MessageId(legacy)).toBe(local);
      expect(decodeGlobalId(v2Message('m365', local!))).toEqual({ kind: 'message', account: 'm365', local });
      // The iCloud-only scope never maps a work-account id.
      expect(legacyMessageIdFromV2(v2Message('m365', local!), 'icloud')).toBeNull();
    }
    // A quarter of the generated lengths are 1 to 8 characters, so about one id in six is too short for today's encoder.
    expect(encodable).toBeGreaterThan(N * 0.75);
    expect(short).toBeGreaterThan(100);
  }, 60_000); // CPU-bound (~2 s alone): its own budget so the full parallel suite cannot push it past vitest's 5 s default

  it('a value outside the Graph id domain has no message LocalId, no `mo1.` id and no v2 mapping', () => {
    for (const bad of ['', 'a b c d e f', `AAMk${String.fromCharCode(0xe9)}GI2xx`, 'x'.repeat(513), `AAMkAGI2${String.fromCharCode(0x7f)}`]) {
      expect(graphMessageLocal(bad)).toBeNull();
      expect(() => encodeM365MessageId(bad)).toThrow();
      expect(legacyMessageIdFromV2(v2Message('m365', bad), 'any')).toBeNull();
    }
  });
});

describe('A-M12: gmail-mail message LocalIds are the hex ids, and today\'s `mg1.` ids and the v2 decoder agree byte for byte', () => {
  it(`${N} seeded hex ids of 6 to 32 digits, and the forms around them`, () => {
    const r = rng(0x5eed_0002);
    for (let i = 0; i < N; i++) {
      const hex = word(r, HEX, length(r, 6, 32));
      expect(GMAIL_ID_RE.test(hex)).toBe(true);
      const local = gmailMessageLocal(hex);
      expect(local).toBe(hex);
      const legacy = encodeGmailMessageId(hex);
      expect(legacy).toBe(`mg1.${local}`);
      expect(decodeGmailMessageId(legacy)).toBe(local);
      expect(legacyMessageIdFromV2(v2Message('gmail', local!), 'any')).toBe(legacy);
      expect(decodeGlobalId(v2Message('gmail', local!))).toEqual({ kind: 'message', account: 'gmail', local });
    }
    for (const bad of ['abcde', 'a'.repeat(33), 'ABCDEF', 'abcdeg', '']) {
      expect(gmailMessageLocal(bad)).toBeNull();
      expect(legacyMessageIdFromV2(v2Message('gmail', bad), 'any')).toBeNull();
    }
  });
});

describe('A-M12: graph-mail container LocalIds are today\'s cursor folder references', () => {
  it('the well-known folders: `wk:` + today\'s GRAPH_ROLE_FOLDERS name, a valid FOLDER_REF and carried by today\'s cursor unchanged', () => {
    expect(Object.values(GRAPH_ROLE_FOLDERS).sort()).toEqual(['archive', 'deleteditems', 'drafts', 'inbox', 'junkemail', 'sentitems']);
    for (const name of Object.values(GRAPH_ROLE_FOLDERS)) {
      const local = graphContainerLocal({ wellKnown: name })!;
      expect(local).toBe(`wk:${name}`);
      expect(FOLDER_REF_RE.test(local)).toBe(true);
      expect(isLocalId(local)).toBe(true);
      expect(decodeCursor(encodeCursor({ k: 'graph', q: QH, f: local, t: 'sk:50' }), 'graph', QH).f).toBe(local);
    }
  });

  it(`${N} seeded folder ids in [!-~]{1,512}: \`id:\` + the id, a valid FOLDER_REF, a LocalId, carried by today's cursor byte for byte`, () => {
    const r = rng(0x5eed_0003);
    for (let i = 0; i < N; i++) {
      const id = graphId(r);
      const local = graphContainerLocal({ id })!;
      expect(local).toBe(`id:${id}`);
      expect(FOLDER_REF_RE.test(local), id).toBe(true);
      expect(isLocalId(local)).toBe(true);
      const c = decodeCursor(encodeCursor({ k: 'graph', q: QH, f: local, t: 'st:a%2Fb' }), 'graph', QH);
      expect(c.f).toBe(local);
    }
  });

  it('a folder id outside [!-~]{1,512} gets `ix:` + b64url(UTF-8 id) when that is a LocalId (never a FOLDER_REF), else none', () => {
    const r = rng(0x5eed_0004);
    let ix = 0;
    let none = 0;
    const odd = [' ', String.fromCharCode(0xe9), String.fromCodePoint(0x1f600), String.fromCharCode(0x09), String.fromCharCode(0x7f)];
    for (let i = 0; i < 2_000; i++) {
      const n = length(r, 1, 900);
      const id = r() < 0.3 ? word(r, PRINTABLE, 513 + Math.floor(r() * 400)) : `${word(r, PRINTABLE, n)}${odd[i % odd.length]}`;
      const local = graphContainerLocal({ id });
      if (local === null) {
        none++;
        expect(`ix:${b64urlEncode(id)}`.length).toBeGreaterThan(1000);
        continue;
      }
      ix++;
      expect(local.startsWith('ix:')).toBe(true);
      expect(isLocalId(local)).toBe(true);
      expect(FOLDER_REF_RE.test(local)).toBe(false);
      expect(new TextDecoder().decode(b64urlDecode(local.slice(3)))).toBe(id);
    }
    expect(ix).toBeGreaterThan(100);
    expect(none).toBeGreaterThan(10);
    expect(graphContainerLocal({ id: '' })).toBe('ix:');
  });
});

describe('A-M12: gmail-mail container LocalIds are today\'s cursor `f`', () => {
  it(`${N} seeded label ids, today's role labels and All Mail (\`*\`), each carried by today's cursor byte for byte`, () => {
    const r = rng(0x5eed_0005);
    const labels = [...Object.values(GMAIL_ROLE_LABELS) as string[], ...Array.from({ length: N }, () => word(r, LABEL_CHARS, length(r, 1, 128)))];
    for (const id of labels) {
      expect(LABEL_ID_RE.test(id), id).toBe(true);
      const local = gmailContainerLocal(id)!;
      expect(local).toBe(id);
      expect(isLocalId(local)).toBe(true);
      expect(decodeCursor(encodeCursor({ k: 'gmail', q: QH, f: local, t: 'CAoQAA' }), 'gmail', QH).f).toBe(local);
    }
    expect(ALL_MAIL).toBe('All Mail');
    const all = gmailContainerLocal(null)!;
    expect(all).toBe('*');
    expect(LABEL_ID_RE.test(all)).toBe(false);
    expect(decodeCursor(encodeCursor({ k: 'gmail', q: QH, f: all, t: 'CAoQAA' }), 'gmail', QH).f).toBe('*');
  });

  it('the connectors spell the references this way (source pins: the `wk:` / `id:` locals and the `*` of All Mail)', () => {
    expect(SOURCES['/src/connectors/graph-mail/index.ts']).toContain('local: asLocal(`wk:${wk}`)');
    expect(SOURCES['/src/protocols/mailrest/graph.ts']).toContain('return isGraphId(folderId) ? `id:${folderId}` : indexLocal(folderId);');
    expect(SOURCES['/src/protocols/mailrest/graph.ts']).toContain('const FOLDER_REF_RE = /^(?:wk:[a-z]{4,12}|id:[!-~]{1,512})$/;');
    expect(SOURCES['/src/connectors/gmail-mail/index.ts']).toContain("const ALL_MAIL_LOCAL = '*';");
    expect(SOURCES['/src/protocols/mailrest/gmail.ts']).toContain('const GMAIL_ID_RE = /^[0-9a-f]{6,32}$/;');
    expect(SOURCES['/src/protocols/mailrest/gmail.ts']).toContain('const LABEL_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;');
  });

  it('S2: the Gmail archive container `~archive` is a LocalId, no label id, no Graph folder reference, and spelled so in the connector', () => {
    expect(SOURCES['/src/connectors/gmail-mail/index.ts']).toContain("const ARCHIVE_LOCAL = '~archive';");
    expect(isLocalId('~archive')).toBe(true);
    expect(LABEL_ID_RE.test('~archive')).toBe(false);
    expect(isLabelId('~archive')).toBe(false);
    expect(FOLDER_REF_RE.test('~archive')).toBe(false);
    expect(gmailContainerLocal('~archive')).toBeNull();
  });
});
