// Pins the frozen oracles of the two linked mail services (test/oracle/linked-graph-head.ts, test/oracle/linked-gmail-head.ts)
// to the bytes of src/linked/graph.ts and src/linked/gmail.ts at commit 20dd784, the last versions before they became facades.
// The linked comparison tests use the copies as 'today'; they are only as good as the copies are exact. So, for each copy:
// strip its header, undo its relative import specifier change, and the sha256 of what is left must be the one written below
// (computed from `git show 20dd784:<path>` when the copy was frozen). Any edit of a copy's body fails this file. Also pinned:
// the change is limited to import specifiers, each copy exports the names of the live module (so a comparison test can
// address both through one interface), each copy can be driven over the fake provider, and no file under src/ imports
// anything under test/ (the copies are test code, never product code).
import { beforeEach, describe, expect, it } from 'vitest';
import { forgetLinkedAccessTokens } from '../../../src/linked/access';
import { ALL_MAIL, createGmailMailEntry, createGraphMailEntry, GMAIL_ROLE_LABELS, GRAPH_FOLDERS_MAX, GRAPH_ROLE_FOLDERS } from '../../../src/categories/mail/entry';
import * as oracleGmail from '../../oracle/linked-gmail-head';
import * as oracleGraph from '../../oracle/linked-graph-head';
import { FakeLinked, json, LINKED_ENV, linkDirect } from '../../fakes/fake-linked';
import { createTestDeps } from '../../fakes/test-deps';
import { importsOf, resolveSpec, SRC_FILES, stripSource } from '../../security/scan-lib';

interface Pin {
  readonly name: 'graph' | 'gmail';
  readonly raw: string;
  /** sha256 of `git show 20dd784:src/linked/<name>.ts`. */
  readonly sha256: string;
  readonly bytes: number;
  readonly lines: number;
  readonly imports: number;
  readonly exports: readonly string[];
}

// D6c: the two facade modules (src/linked/graph.ts, src/linked/gmail.ts) are deleted. The live code offers the same names
// from src/categories/mail/entry.ts, the factories under their entry names; this object is the facades' export surface.
const liveGraph = { GRAPH_FOLDERS_MAX, GRAPH_ROLE_FOLDERS, createGraphMailService: createGraphMailEntry };
const liveGmail = { ALL_MAIL, GMAIL_ROLE_LABELS, createGmailMailService: createGmailMailEntry };

const RAW = import.meta.glob('/test/oracle/linked-*-head.ts', { query: '?raw', import: 'default', eager: true });
const rawOf = (n: string): string => RAW[`/test/oracle/linked-${n}-head.ts`] as string;

const PINS: readonly Pin[] = [
  {
    name: 'graph', raw: rawOf('graph'), bytes: 19_199, lines: 344, imports: 11, exports: ['GRAPH_FOLDERS_MAX', 'GRAPH_ROLE_FOLDERS', 'createGraphMailService'],
    sha256: '8479367fca8a8658138ddc515dcb992e0f15c6377b4bc78c764e0a3b83f9b6a3',
  },
  {
    name: 'gmail', raw: rawOf('gmail'), bytes: 16_368, lines: 289, imports: 10, exports: ['ALL_MAIL', 'GMAIL_ROLE_LABELS', 'createGmailMailService'],
    sha256: 'ce5d3c11762f36fa7ff528a229e969979a4d5da11fc44e3b6ff98b082bc351ca',
  },
];

const marker = (n: string): string => `// ===== end of the oracle header; below: src/linked/${n}.ts at 20dd784, byte for byte except relative import specifiers =====\n`;

/** A copy without its header: everything after the one end-of-header marker line. */
function body(p: Pin, raw: string = p.raw): string {
  const m = marker(p.name);
  const at = raw.indexOf(m);
  expect(at).toBeGreaterThan(0);
  expect(raw.indexOf(m, at + 1)).toBe(-1);
  return raw.slice(at + m.length);
}

/** Undoes the specifier change: '../../src/X' → '../X'. */
function restore(b: string): string {
  return b.replace(/from '\.\.\/\.\.\/src\//g, "from '../");
}

async function sha256Hex(s: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)));
  return [...d].map((b) => b.toString(16).padStart(2, '0')).join('');
}

describe.each(PINS)('the frozen oracle of the linked $name service (test/oracle/linked-$name-head.ts)', (p) => {
  it(`is src/linked/${p.name}.ts at 20dd784, byte for byte, once its header is stripped and its specifiers restored`, async () => {
    expect(typeof p.raw).toBe('string');
    const restored = restore(body(p));
    expect(new TextEncoder().encode(restored).byteLength).toBe(p.bytes);
    expect(restored.split('\n').length - 1).toBe(p.lines);
    expect(await sha256Hex(restored)).toBe(p.sha256);
  });

  it(`differs from that file only in its ${p.imports} relative import specifiers, each re-rooted from src/linked/ to test/oracle/`, () => {
    const now = body(p).split('\n');
    const then = restore(body(p)).split('\n');
    expect(now.length).toBe(then.length);
    const changed: string[] = [];
    for (let i = 0; i < now.length; i++) {
      const a = now[i]!;
      const b = then[i]!;
      if (a === b) continue;
      // Only the specifier of an import statement changed (a one-line import, or the closing line of a multi-line one).
      expect(a, a).toMatch(/^(?:import\b.*|\}) from '\.\.\/\.\.\/src\/[\w/.-]+';$/);
      expect(b, b).toMatch(/^(?:import\b.*|\}) from '\.\.\/[\w/.-]+';$/);
      expect(a.replace(/from '[^']*';$/, '')).toBe(b.replace(/from '[^']*';$/, ''));
      const sa = /from '([^']*)';$/.exec(a)![1]!;
      const sb = /from '([^']*)';$/.exec(b)![1]!;
      expect(sa).toBe(`../../src/${sb.slice(3)}`);
      changed.push(sb);
    }
    const relativeImports = [...restore(body(p)).matchAll(/ from '(\.{1,2}\/[^']*)';$/gm)].map((m) => m[1]);
    expect(changed).toEqual(relativeImports);
    expect(changed.length).toBe(p.imports);
  });

  it('fails on any edit of its body (the pin is not vacuous)', async () => {
    const b = body(p);
    const edits = [
      b.replace("import { BridgeError } from '../../src/core/errors';", "import { BridgeError } from '../../src/core/errors'; "),
      b.replace(/(export const \w+ = [\d']+)/, '$1 + 0'),
      b.replace(/\blimit\b/, 'limit '),
      `${b} `,
      b.replace('\n', '\r\n'),
      b.replace('await ', 'await  '),
      b.replace(/throw new BridgeError/, 'return new BridgeError'),
    ];
    for (const edited of edits) {
      expect(edited).not.toBe(b);
      expect(await sha256Hex(restore(edited))).not.toBe(p.sha256);
    }
  });
});

describe('the exported names of the copies and of the live modules', () => {
  it('are the same for the Graph service, pinned literally', () => {
    expect(Object.keys(oracleGraph).sort()).toEqual(['GRAPH_FOLDERS_MAX', 'GRAPH_ROLE_FOLDERS', 'createGraphMailService']);
    expect(Object.keys(liveGraph).sort()).toEqual(Object.keys(oracleGraph).sort());
    expect(oracleGraph.GRAPH_FOLDERS_MAX).toBe(1_000);
    expect(oracleGraph.GRAPH_ROLE_FOLDERS).toEqual(liveGraph.GRAPH_ROLE_FOLDERS);
    expect(typeof oracleGraph.createGraphMailService).toBe('function');
  });

  it('are the same for the Gmail service, pinned literally', () => {
    expect(Object.keys(oracleGmail).sort()).toEqual(['ALL_MAIL', 'GMAIL_ROLE_LABELS', 'createGmailMailService']);
    expect(Object.keys(liveGmail).sort()).toEqual(Object.keys(oracleGmail).sort());
    expect(oracleGmail.ALL_MAIL).toBe('All Mail');
    expect(oracleGmail.GMAIL_ROLE_LABELS).toEqual(liveGmail.GMAIL_ROLE_LABELS);
    expect(typeof oracleGmail.createGmailMailService).toBe('function');
  });

  it('match each copy\'s pin entry', () => {
    expect(PINS.map((p) => [...p.exports])).toEqual([Object.keys(oracleGraph).sort(), Object.keys(oracleGmail).sort()]);
  });
});

describe('the copies can be driven over the fake provider, with the live modules\' results', () => {
  beforeEach(() => forgetLinkedAccessTokens());

  const INBOX_ID = 'AQMkInboxFolderId';
  function graphWorld(): FakeLinked {
    return new FakeLinked()
      .route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders\/(inbox|sentitems|drafts|deleteditems|junkemail|archive)$/, (r) => {
        const wk: Record<string, [string, string]> = {
          inbox: [INBOX_ID, 'Inbox'], sentitems: ['AQMkSent', 'Sent Items'], drafts: ['AQMkDrafts', 'Drafts'],
          deleteditems: ['AQMkDeleted', 'Deleted Items'], junkemail: ['AQMkJunk', 'Junk Email'], archive: ['AQMkArchive', 'Archive'],
        };
        const [id, displayName] = wk[r.url.pathname.split('/').pop()!]!;
        return json(200, { id, displayName });
      })
      .route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders$/, () => json(200, {
        value: [
          { id: INBOX_ID, displayName: 'Inbox', totalItemCount: 12, unreadItemCount: 3, childFolderCount: 1 },
          { id: 'AQMkSent', displayName: 'Sent Items', totalItemCount: 4, unreadItemCount: 0, childFolderCount: 0 },
          { id: 'AQMkProjects', displayName: 'Projects', totalItemCount: 7, unreadItemCount: 1, childFolderCount: 0 },
        ],
      }))
      .route('graph.microsoft.com', new RegExp(`^/v1\\.0/me/mailFolders/${INBOX_ID}/childFolders$`), () => json(200, {
        value: [{ id: 'AQMkClients', displayName: 'Clients', totalItemCount: 2, unreadItemCount: 2, childFolderCount: 0 }],
      }));
  }

  function gmailWorld(): FakeLinked {
    return new FakeLinked()
      .route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/labels$/, () => json(200, {
        labels: [
          { id: 'INBOX', name: 'INBOX', type: 'system' }, { id: 'SENT', name: 'SENT', type: 'system' }, { id: 'UNREAD', name: 'UNREAD', type: 'system' },
          { id: 'CATEGORY_PROMOTIONS', name: 'CATEGORY_PROMOTIONS', type: 'system' }, { id: 'SPAM', name: 'SPAM', type: 'system' },
          { id: 'Label_7', name: 'Clients/Acme', type: 'user' }, { id: '../evil', name: 'bad id', type: 'user' },
        ],
      }))
      .route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/labels\/[^/]+$/, (r) => {
        const id = decodeURIComponent(r.url.pathname.split('/').pop()!);
        return json(200, { id, messagesTotal: id === 'INBOX' ? 40 : 3, messagesUnread: id === 'INBOX' ? 5 : 0 });
      });
  }

  /** One list-folders call against a fresh fake world: the way the linked unit tests construct the service. */
  async function listFolders(provider: 'm365' | 'gmail', world: () => FakeLinked, make: (t: ReturnType<typeof createTestDeps>) => { listFolders(): Promise<unknown> }): Promise<unknown> {
    forgetLinkedAccessTokens();
    const fake = world();
    const t = createTestDeps({ env: { ...LINKED_ENV }, fetch: fake.fetch });
    await linkDirect(t.env, t.state, fake, provider);
    return make(t).listFolders();
  }

  it('the Graph copy lists the same folders as the live module, over the same fake', async () => {
    const today = await listFolders('m365', graphWorld, (t) => oracleGraph.createGraphMailService(t.deps, t.sctx));
    expect(today).toEqual([
      { name: 'Inbox', role: 'inbox', messages: 12, unseen: 3 },
      { name: 'Sent Items', role: 'sent', messages: 4, unseen: 0 },
      { name: 'Projects', role: null, messages: 7, unseen: 1 },
      { name: 'Inbox/Clients', role: null, messages: 2, unseen: 2 },
    ]);
    expect(await listFolders('m365', graphWorld, (t) => liveGraph.createGraphMailService(t.deps, t.sctx))).toEqual(today);
  });

  it('the Gmail copy lists the same folders as the live module, over the same fake', async () => {
    const today = await listFolders('gmail', gmailWorld, (t) => oracleGmail.createGmailMailService(t.deps, t.sctx));
    expect(today).toEqual([
      { name: 'INBOX', role: 'inbox', messages: 40, unseen: 5 },
      { name: 'SENT', role: 'sent', messages: 3, unseen: 0 },
      { name: 'SPAM', role: 'junk', messages: 3, unseen: 0 },
      { name: 'Clients/Acme', role: null, messages: 3, unseen: 0 },
      { name: 'All Mail', role: null, messages: null, unseen: null },
    ]);
    expect(await listFolders('gmail', gmailWorld, (t) => liveGmail.createGmailMailService(t.deps, t.sctx))).toEqual(today);
  });
});

describe('the copies are test code', () => {
  it('no file under src/ imports anything under test/', () => {
    const into = (file: string, src: string): string[] => importsOf(stripSource(src).noComments)
      .filter((r) => r.spec.startsWith('.') && resolveSpec(file, r.spec).startsWith('test/'))
      .map((r) => `${file} -> ${r.spec}`);
    // The check sees such an import (not vacuous) ...
    expect(into('src/linked/graph.ts', "import { createGraphMailService } from '../../test/oracle/linked-graph-head';")).toHaveLength(1);
    expect(into('src/linked/x.ts', "export { createGmailMailService } from '../../test/oracle/linked-gmail-head';")).toHaveLength(1);
    // ... and no file under src/ has one.
    const found: string[] = [];
    for (const [file, src] of SRC_FILES) found.push(...into(file, src));
    expect(SRC_FILES.size).toBeGreaterThan(100);
    expect(found).toEqual([]);
  });
});
