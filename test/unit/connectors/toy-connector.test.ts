// The P5a doc test's toy connector (test/fixtures/toy-connector/): a read-only REST mail connector for "Quillpost", an
// imaginary API on api.quillpost.example, written from docs/CONNECTORS.md and the files it names, and run the way the
// guide's testing section says (§10.6, after test/unit/connectors/_template.test.ts):
//  1. its own scripted API (QuillpostApi, over the stock suite's Graph fixture data, so the cases see real folders and
//     messages), the mail suite minus a pinned SKIPPED table with a reason per case, plus the toy's own cases;
//  2. the connector source rules over its two files (scanned under the connector path they would have in src/connectors/:
//     the rules skip any file outside it, so only C0, "not a registered connector directory", may fire);
//  3. it is not registered and nothing in src/ imports it.
//
// To run only this file:  pnpm exec vitest run test/unit/connectors/toy-connector.test.ts
import { describe, expect, it } from 'vitest';
import {
  coreMessageSize, HTTP_ERROR_BODY_CANARY, mailConformance, MAIL_HTTP_FIXTURES, type MailCoreMessageSeed, type MailHttpRequestRecord,
  type MailWorldSeedCore,
} from '../../../src/categories/mail/conformance';
import type { LinkedHttpResponse } from '../../../src/core/egress';
import type { ConformanceCase, ConformanceSuite, LocalId } from '../../../src/gateway/contract';
import { BridgeError } from '../../../src/gateway/kit';
import { CONNECTORS, CONNECTOR_DECLS } from '../../../src/gateway/registry';
import { toyMailConnector } from '../../fixtures/toy-connector/index';
import { toyMailManifest } from '../../fixtures/toy-connector/manifest';
import { conformanceTarget, conformanceVerdicts, registeredCases, runConformance, type KitTarget } from '../../kit/conformance';
import { ScriptedHttpServer } from '../../kit/fake-http';
import { connectorImportTargets, connectorRulesAll, runRule, SRC_FILES } from '../../security/scan-lib';

// ---------------------------------------------------------------------------------------------------------------------
// The stock cases the toy cannot run, each with its reason

const GMAIL_PINNED = 'pins the scripted Gmail API (its paths, label routes and answers); Quillpost is another API';
const READ_ONLY_TOY = 'writes, or reads the original of a reply, which a read-only connector (no update, saveDraft or threadRef; no mail.update.move or mail.draft capability) does not do';
const LINKED_MAPPING = 'expects linkedStatusError (gmail_status, gmail_malformed, ...) or injects its fault on a Gmail route name; the toy maps statuses with statusToError (toy.status-mapping)';

/** Mail-suite case name → why the toy skips it. */
const SKIPPED: Readonly<Record<string, string>> = {
  'mail.http.list': GMAIL_PINNED,
  'mail.http.resolve': GMAIL_PINNED,
  'mail.http.search': GMAIL_PINNED,
  'mail.http.paging-links': `${GMAIL_PINNED} (the toy's paging is toy.search-paging)`,
  'mail.http.get-raw': GMAIL_PINNED,
  'mail.http.get-rebuilt': 'expects the linked rebuilt form of a message above 4 MiB; Quillpost has no structured form, so the toy refuses one (toy.fetch)',
  'mail.http.attachment': GMAIL_PINNED,
  'mail.http.redirect': `${LINKED_MAPPING} (the redirect is scripted on route 'labels')`,
  'mail.http.status-mapping': LINKED_MAPPING,
  'mail.http.status-absent-sites': LINKED_MAPPING,
  'mail.http.malformed': LINKED_MAPPING,
  'mail.http.oversized': `${LINKED_MAPPING} (the oversized answer is scripted on route 'labels', then expects the rebuilt form)`,
  'mail.http.nothing-after-failure': LINKED_MAPPING,
  // S2: the REST connectors write; the toy is read-only (it declares neither mail.update.move nor mail.draft and implements no
  // update, saveDraft or threadRef), so the cases that write, and the one that reads the original of a reply (the toy composes
  // nothing and refuses fetchMessage mode original, toy.fetch), have nothing to run.
  'mail.http.original': READ_ONLY_TOY,
  'mail.http.update-flags': READ_ONLY_TOY,
  'mail.http.update-move': READ_ONLY_TOY,
  'mail.http.update-trash': READ_ONLY_TOY,
  'mail.http.update-archive': READ_ONLY_TOY,
  'mail.http.update-archive-missing': READ_ONLY_TOY,
  'mail.http.update-protected': READ_ONLY_TOY,
  'mail.http.update-partial': READ_ONLY_TOY,
  'mail.http.write-read-call': READ_ONLY_TOY,
  'mail.http.write-status-mapping': READ_ONLY_TOY,
  'mail.http.write-outcome-unknown': READ_ONLY_TOY,
  'mail.http.save-draft': READ_ONLY_TOY,
  'mail.http.save-draft-refused': READ_ONLY_TOY,
  'mail.http.thread-ref': READ_ONLY_TOY,
  'mail.http.missing-answers': READ_ONLY_TOY,
};

/** The cases about the optional `describe`, which the toy does not implement: registered for it, skipped by the kit. */
const OPTIONAL: readonly string[] = ['mail.core.describe', 'mail.http.describe'];

/** The kit's and the mail suite's cases the toy runs and passes. */
const RUNS: readonly string[] = [
  'kit.manifest-matches-suite', 'kit.create-makes-no-request',
  'mail.core.plain-results', 'mail.core.canary', 'mail.core.arguments-read-only', 'mail.core.read-methods-no-writes', 'mail.core.deadline-passed',
  'mail.core.roles', 'mail.core.unknown-ref', 'mail.core.error-fields', 'mail.core.role-keyword', 'mail.core.paging', 'mail.core.fetch-get', 'mail.core.attachment-too-large',
  'mail.http.no-token', 'mail.http.header-canary', 'mail.http.slow-deadline',
];

// ---------------------------------------------------------------------------------------------------------------------
// The scripted Quillpost API

const TOY_HOST = 'api.quillpost.example';
/** The stock HTTP world's data for the declaration's provider (Gmail's, since the toy names 'google': the HTTP cases look
 *  messages up in MAIL_HTTP_FIXTURES[provider], so the API must hold exactly those ids), plus one Archive folder, the
 *  sixth role mail.core.roles requires (Gmail's labels have none). A canary-named folder, seven inbox messages. */
const SEED: MailWorldSeedCore = {
  ...MAIL_HTTP_FIXTURES.gmail,
  containers: [...MAIL_HTTP_FIXTURES.gmail.containers, { id: 'ARCHIVE', name: 'Archive', parent: null, role: 'archive', system: false }],
};
const FOLDER_PAGE = 6;
const FULL_PARSE_MAX = 4 * 1024 * 1024;

type Fault = { readonly kind: 'status'; readonly status: number; readonly retryAfter: string | undefined } | { readonly kind: 'slow'; readonly ms: number };
type Answer = { status: number; body: Uint8Array; type: string; retryAfter?: string };
const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);

/**
 * Quillpost, scripted over SEED. A ScriptedHttpServer (the kit's bearer transport) whose state is its own: the base class
 * keeps its recorder, fault rules and data private and answers Graph or Gmail, so this class overrides `request` AND every
 * world method the cases read (requests, raisedBelow, maxInFlight, inboxCount, plantLargeMessage) and the switches it
 * honours (statusAt, slowAt, headerAt). The switches it does not script throw, so a case that relies on one fails loudly.
 */
class QuillpostApi extends ScriptedHttpServer {
  private readonly folders = SEED.containers.map((c) => ({ ...c }));
  private readonly msgs: MailCoreMessageSeed[] = SEED.messages.map((m) => ({ ...m }));
  private readonly received: MailHttpRequestRecord[] = [];
  private readonly nOf = new Map<string, number>();
  private readonly faults: { readonly route: string; readonly occurrence: number | 'every'; readonly fault: Fault }[] = [];
  private readonly added: { readonly route: string; readonly name: string; readonly value: string }[] = [];
  private readonly thrown: unknown[] = [];
  private inFlightNow = 0;
  private inFlightMax = 0;

  constructor() {
    super('gmail', SEED);
    (this as { host: string }).host = TOY_HOST;
  }

  override statusAt(route: string, occurrence: number | 'every', status: number, retryAfter?: string): void {
    this.faults.push({ route, occurrence, fault: { kind: 'status', status, retryAfter } });
  }
  override slowAt(route: string, occurrence: number, ms: number): void {
    this.faults.push({ route, occurrence, fault: { kind: 'slow', ms } });
  }
  override headerAt(route: string, name: string, value: string): void {
    this.added.push({ route, name, value });
  }
  override malformedAt(): void { throw new Error('QuillpostApi does not script malformedAt'); }
  override oversizedAt(): void { throw new Error('QuillpostApi does not script oversizedAt'); }
  override redirectAt(): void { throw new Error('QuillpostApi does not script redirectAt'); }
  override pageSize(): void { throw new Error('QuillpostApi does not script pageSize'); }
  override nextLink(): void { throw new Error('QuillpostApi does not script nextLink'); }
  override rawEncoding(): void { throw new Error('QuillpostApi does not script rawEncoding'); }

  override requests(): readonly MailHttpRequestRecord[] { return [...this.received]; }
  override raisedBelow(): readonly unknown[] { return [...this.thrown]; }
  override maxInFlight(): number { return this.inFlightMax; }
  override inboxCount(): number { return this.msgs.filter((m) => m.container === this.inboxId()).length; }
  override inboxId(): string | null { return this.folders.find((c) => c.role === 'inbox')?.id ?? null; }
  override plantLargeMessage(): string {
    const inbox = this.inboxId() ?? '';
    this.msgs.push({
      id: 'QPLarge00001', container: inbox, seen: false, flagged: false, draft: false, receivedAt: '2026-11-10T09:30:00Z', size: FULL_PARSE_MAX + 1,
      raw: 'From: Boss <boss@example.org>\r\nSubject: Big deck\r\n\r\nDeck attached.\r\n', snippet: 'Deck', attachments: [],
    });
    return 'QPLarge00001';
  }

  override classify(pathname: string): string | null {
    if (pathname === '/v2/folders') return 'folders';
    if (/^\/v2\/folders\/[^/]+\/messages$/.test(pathname)) return 'messages';
    if (/^\/v2\/messages\/[^/]+\/raw$/.test(pathname)) return 'message-raw';
    if (/^\/v2\/messages\/[^/]+$/.test(pathname)) return 'message';
    return null;
  }

  override async request(path: string, o: { maxBytes: number; timeoutMs: number }): Promise<LinkedHttpResponse> {
    const q = path.indexOf('?');
    const pathname = q < 0 ? path : path.slice(0, q);
    const query = new URLSearchParams(q < 0 ? '' : path.slice(q + 1));
    const route = this.classify(pathname);
    const n = (this.nOf.get(route ?? '?') ?? 0) + 1;
    this.nOf.set(route ?? '?', n);
    this.received.push(Object.freeze({ route, path, maxBytes: o.maxBytes, timeoutMs: o.timeoutMs }));
    this.inFlightNow++;
    this.inFlightMax = Math.max(this.inFlightMax, this.inFlightNow);
    try {
      await new Promise((r) => setTimeout(r, 0));
      const fault = this.faults.find((f) => f.route === route && (f.occurrence === 'every' || f.occurrence === n))?.fault;
      if (fault?.kind === 'slow') {
        this.hooks.advance(fault.ms);
        if (fault.ms > o.timeoutMs) throw this.keepThrown(new BridgeError('upstream_unavailable', { reason: 'timeout' }));
      }
      const res: Answer = fault?.kind === 'status'
        ? { ...this.error(fault.status), ...(fault.retryAfter !== undefined ? { retryAfter: fault.retryAfter } : {}) }
        : this.reply(route, pathname, query);
      if (res.body.byteLength > o.maxBytes) throw this.keepThrown(new BridgeError('too_large', { reason: 'response_too_large' }));
      const headers = new Headers({ 'content-type': res.type });
      if (res.retryAfter !== undefined) headers.set('retry-after', res.retryAfter);
      for (const x of this.added) if (x.route === '*' || x.route === route) headers.append(x.name, x.value);
      return { status: res.status, headers, bytes: res.body };
    } finally {
      this.inFlightNow--;
    }
  }

  private keepThrown(e: BridgeError): BridgeError {
    this.thrown.push(e);
    return e;
  }
  private error(status: number): Answer {
    return { status, body: utf8(JSON.stringify({ error: `Quillpost says ${status}: ${HTTP_ERROR_BODY_CANARY}` })), type: 'application/json' };
  }
  private ok(v: unknown): Answer {
    return { status: 200, body: utf8(JSON.stringify(v)), type: 'application/json' };
  }
  private pathOf(id: string): string[] {
    const out: string[] = [];
    for (let at = this.folders.find((c) => c.id === id); at !== undefined; at = this.folders.find((c) => c.id === at?.parent)) out.unshift(at.name);
    return out;
  }
  private reply(route: string | null, pathname: string, q: URLSearchParams): Answer {
    const seg = (i: number): string => decodeURIComponent(pathname.split('/')[i] ?? '');
    if (route === 'folders') {
      const token = q.get('pageToken');
      const offset = token === null ? 0 : Number(/^f(\d{1,6})$/.exec(token)?.[1] ?? NaN);
      if (!Number.isInteger(offset)) return this.error(400);
      const end = offset + FOLDER_PAGE;
      return this.ok({
        folders: this.folders.slice(offset, end).map((c) => {
          const ms = this.msgs.filter((m) => m.container === c.id);
          return { id: c.id, name: c.name, parentId: c.parent, role: c.role, total: ms.length, unread: ms.filter((m) => !m.seen).length };
        }),
        ...(end < this.folders.length ? { nextPageToken: `f${end}` } : {}),
      });
    }
    if (route === 'messages') {
      const folder = this.folders.find((c) => c.id === seg(3));
      if (folder === undefined) return this.error(404);
      const words = (q.get('q') ?? '').toLowerCase().split(' ').filter((w) => w.length > 0);
      const ms = this.msgs.filter((m) => m.container === folder.id)
        .filter((m) => q.get('unread') !== 'true' || !m.seen)
        .filter((m) => q.get('flagged') !== 'true' || m.flagged)
        .filter((m) => words.every((w) => m.raw.toLowerCase().includes(w)))
        .sort((a, b) => Date.parse(b.receivedAt) - Date.parse(a.receivedAt));
      const token = q.get('pageToken');
      const offset = token === null ? 0 : Number(/^p(\d{1,6})$/.exec(token)?.[1] ?? NaN);
      const limit = Number(q.get('limit') ?? '25');
      if (!Number.isInteger(offset) || !Number.isInteger(limit)) return this.error(400);
      const end = offset + limit;
      return this.ok({
        folderPath: this.pathOf(folder.id),
        messages: ms.slice(offset, end).map((m) => ({
          id: m.id, receivedAt: m.receivedAt, seen: m.seen, flagged: m.flagged, draft: m.draft, size: coreMessageSize(m), snippet: m.snippet,
          headers: m.raw.slice(0, m.raw.indexOf('\r\n\r\n') + 2),
        })),
        ...(end < ms.length ? { nextPageToken: `p${end}` } : {}),
      });
    }
    const m = this.msgs.find((x) => x.id === seg(3));
    if (route === null || m === undefined) return this.error(404);
    if (route === 'message-raw') return { status: 200, body: utf8(m.raw), type: 'message/rfc822' };
    return this.ok({
      id: m.id, folderPath: this.pathOf(m.container), receivedAt: m.receivedAt, seen: m.seen, flagged: m.flagged, draft: m.draft, size: coreMessageSize(m),
    });
  }
}

/** The API of the case being run (the factory sets it; a case reads it after t.handles()). */
let api: QuillpostApi = new QuillpostApi();
const WIRE = { http: (): ScriptedHttpServer => { api = new QuillpostApi(); return api; } };

// ---------------------------------------------------------------------------------------------------------------------
// The toy's own cases

const fail = (msg: string): never => { throw new Error(msg); };
function same(got: unknown, want: unknown, what: string): void {
  if (JSON.stringify(got) !== JSON.stringify(want)) fail(`${what}: expected ${JSON.stringify(want)}, got ${JSON.stringify(got)}`);
}
async function rejection(p: Promise<unknown>, what: string): Promise<BridgeError> {
  try {
    await p;
  } catch (e) {
    return e instanceof BridgeError ? e : fail(`${what}: threw ${String(e)}`);
  }
  return fail(`${what}: resolved`);
}
type Conn = { listContainers(o?: unknown): Promise<unknown>; resolveContainer(r: unknown): Promise<unknown>; search(q: unknown, p: unknown): Promise<unknown>; fetchMessage(id: LocalId, o: unknown): Promise<unknown> };
type Page = { items: { local: string; flags: { seen: boolean } }[]; next: { f: string; t: string } | null };

const inboxSeed = SEED.containers.find((c) => c.role === 'inbox') ?? fail('no inbox');
const inboxNewestFirst = SEED.messages.filter((m) => m.container === inboxSeed.id).sort((a, b) => Date.parse(b.receivedAt) - Date.parse(a.receivedAt));

function toyCases(t: KitTarget): readonly ConformanceCase[] {
  const open = (mode?: 'read' | 'write'): { c: Conn; paths: () => string[]; routes: () => (string | null)[] } => {
    const h = t.handles(mode === undefined ? {} : { mode });
    const c = t.connector(h) as Conn;
    const server = api;
    return { c, paths: () => server.requests().map((r) => r.path), routes: () => server.requests().map((r) => r.route) };
  };
  const world = { world: 'http' as const };
  return [
    {
      name: 'toy.list-folders', ...world,
      run: async () => {
        const { c, paths } = await open();
        const listed = await c.listContainers({ counts: true }) as { local: string; fullName: string; role: string | null; messages: number | null }[];
        same(paths(), ['/v2/folders', `/v2/folders?pageToken=f${FOLDER_PAGE}`], 'the two folder pages');
        same(listed.map((x) => x.local), SEED.containers.map((x) => x.id), 'every folder, in listing order');
        same(listed.find((x) => x.local === 'Label_7')?.fullName, 'Clients/Acme', 'a folder whose name holds a slash');
        same(listed.find((x) => x.role === 'inbox')?.messages, 7, 'the inbox count');
        const plain = await open();
        same((await plain.c.listContainers() as { messages: unknown }[]).every((x) => x.messages === null), true, 'no counts unless asked');
      },
    },
    {
      name: 'toy.search-paging', ...world,
      run: async () => {
        const seen: string[] = [];
        let position: Page['next'] = null;
        const targets: string[] = [];
        for (let i = 0; i < 3; i++) {
          const { c, paths } = await open();
          const page = await c.search({ container: inboxSeed.id, includeSnippets: false }, { limit: 3, position }) as Page;
          targets.push(...paths());
          seen.push(...page.items.map((x) => x.local));
          position = page.next;
        }
        same(seen, inboxNewestFirst.map((m) => m.id), 'the inbox, newest first, once each');
        same(position, null, 'the last page\'s next');
        same(targets, [0, 3, 6].map((o) => `/v2/folders/${inboxSeed.id}/messages?limit=3${o === 0 ? '' : `&pageToken=p${o}`}`), 'the page requests');
        const { c, paths } = await open();
        const unread = await c.search({ container: inboxSeed.id, includeSnippets: false, unreadOnly: true }, { limit: 10, position: null }) as Page;
        same(unread.items.map((x) => x.local), inboxNewestFirst.filter((m) => !m.seen).map((m) => m.id), 'unread only');
        same(paths(), [`/v2/folders/${inboxSeed.id}/messages?limit=10&unread=true`], 'the unread request');
        const e = await rejection(c.search({ container: inboxSeed.id, includeSnippets: false, since: '2026-11-01' }, { limit: 10, position: null }), 'a date criterion');
        same([e.code, e.detail], ['unsupported', { reason: 'search_criteria' }], 'a date criterion');
      },
    },
    {
      name: 'toy.fetch', ...world,
      run: async () => {
        const m = inboxNewestFirst[0] ?? fail('no message');
        const { c, routes } = await open();
        const f = await c.fetchMessage(m.id as LocalId, { mode: 'get' }) as { mode: string; form: string; bytes: Uint8Array; summary: { containerName: string } };
        same([f.mode, f.form, new TextDecoder().decode(f.bytes), f.summary.containerName], ['linked', 'raw', m.raw, 'INBOX'], 'the raw form');
        same(routes(), ['message', 'message-raw'], 'the requests');
        const big = await open();
        const id = api.plantLargeMessage();
        const e = await rejection(big.c.fetchMessage(id as LocalId, { mode: 'get' }), 'a get above 4 MiB');
        same([e.code, e.detail], ['too_large', { reason: 'message_too_large' }], 'a get above 4 MiB');
        same(big.routes(), ['message'], 'no body read above 4 MiB');
      },
    },
    {
      name: 'toy.status-mapping', ...world,
      run: async () => {
        for (const [status, retryAfter, code, detail] of [
          [401, undefined, 'upstream_auth_failed', {}], [403, undefined, 'upstream_unavailable', { reason: 'forbidden' }],
          [404, undefined, 'not_found', {}], [429, '17', 'rate_limited', { retryAfterSec: 17 }],
          [503, undefined, 'upstream_unavailable', { reason: 'upstream_status' }],
        ] as const) {
          const { c } = await open();
          api.statusAt('folders', 1, status, retryAfter);
          const e = await rejection(c.listContainers(), `listContainers answered ${status}`);
          same([e.code, e.detail], [code, detail], `listContainers answered ${status}`);
          same(JSON.stringify([e.message, e.detail]).includes(HTTP_ERROR_BODY_CANARY), false, `the ${status} error carries the provider's text`);
        }
      },
    },
    {
      name: 'toy.malformed-id', ...world,
      run: async () => {
        for (const bad of ['has space', '', 'abc', 'café1234', 'x'.repeat(1001), '../etc0']) {
          const { c, paths } = await open();
          const e = await rejection(c.fetchMessage(bad as LocalId, { mode: 'get' }), `fetchMessage(${JSON.stringify(bad.slice(0, 12))})`);
          same([e.code, e.detail], ['internal', {}], `fetchMessage(${JSON.stringify(bad.slice(0, 12))})`);
          same(paths(), [], 'requests for a malformed id');
        }
        const { c } = await open();
        same((await rejection(c.fetchMessage('ZZZZnotThere1' as LocalId, { mode: 'get' }), 'an unknown id')).code, 'not_found', 'an unknown id');
      },
    },
    {
      name: 'toy.read-only', ...world,
      run: async () => {
        const { c } = await open('write');
        same(['update', 'saveDraft', 'saveSentCopy', 'threadRef'].filter((k) => k in c), [], 'write methods on the connector');
        const routes = (toyMailManifest.egress.http ?? []).flatMap((e) => e.routes);
        same(routes.filter((r) => r.method !== 'GET' || r.class !== 'read').map((r) => r.name), [], 'routes that are not read GETs');
      },
    },
  ];
}

const TOY_CASES = ['toy.list-folders', 'toy.search-paging', 'toy.fetch', 'toy.status-mapping', 'toy.malformed-id', 'toy.read-only'];

const TOY_SUITE: ConformanceSuite<unknown> = {
  category: 'mail',
  fixtures: mailConformance.fixtures,
  cases: (t) => [
    ...(mailConformance as unknown as ConformanceSuite<unknown>).cases(t).filter((c) => !Object.prototype.hasOwnProperty.call(SKIPPED, c.name)),
    ...toyCases(t as KitTarget),
  ],
};
const TOY_OPTIONS = { suite: TOY_SUITE, wire: WIRE } as const;

// ---------------------------------------------------------------------------------------------------------------------
// 1. The kit

runConformance(toyMailConnector, TOY_OPTIONS);

describe('the toy connector and the conformance kit', () => {
  it('SKIPPED and RUNS are exactly the mail suite of the HTTP world; every skip has a reason', () => {
    const all = registeredCases(conformanceTarget(toyMailConnector), { suite: mailConformance as unknown as ConformanceSuite<unknown> }).map((c) => c.name);
    expect(Object.keys(SKIPPED).filter((n) => !all.includes(n))).toEqual([]);
    expect(Object.values(SKIPPED).filter((r) => r.trim().length < 20)).toEqual([]);
    expect(all.filter((n) => !(n in SKIPPED))).toEqual([...RUNS, ...OPTIONAL]);
    expect(all).toHaveLength(2 + 45);
    expect(RUNS).toHaveLength(2 + 15);
  });

  it('every case registered for it passes', async () => {
    const mine = registeredCases(conformanceTarget(toyMailConnector, TOY_OPTIONS), TOY_OPTIONS).map((c) => c.name);
    expect(mine).toEqual([...RUNS, ...OPTIONAL, ...TOY_CASES]);
    const verdicts = await conformanceVerdicts(toyMailConnector, TOY_OPTIONS);
    expect(verdicts.filter((v) => v.status !== 'pass')).toEqual(
      OPTIONAL.map((name) => ({ name, status: 'skip', reason: 'the connector does not implement the optional method describe' })));
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// 2. The source rules, over the files as they would sit in src/connectors/toy-mail/

const RAW = import.meta.glob('/test/fixtures/toy-connector/*.ts', { query: '?raw', import: 'default', eager: true }) as Record<string, string>;
/** The toy's files under their src/connectors/ path: the rules skip a file outside that directory. The fixture directory
 *  and src/connectors/<id>/ are both three levels deep, so every relative import resolves to the same file. */
const FILES: ReadonlyMap<string, string> = new Map(Object.entries(RAW).map(([k, v]) => [k.replace('/test/fixtures/toy-connector/', 'src/connectors/toy-mail/'), v]));

describe('the toy connector passes the connector source rules', () => {
  it('the scan sees exactly its two files', () => {
    expect([...FILES.keys()].sort()).toEqual(['src/connectors/toy-mail/index.ts', 'src/connectors/toy-mail/manifest.ts']);
  });

  it('C0-C17 find nothing but C0 (toy-mail is deliberately not a registered connector directory) and its consequence, and every import resolves', () => {
    const found = runRule(FILES, connectorRulesAll);
    // The one C1 finding is C0's consequence: C1 allows `import type` from a category's dto only for a directory that
    // CONNECTOR_CATEGORY maps to that category, and toy-mail is in no table.
    expect(found).toEqual([
      'src/connectors/toy-mail/index.ts:1 C0 toy-mail is not a registered connector directory (add it to CONNECTOR_CATEGORY, with review)',
      'src/connectors/toy-mail/index.ts:9 C1 import of src/categories/mail/dto is not on the connector allowlist',
      'src/connectors/toy-mail/manifest.ts:1 C0 toy-mail is not a registered connector directory (add it to CONNECTOR_CATEGORY, with review)',
    ]);
    const all = new Map([...SRC_FILES, ...FILES]);
    expect(runRule(FILES, (f, s) => connectorImportTargets(f, s, all))).toEqual([]);
  });

  it('not vacuous: the same scan flags the code once it fetches', () => {
    const [file, src] = [...FILES].find(([f]) => f.endsWith('/index.ts')) ?? fail('no index.ts');
    expect(runRule(new Map([[file, `${src}\nexport const leak = fetch;\n`]]), connectorRulesAll).some((v) => v.includes('C2'))).toBe(true);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// 3. Not a connector of the gateway

describe('the toy connector is not registered', () => {
  it('is in neither registry table, and nothing in src/ imports it', () => {
    expect(Object.keys(CONNECTORS)).not.toContain(toyMailManifest.id);
    expect(Object.keys(CONNECTOR_DECLS)).not.toContain(toyMailManifest.id);
    expect([...SRC_FILES].filter(([, s]) => s.includes('toy-connector')).map(([f]) => f)).toEqual([]);
  });
});
