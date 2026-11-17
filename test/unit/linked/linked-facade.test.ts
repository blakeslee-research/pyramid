// The two linked mail FACADES (src/linked/graph.ts, src/linked/gmail.ts): what each method does before the call's first
// provider request, in today's order, and the ONE linked call it then makes. What every tool returns, sends, stores and
// logs is pinned by the suites that drive the services unchanged (test/unit/linked/graph.test.ts, gmail.test.ts,
// egress.test.ts, seal-config.test.ts), by the recorded equivalence test and by the randomized comparison with the frozen
// copies of today's services (linked-differential.test.ts); this file pins the facades' own wiring:
//  - the source builds no request and reads no token: no provider host or path, no member access on the vault object, no
//    fetch, egress or token code; one openVault and four runLinkedMailCall calls, each with the facade's own account;
//    its imports are exactly the listed modules;
//  - every name the modules export is the very value of its new home;
//  - per method: the family switch first (switched off: disabled, with no storage call), then openVault (no link:
//    account_not_linked, before any input is read), then the input checks in today's order; each failure comes after
//    openVault's one storage read and before any provider or token request, any linked call and any operation;
//  - then exactly one runLinkedMailCall with the method's tool, the facade's account and the VERY vault object openVault
//    returned, running the method's operation (and no other) with the validated arguments: the Graph search's cursor
//    decoded and checked here (folder reference and page token), the Gmail search's cursor as searchArgs returned it;
//  - an operation's throw that is not a BridgeError is today's internal_error line {cid, reason: <tool>, errName} and a
//    bare internal; a BridgeError passes by identity.
// The vault, the call context and the operations are spied on through vi.mock, each spy delegating to the real code; an
// operation is replaced (mockImplementationOnce) only where a test needs a result or a throw without a provider world.
import { beforeEach, describe, expect, it, vi, type Mock } from 'vitest';
import * as gmailOps from '../../../src/categories/mail/ops/linked-gmail';
import * as graphOps from '../../../src/categories/mail/ops/linked-graph';
import type { AppDeps, ServiceContext } from '../../../src/core/context';
import { BridgeError } from '../../../src/core/errors';
import { encodeCursor, encodeGmailMessageId, encodeM365MessageId, queryHash } from '../../../src/core/ids';
import type { MailSearchQuery, ReadMailService } from '../../../src/core/services';
import { runLinkedMailCall } from '../../../src/gateway/call-context';
import { openVault } from '../../../src/gateway/oauth/access';
import { forgetLinkedAccessTokens } from '../../../src/linked/access';
import * as gmailFacade from '../../../src/linked/gmail';
import * as graphFacade from '../../../src/linked/graph';
import { searchArgs, searchHashInput } from '../../../src/protocols/mailrest/common';
import * as gmailProto from '../../../src/protocols/mailrest/gmail';
import * as graphProto from '../../../src/protocols/mailrest/graph';
import { FakeLinked, LINKED_ENV, linkDirect } from '../../fakes/fake-linked';
import { createTestDeps, type TestDeps } from '../../fakes/test-deps';
import { importsOf, SRC_FILES, stripSource } from '../../security/scan-lib';

vi.mock('../../../src/gateway/call-context', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../../src/gateway/call-context')>();
  return { ...real, runLinkedMailCall: vi.fn(real.runLinkedMailCall) };
});
vi.mock('../../../src/gateway/oauth/access', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../../src/gateway/oauth/access')>();
  return { ...real, openVault: vi.fn(real.openVault) };
});
vi.mock('../../../src/categories/mail/ops/linked-graph', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../../src/categories/mail/ops/linked-graph')>();
  return {
    ...real, listGraphFolders: vi.fn(real.listGraphFolders), searchGraph: vi.fn(real.searchGraph), getGraphMessage: vi.fn(real.getGraphMessage),
    getGraphAttachment: vi.fn(real.getGraphAttachment),
  };
});
vi.mock('../../../src/categories/mail/ops/linked-gmail', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../../src/categories/mail/ops/linked-gmail')>();
  return {
    ...real, listGmailFolders: vi.fn(real.listGmailFolders), searchGmail: vi.fn(real.searchGmail), getGmailMessage: vi.fn(real.getGmailMessage),
    getGmailAttachment: vi.fn(real.getGmailAttachment),
  };
});

const runSpy = vi.mocked(runLinkedMailCall);
const openSpy = vi.mocked(openVault);

type Method = 'list' | 'search' | 'get' | 'attachment';
const METHODS: readonly Method[] = ['list', 'search', 'get', 'attachment'];
const TOOL: Readonly<Record<Method, string>> = { list: 'mail_list_folders', search: 'mail_search', get: 'mail_get', attachment: 'mail_get_attachment' };

const GRAPH_ID = 'AAMkAGI2THVSAAA=';
const GMAIL_ID = '18c2f0a1b2c3d4e5';

interface Prov {
  readonly p: 'm365' | 'gmail';
  readonly cap: 'CAP_M365_MAIL_READ' | 'CAP_GMAIL_MAIL_READ';
  /** D6b stage 1: the facade's code is the provider's section of src/categories/mail/entry.ts (its old file is a shim). */
  readonly file: string;
  /** The section's header line in that file, and the entry factory the section must hold (the slice is not vacuous). */
  readonly section: string;
  readonly factory: string;
  readonly create: (deps: AppDeps, sctx: ServiceContext) => ReadMailService;
  readonly ops: Readonly<Record<Method, Mock>>;
  /** A message id of this account (`mo1.` / `mg1.`) and the provider id it decodes to. */
  readonly id: string;
  readonly providerId: string;
  /** The other account's message id: refused here (invalid_input{id}). */
  readonly foreignId: string;
}

const PROVS: readonly Prov[] = [
  {
    p: 'm365', cap: 'CAP_M365_MAIL_READ', file: 'src/categories/mail/entry.ts', section: '// Microsoft 365 (was src/linked/graph.ts).',
    factory: 'export function createGraphMailEntry(', create: graphFacade.createGraphMailService,
    ops: {
      list: vi.mocked(graphOps.listGraphFolders), search: vi.mocked(graphOps.searchGraph), get: vi.mocked(graphOps.getGraphMessage),
      attachment: vi.mocked(graphOps.getGraphAttachment),
    },
    id: encodeM365MessageId(GRAPH_ID), providerId: GRAPH_ID, foreignId: encodeGmailMessageId(GMAIL_ID),
  },
  {
    p: 'gmail', cap: 'CAP_GMAIL_MAIL_READ', file: 'src/categories/mail/entry.ts', section: '// Gmail (was src/linked/gmail.ts).',
    factory: 'export function createGmailMailEntry(', create: gmailFacade.createGmailMailService,
    ops: {
      list: vi.mocked(gmailOps.listGmailFolders), search: vi.mocked(gmailOps.searchGmail), get: vi.mocked(gmailOps.getGmailMessage),
      attachment: vi.mocked(gmailOps.getGmailAttachment),
    },
    id: encodeGmailMessageId(GMAIL_ID), providerId: GMAIL_ID, foreignId: encodeM365MessageId(GRAPH_ID),
  },
];
const ALL_OPS: readonly Mock[] = PROVS.flatMap((v) => Object.values(v.ops));

beforeEach(() => {
  forgetLinkedAccessTokens();
  runSpy.mockClear();
  openSpy.mockClear();
  for (const s of ALL_OPS) s.mockClear();
});

interface Bed { t: TestDeps; fake: FakeLinked; svc: ReadMailService; before: number }

/** The facade over a fake provider (nothing routed: any request would fail the test's request assertions), linked unless
 *  `link` is false; `before` is the storage call count once linked. */
async function bed(v: Prov, o: { env?: Record<string, string>; link?: boolean } = {}): Promise<Bed> {
  const fake = new FakeLinked();
  const t = createTestDeps({ env: { ...LINKED_ENV, ...o.env }, fetch: fake.fetch });
  if (o.link !== false) await linkDirect(t.env, t.state, fake, v.p);
  return { t, fake, svc: v.create(t.deps, t.sctx), before: t.state.calls.length };
}

interface Args { readonly id?: unknown; readonly index?: unknown; readonly maxChars?: unknown; readonly q?: unknown }
const SEARCH: Readonly<Record<string, unknown>> = { folder: 'inbox', limit: 5, includeSnippets: false };

function invoke(v: Prov, svc: ReadMailService, m: Method, a: Args = {}): Promise<unknown> {
  const id = (a.id ?? v.id) as string;
  const options = { maxChars: (a.maxChars ?? 4000) as number };
  switch (m) {
    case 'list': return svc.listFolders();
    case 'search': return svc.search((a.q ?? SEARCH) as MailSearchQuery);
    case 'get': return svc.get(id, options);
    default: return svc.getAttachment(id, (a.index ?? 0) as number, options);
  }
}

async function rejection(p: Promise<unknown>): Promise<BridgeError> {
  const e = await p.then(() => null, (x: unknown) => x);
  expect(e).toBeInstanceOf(BridgeError);
  return e as BridgeError;
}

/** The storage calls the method made (after the bed's own), as `method arg0`. */
const stateCalls = (b: Bed): string[] => b.t.state.calls.slice(b.before).map((c) => `${String(c.method)} ${String(c.args[0])}`);

/** Nothing reached the provider: no request (token or API) at the fake, nothing through the egress. */
function expectNoRequest(b: Bed): void {
  expect(b.fake.requests.map((r) => r.url.href)).toEqual([]);
  expect(b.t.egressCalls).toEqual([]);
}
/** No linked call ran, and no operation of either account. */
function expectNoCall(): void {
  expect(runSpy).not.toHaveBeenCalled();
  for (const s of ALL_OPS) expect(s).not.toHaveBeenCalled();
}

/** The one linked call: its deps and context, tool, account and the very vault openVault returned; the one operation it
 *  ran (no other) and that operation's arguments after the connector. */
async function oneCall(v: Prov, b: Bed, m: Method): Promise<unknown[]> {
  expect(openSpy).toHaveBeenCalledTimes(1);
  expect(runSpy).toHaveBeenCalledTimes(1);
  const [deps, sctx, spec, fn] = runSpy.mock.calls[0]!;
  expect(deps).toBe(b.t.deps);
  expect(sctx).toBe(b.t.sctx);
  expect(Object.keys(spec).sort()).toEqual(['account', 'api', 'tool']);
  expect(spec.tool).toBe(TOOL[m]);
  expect(spec.account).toBe(v.p);
  const vault = await openSpy.mock.results[0]!.value;
  expect(spec.api).toBe(vault);
  expect(typeof fn).toBe('function');
  for (const s of ALL_OPS) expect(s).toHaveBeenCalledTimes(s === v.ops[m] ? 1 : 0);
  const args = v.ops[m].mock.calls[0]! as unknown[];
  expect(typeof args[0]).toBe('object');
  return args.slice(1);
}

// =====================================================================================================================

describe.each(PROVS)('the $p facade builds no request and reads no token', (v) => {
  // D6b stage 1: the provider's section of the moved code (from its header to the next section header, or the end).
  const whole = SRC_FILES.get(v.file)!;
  const from = whole.indexOf(v.section);
  const next = whole.indexOf('\n// ====', from);
  const raw = from < 0 ? '' : whole.slice(from, next < 0 ? undefined : next);
  const code = stripSource(raw).noComments;

  it('the section is not vacuous: found once, and it holds its own entry factory and not the other one', () => {
    expect(whole.split(v.section).length).toBe(2);
    expect(code.split(v.factory).length).toBe(2);
    expect(code.match(/\bexport function create\w+Entry\(/g)).toHaveLength(1);
  });

  it('no provider host or path, no member access on the vault object, no fetch, egress or token code', () => {
    for (const re of [/\/v1\.0\b/, /\/gmail\/v1\b/, /graph\.microsoft\.com/, /googleapis/, /https?:/, /\bapi\s*(?:\.|\[|\(|\?\.)/,
      /\b(?:fetch|linkedFetch|egress|Request|Response|Headers|bearer|Bearer|authorization|Authorization)\b/,
      /\b(?:accessToken|refreshToken|openToken|sealToken|refreshAccess|access_token|refresh_token)\b/, /\bstate\./]) {
      expect(re.test(code), String(re)).toBe(false);
    }
  });

  it('one openVault, four linked calls, each with its own account and none with the other', () => {
    expect([...code.matchAll(/\bopenVault\(/g)].length).toBe(1);
    expect([...code.matchAll(/\blinkedAccountFor\(cfg, '(\w+)'\)/g)].map((x) => x[1])).toEqual([v.p]);
    expect([...code.matchAll(/\brunLinkedMailCall\(/g)].length).toBe(4);
    expect([...code.matchAll(/\baccount: '(\w+)'/g)].map((x) => x[1])).toEqual([v.p, v.p, v.p, v.p]);
    expect([...code.matchAll(/\btool: '(\w+)'/g)].map((x) => x[1])).toEqual(['mail_list_folders', 'mail_search', 'mail_get', 'mail_get_attachment']);
  });

  it('imports exactly the category operations, the call context, the vault, the shared checks and its protocol module', () => {
    // D6b stage 1: the three mail facades share one module (src/categories/mail/entry.ts), so this is that module's exact
    // import list: the iCloud, Graph and Gmail facades' imports together, re-rooted from src/mail/ and src/linked/.
    const file = stripSource(whole).noComments;
    const value = importsOf(file).filter((r) => !r.typeOnly).map((r) => r.spec);
    const expected = ['../../config/binding-policy', '../../core/address', '../../core/errors', '../../core/ids', '../../core/limits', '../../core/state',
      '../../gateway/call-context', '../../gateway/oauth/access', '../../protocols/mailrest/common', '../../protocols/mailrest/gmail',
      '../../protocols/mailrest/graph', './ops/compose', './ops/folders', './ops/linked-gmail', './ops/linked-graph', './ops/read', './ops/remove',
      './ops/search', './ops/update', './present/icloud'];
    expect([...new Set(value)].sort()).toEqual(expected.sort());
    expect(importsOf(file).filter((r) => r.typeOnly).map((r) => r.spec).sort()).toEqual(['../../core/config', '../../core/context', '../../core/policy', '../../core/services']);
  });
});

describe('every exported name is its new home\'s value', () => {
  it('Graph: GRAPH_FOLDERS_MAX and GRAPH_ROLE_FOLDERS from src/protocols/mailrest/graph.ts', () => {
    expect(Object.keys(graphFacade).sort()).toEqual(['GRAPH_FOLDERS_MAX', 'GRAPH_ROLE_FOLDERS', 'createGraphMailService']);
    expect(graphFacade.GRAPH_FOLDERS_MAX).toBe(graphProto.GRAPH_FOLDERS_MAX);
    expect(graphFacade.GRAPH_ROLE_FOLDERS).toBe(graphProto.GRAPH_ROLE_FOLDERS);
  });
  it('Gmail: ALL_MAIL and GMAIL_ROLE_LABELS from src/protocols/mailrest/gmail.ts', () => {
    expect(Object.keys(gmailFacade).sort()).toEqual(['ALL_MAIL', 'GMAIL_ROLE_LABELS', 'createGmailMailService']);
    expect(gmailFacade.ALL_MAIL).toBe(gmailProto.ALL_MAIL);
    expect(gmailFacade.GMAIL_ROLE_LABELS).toBe(gmailProto.GMAIL_ROLE_LABELS);
  });
});

describe.each(PROVS)('the $p facade: the steps before the first request, in today\'s order', (v) => {
  it('the family switch first: switched off, every method answers disabled with no storage call, vault, request or call', async () => {
    for (const m of METHODS) {
      const b = await bed(v, { env: { [v.cap]: 'false' } });
      // Inputs every later step would refuse: the switch answers before any of them.
      const e = await rejection(invoke(v, b.svc, m, { id: v.foreignId, index: 100, maxChars: 999, q: { limit: 0 } }));
      expect(e.code, m).toBe('disabled');
      expect(e.detail, m).toEqual({});
      expect(openSpy).not.toHaveBeenCalled();
      expect(stateCalls(b), m).toEqual([]);
      expectNoRequest(b);
      expectNoCall();
    }
  });

  it('then openVault: with no link, every method answers account_not_linked before any input is read', async () => {
    for (const m of METHODS) {
      openSpy.mockClear();
      const b = await bed(v, { link: false });
      const e = await rejection(invoke(v, b.svc, m, { id: v.foreignId, index: 100, maxChars: 999, q: { limit: 0 } }));
      expect(e.code, m).toBe('disabled');
      expect(e.detail.reason, m).toBe('account_not_linked');
      expect(openSpy).toHaveBeenCalledTimes(1);
      expect(stateCalls(b), m).toEqual([`linkGet ${v.p}`]);
      expectNoRequest(b);
      expectNoCall();
    }
  });

  const cases: readonly [string, Method, Args, string][] = [
    ['get: the id before maxChars', 'get', { id: v.foreignId, maxChars: 999 }, 'id'],
    ['get: maxChars', 'get', { maxChars: 999 }, 'maxChars'],
    ['get: maxChars not an integer', 'get', { maxChars: '2000' }, 'maxChars'],
    ['attachment: the id before the index and maxChars', 'attachment', { id: 'mo1.!!!!', index: 100, maxChars: 999 }, 'id'],
    ['attachment: the index before maxChars', 'attachment', { index: 100, maxChars: 100_001 }, 'index'],
    ['attachment: a fractional index', 'attachment', { index: 1.5 }, 'index'],
    ['attachment: maxChars', 'attachment', { maxChars: 100_001 }, 'maxChars'],
    ['search: the query (limit)', 'search', { q: { folder: 'inbox', limit: 0, includeSnippets: false } }, 'limit'],
    ['search: the query (an unknown key before the cursor)', 'search', { q: { ...SEARCH, cursor: 'not a cursor!', extra: true } }, 'extra'],
  ];
  it.each(cases)('then the inputs: %s', async (_, m, a, field) => {
    const b = await bed(v);
    const e = await rejection(invoke(v, b.svc, m, a));
    expect(e.code).toBe('invalid_input');
    expect(e.detail.field).toBe(field);
    expect(openSpy).toHaveBeenCalledTimes(1);
    expect(stateCalls(b)).toEqual([`linkGet ${v.p}`]);
    expectNoRequest(b);
    expectNoCall();
  });

  it('every method then makes exactly one linked call, with its tool, this account and the very vault openVault returned', async () => {
    for (const m of METHODS) {
      runSpy.mockClear();
      openSpy.mockClear();
      for (const s of ALL_OPS) s.mockClear();
      const out = { result: m };
      v.ops[m].mockImplementationOnce(async () => out);
      const b = await bed(v);
      expect(await invoke(v, b.svc, m)).toBe(out);
      await oneCall(v, b, m);
      expect(stateCalls(b), m).toEqual([`linkGet ${v.p}`]);
      expectNoRequest(b);
    }
  });

  it('get and attachment hand the operation the decoded provider id, the index and maxChars', async () => {
    v.ops.get.mockImplementationOnce(async () => ({}));
    const b1 = await bed(v);
    await invoke(v, b1.svc, 'get', { maxChars: 1000 });
    expect(await oneCall(v, b1, 'get')).toEqual([v.providerId, 1000]);
    runSpy.mockClear();
    openSpy.mockClear();
    for (const s of ALL_OPS) s.mockClear();
    v.ops.attachment.mockImplementationOnce(async () => ({}));
    const b2 = await bed(v);
    await invoke(v, b2.svc, 'attachment', { index: 99, maxChars: 100_000 });
    expect(await oneCall(v, b2, 'attachment')).toEqual([v.providerId, 99, 100_000]);
  });

  it('a throw that is not a BridgeError is the internal_error line of its tool and a bare internal; a BridgeError passes by identity', async () => {
    for (const m of METHODS) {
      v.ops[m].mockImplementationOnce(async () => { throw new TypeError('boom'); });
      const b = await bed(v);
      const e = await rejection(invoke(v, b.svc, m));
      expect(e.code, m).toBe('internal');
      expect(e.detail, m).toEqual({});
      expect(b.t.records().filter((r) => r.event === 'internal_error'), m)
        .toEqual([{ level: 'error', event: 'internal_error', cid: b.t.sctx.correlationId, reason: TOOL[m], errName: 'TypeError' }]);
      const own = new BridgeError('not_found');
      v.ops[m].mockImplementationOnce(async () => { throw own; });
      expect(await rejection(invoke(v, b.svc, m)), m).toBe(own);
    }
  });
});

describe('the search cursor: checked in the Graph facade, handed on as given by the Gmail facade', () => {
  const graph = PROVS[0]!;
  const gmail = PROVS[1]!;

  it('Graph: no cursor, the operation gets the validated query, its hash and no position', async () => {
    graph.ops.search.mockImplementationOnce(async () => ({ items: [], nextCursor: null }));
    const b = await bed(graph);
    const q = { folder: 'Inbox', limit: 3, includeSnippets: true, from: ' boss ' };
    await invoke(graph, b.svc, 'search', { q });
    const a = searchArgs(q as unknown as MailSearchQuery);
    expect(await oneCall(graph, b, 'search')).toEqual([a, await queryHash(searchHashInput(a)), null]);
  });

  it('Graph: a cursor of this query is decoded and checked here, and the operation gets its folder and page token', async () => {
    const a = searchArgs(SEARCH as unknown as MailSearchQuery);
    const qh = await queryHash(searchHashInput(a));
    for (const [f, t] of [['id:AQMkInbox', 'st:S5'], ['wk:junkemail', 'sk:5'], ['id:AQMk.Folder', "st:a%2Fb+c=!*'(),-"]] as const) {
      runSpy.mockClear();
      openSpy.mockClear();
      graph.ops.search.mockClear();
      graph.ops.search.mockImplementationOnce(async () => ({ items: [], nextCursor: null }));
      const b = await bed(graph);
      const cursor = encodeCursor({ k: 'graph', q: qh, f, t });
      await invoke(graph, b.svc, 'search', { q: { ...SEARCH, cursor } });
      expect(await oneCall(graph, b, 'search')).toEqual([{ ...a, cursor }, qh, { f, t }]);
    }
  });

  it('Graph: a cursor that is not this query\'s, not graph\'s, or carries a bad folder or page token: invalid_input{cursor}, no request, no call', async () => {
    const a = searchArgs(SEARCH as unknown as MailSearchQuery);
    const qh = await queryHash(searchHashInput(a));
    const bad = [
      'not a cursor!',
      encodeCursor({ k: 'gmail', q: qh, f: 'INBOX', t: 'pg1' }),
      encodeCursor({ k: 'graph', q: 'fedcba9876543210', f: 'id:AQMkInbox', t: 'st:S5' }),
      encodeCursor({ k: 'graph', q: qh, f: 'Inbox', t: 'st:S5' }),
      encodeCursor({ k: 'graph', q: qh, f: 'id:AQMkInbox', t: 'zz:1' }),
      encodeCursor({ k: 'graph', q: qh, f: 'id:AQMkInbox', t: 'sk:0' }),
    ];
    for (const cursor of bad) {
      openSpy.mockClear();
      const b = await bed(graph);
      const e = await rejection(invoke(graph, b.svc, 'search', { q: { ...SEARCH, cursor } }));
      expect(e.code, cursor).toBe('invalid_input');
      expect(e.detail.field, cursor).toBe('cursor');
      expect(openSpy).toHaveBeenCalledTimes(1);
      expect(stateCalls(b)).toEqual(['linkGet m365']);
      expectNoRequest(b);
      expectNoCall();
    }
  });

  it('Gmail: the cursor is not read here; the operation gets it exactly as searchArgs returned it (it checks it after the folder)', async () => {
    const a = searchArgs(SEARCH as unknown as MailSearchQuery);
    const qh = await queryHash(searchHashInput(a));
    for (const cursor of ['not a cursor!', encodeCursor({ k: 'graph', q: qh, f: 'id:AQMkInbox', t: 'st:S5' }), encodeCursor({ k: 'gmail', q: qh, f: 'INBOX', t: 'pg1' })]) {
      runSpy.mockClear();
      openSpy.mockClear();
      gmail.ops.search.mockClear();
      gmail.ops.search.mockImplementationOnce(async () => ({ items: [], nextCursor: null }));
      const b = await bed(gmail);
      await invoke(gmail, b.svc, 'search', { q: { ...SEARCH, cursor } });
      const args = await oneCall(gmail, b, 'search');
      expect(args).toEqual([{ ...a, cursor }, qh, cursor]);
      expect(args[2]).toBe(cursor);
    }
  });
});
