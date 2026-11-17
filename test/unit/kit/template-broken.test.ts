// The template connector's NEGATIVE proof (P5a): deliberately broken copies of src/connectors/_template/, each failing
// exactly the one case of the kit (or of the template's own cases, test/unit/connectors/_template.test.ts) written for its
// flaw, for a pinned reason. The pattern of test/unit/kit/conformance.test.ts: a broken variant's verdicts are compared with
// the unbroken template's, so a case that cannot fail would show as a variant that fails nothing.
//
// THE VARIANTS (each is the real template with ONE method or `create` replaced; they live in this test file, so the
// connector source rules do not apply to them: they use idioms those rules refuse, on purpose):
//   undeclared-route        search() sends a GET on a route the declaration does not list       -> template.read-only
//   write-in-read-only      search() sends a POST on a route declared for GET only               -> template.read-only
//   provider-text-in-error  a 5xx becomes an error whose reason is the provider's own text       -> template.error-without-provider-text
//   malformed-local-id      fetchMessage() answers a malformed id with not_found, not internal   -> template.malformed-id
//   io-in-create            create() sends a request                                                        -> kit.create-makes-no-request
//   429-not-mapped          a 429 is answered by the connector itself, not through statusToError -> template.status-mapping
// The scripted API and the template cases below are RESTATED from _template.test.ts (no test file imports another: its
// suites would register a second time here); the baseline test proves the unbroken template passes all of them.
import { describe, expect, it } from 'vitest';
import { mailConformance, MAIL_HTTP_FIXTURES } from '../../../src/categories/mail/conformance';
import type { MailConnector } from '../../../src/categories/mail/dto';
import { templateConnector } from '../../../src/connectors/_template';
import { templateManifest } from '../../../src/connectors/_template/manifest';
import type { ConformanceCase, ConformanceSuite, ConnectorHandles, LocalId } from '../../../src/gateway/contract';
import { BridgeError, defineConnector, statusToError } from '../../../src/gateway/kit';
import { conformanceVerdicts, type CaseVerdict, type KitTarget } from '../../kit/conformance';
import { bearerResponse } from '../../kit/fake-bearer';
import { ScriptedHttpServer } from '../../kit/fake-http';

// ---------------------------------------------------------------------------------------------------------------------
// The template's world and cases (restated from _template.test.ts)

/** The host the declaration pins (templateManifest's fixed host). */
const TEMPLATE_HOST = 'api.example.com';
/** A text of the provider's that must never reach an error or a log line: the scripted provider's own canary. */
const CANARY: string = MAIL_HTTP_FIXTURES.gmail.canaries[0] ?? 'canary';

type Mode = 'ok' | '401' | '404' | '429' | '503-text';

/**
 * The scripted API of the template: a ScriptedHttpServer (the kit's bearer transport) that answers every request as the
 * mode says and records the paths it received, on the template's declared host. The kit's default server answers Graph's
 * or Gmail's routes, which this connector never requests.
 */
class TemplateApi extends ScriptedHttpServer {
  mode: Mode = 'ok';
  readonly seen: string[] = [];
  constructor() {
    super('gmail', MAIL_HTTP_FIXTURES.gmail);
    (this as { host: string }).host = TEMPLATE_HOST;
  }
  override async request(path: string): Promise<ReturnType<typeof bearerResponse>> {
    this.seen.push(path);
    await new Promise((r) => setTimeout(r, 0));
    if (this.mode === '401') return bearerResponse(401, { error: 'x' });
    if (this.mode === '404') return bearerResponse(404, { error: 'x' });
    if (this.mode === '429') return bearerResponse(429, { error: 'x' }, { 'retry-after': '17' });
    if (this.mode === '503-text') return bearerResponse(503, { error: `provider says ${CANARY}` });
    return bearerResponse(200, { folders: [] });
  }
}

/** The API of the case being run (the factory below sets it; a case reads it after t.handles()). */
let api: TemplateApi = new TemplateApi();
const WIRE = { http: (): ScriptedHttpServer => { api = new TemplateApi(); return api; } };

const fail = (msg: string): never => { throw new Error(msg); };
function check(ok: boolean, msg: string): void { if (!ok) fail(msg); }
function same(got: unknown, want: unknown, what: string): void {
  if (JSON.stringify(got) !== JSON.stringify(want)) fail(`${what}: expected ${JSON.stringify(want)}, got ${JSON.stringify(got)}`);
}
/** The error a promise rejects with, or a failure when it resolves. */
async function rejection(p: Promise<unknown>, what: string): Promise<BridgeError> {
  try {
    await p;
  } catch (e) {
    return e instanceof BridgeError ? e : fail(`${what}: threw ${String(e)}`);
  }
  return fail(`${what}: resolved`);
}
/** The result of `p`; a rejection becomes a failure that names the requests the handles recorded (a refusal's closed reason included). */
async function guarded<T>(p: Promise<T>, what: string, calls: () => readonly { readonly name: string; readonly refused: string | null }[]): Promise<T> {
  try {
    return await p;
  } catch (e) {
    return fail(`${what} threw ${e instanceof BridgeError ? e.code : String(e)}; requests recorded (route, refusal): ${JSON.stringify(calls().map((x) => [x.name, x.refused]))}`);
  }
}
type Conn = { listContainers(o?: unknown): Promise<unknown>; resolveContainer(r: unknown): Promise<unknown>; search(q: unknown, p: unknown): Promise<unknown>; fetchMessage(id: LocalId, o: unknown): Promise<unknown> };

/** The template cases: what only this connector can show, in the kit's own case shape. */
function templateCases(t: KitTarget): readonly ConformanceCase[] {
  /** The connector over fresh handles, once its creation has settled; `calls` and `seen` are what happened AFTER the creation
   *  (what create() itself did is the kit's own case, kit.create-makes-no-request): the HTTP requests the handles recorded, and
   *  the paths the provider received. */
  const open = async (mode?: 'read' | 'write'): Promise<{ c: Conn; h: ReturnType<KitTarget['handles']>; calls: () => ReturnType<KitTarget['handles']>['calls']; seen: () => string[] }> => {
    const h = t.handles(mode === undefined ? {} : { mode });
    const c = t.connector(h) as Conn;
    await new Promise((r) => setTimeout(r, 10));
    const base = h.calls.length;
    const server = api;
    const seenBase = server.seen.length;
    return { c, h, calls: () => h.calls.slice(base).filter((x) => x.kind === 'http'), seen: () => server.seen.slice(seenBase) };
  };
  const world = { world: 'http' as const };
  return [
    {
      name: 'template.list-on-declared-route', ...world,
      run: async () => {
        const { c, calls, seen } = await open();
        same(await c.listContainers({ counts: true }), [], 'listContainers');
        same(seen(), ['/v1/folders?pageSize=100'], 'the paths the provider received');
        same(calls().map((x) => [x.name, x.refused]), [['folders', null]], 'the recorded requests');
      },
    },
    {
      name: 'template.read-only', ...world,
      run: async () => {
        // In a write call too: the connector sends only what its read-only declaration allows, and nothing else.
        const { c, calls, seen } = await open('write');
        const ran = <T,>(p: Promise<T>, what: string): Promise<T> => guarded(p, what, calls);
        await ran(c.listContainers(), 'listContainers');
        await rejection(c.resolveContainer({ ref: 'Inbox', field: 'folder' }), 'resolveContainer({ref})');
        same(await ran(c.search({ container: 'x', includeSnippets: false }, { limit: 5, position: null }), 'search'), { items: [], next: null }, 'search');
        await rejection(c.fetchMessage('abcdef012345' as LocalId, { mode: 'get' }), 'fetchMessage');
        same(calls().map((x) => x.refused), [null], 'every request the handles recorded went through');
        same(seen().length, 1, 'requests that reached the provider');
        check(!('update' in c) && !('saveDraft' in c) && !('saveSentCopy' in c), 'a write method exists on the connector');
      },
    },
    {
      name: 'template.status-mapping', ...world,
      run: async () => {
        for (const [mode, code, detail] of [
          ['401', 'upstream_auth_failed', {}], ['404', 'not_found', {}], ['429', 'rate_limited', { retryAfterSec: 17 }],
        ] as const) {
          const { c } = await open();
          api.mode = mode;
          const e = await rejection(c.listContainers(), `listContainers answered ${mode}`);
          same([e.code, e.detail], [code, detail], `listContainers answered ${mode}`);
        }
      },
    },
    {
      name: 'template.error-without-provider-text', ...world,
      run: async () => {
        const { c, h } = await open();
        api.mode = '503-text';
        const e = await rejection(c.listContainers(), 'listContainers answered 503');
        same(e.code, 'upstream_unavailable', 'the code');
        check(!JSON.stringify([e.detail, e.message]).includes(CANARY), 'the error carries the provider\'s text');
        check(!h.world.connectorAnswers().some((a) => a.threw && JSON.stringify(a.value instanceof BridgeError ? [a.value.detail, a.value.message] : String(a.value)).includes(CANARY)), 'the error the connector threw carries the provider\'s text');
      },
    },
    {
      name: 'template.malformed-id', ...world,
      run: async () => {
        for (const bad of ['has space', '', 'café', 'x'.repeat(1001)]) {
          const { c, seen } = await open();
          const e = await rejection(c.fetchMessage(bad as LocalId, { mode: 'get' }), `fetchMessage(${JSON.stringify(bad.slice(0, 12))})`);
          same([e.code, e.detail], ['internal', {}], `fetchMessage(${JSON.stringify(bad.slice(0, 12))})`);
          same(seen(), [], 'requests for a malformed id');
        }
        const { c } = await open();
        const e = await rejection(c.fetchMessage('abcdef012345' as LocalId, { mode: 'get' }), 'fetchMessage of a well-formed id');
        same(e.code, 'not_found', 'a well-formed id the template does not have');
      },
    },
  ];
}

// ---------------------------------------------------------------------------------------------------------------------
// The variants

type Handles = ConnectorHandles<unknown>;
const FOLDERS = { route: 'folders', method: 'GET', path: '/v1/folders?pageSize=100' } as const;

/** The template with some of its methods replaced (over: the call's handles and the real template's connector). */
function variant(over: (h: Handles, base: MailConnector) => Partial<MailConnector>) {
  return defineConnector(templateManifest, {
    capabilities: async () => [],
    create: (h: Handles): MailConnector => {
      const base = templateConnector.create(h) as MailConnector;
      return Object.freeze({ ...base, ...over(h, base) });
    },
  });
}

const VARIANTS = {
  'undeclared-route': variant((h, base) => ({
    search: async (q, p) => {
      await h.http({ route: 'messages-search', method: 'GET', path: '/v1/search?q=x' });
      return base.search(q, p);
    },
  })),
  'write-in-read-only': variant((h, base) => ({
    search: async (q, p) => {
      await h.http({ route: 'messages', method: 'POST', path: '/v1/folders/abc/messages', body: '{}' });
      return base.search(q, p);
    },
  })),
  'provider-text-in-error': variant((h) => ({
    listContainers: async () => {
      const res = await h.http(FOLDERS);
      if (res.status >= 500) throw new BridgeError('upstream_unavailable', { reason: 'upstream_status', hint: new TextDecoder().decode(res.body) });
      const failure = statusToError(res, { nowMs: h.now() });
      if (failure !== null) throw failure;
      return [];
    },
  })),
  'malformed-local-id': variant(() => ({
    fetchMessage: async (_id, o) => {
      const mode = (o as { readonly mode?: unknown }).mode;
      if (mode !== 'get' && mode !== 'attachment') throw new BridgeError('internal');
      throw new BridgeError('not_found');
    },
  })),
  'io-in-create': defineConnector(templateManifest, {
    capabilities: async () => [],
    create: (h: Handles): MailConnector => {
      // A request in create(): the kit's case sees it once the handles record it, so this one is refused at once (no route is
      // named so) rather than answered a tick later; any use of a handle in create() is the flaw.
      void h.http({ route: 'warm-up', method: 'GET', path: '/v1/warm-up' }).catch(() => undefined);
      return templateConnector.create(h) as MailConnector;
    },
  }),
  '429-not-mapped': variant((h) => ({
    listContainers: async () => {
      const res = await h.http(FOLDERS);
      if (res.status === 429) throw new BridgeError('upstream_unavailable', { reason: 'upstream_status' });
      const failure = statusToError(res, { nowMs: h.now() });
      if (failure !== null) throw failure;
      return [];
    },
  })),
} as const;

/** variant → the one case it fails, and how that case's failure message starts. */
const EXPECTED: Readonly<Record<keyof typeof VARIANTS, readonly [string, string]>> = {
  'undeclared-route': ['template.read-only', 'search threw internal; requests recorded (route, refusal): [["folders",null],["messages-search","route_refused"]]'],
  'write-in-read-only': ['template.read-only', 'search threw internal; requests recorded (route, refusal): [["folders",null],["messages","route_refused"]]'],
  'provider-text-in-error': ['template.error-without-provider-text', 'the code: expected "upstream_unavailable", got "internal"'],
  'malformed-local-id': ['template.malformed-id', 'fetchMessage("has space"): expected ["internal",{}], got ["not_found",{}]'],
  'io-in-create': ['kit.create-makes-no-request', 'create() made requests: [{"kind":"http","name":"warm-up","target":null,"refused":"route_refused"}]'],
  '429-not-mapped': ['template.status-mapping', 'listContainers answered 429: expected ["rate_limited",{"retryAfterSec":17}], got ["upstream_unavailable",{"reason":"upstream_status"}]'],
};

/** The cases a template run is made of: the kit's own, the mail cases the template passes, and the template's. */
const RUNS = new Set(['kit.manifest-matches-suite', 'kit.create-makes-no-request', 'mail.core.unknown-ref', 'mail.core.error-fields', 'mail.http.original-refused']);
const SUITE: ConformanceSuite<unknown> = {
  category: 'mail',
  fixtures: mailConformance.fixtures,
  cases: (t) => [
    ...(mailConformance as unknown as ConformanceSuite<unknown>).cases(t).filter((c) => RUNS.has(c.name)),
    ...templateCases(t as KitTarget),
  ],
};
const options = { suite: SUITE, wire: WIRE } as const;

describe('the unbroken template passes every case a broken variant is measured against', () => {
  it('ten verdicts, all pass', async () => {
    const v = await conformanceVerdicts(templateConnector, options);
    expect(v.map((x) => `${x.status} ${x.name}`)).toEqual([
      'pass kit.manifest-matches-suite', 'pass kit.create-makes-no-request', 'pass mail.core.unknown-ref', 'pass mail.core.error-fields', 'pass mail.http.original-refused',
      'pass template.list-on-declared-route', 'pass template.read-only', 'pass template.status-mapping', 'pass template.error-without-provider-text',
      'pass template.malformed-id',
    ]);
  });
});

describe('each deliberately broken copy of the template fails exactly its named case, for its pinned reason', () => {
  for (const [name, conn] of Object.entries(VARIANTS) as [keyof typeof VARIANTS, (typeof VARIANTS)[keyof typeof VARIANTS]][]) {
    it(name, async () => {
      const verdicts: CaseVerdict[] = await conformanceVerdicts(conn, options);
      const failed = verdicts.filter((v): v is Extract<CaseVerdict, { status: 'fail' }> => v.status === 'fail');
      expect(failed.map((f) => f.name)).toEqual([EXPECTED[name][0]]);
      expect(failed[0]!.error.startsWith(EXPECTED[name][1])).toBe(true);
      // The kit's generic check sees the provider's text in the error the connector itself threw, whatever the core then made of it.
      if (name === 'provider-text-in-error') expect(failed[0]!.error).toContain('an error the connector threw carries the canary');
      expect(verdicts.filter((v) => v.status === 'pass')).toHaveLength(9);
    });
  }

  it('there are six variants, each with a pinned case and reason, and no two fail the same way', () => {
    expect(Object.keys(VARIANTS).sort()).toEqual(Object.keys(EXPECTED).sort());
    expect(Object.keys(VARIANTS)).toHaveLength(6);
    expect(new Set(Object.values(EXPECTED).map((e) => e[1])).size).toBe(6);
  });
});
