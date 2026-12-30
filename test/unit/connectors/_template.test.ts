// The connector authoring kit's TEMPLATE (src/connectors/_template/, P5a): a read-only REST mail connector that does
// nothing, proven three ways:
//  1. it runs the mail conformance kit (test/kit/conformance.ts) as every connector's test does, and passes every case
//     it runs;
//  2. the connector source rules (C0-C17 of test/security/scan-lib.ts, and the import-target and cloudflare:* checks) find
//     nothing in its two files;
//  3. it is deliberately NOT a registered connector and is not in the deployed bundle: not in CONNECTORS or
//     CONNECTOR_DECLS, imported by nothing, and not reachable by value import from the Worker's entry.
//
// WHAT THE KIT CAN AND CANNOT SKIP, which decides how this file runs it. A case may be skipped with `notApplicable` only
// when the manifest lacks the capability the case `needs` (test/kit/conformance.ts caseDisposition); no case of the HTTP
// world is capability-gated. An EMPTY connector (no containers, no messages) cannot meet the cases that compare its answer
// with the scripted provider's fixture data, and the `mail.http.*` cases script Graph's or Gmail's own routes and the
// linked connectors' status mapping, which a new REST connector's routes and `statusToError` are not. So this file passes the
// kit a suite of its own (the `suite` option, which the kit's own tests use): the mail suite minus the cases in SKIPPED
// below, each with a one-line reason, plus the TEMPLATE_CASES that prove what this connector does (a request on a declared
// route, no write, statuses mapped through statusToError, no provider text in an error, a malformed id refused). Pinned
// below: which mail cases run, which are skipped, and that the two lists together are the whole mail suite for the HTTP world.
// A copied template whose author fills in the connector removes entries from SKIPPED as the cases start to pass (a real
// REST connector of a provider the kit scripts removes all of them: see docs/CONNECTORS.md).
//
// To run only this file:  pnpm exec vitest run test/unit/connectors/_template.test.ts
import { describe, expect, it } from 'vitest';
import { mailConformance, MAIL_HTTP_FIXTURES } from '../../../src/categories/mail/conformance';
import { templateConnector } from '../../../src/connectors/_template';
import { templateManifest } from '../../../src/connectors/_template/manifest';
import type { ConformanceCase, ConformanceSuite, LocalId } from '../../../src/gateway/contract';
import { CONNECTORS, CONNECTOR_DECLS } from '../../../src/gateway/registry';
import { BridgeError } from '../../../src/gateway/kit';
import { conformanceTarget, conformanceVerdicts, registeredCases, runConformance, type KitTarget } from '../../kit/conformance';
import { bearerResponse } from '../../kit/fake-bearer';
import { ScriptedHttpServer } from '../../kit/fake-http';
import {
  cloudflareBan, connectorImportTargets, connectorRulesAll, connectorStateRules, runRule, SRC_FILES, valueImportClosure,
} from '../../security/scan-lib';

// ---------------------------------------------------------------------------------------------------------------------
// The cases an empty connector cannot meet, each with its reason

const READ_ONLY_TEMPLATE = 'writes, or reads the original of a reply, which this read-only connector (no update, saveDraft or threadRef; no write capability) does not do';
const NEEDS_DATA = 'needs the scripted provider\'s fixture data (containers, messages); an empty connector returns none';
const ROUTES_OF_THE_LINKED_PROVIDERS = 'injects its faults on the scripted Graph/Gmail routes and expects linkedStatusError; this connector\'s route and statusToError are its own (template.status-mapping)';

/** Mail-suite case name → why this connector skips it. Every name must be a case of the suite (checked below). */
const SKIPPED: Readonly<Record<string, string>> = {
  'mail.core.plain-results': NEEDS_DATA,
  'mail.core.canary': NEEDS_DATA,
  'mail.core.arguments-read-only': NEEDS_DATA,
  'mail.core.read-methods-no-writes': NEEDS_DATA,
  'mail.core.deadline-passed': 'resolves the inbox role and expects a container or upstream_unavailable; with no containers the answer is unsupported{folder_role_missing}',
  'mail.core.roles': NEEDS_DATA,
  'mail.core.role-keyword': NEEDS_DATA,
  'mail.core.paging': NEEDS_DATA,
  'mail.core.fetch-get': NEEDS_DATA,
  'mail.core.attachment-too-large': 'plants a 4 MiB message in the scripted provider and fetches it; there is no message to plant it in',
  'mail.http.list': NEEDS_DATA,
  'mail.http.resolve': NEEDS_DATA,
  'mail.http.search': NEEDS_DATA,
  'mail.http.paging-links': NEEDS_DATA,
  'mail.http.get-raw': NEEDS_DATA,
  'mail.http.get-rebuilt': NEEDS_DATA,
  'mail.http.attachment': NEEDS_DATA,
  'mail.http.no-token': NEEDS_DATA,
  'mail.http.header-canary': NEEDS_DATA,
  'mail.http.redirect': ROUTES_OF_THE_LINKED_PROVIDERS,
  'mail.http.status-mapping': ROUTES_OF_THE_LINKED_PROVIDERS,
  'mail.http.status-absent-sites': ROUTES_OF_THE_LINKED_PROVIDERS,
  'mail.http.malformed': ROUTES_OF_THE_LINKED_PROVIDERS,
  'mail.http.oversized': ROUTES_OF_THE_LINKED_PROVIDERS,
  'mail.http.slow-deadline': ROUTES_OF_THE_LINKED_PROVIDERS,
  'mail.http.nothing-after-failure': NEEDS_DATA,
  // S2: the REST connectors write. This connector is read-only (no update, saveDraft or threadRef; baseCapabilities empty), so
  // the cases that write, and the one that reads the original of a reply (it composes nothing), have nothing to run.
  'mail.http.original': READ_ONLY_TEMPLATE,
  'mail.http.update-flags': READ_ONLY_TEMPLATE,
  'mail.http.update-move': READ_ONLY_TEMPLATE,
  'mail.http.update-trash': READ_ONLY_TEMPLATE,
  'mail.http.update-archive': READ_ONLY_TEMPLATE,
  'mail.http.update-archive-missing': READ_ONLY_TEMPLATE,
  'mail.http.update-protected': READ_ONLY_TEMPLATE,
  'mail.http.update-partial': READ_ONLY_TEMPLATE,
  'mail.http.write-read-call': READ_ONLY_TEMPLATE,
  'mail.http.write-status-mapping': READ_ONLY_TEMPLATE,
  'mail.http.write-outcome-unknown': READ_ONLY_TEMPLATE,
  'mail.http.save-draft': READ_ONLY_TEMPLATE,
  'mail.http.save-draft-refused': READ_ONLY_TEMPLATE,
  'mail.http.thread-ref': READ_ONLY_TEMPLATE,
  'mail.http.missing-answers': NEEDS_DATA,
};

/** The cases about the optional `describe`, which this connector does not implement: they are registered for it and the
 *  kit skips each with its own reason (nothing to list in SKIPPED). */
const OPTIONAL: readonly string[] = ['mail.core.describe', 'mail.http.describe'];
const OPTIONAL_SKIPS = OPTIONAL.map((name) => ({ name, status: 'skip', reason: 'the connector does not implement the optional method describe' }));

/** The mail-suite cases (and the kit's own) this connector runs and passes. */
const RUNS: readonly string[] = [
  'kit.manifest-matches-suite', 'kit.create-makes-no-request', 'mail.core.unknown-ref', 'mail.core.error-fields',
];

// ---------------------------------------------------------------------------------------------------------------------
// The template's own world and cases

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

/** The suite this connector runs: the mail suite minus SKIPPED, then the template cases. */
const TEMPLATE_SUITE: ConformanceSuite<unknown> = {
  category: 'mail',
  fixtures: mailConformance.fixtures,
  cases: (t) => [
    ...(mailConformance as unknown as ConformanceSuite<unknown>).cases(t).filter((c) => !Object.prototype.hasOwnProperty.call(SKIPPED, c.name)),
    ...templateCases(t as KitTarget),
  ],
};
const TEMPLATE_OPTIONS = { suite: TEMPLATE_SUITE, wire: WIRE } as const;

// ---------------------------------------------------------------------------------------------------------------------
// 1. The kit

runConformance(templateConnector, TEMPLATE_OPTIONS);

describe('the template and the conformance kit', () => {
  const full = (): ConformanceCase[] => registeredCases(conformanceTarget(templateConnector), { suite: mailConformance as unknown as ConformanceSuite<unknown> });
  const mine = (): string[] => registeredCases(conformanceTarget(templateConnector, TEMPLATE_OPTIONS), TEMPLATE_OPTIONS).map((c) => c.name);

  it('SKIPPED and the cases that run are exactly the whole mail suite of the HTTP world, and every skip names a case', () => {
    const all = full().map((c) => c.name);
    expect(Object.keys(SKIPPED).filter((n) => !all.includes(n))).toEqual([]);
    expect(Object.keys(SKIPPED).filter((n) => SKIPPED[n]!.trim().length < 20)).toEqual([]);
    expect(all.filter((n) => !(n in SKIPPED))).toEqual([...RUNS, ...OPTIONAL]);
    expect(all).toHaveLength(2 + 45);
    expect(Object.keys(SKIPPED)).toHaveLength(41);
  });

  it('the kit registers exactly the RUNS, the two describe cases and the five template cases for it; every one passes but the describe cases, which are skipped', async () => {
    expect(mine()).toEqual([...RUNS, ...OPTIONAL, 'template.list-on-declared-route', 'template.read-only', 'template.status-mapping', 'template.error-without-provider-text', 'template.malformed-id']);
    const verdicts = await conformanceVerdicts(templateConnector, TEMPLATE_OPTIONS);
    expect(verdicts.filter((v) => v.status !== 'pass')).toEqual(OPTIONAL_SKIPS);
    expect(verdicts).toHaveLength(11);
  });

  it('the declaration is the one the connector carries, by identity, and it is read-only', () => {
    expect(templateConnector.decl).toBe(templateManifest);
    const routes = (templateManifest.egress.http ?? []).flatMap((e) => e.routes);
    expect(routes.length).toBeGreaterThan(0);
    expect(routes.every((r) => r.method === 'GET' && r.class === 'read')).toBe(true);
    expect(templateManifest.auth.scopes.write).toEqual([]);
    expect(templateManifest.baseCapabilities).toEqual([]);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// 2. The source rules

const FILES: ReadonlyMap<string, string> = new Map([...SRC_FILES].filter(([f]) => f.startsWith('src/connectors/_template/')));

describe('the template passes the connector source rules', () => {
  it('src/connectors/_template/ holds exactly manifest.ts and index.ts', () => {
    expect([...FILES.keys()].sort()).toEqual(['src/connectors/_template/index.ts', 'src/connectors/_template/manifest.ts']);
  });

  it('C0-C13 (connectorRulesAll), C14-C17 (connectorStateRules), the C1 import targets and the cloudflare:* ban find nothing in either file', () => {
    expect(runRule(FILES, connectorRulesAll)).toEqual([]);
    expect(runRule(FILES, connectorStateRules)).toEqual([]);
    expect(runRule(FILES, (f, s) => connectorImportTargets(f, s, SRC_FILES))).toEqual([]);
    expect(runRule(FILES, cloudflareBan)).toEqual([]);
  });

  it('the checkers see the files (not vacuous): the same checkers flag the code once it fetches', () => {
    const [file, src] = [...FILES].find(([f]) => f.endsWith('/index.ts'))!;
    const bad = new Map([[file, `${src}\nexport const leak = fetch;\n`]]);
    expect(runRule(bad, connectorRulesAll).some((v) => v.includes('C2'))).toBe(true);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// 3. Not registered, not in the bundle

describe('the template is deliberately not a registered connector', () => {
  it('is in neither CONNECTORS nor CONNECTOR_DECLS, under either name', () => {
    for (const id of ['_template', templateManifest.id, 'template']) {
      expect(Object.keys(CONNECTORS), id).not.toContain(id);
      expect(Object.keys(CONNECTOR_DECLS), id).not.toContain(id);
    }
    expect(Object.values(CONNECTORS).some((c) => (c as unknown) === templateConnector)).toBe(false);
    expect(Object.values(CONNECTOR_DECLS).some((d) => (d as unknown) === templateManifest)).toBe(false);
  });

  it('is imported by no file outside its own directory, and is not reachable by value import from the Worker\'s entry', () => {
    const importers = [...SRC_FILES].filter(([f, s]) => !f.startsWith('src/connectors/_template/') && /connectors\/_template|\.\/_template|_template\/(?:index|manifest)/.test(s)).map(([f]) => f);
    expect(importers).toEqual([]);
    const live = valueImportClosure(SRC_FILES, 'src/index.ts');
    expect([...live.modules.keys()].filter((m) => m.startsWith('src/connectors/_template/'))).toEqual([]);
    expect(live.modules.size).toBeGreaterThan(100);
    // Not vacuous: the closure does reach a registered connector.
    expect(live.modules.has('src/connectors/gmail-mail/index.ts')).toBe(true);
  });
});
