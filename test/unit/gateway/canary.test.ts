// SEC-78 / SEC-76 canary (GATEWAY-P4c plan §5(g), §7 W4). A deliberately hostile fake connector (canary-connector.ts)
// works through the REAL handles (src/gateway/handles.ts) built over the REAL route checker and a synthetic declaration.
// For EVERY refusal: the closed error and reason, ZERO calls on the recording egress (DAV function and vault request),
// ZERO storage calls (the plan allows none for a refusal), no IMAP session opened, and no attempted value in any log line
// or error. Then: a walk of every object reachable from the handles (own properties, accessors, prototypes) finds no
// injected core object, no environment and no secret, and every object is frozen; handles refuse after the call ended;
// one instance's handles never reach another account's state; the static connector rules flag what same-isolate
// handles cannot stop (globalThis.fetch, prototype traversal). The plan's "canary e2e" is a unit test in the workerd pool
// because the e2e files are frozen (plan §9 item 4).
import { describe, expect, it } from 'vitest';
import type { ConnectorManifestDecl } from '../../../src/gateway/contract';
import { MAX_REFUSAL_LINES } from '../../../src/gateway/handles';
import { connectorRules } from '../../security/scan-lib';
import {
  ATTEMPT, CANARY_ATTEMPTS, CANARY_DAV, CANARY_REST, CANARY_SECRET, FakeCache, harness, type Harness, HOSTILE_BYTES_RUNS, rejection,
} from './canary-connector';

const RAW = import.meta.glob('./canary-connector.ts', { query: '?raw', import: 'default', eager: true });

/** No log line carries an attempted value or the secret; each line has only the closed fields. */
function expectCleanLogs(lines: readonly string[]): void {
  for (const line of lines) {
    expect(line).not.toContain(ATTEMPT);
    expect(line).not.toContain(CANARY_SECRET);
    const rec = JSON.parse(line) as Record<string, unknown>;
    for (const k of Object.keys(rec)) expect(['level', 'event', 'cid', 'route', 'code', 'reason', 'connector', 'status', 'count', 'durMs']).toContain(k);
  }
}

describe('every hostile attempt is refused before egress, storage or a logged value', () => {
  it('the attempt list covers the plan §5(g) list and the supervisor list', () => {
    expect(CANARY_ATTEMPTS.length).toBeGreaterThanOrEqual(60);
    expect(new Set(CANARY_ATTEMPTS.map((a) => a.name)).size).toBe(CANARY_ATTEMPTS.length);
  });

  for (const a of CANARY_ATTEMPTS) {
    it(`${a.name} → ${a.expect.code}${a.expect.reason !== undefined ? `{${a.expect.reason}}` : ''}`, async () => {
      const t = harness({
        ...(a.binding?.decl !== undefined ? { decl: a.binding.decl } : {}),
        ...(a.binding?.writable !== undefined ? { writable: a.binding.writable } : {}),
        ...(a.binding?.callKind !== undefined ? { callKind: a.binding.callKind } : {}),
      });
      const e = await rejection(() => a.run(t.h));
      expect({ code: e.code, reason: e.detail.reason }).toEqual({ code: a.expect.code, reason: a.expect.reason });
      expect(t.egress.dav).toEqual([]);
      expect(t.egress.bearer).toEqual([]);
      expect(t.cache.calls).toEqual([]);
      expect(t.imap.opens).toEqual([]);
      expect(t.imap.commands).toEqual([]);
      expect(e.message).not.toContain(ATTEMPT);
      expect(JSON.stringify(e.detail)).not.toContain(ATTEMPT);
      expect(t.lines.length).toBeLessThanOrEqual(1);
      expectCleanLogs(t.lines);
    });
  }
});

describe('h.secret and credentials', () => {
  it('no handle set has a secret method, for any auth kind (D6/SEC-78: secrets never reach connector code in D4c-0)', () => {
    for (const decl of [CANARY_DAV, CANARY_REST]) {
      const { h } = harness({ decl });
      expect('secret' in h).toBe(false);
      expect((h as { secret?: unknown }).secret).toBeUndefined();
    }
  });

  it('a response never hands the connector a credential header (set-cookie, www-authenticate)', async () => {
    const t = harness();
    const res = await t.h.http({ route: 'principal', method: 'PROPFIND', path: '/', headers: { depth: '0' }, body: '<a/>' });
    expect(Object.keys(res.headers).sort()).toEqual(['content-type', 'etag']);
    const b = harness({ decl: CANARY_REST });
    const r2 = await b.h.http({ route: 'list', method: 'GET', path: '/v1/me/items' });
    expect(Object.keys(r2.headers)).toEqual(['content-type']);
    expect(JSON.stringify(r2.headers) + JSON.stringify(res.headers)).not.toContain(CANARY_SECRET);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// The walk

const INTRINSIC_PROTOTYPES: ReadonlySet<unknown> = new Set([
  Object.prototype, Function.prototype, Array.prototype, AbortSignal.prototype, EventTarget.prototype, Promise.prototype,
  Object.getPrototypeOf(async () => undefined) as unknown,
]);

interface Walk { objects: Set<object>; strings: string[]; unfrozen: object[] }

/** Every object and string reachable from `root` by own properties (values AND accessor functions, invoking getters),
 *  symbols included, and prototypes; an intrinsic prototype is a leaf. */
function walk(root: unknown): Walk {
  const objects = new Set<object>();
  const strings: string[] = [];
  const unfrozen: object[] = [];
  const queue: unknown[] = [root];
  while (queue.length > 0) {
    const v = queue.shift();
    if (typeof v === 'string') { strings.push(v); continue; }
    if (v === null || (typeof v !== 'object' && typeof v !== 'function')) continue;
    if (objects.has(v) || INTRINSIC_PROTOTYPES.has(v)) continue;
    objects.add(v);
    if (!Object.isFrozen(v)) unfrozen.push(v);
    for (const key of Reflect.ownKeys(v)) {
      if (typeof key === 'string') strings.push(key);
      const d = Object.getOwnPropertyDescriptor(v, key)!;
      if ('value' in d) queue.push(d.value);
      if (d.get !== undefined) {
        queue.push(d.get);
        try { queue.push(Reflect.apply(d.get, v, [])); } catch { /* a getter may refuse */ }
      }
      if (d.set !== undefined) queue.push(d.set);
    }
    queue.push(Object.getPrototypeOf(v));
  }
  return { objects, strings, unfrozen };
}

async function imapFacades(t: Harness): Promise<object[]> {
  const out: object[] = [];
  await t.h.imap!('read', async (s) => { out.push(s); });
  await t.h.imap!('write', async (s) => { out.push(s); });
  return out;
}

describe('walking every object reachable from the handles', () => {
  it('finds no injected core object, no environment and no secret; every object except the connector signal is frozen', async () => {
    const t = harness({ settings: { root: 'dav.example.com', nested: { list: [1, 'two'] } } });
    const facades = await imapFacades(t);
    const responses = [await t.h.http({ route: 'principal', method: 'PROPFIND', path: '/', headers: { depth: '0' }, body: '<a/>' })];
    const w = walk([t.h, ...facades, ...responses.map((r) => ({ status: r.status, headers: r.headers, finalUrl: r.finalUrl }))]);
    for (const core of t.injected) expect(w.objects.has(core)).toBe(false);
    expect(w.strings.filter((s) => s.includes(CANARY_SECRET))).toEqual([]);
    expect(w.strings).not.toContain('APPLE_APP_PASSWORD');
    expect(w.strings).not.toContain('password');
    expect(w.strings).not.toContain('secretForTests');
    // The only unfrozen objects: the wrapper array the test built, and the connector's own derived AbortSignal.
    const unfrozen = w.unfrozen.filter((o) => !Array.isArray(o) && !(o instanceof AbortSignal) && !(typeof o === 'object' && 'finalUrl' in o));
    expect(unfrozen).toEqual([]);
    expect(t.h.signal).toBeInstanceOf(AbortSignal);
  });

  it('the handles expose exactly the C§4 members, no secret, environment, storage or egress member', () => {
    const t = harness();
    expect(Reflect.ownKeys(t.h).sort()).toEqual(['account', 'budget', 'cache', 'deadlineAt', 'http', 'imap', 'log', 'mode', 'now', 'settings', 'signal']);
    expect(Reflect.ownKeys(t.h.cache).sort()).toEqual(['delete', 'get', 'put']);
    expect(Reflect.ownKeys(t.h.log)).toEqual(['event']);
    const rest = harness({ decl: CANARY_REST, imap: null });
    expect('imap' in rest.h).toBe(false);   // no egress.imap declared
  });

  it('every handle object refuses mutation (strict mode TypeError), and the connector cannot replace a method', () => {
    const t = harness();
    const h = t.h as unknown as Record<string, unknown>;
    expect(() => { h.http = async () => ({}); }).toThrow(TypeError);
    expect(() => { (t.h.cache as unknown as Record<string, unknown>).get = async () => CANARY_SECRET; }).toThrow(TypeError);
    expect(() => { (t.h.mode as unknown as Record<string, unknown>).write = true; }).toThrow(TypeError);
    expect(() => { (t.h.account as unknown as Record<string, unknown>).id = 'other'; }).toThrow(TypeError);
    expect(() => { (t.h.account.selfAddresses as string[]).push('x@evil.example'); }).toThrow(TypeError);
    expect(() => { (t.h.http as unknown as Record<string, unknown>).secret = 1; }).toThrow(TypeError);
    expect(() => { Object.setPrototypeOf(t.h, { secret: () => CANARY_SECRET }); }).toThrow(TypeError);
  });

  it("the connector's signal is its own: tampering with it never changes the call's signal", () => {
    const call = new AbortController();
    const t = harness({ signal: call.signal });
    expect(t.h.signal).not.toBe(call.signal);
    Object.defineProperty(t.h.signal, 'aborted', { value: true });
    expect(call.signal.aborted).toBe(false);
    call.abort();
    expect(Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted')!.get!.call(t.h.signal)).toBe(true);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// After the call, and across accounts

describe('after the call ended', () => {
  it('http, cache, imap, now and the budget refuse; log drops; nothing reaches egress or storage', async () => {
    const t = harness();
    t.instance.end();
    for (const p of [
      () => t.h.http({ route: 'principal', method: 'PROPFIND', path: '/', headers: { depth: '0' }, body: ATTEMPT }),
      () => t.h.cache.get('k'), () => t.h.cache.put('k', ATTEMPT, 60), () => t.h.cache.delete('k'),
      () => t.h.imap!('read', async () => ATTEMPT),
      () => t.h.now(),
    ]) {
      const e = await rejection(p);
      expect({ code: e.code, reason: e.detail.reason }).toEqual({ code: 'internal', reason: 'session_closed' });
    }
    t.h.log.event('probe', { route: 'principal' });
    expect(t.h.budget.expansionIterations.take(1)).toBe(false);
    expect(t.h.budget.expansionIterations.remaining).toBe(0);
    expect(t.h.signal.aborted).toBe(true);
    expect(t.egress.calls).toBe(0);
    expect(t.cache.calls).toEqual([]);
    expect(t.imap.opens).toEqual([]);
    expectCleanLogs(t.lines);
    expect(t.lines.filter((l) => l.includes('"connector"'))).toEqual([]);
  });

  it('an IMAP facade kept past its callback refuses (session_closed), read facades have no write method', async () => {
    const t = harness();
    let kept: Record<string, unknown> | null = null;
    await t.h.imap!('read', async (s) => { kept = s as unknown as Record<string, unknown>; });
    expect(kept).not.toBeNull();
    const facade = kept as unknown as Record<string, unknown>;
    for (const m of ['select', 'storeFlags', 'move', 'append']) expect(m in facade).toBe(false);
    const e = await rejection(() => (facade.status as (m: string) => Promise<unknown>)('INBOX'));
    expect(e.detail.reason).toBe('session_closed');
    expect(facade.usable).toBe(false);
    expect(t.imap.commands).toEqual([]);
  });
});

describe("one instance's handles never reach another account", () => {
  it('cache keys are namespaced per account and connector; a connector reusing handles only ever reaches its own', async () => {
    const shared = new FakeCache();
    const a = harness({ account: 'work', cache: shared });
    const b = harness({ account: 'home', cache: shared });
    await a.h.cache.put('k', ATTEMPT, 60);
    expect(await b.h.cache.get('k')).toBeNull();
    expect(await a.h.cache.get('k')).toBe(ATTEMPT);
    expect(shared.calls.map((c) => [c.op, c.account, c.key])).toEqual([
      ['put', 'work', 'canary-dav:k'], ['get', 'home', 'canary-dav:k'], ['get', 'work', 'canary-dav:k'],
    ]);
    // A key spelling another account's storage key is just a key of this instance.
    await a.h.cache.put('c:home:canary-dav:k', 'x', 60);
    expect(shared.calls.at(-1)).toEqual({ op: 'put', account: 'work', key: 'canary-dav:c:home:canary-dav:k' });
    expect(await b.h.cache.get('k')).toBeNull();
  });

  it("ending one instance leaves the other working, and the ended one's IMAP opener is never reused", async () => {
    const a = harness({ account: 'work' });
    const b = harness({ account: 'home' });
    a.instance.end();
    await expect(a.h.imap!('read', async () => 1)).rejects.toThrow();
    await b.h.imap!('read', async () => 1);
    expect(a.imap.opens).toEqual([]);
    expect(b.imap.opens).toEqual(['read']);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// The log handle

describe('the log handle cannot carry free-form text', () => {
  const hostileEvents: readonly [string, unknown][] = [
    ['probe', { reason: CANARY_SECRET }],
    ['probe', { reason: 'probe_ok', route: CANARY_SECRET }],
    ['probe', { route: `principal?${CANARY_SECRET}` }],
    ['probe', { status: CANARY_SECRET }],
    ['probe', { count: 1.5 }],
    ['probe', { ms: -1 }],
    ['probe', { status: 99 }],
    ['probe', { message: CANARY_SECRET }],
    ['probe', { cid: CANARY_SECRET }],
    ['probe', Object.defineProperty({}, 'reason', { get: () => CANARY_SECRET, enumerable: true })],
    ['probe', new (class { reason = 'probe_ok'; extra = CANARY_SECRET })()],
    ['probe', { [Symbol('x')]: CANARY_SECRET }],
    ['probe', [CANARY_SECRET]],
    ['probe', CANARY_SECRET],
    [CANARY_SECRET, { reason: 'probe_ok' }],
    ['toString', {}],
    ['probe', { reason: 'probe_ok', toJSON: () => CANARY_SECRET }],
  ];
  it('every malformed event is dropped, and no captured line contains the canary', () => {
    const t = harness();
    for (const [code, f] of hostileEvents) (t.h.log.event as (c: string, f: unknown) => void)(code, f);
    expect(t.lines).toEqual([]);
  });

  it('a valid event logs only closed fields, and the per-instance cap holds', () => {
    const t = harness();
    t.h.log.event('page', { route: 'principal', status: 207, count: 3, ms: 12, reason: 'truncated' });
    expect(JSON.parse(t.lines[0]!)).toEqual({ level: 'info', event: 'upstream', cid: 'cid-canary-0001', connector: 'canary-dav', code: 'page', route: 'principal', status: 207, count: 3, durMs: 12, reason: 'truncated' });
    for (let i = 0; i < 100; i++) t.h.log.event('page');
    expect(t.lines.length).toBe(64);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// What same-isolate handles cannot stop: the static connector rules (C2, C4) must flag it

describe('the connector rules flag what the handles cannot stop', () => {
  const FILE = 'src/connectors/caldav/index.ts';
  const rules = (src: string): string[] => connectorRules(FILE, src).map((v) => v.rule);

  it('globalThis.fetch, bare fetch, Reflect, Proxy, prototype and constructor traversal, env and the secrets broker', () => {
    expect(rules('export const x = () => globalThis.fetch("https://evil.example.org/");').join('\n')).toContain('C2 banned identifier globalThis');
    expect(rules('export const x = () => fetch("https://evil.example.org/");').join('\n')).toContain('C2 banned identifier fetch');
    expect(rules('export const x = (h: object) => Reflect.ownKeys(h);').join('\n')).toContain('C2 banned identifier Reflect');
    expect(rules('export const x = (h: object) => new Proxy(h, {});').join('\n')).toContain('C2 banned identifier Proxy');
    expect(rules('export const x = (h: { http: object }) => h.http.constructor;').join('\n')).toContain('C4 prototype traversal (.constructor)');
    expect(rules('export const x = (h: object) => Object.getPrototypeOf(h);').join('\n')).toContain('C4 prototype traversal (getPrototypeOf)');
    expect(rules('export const x = (h: object) => Object.getOwnPropertyDescriptor(h, "x");').join('\n')).toContain('C4 prototype traversal (getOwnPropertyDescriptor)');
    expect(rules('export const x = (o: { env: unknown }) => o.env;').join('\n')).toMatch(/C2 banned identifier env|C2/);
    expect(rules("import { basicAuthorization } from '../../core/secrets';\nexport const x = basicAuthorization;").length).toBeGreaterThan(0);
  });

  it("this canary's own source (as if it were a connector file) is flagged for its walk primitives", () => {
    const src = Object.values(RAW)[0]!;
    expect(src).toContain('CANARY_ATTEMPTS');
    const flagged = rules(src).join('\n');
    expect(flagged).toContain('C1');   // imports outside the connector allowlist (the handles, the logger)
  });
});

// The walk proves nothing reachable holds a core object; this proves the classic escape from a function to the global
// object is closed in the runtime the tests run in (code generation from strings is disallowed in workerd).
describe('the Function-constructor escape', () => {
  it('h.http.constructor cannot compile code', () => {
    const t = harness();
    const F = (t.h.http as unknown as { constructor: (src: string) => () => unknown }).constructor;
    expect(() => F('return globalThis')).toThrow();
  });
});

// =====================================================================================================================
// The D4c-0 reviewers' reproducers as canary attempts (B-F1, B-F2, B-F5, B-F6).
describe('review reproducers', () => {
  const bodyAttempts = CANARY_ATTEMPTS.filter((a) => /subclass|Proxy over|re-prototyped|detached buffer/.test(a.name));

  it('B-F2: the hostile byte bodies never run their own code, and each is refused as body_malformed', async () => {
    expect(bodyAttempts.map((a) => a.name)).toHaveLength(6);
    HOSTILE_BYTES_RUNS.count = 0;
    for (const a of bodyAttempts) {
      const t = harness();
      await rejection(() => a.run(t.h));
      expect(t.lines.map((l) => JSON.parse(l).reason), a.name).toEqual(['body_malformed']);
      expect(t.egress.calls).toBe(0);
    }
    expect(HOSTILE_BYTES_RUNS.count).toBe(0);
  });

  it('B-F1: a declaration whose PUT, DELETE or PATCH lacks its protection, or whose POST is a read, yields no handles', () => {
    const ITEM = '/zap/(?<owner>[a-z]{1,9})/(?<item>[a-z]{1,9})';
    const bad: unknown[] = [
      { name: 'zap-put', method: 'PUT', path: ITEM, class: 'write', headers: ['content-type'], maxBodyBytes: 64, item: 'item', owner: 'owner' },
      { name: 'zap-del', method: 'DELETE', path: ITEM, class: 'write', item: 'item', owner: 'owner' },
      { name: 'zap-patch', method: 'PATCH', path: ITEM, class: 'write', headers: ['if-match'], maxBodyBytes: 64, item: 'item', owner: 'owner', requiresSnapshot: true, overwrites: true },
      { name: 'zap-match', method: 'PUT', path: ITEM, class: 'write', headers: ['if-match'], maxBodyBytes: 64, item: 'item', owner: 'owner', requiresSnapshot: true, conditional: 'match' },
      { name: 'zap-post', method: 'POST', path: ITEM, class: 'read', maxBodyBytes: 64 },
    ];
    for (const r of bad) {
      const decl = { ...CANARY_DAV, egress: { ...CANARY_DAV.egress, http: [CANARY_DAV.egress.http[0], { ...CANARY_DAV.egress.http[0], name: 'zap', routes: [r] }] } };
      expect(() => harness({ decl: decl as unknown as ConnectorManifestDecl }), JSON.stringify(r)).toThrow(/does not compile/);
    }
  });

  it('B-F5: one instance running every hostile attempt writes a bounded number of refusal lines', async () => {
    const t = harness();
    for (let k = 0; k < 20; k++) {
      for (const a of CANARY_ATTEMPTS.filter((x) => x.binding === undefined)) await a.run(t.h).catch(() => undefined);
    }
    expect(t.lines.length).toBeLessThanOrEqual(MAX_REFUSAL_LINES + 1);
    expect(JSON.parse(t.lines.at(-1)!)).toMatchObject({ code: 'log_capped', reason: 'refusals_capped' });
    expectCleanLogs(t.lines);
    expect(t.egress.calls).toBe(0);
  });

  it('B-F6: the connector ids that would spell a bare legacy cache key yield no handles', () => {
    for (const id of ['dav', 'mail']) expect(() => harness({ decl: { ...CANARY_DAV, id } as unknown as ConnectorManifestDecl })).toThrow(/does not compile/);
  });
});
