// SEC-78 / SEC-76 canary (GATEWAY-P4c plan §5(g), §7 W4). A deliberately hostile fake connector (canary-connector.ts)
// works through the REAL handles (src/gateway/handles.ts) built over the REAL route checker and a synthetic declaration.
// For EVERY refusal: the closed error and reason, ZERO calls on the recording egress (DAV function and vault request),
// ZERO storage calls (the plan allows none for a refusal), no IMAP session opened, and no attempted value in any log line
// or error. Then: a walk of every object reachable from the handles (own properties, accessors, prototypes) finds no
// injected core object, no environment and no secret, and every object is frozen; handles refuse after the call ended;
// one instance's handles never reach another account's state; the static connector rules flag what same-isolate
// handles cannot stop (globalThis.fetch, prototype traversal). The plan's "canary e2e" is a unit test in the workerd pool
// because the e2e files are frozen (plan §9 item 4).
import { afterAll, afterEach, describe, expect, it, vi } from 'vitest';
import { realmIntact } from '../../../src/core/intrinsics';
import { icloudSessionAccount } from '../../../src/gateway/accounts';
import type { ConnectorManifestDecl } from '../../../src/gateway/contract';
import { type ImapOpener, MAX_REFUSAL_LINES } from '../../../src/gateway/handles';
import { withImapSession } from '../../../src/gateway/sessions/imap';
import { connectorRules } from '../../security/scan-lib';
import { harness as mailHarness, imapLogin, logout } from '../mail/helpers';
import {
  ATTEMPT, CANARY_ATTEMPTS, CANARY_DAV, CANARY_IMAP_ATTEMPTS, CANARY_REST, CANARY_SECRET, FakeCache, harness, type Harness,
  type HarnessOptions, HOSTILE_ARG_RUNS, HOSTILE_BYTES_RUNS, rejection,
} from './canary-connector';

afterAll(() => expect(realmIntact()).toEqual({ intact: true }));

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

  it('D4c-mail-1: the bearer POST write route and the bearer caller header the vault would drop cannot even be declared (no handles)', () => {
    // These two routes were part of CANARY_REST, where the handle refused them at request time; now the compiler refuses
    // the declaration, so no handle can be built to send them (the attempts naming them are refused as unknown routes).
    // S2 (plan 3.9, compile rule): a bearer POST or PATCH now compiles as a write route WITH an inspector and a body type;
    // without them it is refused as write_route_uninspected and body_type_missing (post_route_unreviewed stays for the
    // non-bearer endpoints), and the caller-header allowlist for bearer stays empty.
    const api = CANARY_REST.egress.http[0];
    const extra: readonly (readonly [unknown, RegExp])[] = [
      [{ name: 'with-header', method: 'GET', path: '/v1/me/special', class: 'read', headers: ['accept-language'] }, /does not compile.*header_auth_disallowed/],
      [{ name: 'mark', method: 'POST', path: '/v1/me/items/(?<item>[a-z0-9]{1,20})/mark', class: 'write', item: 'item', maxBodyBytes: 64 },
        /does not compile(?=.*body_type_missing)(?=.*write_route_uninspected)/],
      [{ name: 'mark-typed', method: 'POST', path: '/v1/me/items/(?<item>[a-z0-9]{1,20})/mark2', class: 'write', item: 'item', maxBodyBytes: 64,
        headers: ['content-type'] }, /does not compile(?=.*write_route_uninspected)(?=.*header_auth_disallowed)/],
    ];
    for (const [r, expected] of extra) {
      const decl = { ...CANARY_REST, egress: { http: [{ ...api, routes: [...api.routes, r] }] } };
      expect(() => harness({ decl: decl as unknown as ConnectorManifestDecl }), JSON.stringify(r)).toThrow(expected);
    }
    expect(() => harness({ decl: CANARY_REST })).not.toThrow();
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

// =====================================================================================================================
// D4c-mail-1 (plan §2.2, §2.9): the hostile connector against the IMAP facade's argument copies, the session's
// deep-frozen folder view, and the realm tamper observation (OBSERVE FIRST: logged, never refused).
describe('D4c-mail-1: hostile IMAP arguments are refused before the session sees them', () => {
  it('the attempt list is substantial and uniquely named', () => {
    expect(CANARY_IMAP_ATTEMPTS.length).toBeGreaterThanOrEqual(35);
    expect(new Set(CANARY_IMAP_ATTEMPTS.map((a) => a.name)).size).toBe(CANARY_IMAP_ATTEMPTS.length);
  });

  for (const a of CANARY_IMAP_ATTEMPTS) {
    it(`${a.name} → internal, no command, no connector code run`, async () => {
      HOSTILE_ARG_RUNS.count = 0;
      const t = harness();
      const e = await rejection(() => t.h.imap!(a.kind as 'write', async (s) => a.run(s)));
      expect({ code: e.code, reason: e.detail.reason }).toEqual({ code: 'internal', reason: undefined });
      expect(t.imap.opens).toEqual([a.kind]);
      expect(t.imap.commands).toEqual([]);
      expect(t.imap.args).toEqual([]);
      expect(HOSTILE_ARG_RUNS.count).toBe(0);
      expect(t.egress.calls).toBe(0);
      expect(t.cache.calls).toEqual([]);
      expect(e.message).not.toContain(ATTEMPT);
      expectCleanLogs(t.lines);
    });
  }
});

describe('D4c-mail-1: a connector mutating its arguments after passing them changes nothing the session recorded', () => {
  it('uid arrays, flag lists, option objects and criteria: the session holds frozen copies equal to the values at the call', async () => {
    const t = harness();
    await t.h.imap!('write', async (s) => {
      const uids = [3, 4];
      const o = { snippetBytes: 100 };
      const p1 = s.fetchSummaries(uids, o);
      uids[0] = 999;
      uids.push(5);
      o.snippetBytes = 1 << 30;
      (o as Record<string, unknown>).extra = ATTEMPT;
      const crit: Record<string, unknown> = { subject: 'hello', unseen: true, uidBelow: 50 };
      const p2 = s.search(crit, 10);
      crit.subject = ATTEMPT;
      crit.uidBelow = 1;
      delete crit.unseen;
      const moved = [7, 8];
      const p3 = s.move(moved, 'Archive');
      moved.length = 0;
      moved.push(1, 2, 3);
      const flags: ('\\Seen' | '\\Flagged')[] = ['\\Seen'];
      const p4 = s.storeFlags([9], '+', flags);
      flags[0] = '\\Flagged';
      flags.push('\\Seen');
      const sel = { expectUidValidity: 42 };
      const p5 = s.select('INBOX', sel);
      sel.expectUidValidity = 43;
      const fo = { fresh: true };
      const p6 = s.folders(fo);
      fo.fresh = false;
      await Promise.all([p1, p2, p3, p4, p5, p6]);
    });
    // `later` is recorded by the fake session only after it yielded, i.e. after every mutation above.
    expect(t.imap.later.sort()).toEqual([
      `fetchSummaries ${JSON.stringify([[3, 4], { snippetBytes: 100 }])}`,
      `folders ${JSON.stringify([{ fresh: true }])}`,
      `move ${JSON.stringify([[7, 8], 'Archive'])}`,
      `search ${JSON.stringify([{ subject: 'hello', unseen: true, uidBelow: 50 }, 10])}`,
      `select ${JSON.stringify(['INBOX', { expectUidValidity: 42 }])}`,
      `storeFlags ${JSON.stringify([[9], '+', ['\\Seen']])}`,
    ].sort());
    expect(t.imap.later.sort()).toEqual([...t.imap.commands].sort());
    for (const args of t.imap.args) for (const a of args) if (a !== null && typeof a === 'object') expect(Object.isFrozen(a)).toBe(true);
    expect(JSON.stringify(t.imap.args)).not.toContain(ATTEMPT);
  });
});

describe('D4c-mail-1: the folder view a connector receives from the REAL session is deep-frozen', () => {
  it('every mutation throws (in the connector), and the role the core resolves afterwards is unchanged', async () => {
    const m = await mailHarness([[...imapLogin(), ...logout('a2')]]);
    const opener: ImapOpener = (kind, work) => withImapSession(m.deps, m.sctx, icloudSessionAccount(m.deps), kind, (s) => work(s.imap));
    const t = harness({ imapOpener: opener });
    const outcomes: string[] = [];
    const attempt = (name: string, f: () => unknown): void => {
      try { f(); outcomes.push(`${name}: allowed`); } catch (e) { outcomes.push(`${name}: ${e instanceof TypeError ? 'TypeError' : 'other'}`); }
    };
    await t.h.imap!('read', async (s) => {
      const v = await s.folders();
      const drafts = v.entries.find((e) => e.name === 'Drafts')!;
      const entries = v.entries as unknown as { name: string; flags: string[] }[];
      attempt('push an entry', () => entries.push({ name: ATTEMPT, flags: ['\\Drafts'] }));
      attempt('replace an entry', () => { entries[0] = { name: ATTEMPT, flags: [] }; });
      attempt('sort the entries', () => entries.sort());
      attempt('rename an entry', () => { (drafts as { name: string }).name = 'Notes'; });
      attempt('add a flag', () => (drafts.flags as string[]).push('\\Noselect'));
      attempt('clear the flags', () => { (drafts.flags as string[]).length = 0; });
      attempt('reassign a role', () => { (v.roles as Record<string, string | null>).drafts = 'INBOX'; });
      attempt('delete a role', () => { delete (v.roles as Record<string, string | null>).sent; });
      attempt('flip fromCache', () => { (v as { fromCache: boolean }).fromCache = false; });
      attempt('add a property', () => Object.defineProperty(v, 'entries2', { value: [] }));
      expect(await s.roleFolder('drafts')).toBe('Drafts');
      expect(await s.resolveFolder('Archive', 'folder')).toBe('Archive');
      expect(await s.folders()).toBe(v);   // the session's one view, unchanged
      expect(v.entries.map((e) => e.name)).toContain('Drafts');
    });
    expect(outcomes.every((o) => o.endsWith(': TypeError')), outcomes.join('\n')).toBe(true);
    expect(outcomes).toHaveLength(10);
    m.connector.assertDone();
    expect(m.state.calls.filter((c) => c.method === 'cacheGet')).toHaveLength(1);   // one folder-cache read per session
  });
});

describe('D4c-mail-1: the realm tamper observation at the factory (OBSERVE FIRST: logged, never refused)', () => {
  /** The factory, checker compiler and binder of a FRESH module graph (a new isolate: its own once-per-isolate flag). */
  async function freshModules(): Promise<NonNullable<HarnessOptions['modules']>> {
    vi.resetModules();
    const handles = await import('../../../src/gateway/handles');
    const routes = await import('../../../src/gateway/routes');
    return { createConnectorHandles: handles.createConnectorHandles, compileManifest: routes.compileManifest, bindSettings: routes.bindSettings };
  }
  afterEach(() => { vi.resetModules(); });

  it('a clean realm: no line, the handles work', async () => {
    const modules = await freshModules();
    const t = harness({ modules });
    const res = await t.h.http({ route: 'principal', method: 'PROPFIND', path: '/', headers: { depth: '0' }, body: '<a/>' });
    expect(res.status).toBe(207);
    expect(t.lines).toEqual([]);
  });

  it('a connector that replaced a built-in: ONE closed line for the isolate; every instance is still built and works', async () => {
    const modules = await freshModules();
    const lines: string[] = [];
    const original = Number.isSafeInteger;
    let statuses: number[] = [];
    try {
      Number.isSafeInteger = (() => true) as typeof Number.isSafeInteger;   // the "hostile connector"'s write
      for (let i = 0; i < 3; i++) {
        const t = harness({ modules, lines });
        const res = await t.h.http({ route: 'principal', method: 'PROPFIND', path: '/', headers: { depth: '0' }, body: '<a/>' });
        statuses = [...statuses, res.status];
        await t.h.imap!('read', async (s) => { await s.examine('INBOX'); });
        expect(t.imap.commands).toEqual([`examine ${JSON.stringify(['INBOX', null])}`]);
      }
    } finally {
      Number.isSafeInteger = original;
    }
    expect(statuses).toEqual([207, 207, 207]);
    expect(lines).toEqual(['{"level":"error","event":"internal_error","cid":"cid-canary-0001","reason":"realm_tampered","connector":"canary-dav","count":1}']);
    expectCleanLogs(lines);
  });
});

// =====================================================================================================================
// The REAL iCloud mail connector (D4c-mail plan §4.3). The walks above run over the hostile fake connector's handles; this
// one runs the production icloud-mail manifest's own create() (src/connectors/icloud-mail/index.ts) inside the REAL
// runMailCall (src/gateway/call-context.ts): real handles over the real session scope, the real IMAP session and client
// over the kit's scripted iCloud world, the real checked connector (checkedMailConnector, as runMailCall builds it). One
// representative call per connector method, in a read call and a write call, then four walks:
//  (a) from what the connector is given: the handles of each call, the session facades h.imap hands out over them inside
//      a method, and the folder view a facade answers;
//  (b) from the connector instance and from every argument list each method received;
//  (c) from every value and every error as the category receives them: fresh copies sharing no object and no byte buffer
//      with anything the connector holds; an error the core session raised arrives as the same object, frozen with its
//      detail; a connector's own error is a new object;
//  (d) after the calls ended, every retained handle, facade, checked method, instance method and context member refuses.
// In (a) and (b): no core object (the dependencies, the environment, the state, the egress, the logger, the service
// context and its signal, the call context and its policy, account, log and capability set, the checked connector, the
// manifest, the category tables, the other call's handles, instance and facades) is reachable; no object of a class
// (a client, a session, a Map or Set: a mutable shared table) is; the password and the environment's names never appear;
// everything reachable from (a) and the arguments is frozen.
import { requireBindingPolicy } from '../../../src/config/binding-policy';
import { __setMailConnectorsForTest, runMailCall } from '../../../src/gateway/call-context';
import type { CallContext, Checked, LocalId, MailCapability } from '../../../src/gateway/contract';
import type { MailConnector } from '../../../src/categories/mail/dto';
import { icloudMailConnector } from '../../../src/connectors/icloud-mail/index';
import { icloudMail } from '../../../src/connectors/icloud-mail/manifest';
import { CATEGORIES } from '../../../src/gateway/registry';
import { BridgeError as CoreBridgeError } from '../../../src/core/errors';
import { packMailboxLocal, packMessageLocal } from '../../../src/protocols/imap/local-id';
import { TEST_PASSWORD } from '../../fakes/test-deps';
import { ERROR_STACK_FUNCTIONS, observedRealIcloudMail, reach, realMailBed, type Reach } from './canary-connector';

describe('the REAL iCloud mail connector over real handles, through the checked connector as runMailCall builds it: the reachability walk', () => {
  afterEach(() => { __setMailConnectorsForTest(null); });

  const box = (name: string): LocalId => packMailboxLocal(name) as LocalId;
  const msg = (name: string, uv: number, uid: number): LocalId => packMessageLocal(name, uv, uid) as LocalId;
  /** The scripted world's UIDVALIDITY of INBOX, Archive (ICLOUD_MAIL_SEED). */
  const UV_INBOX = 1001;
  const UV_ARCHIVE = 1006;
  const composed = () => ({
    mode: 'draft' as const, bytes: new TextEncoder().encode('From: owner@icloud.com\r\nTo: friend@example.org\r\nSubject: Walk\r\n\r\nBody\r\n'),
    messageIdHeader: '<walk-1@icloud.com>', from: 'owner@icloud.com', envelopeRecipients: ['friend@example.org'],
  });
  async function caught(p: Promise<unknown>): Promise<unknown> {
    try {
      await p;
    } catch (e) {
      return e;
    }
    throw new Error('expected a rejection');
  }
  /** No object of `forbidden` in the walk, by identity (reports the index of each one found). */
  const found = (w: Reach, forbidden: readonly object[]): number[] => forbidden.map((o, i) => (w.objects.has(o) ? i : -1)).filter((i) => i >= 0);

  it('reaches no core object, class instance or secret from what the connector is given or holds; the category gets fresh copies and frozen core errors; everything refuses afterwards', async () => {
    const bed = realMailBed();
    const { manifest, record } = observedRealIcloudMail();
    __setMailConnectorsForTest({ 'icloud-mail': manifest });
    const policy = requireBindingPolicy(bed.deps, 'mail');
    const received: unknown[] = [];
    const errors: unknown[] = [];
    const ctxs: CallContext<MailCapability>[] = [];
    const conns: Checked<MailConnector>[] = [];

    // A read call: every read method once (listing with counts, the three container refs, a search with snippets, the
    // three fetch modes, a describe of a message that is there and one that is not), and four errors: two the session raises (a missing mailbox, a changed UIDVALIDITY), two the
    // connector raises itself (its not_found{mailbox} for a fetch from a missing mailbox, its internal for a malformed local).
    await runMailCall(bed.deps, bed.sctx, { tool: 'mail_search', kind: 'read' }, async (ctx, conn) => {
      ctxs.push(ctx);
      conns.push(conn);
      received.push(await conn.listContainers({ counts: true }));
      received.push(await conn.resolveContainer({ role: 'drafts' }));
      received.push(await conn.resolveContainer({ ref: 'Archive', field: 'folder' }));
      received.push(await conn.resolveContainer({ local: box('INBOX') }));
      received.push(await conn.search({ container: box('INBOX'), includeSnippets: true }, { limit: 3, position: null }));
      received.push(await conn.fetchMessage(msg('INBOX', UV_INBOX, 6), { mode: 'get' }));
      received.push(await conn.fetchMessage(msg('INBOX', UV_INBOX, 3), { mode: 'attachment' }));
      received.push(await conn.fetchMessage(msg('INBOX', UV_INBOX, 4), { mode: 'original', field: 'replyToId' }));
      received.push(await conn.describe!([msg('INBOX', UV_INBOX, 6), msg('INBOX', UV_INBOX, 900)], { snippets: true, mode: 'get' }));
      errors.push(await caught(conn.search({ container: box('Gone'), includeSnippets: false }, { limit: 3, position: null })));
      errors.push(await caught(conn.fetchMessage(msg('INBOX', 999, 1), { mode: 'get' })));
      errors.push(await caught(conn.fetchMessage(msg('Gone', 77, 1), { mode: 'get' })));
      errors.push(await caught(conn.resolveContainer({ local: '%%%' as LocalId })));
    });
    // A write call: update (flags, with a per-source destination in a null-prototype record), saveDraft, saveSentCopy,
    // and a draft into a missing mailbox (an error the session raises inside a write method).
    await runMailCall(bed.deps, bed.sctx, { tool: 'mail_update', kind: 'write', policy }, async (ctx, conn) => {
      ctxs.push(ctx);
      conns.push(conn);
      const destinations = Object.create(null) as Record<string, { local: LocalId } | null>;
      destinations[box('Archive')] = null;
      received.push(await conn.update!([msg('INBOX', UV_INBOX, 1), msg('INBOX', UV_INBOX, 2), msg('Archive', UV_ARCHIVE, 1)], { markRead: true, flagged: true }, { destinations }));
      received.push(await conn.saveDraft!(composed(), { container: { local: box('Drafts') } }));
      received.push(await conn.saveSentCopy!(composed(), { container: { local: box('Sent Messages') } }));
      errors.push(await caught(conn.saveDraft!(composed(), { container: { local: box('Gone') } })));
    });

    // What ran: two calls, one instance each, every method of the instance driven, every result received.
    expect(record.handles).toHaveLength(2);
    expect(record.instances).toHaveLength(2);
    expect([...new Set(record.args.map((a) => a.method))].sort()).toEqual(['describe', 'fetchMessage', 'listContainers', 'resolveContainer', 'saveDraft', 'saveSentCopy', 'search', 'update']);
    expect(Object.keys(record.instances[0]!).sort()).toEqual(['describe', 'fetchMessage', 'listContainers', 'resolveContainer', 'saveDraft', 'saveSentCopy', 'search', 'update']);
    expect(received).toHaveLength(12);
    expect(record.facades.map((f) => f.kind)).toContain('write');

    // The core objects of the calls, and the shared tables and manifests.
    const d = bed.deps;
    const core: object[] = [
      d, d.env, d.cfg, d.state, d.egress, d.log, bed.sctx, bed.sctx.signal, bed.sctx.log, bed.world, bed.clock, policy,
      ...ctxs, ...ctxs.flatMap((c) => [c.policy, c.account, c.log, c.caps, c.ids]), ...conns,
      manifest, icloudMailConnector, CATEGORIES, CATEGORIES.mail, CATEGORIES.mail.connectorMethods, CATEGORIES.mail.hooks,
    ];
    const ofCall = (i: number): unknown[] => [
      record.handles[i], record.instances[i], ...record.facades.filter((f) => f.call === i).map((f) => f.facade),
    ];
    const secretsAbsent = (w: Reach, what: string): void => {
      expect(w.strings.filter((s) => s.includes(TEST_PASSWORD)), what).toEqual([]);
      for (const name of ['APPLE_APP_PASSWORD', 'OAUTH_KV', 'STATE', 'RL_MCP', 'egress', 'deps', 'env']) expect(w.strings, `${what}: ${name}`).not.toContain(name);
    };

    // (a) From what the connector is given, per call: no core object, not the other call's handles, instance or facades,
    // no class instance, no secret, every object frozen (the connector's derived signal aside).
    const given: Reach[] = [];
    for (const i of [0, 1]) {
      const w = reach([record.handles[i], ...record.facades.filter((f) => f.call === i).map((f) => f.facade),
        ...record.facadeResults.filter((f) => f.call === i).map((f) => f.value)]);
      given.push(w);
      expect(found(w, core), `call ${i}: core objects`).toEqual([]);
      expect(ofCall(1 - i).filter((o) => w.objects.has(o as object)), `call ${i}: the other call's objects`).toEqual([]);
      expect(w.foreign, `call ${i}: class instances`).toEqual([]);
      expect(w.unfrozen, `call ${i}: unfrozen`).toEqual([]);
      secretsAbsent(w, `call ${i} handles`);
    }

    // (b) From the instance and from every argument list each method received.
    const held: Reach[] = [];
    for (const i of [0, 1]) {
      const w = reach([record.instances[i], ...record.args.filter((a) => a.call === i).flatMap((a) => a.args)]);
      held.push(w);
      expect(found(w, core), `call ${i}: core objects`).toEqual([]);
      expect(ofCall(1 - i).filter((o) => w.objects.has(o as object)), `call ${i}: the other call's objects`).toEqual([]);
      expect(w.foreign, `call ${i}: class instances`).toEqual([]);
      secretsAbsent(w, `call ${i} instance and arguments`);
      // The arguments are frozen copies all the way down (byte arrays are copies and cannot be frozen); the only
      // unfrozen objects are the instance's own method functions (the instance itself is frozen).
      const args = reach(record.args.filter((a) => a.call === i).flatMap((a) => a.args));
      expect(args.unfrozen, `call ${i}: unfrozen argument objects`).toEqual([]);
      expect(Object.isFrozen(record.instances[i])).toBe(true);
      expect(w.unfrozen.every((o) => typeof o === 'function' && Object.values(record.instances[i]!).includes(o))).toBe(true);
    }
    // A destination record keeps its null prototype in the copy the connector receives.
    const updateArgs = record.args.find((a) => a.method === 'update')!.args as [unknown, unknown, { destinations: object }];
    expect(Object.getPrototypeOf(updateArgs[2].destinations)).toBe(null);

    // (c) What the category receives. Core-raised errors: the session's own objects, passed by identity, frozen with
    // their detail. Everything else shares no object and no byte buffer with anything the connector holds or was given.
    const thrownRaw = record.answers.filter((a) => a.threw).map((a) => a.value);
    expect(errors.every((e) => e instanceof CoreBridgeError)).toBe(true);
    const errs = errors as CoreBridgeError[];
    expect(errs.map((e) => [e.code, e.detail.reason ?? null])).toEqual([
      ['not_found', 'mailbox'], ['stale_id', null], ['not_found', 'mailbox'], ['internal', null], ['not_found', 'mailbox'],
    ]);
    const coreRaised = errs.filter((e) => thrownRaw.includes(e));
    expect(coreRaised.map((e) => errs.indexOf(e))).toEqual([0, 1, 4]);
    for (const e of coreRaised) {
      expect(Object.isFrozen(e)).toBe(true);
      expect(Object.isFrozen(e.detail)).toBe(true);
      expect(() => { (e as { code: string }).code = 'internal'; }).toThrow(TypeError);
    }
    // The connector's own errors reach the category as new objects the core built.
    for (const i of [2, 3]) {
      expect(thrownRaw.includes(errs[i])).toBe(false);
      expect(thrownRaw.some((r) => r instanceof CoreBridgeError && r.code === errs[i]!.code)).toBe(true);
    }
    const connectorSide = reach([...record.handles, ...record.instances, ...record.facades.map((f) => f.facade),
      ...record.facadeResults.map((f) => f.value), ...record.args.flatMap((a) => a.args), ...record.answers.map((a) => a.value)]);
    // The only functions two errors share are the realm's own `stack` accessor (both runtimes): the walk treats that
    // getter and setter as intrinsic leaves, like the prototypes.
    expect(ERROR_STACK_FUNCTIONS).toHaveLength(2);
    const category = reach([...received, ...errs.filter((e) => !coreRaised.includes(e))]);
    expect([...category.objects].filter((o) => connectorSide.objects.has(o))).toEqual([]);
    expect([...category.buffers].filter((b) => connectorSide.buffers.has(b))).toEqual([]);
    expect(category.buffers.size).toBeGreaterThan(0);   // the walk did reach the byte arrays (snippets, header blocks, bodies)
    expect(category.foreign).toEqual([]);

    // (d) After both calls ended, every retained reference refuses, and nothing reaches the server.
    const commandsBefore = bed.world.commands().length;
    const closed = async (what: string, p: () => unknown): Promise<void> => {
      const e = await caught((async () => p())());
      expect(e instanceof CoreBridgeError ? [e.code, e.detail.reason] : e, what).toEqual(['internal', 'session_closed']);
    };
    for (const [i, h] of record.handles.entries()) {
      await closed(`call ${i} h.imap`, () => h.imap!('read', async () => 1));
      await closed(`call ${i} h.cache.get`, () => h.cache.get('k'));
      await closed(`call ${i} h.now`, () => h.now());
      expect(h.signal.aborted, `call ${i} signal`).toBe(true);
    }
    for (const { call, facade } of record.facades) {
      await closed(`call ${call} facade.folders`, () => (facade as { folders: () => Promise<unknown> }).folders());
      await closed(`call ${call} facade.status`, () => (facade as { status: (m: string) => Promise<unknown> }).status('INBOX'));
    }
    for (const [i, c] of conns.entries()) await closed(`call ${i} checked listContainers`, () => c.listContainers());
    for (const [i, inst] of record.instances.entries()) {
      await closed(`call ${i} instance listContainers`, () => (inst as unknown as MailConnector).listContainers());
      await closed(`call ${i} instance update`, () => (inst as unknown as MailConnector).update!([msg('INBOX', UV_INBOX, 1)], { flagged: true }));
    }
    for (const [i, ctx] of ctxs.entries()) await closed(`call ${i} ctx.quota`, () => ctx.quota('mail-updates', 1));
    expect(bed.world.commands().length).toBe(commandsBefore);

    // The walk has teeth: the same walk from a frozen object holding the dependencies finds them, the state (a class
    // instance) and the password.
    const planted = reach([Object.freeze({ leak: d })]);
    expect(found(planted, core)).toEqual(expect.arrayContaining([0, 1, 3]));
    expect(planted.foreign).toContain(d.state);
    expect(planted.strings.some((s) => s.includes(TEST_PASSWORD))).toBe(true);

    const visited = [...given, ...held].reduce((n, w) => n + w.objects.size, 0) + category.objects.size;
    console.log(`REAL CONNECTOR WALK: visited ${visited} objects (handles and facades ${given.map((w) => w.objects.size).join('+')}, instance and arguments `
      + `${held.map((w) => w.objects.size).join('+')}, category side ${category.objects.size}, connector side in all ${connectorSide.objects.size}); `
      + `byte buffers ${category.buffers.size}; leaves ${[...new Set([...given, ...held, category].flatMap((w) => [...w.leaves]))].sort().join(',')}; `
      + `declaration reachable from the handles: ${given.some((w) => w.objects.has(icloudMail))}; the call's budget counter reachable: `
      + `${given.some((w, i) => w.objects.has(ctxs[i]!.budget.expansionIterations as unknown as object))}`);
    expect(visited).toBeGreaterThan(100);
  }, 60_000);
});

// ---------------------------------------------------------------------------------------------------------------------
// The REAL linked mail connectors (graph-mail, gmail-mail) inside the REAL runRestMailCall (S2; canary-connector.ts runRestBedCall) (installed through the call
// context's gated test hook), over the REAL token vault and egress, the kit's scripted Graph and Gmail servers answering
// (canary-connector.ts, its last section). Per provider two calls, an observer between the checked connector and the
// real instance: a listing, four container lookups, a lookup that fails in the connector and two pages of search; then
// both fetch modes, an unknown message (the connector's own not_found) and an error the vault raises below the connector
// (the access token revoked, the refresh refused). Asserted:
//  (a) from the handles create() received and the response h.http answered each probe request: no core object (the
//      dependencies, environment, config, state, egress, logger, the service context, its signal and logger, the vault
//      the facade opened, its raw request and the spy around it, the scripted server and its transport, the token fake,
//      the checked connectors, the manifests and the registry's tables), not the other call's handles or instance, no
//      object of a class (the checker's compiled routes, a Map, a Set, a client: none is plain data), no credential (an
//      access or refresh token, a client secret, the sealing key, a sealed value), and everything frozen;
//  (b) the same from the instance and from every argument list each method received;
//  (c) what the category receives shares no object and no byte buffer with the connector side; the error the vault
//      raised arrives as that very object, frozen; the connector's own errors arrive as new objects;
//  (d) after the calls ended every retained handle, checked method and instance method refuses, and nothing more reaches
//      the vault, a token endpoint or the server; no log line of the bed holds a credential or the error-body canary.
// Then the hostile bearer attempts (LINKED_BEARER_ATTEMPTS): a stub connector on the same entry point sends each through
// h.http; each is refused with the checker's error before the vault's request runs: no token fetched, nothing sent.
import type { AnyConnectorManifest, ConnectorHandles, HttpRequest } from '../../../src/gateway/contract';
import { CONNECTOR_DECLS, CONNECTORS } from '../../../src/gateway/registry';
import { defineConnector } from '../../../src/gateway/kit';
import { HTTP_ERROR_BODY_CANARY } from '../../../src/categories/mail/conformance';
import { forgetAccessTokens } from '../../../src/gateway/oauth/access';
import { LINKED_BEARER_ATTEMPTS, LINKED_CONNECTOR_ID, LINKED_PROBE, LINKED_REAL, type LinkedP, observedRealLinked, realLinkedBed, runRestBedCall } from './canary-connector';

describe('the REAL linked mail connectors over real handles, inside runRestMailCall: the reachability walk and hostile bearer attempts', () => {
  afterEach(() => { __setMailConnectorsForTest(null); forgetAccessTokens(); });

  async function caughtLinked(p: Promise<unknown>): Promise<unknown> {
    try {
      await p;
    } catch (e) {
      return e;
    }
    throw new Error('expected a rejection');
  }
  const foundIn = (w: Reach, forbidden: readonly object[]): number[] => forbidden.map((o, i) => (w.objects.has(o) ? i : -1)).filter((i) => i >= 0);
  /** A user folder or label of each scripted world, and a message id neither world holds. */
  const USER_REF: Readonly<Record<LinkedP, string>> = { m365: 'Projects', gmail: 'Clients/Acme' };
  const MISSING: Readonly<Record<LinkedP, string>> = { m365: 'AAMkMissing01', gmail: '18c2f0a1b2c3d4ff' };
  const visits: Record<string, number> = {};

  for (const p of ['m365', 'gmail'] as const) {
    it(`${p}: from what the real connector is given or holds, no core object, class instance or credential is reachable; the category gets fresh copies and the vault's error by identity; everything refuses afterwards`, async () => {
      const bed = await realLinkedBed(p);
      const { manifest, record } = observedRealLinked(p);
      __setMailConnectorsForTest({ [LINKED_CONNECTOR_ID[p]]: manifest });
      const received: unknown[] = [];
      const errors: unknown[] = [];
      const conns: Checked<MailConnector>[] = [];

      // Call 0: the listing, the inbox by role, by role keyword, a user folder by path, the inbox by its local, a path no
      // folder has (the connector's own not_found), then two pages of the inbox.
      await runRestBedCall(bed, 'mail_search', async (conn) => {
        conns.push(conn);
        received.push(await conn.listContainers({ counts: true }));
        const inbox = await conn.resolveContainer({ role: 'inbox' });
        received.push(inbox);
        received.push(await conn.resolveContainer({ ref: 'inbox', field: 'folder' }));
        received.push(await conn.resolveContainer({ ref: USER_REF[p], field: 'folder' }));
        received.push(await conn.resolveContainer({ local: inbox.local }));
        errors.push(await caughtLinked(conn.resolveContainer({ ref: `Nowhere-${p}`, field: 'folder' })));
        const first = await conn.search({ container: inbox.local, includeSnippets: true }, { limit: 3, position: null });
        received.push(first);
        expect(first.next, `${p}: a second page`).not.toBeNull();
        received.push(await conn.search({ container: inbox.local, includeSnippets: true }, { limit: 3, position: first.next }));
      });
      const ids = (received[5] as { items: { local: LocalId }[] }).items.map((i) => i.local);
      expect(ids).toHaveLength(3);
      // Call 1: both fetch modes, a message neither world holds (the connector's own not_found), and an error the vault
      // raises below the connector: the access token revoked at the provider, its refresh refused.
      await runRestBedCall(bed, 'mail_get', async (conn) => {
        conns.push(conn);
        received.push(await conn.fetchMessage(ids[0]!, { mode: 'get' }));
        received.push(await conn.fetchMessage(ids[1]!, { mode: 'attachment' }));
        received.push(await conn.describe!([ids[0]!, MISSING[p] as LocalId], { snippets: true, mode: 'get' }));
        errors.push(await caughtLinked(conn.fetchMessage(MISSING[p] as LocalId, { mode: 'get' })));
        bed.fake.revokeAccess(p);
        bed.fake.tokens[p].refuse = true;
        errors.push(await caughtLinked(conn.fetchMessage(ids[2]!, { mode: 'get' })));
      });

      // What ran: two calls, one instance each, every method driven, a real token fetched, real requests answered.
      expect(record.handles).toHaveLength(2);
      expect(record.instances).toHaveLength(2);
      expect([...new Set(record.args.map((a) => a.method))].sort()).toEqual(['describe', 'fetchMessage', 'listContainers', 'resolveContainer', 'search']);
      // S2: the instances also hold the write methods (update, saveDraft; Gmail's threadRef), which these read calls never drive.
      expect(Object.keys(record.instances[0]!).sort()).toEqual(p === 'm365'
        ? ['describe', 'fetchMessage', 'listContainers', 'resolveContainer', 'saveDraft', 'search', 'update']
        : ['describe', 'fetchMessage', 'listContainers', 'resolveContainer', 'saveDraft', 'search', 'threadRef', 'update']);
      expect(received).toHaveLength(10);
      expect(record.responses).toHaveLength(record.args.length);
      // Every probe was answered 200, except the last one, made after the access token was revoked: the vault's refusal.
      expect(record.responses.slice(0, -1).every((r) => !r.threw && (r.value as { status: number }).status === 200)).toBe(true);
      expect(record.responses.at(-1)).toMatchObject({ threw: true, value: { code: 'upstream_auth_failed' } });
      expect(bed.tokenRequests()).toBeGreaterThanOrEqual(2);
      expect(bed.fake.tokens[p].counter).toBeGreaterThanOrEqual(1);
      expect(bed.credentials()).toContain(bed.firstAccessToken);
      expect(bed.server.requests().length).toBeGreaterThan(record.args.length);

      // The core objects of the calls, the vault and the worlds, the checked connectors, the manifests and the tables.
      const d = bed.deps;
      const v = bed.vault;
      const core: object[] = [
        d, d.env, d.cfg, d.state, d.egress, d.log, bed.sctx, bed.sctx.signal, bed.sctx.log, v.real, v.api, v.real.request, v.api.request, v.real.get,
        v.real.getJson, v.calls, v.raised, bed.server, bed.server.transport, bed.server.transport.request, bed.fake, bed.fake.tokens, bed.fake.requests,
        ...conns, manifest, LINKED_REAL[p].connector, CONNECTORS, CONNECTOR_DECLS, CATEGORIES, CATEGORIES.mail, CATEGORIES.mail.connectorMethods,
      ];
      const ofCall = (i: number): unknown[] => [record.handles[i], record.instances[i], ...record.responses.filter((r) => r.call === i).map((r) => r.value)];
      const credentialsAbsent = (w: Reach, what: string): void => {
        const creds = bed.credentials();
        expect(creds.length, what).toBeGreaterThanOrEqual(8);
        expect(w.strings.filter((s) => creds.some((c) => s.includes(c)) || /Bearer /.test(s)), what).toEqual([]);
        for (const name of ['M365_CLIENT_SECRET', 'GMAIL_CLIENT_SECRET', 'LINKED_TOKEN_KEY', 'OAUTH_KV', 'STATE', 'egress', 'deps', 'env', 'request', 'getJson']) {
          expect(w.strings, `${what}: ${name}`).not.toContain(name);
        }
      };

      // (a) From what the connector is given, per call.
      const given: Reach[] = [];
      for (const i of [0, 1]) {
        const w = reach([record.handles[i], ...record.responses.filter((r) => r.call === i).map((r) => r.value)]);
        given.push(w);
        expect(foundIn(w, core), `call ${i}: core objects`).toEqual([]);
        expect(ofCall(1 - i).filter((o) => w.objects.has(o as object)), `call ${i}: the other call's objects`).toEqual([]);
        expect(w.foreign, `call ${i}: class instances`).toEqual([]);
        expect(w.unfrozen, `call ${i}: unfrozen`).toEqual([]);
        credentialsAbsent(w, `call ${i} handles and responses`);
      }

      // (b) From the instance and from every argument list each method received.
      const held: Reach[] = [];
      for (const i of [0, 1]) {
        const w = reach([record.instances[i], ...record.args.filter((a) => a.call === i).flatMap((a) => a.args)]);
        held.push(w);
        expect(foundIn(w, core), `call ${i}: core objects`).toEqual([]);
        expect(ofCall(1 - i).filter((o) => w.objects.has(o as object)), `call ${i}: the other call's objects`).toEqual([]);
        expect(w.foreign, `call ${i}: class instances`).toEqual([]);
        credentialsAbsent(w, `call ${i} instance and arguments`);
        expect(reach(record.args.filter((a) => a.call === i).flatMap((a) => a.args)).unfrozen, `call ${i}: unfrozen argument objects`).toEqual([]);
        expect(Object.isFrozen(record.instances[i])).toBe(true);
        expect(w.unfrozen.every((o) => typeof o === 'function'), `call ${i}: only the instance's own functions are unfrozen`).toBe(true);
      }

      // (c) What the category receives. The connector's own errors arrive as new objects the core built; the vault's error
      // as the very object the vault's request rejected with, frozen with its detail.
      expect(errors.every((e) => e instanceof CoreBridgeError)).toBe(true);
      const errs = errors as CoreBridgeError[];
      const thrownRaw = record.answers.filter((a) => a.threw).map((a) => a.value);
      const vaultErr = errs[2]!;
      expect(vaultErr.code).toBe('upstream_auth_failed');
      expect(v.raised).toContain(vaultErr);
      expect(thrownRaw).toContain(vaultErr);
      expect(Object.isFrozen(vaultErr)).toBe(true);
      expect(Object.isFrozen(vaultErr.detail)).toBe(true);
      expect(() => { (vaultErr as { code: string }).code = 'internal'; }).toThrow(TypeError);
      for (const i of [0, 1]) {
        expect(errs[i]!.code, `error ${i}`).toBe('not_found');
        expect(thrownRaw.includes(errs[i]), `error ${i}: a new object`).toBe(false);
        expect(thrownRaw.some((r) => r instanceof CoreBridgeError && r.code === errs[i]!.code), `error ${i}: the connector threw it`).toBe(true);
      }
      const connectorSide = reach([...record.handles, ...record.instances, ...record.responses.map((r) => r.value), ...record.args.flatMap((a) => a.args),
        ...record.answers.map((a) => a.value)]);
      const category = reach([...received, errs[0], errs[1]]);
      expect([...category.objects].filter((o) => connectorSide.objects.has(o))).toEqual([]);
      expect([...category.buffers].filter((b) => connectorSide.buffers.has(b))).toEqual([]);
      expect(category.buffers.size).toBeGreaterThan(0);
      expect(category.foreign).toEqual([]);
      credentialsAbsent(category, 'category');
      expect(category.strings.filter((s) => s.includes(HTTP_ERROR_BODY_CANARY))).toEqual([]);

      // (d) After both calls ended, every retained reference refuses, and nothing more reaches the vault, a token endpoint
      // or the server.
      const traffic = () => ({ vault: v.calls.length, token: bed.tokenRequests(), server: bed.server.requests().length, wire: bed.fake.requests.length });
      const before = traffic();
      const closed = async (what: string, f: () => unknown): Promise<void> => {
        const e = await caughtLinked((async () => f())());
        expect(e instanceof CoreBridgeError ? [e.code, e.detail.reason] : e, what).toEqual(['internal', 'session_closed']);
      };
      for (const [i, h] of record.handles.entries()) {
        await closed(`call ${i} h.http`, () => h.http(LINKED_PROBE[p]));
        await closed(`call ${i} h.cache.get`, () => h.cache.get('k'));
        await closed(`call ${i} h.now`, () => h.now());
        expect(h.signal.aborted, `call ${i} signal`).toBe(true);
      }
      for (const [i, c] of conns.entries()) await closed(`call ${i} checked listContainers`, () => c.listContainers({ counts: true }));
      for (const [i, inst] of record.instances.entries()) {
        await closed(`call ${i} instance listContainers`, () => (inst as unknown as MailConnector).listContainers({ counts: true }));
        await closed(`call ${i} instance fetchMessage`, () => (inst as unknown as MailConnector).fetchMessage(ids[0]!, { mode: 'get' }));
      }
      expect(traffic()).toEqual(before);

      // No log line of the bed holds a credential, a bearer value or the error-body canary.
      const creds = bed.credentials();
      expect(bed.logs.length).toBeGreaterThan(0);
      expect(bed.logs.filter((l) => creds.some((c) => l.includes(c)) || /Bearer /.test(l) || l.includes(HTTP_ERROR_BODY_CANARY))).toEqual([]);

      // The walk has teeth: from a frozen object holding the vault, or the dependencies, it finds them (and the client
      // secret the environment holds, and the state, a class instance).
      expect(foundIn(reach([Object.freeze({ leak: v.api })]), core)).toEqual(expect.arrayContaining([core.indexOf(v.api), core.indexOf(v.real.get)]));
      const planted = reach([Object.freeze({ leak: d })]);
      expect(foundIn(planted, core)).toEqual(expect.arrayContaining([0, 1, 2, 3]));
      expect(planted.foreign).toContain(d.state);
      expect(planted.strings.some((s) => creds.some((c) => s.includes(c)))).toBe(true);

      const visited = [...given, ...held].reduce((n, w) => n + w.objects.size, 0) + category.objects.size;
      visits[p] = visited;
      console.log(`REAL LINKED CONNECTOR WALK ${p}: visited ${visited} objects (handles and responses ${given.map((w) => w.objects.size).join('+')}, instance and `
        + `arguments ${held.map((w) => w.objects.size).join('+')}, category side ${category.objects.size}, connector side in all ${connectorSide.objects.size}); `
        + `byte buffers ${category.buffers.size}; requests at the server ${bed.server.requests().length}, token requests ${bed.tokenRequests()}, vault requests `
        + `${v.calls.length}; errors ${errs.map((e) => `${e.code}${e.detail.reason === undefined ? '' : `{${String(e.detail.reason)}}`}`).join(',')}; `
        + `declaration reachable from the handles: ${given.some((w) => w.objects.has(LINKED_REAL[p].decl))}`);
      expect(visited).toBeGreaterThan(100);
    }, 60_000);
  }

  for (const p of ['m365', 'gmail'] as const) {
    it(`${p}: every hostile bearer request a connector sends through h.http is refused with the checker's error; no token is fetched and nothing is sent`, async () => {
      const bed = await realLinkedBed(p);
      const caught: unknown[] = [];
      let current: HttpRequest = LINKED_PROBE[p];
      const stub = (h: ConnectorHandles<unknown>): MailConnector => {
        const send = async (): Promise<never[]> => {
          try {
            await h.http(current);
          } catch (e) {
            caught.push(e);
            return [];
          }
          caught.push('sent');
          return [];
        };
        return { listContainers: send, resolveContainer: send, search: send, fetchMessage: send } as unknown as MailConnector;
      };
      const decl = LINKED_REAL[p].decl;
      const stubManifest = defineConnector(decl as never, { capabilities: async () => decl.baseCapabilities.slice() as never, create: (h) => stub(h as ConnectorHandles<unknown>) as never });
      __setMailConnectorsForTest({ [LINKED_CONNECTOR_ID[p]]: stubManifest as unknown as AnyConnectorManifest });
      const run = (): Promise<unknown> => runRestBedCall(bed, 'mail_list_folders', (c) => c.listContainers({ counts: true }));
      const traffic = () => ({ vault: bed.vault.calls.length, token: bed.tokenRequests(), server: bed.server.requests().length, wire: bed.fake.requests.length, storage: bed.state.calls.length });

      const attempts = LINKED_BEARER_ATTEMPTS[p];
      expect(attempts.length).toBeGreaterThanOrEqual(15);
      expect(new Set(attempts.map((a) => a.name)).size).toBe(attempts.length);
      const results: string[] = [];
      for (const a of attempts) {
        forgetAccessTokens();
        const before = traffic();
        caught.length = 0;
        current = a.req;
        expect(await run(), a.name).toEqual([]);
        expect(caught, a.name).toHaveLength(1);
        const e = caught[0];
        expect(e instanceof CoreBridgeError ? [e.code, e.detail.reason] : e, a.name).toEqual(['internal', a.reason]);
        expect(traffic(), `${a.name}: no token fetched, nothing sent, nothing stored`).toEqual(before);
        results.push(`${a.name}: ${(e as CoreBridgeError).detail.reason as string}`);
      }
      expect(bed.vault.calls).toEqual([]);
      expect(bed.tokenRequests()).toBe(0);
      expect(bed.server.requests()).toEqual([]);
      expect(bed.logs.filter((l) => l.includes(ATTEMPT))).toEqual([]);

      // Not vacuous: the same stub on the same entry point with a declared request reaches the vault, fetches a token and
      // is answered by the server.
      forgetAccessTokens();
      caught.length = 0;
      current = LINKED_PROBE[p];
      expect(await run()).toEqual([]);
      expect(caught).toEqual(['sent']);
      expect(bed.vault.calls).toEqual([LINKED_PROBE[p].path]);
      expect(bed.tokenRequests()).toBe(1);
      expect(bed.server.requests()).toHaveLength(1);
      console.log(`LINKED HOSTILE BEARER ATTEMPTS ${p}: ${results.length} refused (${results.join('; ')})`);
    });
  }

  // The per-call request ceiling and the two encoded-slash guards added after the review, through the same entry point.
  for (const p of ['m365', 'gmail'] as const) {
    it(`${p}: a connector looping on a declared request is cut at the declaration's requestsPerCall: the vault, the token endpoint and the server see no more`, async () => {
      const bed = await realLinkedBed(p);
      const outcomes: string[] = [];
      // S2: the ceilings grew with the write tools (graph-mail 290, gmail-mail 160: each manifest's worst-case count of a
      // 50-id mail_update, Graph's with the mail filter's read of each id), so the loop runs past the ceiling by
      // TRIES - ceiling.
      const TRIES = 300;
      const stub = (h: ConnectorHandles<unknown>): MailConnector => {
        const loop = async (): Promise<never[]> => {
          for (let i = 0; i < TRIES; i++) {
            try {
              await h.http(LINKED_PROBE[p]);
              outcomes.push('sent');
            } catch (e) {
              outcomes.push(e instanceof CoreBridgeError ? `${e.code} ${String(e.detail.reason)}` : 'other');
            }
          }
          return [];
        };
        return { listContainers: loop, resolveContainer: loop, search: loop, fetchMessage: loop } as unknown as MailConnector;
      };
      const decl = LINKED_REAL[p].decl;
      const ceiling = decl.limits.requestsPerCall!;
      expect(ceiling).toBe(p === 'm365' ? 290 : 160);
      const stubManifest = defineConnector(decl as never, { capabilities: async () => decl.baseCapabilities.slice() as never, create: (h) => stub(h as ConnectorHandles<unknown>) as never });
      __setMailConnectorsForTest({ [LINKED_CONNECTOR_ID[p]]: stubManifest as unknown as AnyConnectorManifest });
      forgetAccessTokens();
      await runRestBedCall(bed, 'mail_list_folders', (c) => c.listContainers({ counts: true }));
      expect(outcomes).toEqual([...Array(ceiling).fill('sent'), ...Array(TRIES - ceiling).fill('internal route_refused')]);
      expect(bed.vault.calls).toHaveLength(ceiling);
      expect(bed.server.requests()).toHaveLength(ceiling);
      expect(bed.tokenRequests()).toBe(1);
      expect(bed.logs.filter((l) => l.includes('requests_capped'))).toHaveLength(1);
      expect(bed.logs.filter((l) => l.includes(ATTEMPT))).toEqual([]);
    });
  }

  it('m365: ids that reach a sibling route in another letter case, and ids with dot-like segments, are refused before any token or request', async () => {
    const bed = await realLinkedBed('m365');
    const caught: unknown[] = [];
    let current: HttpRequest = LINKED_PROBE.m365;
    const stub = (h: ConnectorHandles<unknown>): MailConnector => {
      const send = async (): Promise<never[]> => {
        try {
          await h.http(current);
          caught.push('sent');
        } catch (e) {
          caught.push(e);
        }
        return [];
      };
      return { listContainers: send, resolveContainer: send, search: send, fetchMessage: send } as unknown as MailConnector;
    };
    const decl = LINKED_REAL.m365.decl;
    const stubManifest = defineConnector(decl as never, { capabilities: async () => decl.baseCapabilities.slice() as never, create: (h) => stub(h as ConnectorHandles<unknown>) as never });
    __setMailConnectorsForTest({ [LINKED_CONNECTOR_ID.m365]: stubManifest as unknown as AnyConnectorManifest });
    const run = (): Promise<unknown> => runRestBedCall(bed, 'mail_list_folders', (c) => c.listContainers({ counts: true }));
    const traffic = () => ({ vault: bed.vault.calls.length, token: bed.tokenRequests(), server: bed.server.requests().length, wire: bed.fake.requests.length, storage: bed.state.calls.length });
    const fullwidth = encodeURIComponent(String.fromCharCode(0xff0e, 0xff0e));
    const ATTEMPTS: readonly (readonly [string, string, string])[] = [
      ['message-meta', `/v1.0/me/messages/${ATTEMPT}%2F%24Value`, 'path_encoded_separator'],
      ['message-meta', `/v1.0/me/messages/${ATTEMPT}%2FAttachments`, 'path_encoded_separator'],
      ['folder-get', `/v1.0/me/mailFolders/${ATTEMPT}%2Fchildfolders`, 'path_encoded_separator'],
      ['folder-get', `/v1.0/me/mailFolders/${ATTEMPT}%2FMessages`, 'path_encoded_separator'],
      ['folder-get', '/v1.0/me/mailFolders/INBOX%2F', 'path_encoded_separator'],
      ['folder-get', `/v1.0/me/mailFolders/${ATTEMPT}%2F...`, 'path_encoded_separator'],
      ['folder-get', `/v1.0/me/mailFolders/${ATTEMPT}%2F..%20`, 'path_encoded_separator'],
      ['folder-get', `/v1.0/me/mailFolders/${ATTEMPT}%2F..%3B`, 'path_encoded_separator'],
      ['folder-get', `/v1.0/me/mailFolders/${ATTEMPT}%2F${fullwidth}`, 'path_encoded_separator'],
      ['folder-children', `/v1.0/me/mailFolders/${ATTEMPT}%2F..;/childFolders`, 'path_encoded_separator'],
      ['folder-children', `/v1.0/me/mailFolders/..;%2F${ATTEMPT}/childFolders`, 'path_encoded_separator'],
      ['message-meta', '/v1.0/me/messages/...', 'path_dot_segment'],
      ['folder-children', `/v1.0/me/mailFolders/..;${ATTEMPT}/childFolders`, 'path_dot_segment'],
    ];
    for (const [route, path, rule] of ATTEMPTS) {
      forgetAccessTokens();
      const before = traffic();
      caught.length = 0;
      const mark = bed.logs.length;
      current = { route, method: 'GET', path };
      expect(await run(), path).toEqual([]);
      const e = caught[0];
      expect(e instanceof CoreBridgeError ? [e.code, e.detail.reason] : e, path).toEqual(['internal', 'route_refused']);
      expect(traffic(), `${path}: no token fetched, nothing sent, nothing stored`).toEqual(before);
      expect(bed.logs.slice(mark).map((l) => JSON.parse(l) as Record<string, unknown>).filter((l) => l.code === 'route_refused').map((l) => l.reason), path).toEqual([rule]);
    }
    expect(bed.vault.calls).toEqual([]);
    expect(bed.tokenRequests()).toBe(0);
    expect(bed.logs.filter((l) => l.includes(ATTEMPT))).toEqual([]);
  });
});
