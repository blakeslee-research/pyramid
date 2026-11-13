// SEC-76 / SEC-78 / SEC-84 / SEC-90 / SEC-108 (GATEWAY-P4c plan §4, §5(e), §7 W4): the connector handles of
// src/gateway/handles.ts, step by step, over the REAL route checker. The sequence (check → mode → snapshot binding →
// inspector → transport → slot and deadline → send the MATCH's outputs → response), with accepting and refusing cases
// per step; the bytes on the wire are the checked ones even when the connector's request object changes under the call;
// the DAV adapter reproduces today's header spelling and order (the equivalence recording pins them) and the bearer path
// makes exactly the vault calls `get` makes; response limit and timeout equal the declaration's; two instances never
// share a cache key or a session; every handle is frozen; the log handle refuses free-form text.
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ConnectorManifestDecl, HttpRequest, InspectorSpec, OutboundDecision } from '../../../src/gateway/contract';
import type { LinkedHttpRequest } from '../../../src/core/egress';
import { BridgeError } from '../../../src/core/errors';
import { realmIntact } from '../../../src/core/intrinsics';
import { cacheKeyFor } from '../../../src/gateway/account-state';
import { createConnectorHandles, DAV_HEADER_SPELLING, LEGACY_CACHE_KEYS, MAX_REFUSAL_LINES } from '../../../src/gateway/handles';
import { type CallStateView, createInspectorRegistry, NO_CALL_STATE, type SnapshotState } from '../../../src/gateway/inspect';
import { forgetAccessTokens, openVault, type VaultAccount } from '../../../src/gateway/oauth/access';
import { CONNECTOR_DECLS } from '../../../src/gateway/registry';
import { bindSettings, compileManifest } from '../../../src/gateway/routes';
import { FakeLinked, json, LINKED_ENV, linkDirect, M365_ADDRESS } from '../../fakes/fake-linked';
import { createTestDeps } from '../../fakes/test-deps';
import {
  ATTEMPT, CANARY_DAV, CANARY_REST, CANARY_SECRET, FAKE_FOLDER_VIEW, FakeCache, FakeImap, harness, PUBLIC_HOSTNAME, RecordingEgress,
  rejection,
} from './canary-connector';

const GOLDEN = Object.values(import.meta.glob('../../fixtures/equivalence/d3-golden.json', { query: '?raw', import: 'default', eager: true }))[0] as string;
const XML = 'application/xml; charset=utf-8';
const propfind = (o: Partial<HttpRequest> = {}): HttpRequest =>
  ({ route: 'principal', method: 'PROPFIND', path: '/', headers: { depth: '0', 'content-type': XML }, body: '<propfind/>', ...o });
const flush = async (): Promise<void> => { for (let i = 0; i < 3; i++) await new Promise((r) => setTimeout(r, 0)); };
const reasonOf = (e: BridgeError): { code: string; reason: string | undefined } => ({ code: e.code, reason: e.detail.reason });

function view(o: { outbound?: OutboundDecision | null; snapshot?: SnapshotState | null; resolved?: string[]; composed?: string[] }): CallStateView {
  return {
    outbound: () => o.outbound ?? null, snapshot: () => o.snapshot ?? null,
    resolved: () => o.resolved ?? [], composed: () => o.composed ?? [],
  };
}
const snap = (item: string, owner: string, backedUp: boolean, parsed: unknown = { attendees: ['a@example.com'] }): SnapshotState => ({
  recorded: { route: 'item-get', item, owner, container: null, status: 200, etag: '"e1"', parsed: parsed as never }, backedUp,
});

// =====================================================================================================================
describe('step 1: the route checker decides; the wire gets only the match', () => {
  it('an accepted DAV request sends the match url, today\'s header spelling, the body string, the route limit and the declared timeout', async () => {
    const t = harness();
    const res = await t.h.http(propfind());
    expect(t.egress.dav).toHaveLength(1);
    const { req } = t.egress.dav[0]!;
    expect(req).toEqual({
      service: 'caldav', method: 'PROPFIND', url: 'https://dav.example.com/', headers: { Depth: '0', 'Content-Type': XML },
      body: '<propfind/>', timeoutMs: 7_000, maxResponseBytes: 65_536,
    });
    expect(res.status).toBe(207);
    expect(new TextDecoder().decode(res.body)).toBe('<multistatus/>');
    expect(res.finalUrl).toBe('https://dav.example.com/');
    expect(Object.isFrozen(res)).toBe(true);
    expect(t.lines).toEqual([]);
  });

  it('header order on the wire is today\'s fixed order, whatever order the connector wrote', async () => {
    const approve = createInspectorRegistry([{ id: 'canary-participants', format: 'ics', needsOutbound: false, check: () => ({ ok: true }) }]);
    const t = harness({ inspectors: approve });
    await t.h.http(propfind({ headers: { 'content-type': XML, depth: '1' } }));
    await t.h.http({ route: 'item-create', method: 'PUT', path: '/items/home/a.ics', headers: { 'if-none-match': '*', 'content-type': 'text/calendar; charset=utf-8' }, body: 'X' });
    expect(t.egress.dav.map((c) => JSON.stringify(c.req.headers))).toEqual([
      '{"Depth":"1","Content-Type":"application/xml; charset=utf-8"}',
      '{"Content-Type":"text/calendar; charset=utf-8","If-None-Match":"*"}',
    ]);
  });

  it('the spelling table is exactly today\'s DAV header allowlist', () => {
    expect(DAV_HEADER_SPELLING.map(([l]) => l)).toEqual(['depth', 'content-type', 'if-match', 'if-none-match', 'prefer']);
    expect(DAV_HEADER_SPELLING.map(([, s]) => s)).toEqual(['Depth', 'Content-Type', 'If-Match', 'If-None-Match', 'Prefer']);
  });

  it('a GET carries `{}` as headers and no body key, as today', async () => {
    const t = harness();
    await t.h.http({ route: 'item-get', method: 'GET', path: '/items/home/a.ics' });
    expect(t.egress.dav[0]!.req.headers).toEqual({});
    expect('body' in t.egress.dav[0]!.req).toBe(false);
    expect(t.egress.dav[0]!.req.maxResponseBytes).toBe(1024);   // the route's limit, not the declaration default
  });

  it('a pattern host the request selects is the host connected to', async () => {
    const t = harness();
    await t.h.http(propfind({ host: 'p42-dav.example.com' }));
    expect(t.egress.dav[0]!.req.url).toBe('https://p42-dav.example.com/');
  });

  it('a refusal logs only the route name and the rule, and reaches nothing', async () => {
    const t = harness();
    const e = await rejection(t.h.http(propfind({ host: `${ATTEMPT.toLowerCase()}.example.org` })));
    expect(reasonOf(e)).toEqual({ code: 'internal', reason: 'host_refused' });
    expect(t.lines.map((l) => JSON.parse(l))).toEqual([{ level: 'warn', event: 'upstream', cid: 'cid-canary-0001', route: 'principal', code: 'host_refused', reason: 'host_not_declared' }]);
    expect(t.egress.calls).toBe(0);
  });
});

// =====================================================================================================================
describe('the bytes sent are the checked ones, even when the request object changes under the call', () => {
  // Since the D4c-0 review (B-F2 audit) a getter on the request is never run at all: the request is unreadable and
  // nothing is sent, which is stricter than reading it once.
  it('a path getter (whatever it would answer) is never run: the request is refused and nothing is sent', async () => {
    const t = harness();
    let reads = 0;
    const req = { route: 'principal', method: 'PROPFIND', get path() { reads++; return reads === 1 ? '/' : `/../${ATTEMPT}`; }, headers: { depth: '0' }, body: 'x' };
    const e = await rejection(t.h.http(req as HttpRequest));
    expect(reasonOf(e)).toEqual({ code: 'internal', reason: 'route_refused' });
    expect(reads).toBe(0);
    expect(t.egress.calls).toBe(0);
    expect(t.lines.map((l) => JSON.parse(l).reason)).toEqual(['request_unreadable']);
  });

  it('a getter whose FIRST value is hostile is refused, unrun', async () => {
    const t = harness();
    let reads = 0;
    const req = { route: 'principal', method: 'PROPFIND', get path() { reads++; return reads === 1 ? `/../${ATTEMPT}` : '/'; } };
    const e = await rejection(t.h.http(req as HttpRequest));
    expect(e.detail.reason).toBe('route_refused');
    expect(reads).toBe(0);
    expect(t.egress.calls).toBe(0);
  });

  it('every request field is read at most once (a Proxy counts the reads)', async () => {
    const t = harness();
    const reads: string[] = [];
    const target = propfind({ host: 'dav.example.com' });
    const req = new Proxy(target, { get: (o, k) => { reads.push(String(k)); return (o as unknown as Record<string | symbol, unknown>)[k]; } });
    await t.h.http(req);
    for (const k of ['route', 'method', 'path', 'host', 'headers', 'body']) expect(reads.filter((r) => r === k).length, k).toBeLessThanOrEqual(1);
  });

  it('a route getter that would change cannot switch the checked route for another: it is never run', async () => {
    const t = harness();
    let reads = 0;
    const req = { get route() { reads++; return reads === 1 ? 'principal' : 'item-delete'; }, method: 'PROPFIND', path: '/', headers: { depth: '0' } };
    expect((await rejection(t.h.http(req as HttpRequest))).detail.reason).toBe('route_refused');
    expect(reads).toBe(0);
    expect(t.egress.calls).toBe(0);
  });

  it('mutating the headers object and the body bytes after the call started changes nothing on the wire', async () => {
    const t = harness();
    let release!: () => void;
    const gate = new Promise<void>((r) => { release = r; });
    const original = t.egress.davResponder;
    t.egress.davResponder = async (r) => { await gate; return original(r); };
    const headers: Record<string, string> = { depth: '0', 'content-type': XML };
    const body = new TextEncoder().encode('<propfind/>');
    const req = { route: 'principal', method: 'PROPFIND' as const, path: '/', headers, body };
    const p = t.h.http(req);
    headers.depth = 'infinity';
    headers.authorization = `Basic ${ATTEMPT}`;
    body.fill(0x41);
    (req as { path: string }).path = `/../${ATTEMPT}`;
    await flush();
    release();
    await p;
    expect(t.egress.dav[0]!.req.headers).toEqual({ Depth: '0', 'Content-Type': XML });
    expect(t.egress.dav[0]!.req.body).toBe('<propfind/>');
    expect(t.egress.dav[0]!.req.url).toBe('https://dav.example.com/');
  });

  it('a body is decoded exactly (a leading BOM survives), and bytes that are not UTF-8 are refused, never lossily sent', async () => {
    const t = harness();
    await t.h.http(propfind({ body: new Uint8Array([0xef, 0xbb, 0xbf, 0x3c, 0x61, 0x2f, 0x3e]) }));
    expect(t.egress.dav[0]!.req.body).toBe('\ufeff<a/>');
    const e = await rejection(t.h.http(propfind({ body: new Uint8Array([0xc3, 0x28]) })));
    expect(e.detail.reason).toBe('route_refused');
    expect(t.egress.dav).toHaveLength(1);
  });
});

// =====================================================================================================================
describe('step 3: the binding mode', () => {
  const create: HttpRequest = { route: 'item-create', method: 'PUT', path: '/items/home/a.ics', headers: { 'content-type': 'text/calendar', 'if-none-match': '*' }, body: 'B' };
  const approve = createInspectorRegistry([{ id: 'canary-participants', format: 'ics', needsOutbound: false, check: () => ({ ok: true }) }]);

  it('a write route on a writable binding in a write call is sent', async () => {
    const t = harness({ inspectors: approve });
    await t.h.http(create);
    expect(t.egress.dav[0]!.req.headers).toEqual({ 'Content-Type': 'text/calendar', 'If-None-Match': '*' });
    expect(t.h.mode).toEqual({ read: true, write: true });
  });
  it('not writable → disabled{read_only}; writable but a read call → internal{route_refused}; reads still pass', async () => {
    const ro = harness({ writable: false, inspectors: approve });
    expect(reasonOf(await rejection(ro.h.http(create)))).toEqual({ code: 'disabled', reason: 'read_only' });
    expect(ro.h.mode).toEqual({ read: true, write: false });
    await ro.h.http(propfind());
    const rc = harness({ callKind: 'read', inspectors: approve });
    expect(reasonOf(await rejection(rc.h.http(create)))).toEqual({ code: 'internal', reason: 'route_refused' });
    expect(rc.h.mode.write).toBe(false);
    expect(ro.egress.dav).toHaveLength(1);
    expect(rc.egress.calls).toBe(0);
  });
});

// =====================================================================================================================
describe('steps 4 and 6: snapshot binding (SEC-108)', () => {
  const put = (path = '/items/home/a.ics'): HttpRequest => ({ route: 'item-put', method: 'PUT', path, headers: { 'content-type': 'text/calendar', 'if-match': '"e1"' }, body: 'B' });
  const del = (path = '/items/home/a.ics'): HttpRequest => ({ route: 'item-delete', method: 'DELETE', path, headers: { 'if-match': '"e1"' } });

  it('D4c-0 records no snapshot: NO_CALL_STATE has none, so every snapshot-bound route is refused', async () => {
    expect(NO_CALL_STATE.snapshot()).toBeNull();
    const t = harness();
    for (const r of [put(), del(), { route: 'item-touch', method: 'REPORT', path: '/items/home/a.meta', headers: { 'if-match': '"e1"' } } as HttpRequest]) {
      expect(reasonOf(await rejection(t.h.http(r)))).toEqual({ code: 'internal', reason: 'snapshot_missing' });
    }
    expect(t.egress.calls).toBe(0);
  });

  it('a backed-up snapshot of the same decoded item and owner lets the overwrite through', async () => {
    const t = harness({ call: view({ snapshot: snap('a', 'home', true) }) });
    await t.h.http(put());
    await t.h.http(del());
    expect(t.egress.dav.map((c) => c.line)).toEqual([
      'egress davFetch caldav PUT https://dav.example.com/items/home/a.ics {"Content-Type":"text/calendar","If-Match":"\\"e1\\""} max=65536',
      'egress davFetch caldav DELETE https://dav.example.com/items/home/a.ics {"If-Match":"\\"e1\\""} max=65536',
    ]);
  });

  it('another item, another owner, or no backup → refused before egress', async () => {
    const cases: [SnapshotState, HttpRequest, string][] = [
      [snap('a', 'home', true), put('/items/home/b.ics'), 'snapshot_missing'],
      [snap('a', 'home', true), put('/items/work/a.ics'), 'snapshot_missing'],
      [snap('a', 'home', false), put(), 'backup_missing'],
      [snap('a', 'home', false), del(), 'backup_missing'],
      [snap('b', 'home', true), del(), 'snapshot_missing'],
    ];
    for (const [s, r, reason] of cases) {
      const t = harness({ call: view({ snapshot: s }) });
      expect(reasonOf(await rejection(t.h.http(r)))).toEqual({ code: 'internal', reason });
      expect(t.egress.calls).toBe(0);
    }
  });

  it('requiresSnapshot without overwrites needs the snapshot but not the backup', async () => {
    const t = harness({ call: view({ snapshot: snap('a', 'home', false) }) });
    await t.h.http({ route: 'item-touch', method: 'REPORT', path: '/items/home/a.meta', headers: { 'if-match': '"e1"' }, body: 'x' });
    expect(t.egress.dav).toHaveLength(1);
  });

  it('captures are compared decoded (`%40` in the path equals `@` in the recorded owner) on the real CalDAV declaration', async () => {
    const decl = CONNECTOR_DECLS['icloud-calendar'];
    const t = harness({ decl, call: view({ snapshot: { ...snap('PLAIN-1.ics', 'a@b', true), recorded: { ...snap('PLAIN-1.ics', 'a@b', true).recorded, route: 'event-get' } } }) });
    await t.h.http({ route: 'event-delete', method: 'DELETE', host: 'p42-caldav.icloud.com', path: '/123/calendars/a%40b/PLAIN-1.ics', headers: { 'if-match': '"e4"' } });
    expect(t.egress.dav[0]!.req.url).toBe('https://p42-caldav.icloud.com/123/calendars/a%40b/PLAIN-1.ics');
  });
});

// =====================================================================================================================
describe('step 5: the inspector sees the checked request', () => {
  const create = (body: string | Uint8Array = 'BEGIN:VCALENDAR'): HttpRequest =>
    ({ route: 'item-create', method: 'PUT', path: '/items/home/a.ics', headers: { 'content-type': 'text/calendar', 'if-none-match': '*' }, body });

  it('it gets the match pathname, query and a private body copy; changing that copy changes nothing on the wire', async () => {
    const seen: unknown[] = [];
    const reg = createInspectorRegistry([{
      id: 'canary-participants', format: 'ics', needsOutbound: false,
      check: (req, cx) => {
        seen.push({ route: req.route, method: req.method, path: req.path, query: req.query, body: new TextDecoder().decode(req.body!), snapshot: cx.snapshot });
        req.body!.fill(0x58);
        return { ok: true };
      },
    }]);
    const t = harness({ inspectors: reg });
    await t.h.http(create());
    expect(seen).toEqual([{ route: 'item-create', method: 'PUT', path: '/items/home/a.ics', query: {}, body: 'BEGIN:VCALENDAR', snapshot: null }]);
    expect(t.egress.dav[0]!.req.body).toBe('BEGIN:VCALENDAR');
  });

  it('a participant refusal is gate_refused{participant_mismatch}; another refusal is internal{inspector_refused}; neither sends', async () => {
    for (const [reason, expected] of [['participant_mismatch', { code: 'gate_refused', reason: 'participant_mismatch' }], ['forbidden_field', { code: 'internal', reason: 'inspector_refused' }]] as const) {
      const reg = createInspectorRegistry([{ id: 'canary-participants', format: 'ics', needsOutbound: false, check: () => ({ ok: false, reason }) }]);
      const t = harness({ inspectors: reg });
      expect(reasonOf(await rejection(t.h.http(create())))).toEqual(expected);
      expect(t.egress.calls).toBe(0);
    }
  });

  it('needsOutbound: refused with gate_missing until the call records a decision, then sent', async () => {
    const spec: InspectorSpec = { id: 'canary-participants', format: 'ics', needsOutbound: true, check: (_r, cx) => (cx.outbound !== null ? { ok: true } : { ok: false, reason: 'unparseable' }) };
    const reg = createInspectorRegistry([spec]);
    const none = harness({ inspectors: reg });
    expect(reasonOf(await rejection(none.h.http(create())))).toEqual({ code: 'internal', reason: 'gate_missing' });
    const some = harness({ inspectors: reg, call: view({ outbound: { kind: 'attendee', mode: 'write', allowed: [], notify: false } }) });
    await some.h.http(create());
    expect(none.egress.calls).toBe(0);
    expect(some.egress.calls).toBe(1);
  });

  it('the declared inspector of the production registry is absent in D4c-0, so the route is refused (fail closed)', async () => {
    const t = harness();
    expect(reasonOf(await rejection(t.h.http(create())))).toEqual({ code: 'internal', reason: 'inspector_refused' });
    expect(t.egress.calls).toBe(0);
  });
});

// =====================================================================================================================
describe('forced query values come from the recorded decision only', () => {
  const read: HttpRequest = { route: 'notify-read', method: 'REPORT', path: '/notify/?limit=1' };
  it.each([
    [{ kind: 'attendee', mode: 'write', allowed: [], notify: true } as OutboundDecision, 'https://dav.example.com/notify/?limit=1&notify=all'],
    [{ kind: 'attendee', mode: 'write', allowed: [], notify: false } as OutboundDecision, 'https://dav.example.com/notify/?limit=1&notify=none'],
    [{ kind: 'attendee', mode: 'respond', allowed: [], notify: true } as OutboundDecision, 'https://dav.example.com/notify/?limit=1&notify=none'],
  ])('%j → %s', async (outbound, url) => {
    const t = harness({ call: view({ outbound }) });
    await t.h.http(read);
    expect(t.egress.dav[0]!.req.url).toBe(url);
  });
  it('an email decision supplies nothing → gate_missing', async () => {
    const t = harness({ call: view({ outbound: { kind: 'email', recipients: ['x@example.com'] } }) });
    expect(reasonOf(await rejection(t.h.http(read)))).toEqual({ code: 'internal', reason: 'gate_missing' });
  });
});

// =====================================================================================================================
describe('steps 7-10: transport, limits, deadline, response', () => {
  it('the timeout is min(limits.requestMs, time left); past the deadline or aborted nothing is sent', async () => {
    const t = harness({ deadlineMs: 3_000 });
    await t.h.http(propfind());
    expect(t.egress.dav[0]!.req.timeoutMs).toBe(3_000);
    t.clock.now += 3_000;
    expect(reasonOf(await rejection(t.h.http(propfind())))).toEqual({ code: 'upstream_unavailable', reason: 'deadline' });
    const ac = new AbortController();
    const a = harness({ signal: ac.signal });
    ac.abort();
    expect(reasonOf(await rejection(a.h.http(propfind())))).toEqual({ code: 'upstream_unavailable', reason: 'deadline' });
    expect(t.egress.dav).toHaveLength(1);
    expect(a.egress.calls).toBe(0);
  });

  it('at most limits.concurrency requests are in flight; the next waits for a slot', async () => {
    const t = harness();
    const pending: (() => void)[] = [];
    let inFlight = 0;
    let max = 0;
    const original = t.egress.davResponder;
    t.egress.davResponder = (r) => new Promise((resolve) => { inFlight++; max = Math.max(max, inFlight); pending.push(() => { inFlight--; resolve(original(r)); }); });
    const all = [t.h.http(propfind()), t.h.http(propfind()), t.h.http(propfind())];
    await flush();
    expect(t.egress.dav).toHaveLength(2);
    pending.shift()!();
    await flush();
    expect(t.egress.dav).toHaveLength(3);
    while (pending.length > 0) pending.shift()!();
    await Promise.all(all);
    expect(max).toBe(2);
  });

  it('a request still waiting for a slot when the call ends is refused and never sent', async () => {
    const t = harness();
    const pending: (() => void)[] = [];
    const original = t.egress.davResponder;
    t.egress.davResponder = (r) => new Promise((resolve) => { pending.push(() => resolve(original(r))); });
    const first = [t.h.http(propfind()), t.h.http(propfind())];
    const third = t.h.http(propfind());
    await flush();
    t.instance.end();
    expect(reasonOf(await rejection(third))).toEqual({ code: 'internal', reason: 'session_closed' });
    for (const p of pending) p();
    await Promise.all(first);
    expect(t.egress.dav).toHaveLength(2);
  });

  it('the final URL is re-validated against the endpoint\'s hosts (https, no port, no userinfo)', async () => {
    for (const [finalUrl, accepted] of [
      ['https://p7-dav.example.com/x/', true], ['https://dav.example.com/', true],
      ['https://evil.example.org/', false], ['https://dav.example.com:8443/', false], ['http://dav.example.com/', false],
      ['https://u:p@dav.example.com/', false], ['not a url', false], ['https://p7-dav.example.com.evil.example.org/', false],
    ] as const) {
      const t = harness();
      t.egress.davResponder = () => ({ status: 207, headers: new Headers(), body: '', finalUrl });
      if (accepted) expect((await t.h.http(propfind())).finalUrl).toBe(new URL(finalUrl).href);
      else expect(reasonOf(await rejection(t.h.http(propfind())))).toEqual({ code: 'upstream_unavailable', reason: 'redirect_rejected' });
    }
  });

  it('an HTTP status never throws; an egress BridgeError passes through; anything else becomes upstream_unavailable{network}', async () => {
    const t = harness();
    t.egress.davResponder = (r) => ({ status: 503, headers: new Headers({ 'retry-after': '1' }), body: 'busy', finalUrl: r.url });
    expect((await t.h.http(propfind())).status).toBe(503);
    expect(t.egress.dav).toHaveLength(1);   // no handle-level retry in P4c
    t.egress.davResponder = () => { throw new BridgeError('too_large', { reason: 'dav_response' }); };
    expect(reasonOf(await rejection(t.h.http(propfind())))).toEqual({ code: 'too_large', reason: 'dav_response' });
    t.egress.davResponder = () => { throw new TypeError(CANARY_SECRET); };
    const e = await rejection(t.h.http(propfind()));
    expect(reasonOf(e)).toEqual({ code: 'upstream_unavailable', reason: 'network' });
    expect(JSON.stringify(e.detail) + e.message).not.toContain(CANARY_SECRET);
  });

  it('a response over the route\'s limit after decoding is too_large', async () => {
    const t = harness();
    t.egress.davResponder = (r) => ({ status: 200, headers: new Headers(), body: 'é'.repeat(600), finalUrl: r.url });
    expect((await rejection(t.h.http({ route: 'item-get', method: 'GET', path: '/items/home/a.ics' }))).code).toBe('too_large');
  });

  it('auth "none" and "custom" endpoints have no transport in D4c-0', async () => {
    const decl = {
      ...CANARY_REST, id: 'canary-none', auth: { kind: 'password', protocols: ['imap'] },
      egress: { http: [{ name: 'open', host: { fixed: 'open.example.com' }, auth: 'none', routes: [{ name: 'r', method: 'GET', path: '/x', class: 'read' }] }] },
    } as unknown as ConnectorManifestDecl;
    const t = harness({ decl });
    expect(reasonOf(await rejection(t.h.http({ route: 'r', method: 'GET', path: '/x' })))).toEqual({ code: 'internal', reason: 'route_refused' });
    expect(t.egress.calls).toBe(0);
  });
});

// =====================================================================================================================
describe('bearer endpoints: the vault\'s raw request', () => {
  it('a match is sent as the target with the route limit and the declared timeout; the vault host must agree', async () => {
    const t = harness({ decl: CANARY_REST });
    const res = await t.h.http({ route: 'list', method: 'GET', path: '/v1/me/items?$top=5&$select=id' });
    expect(t.egress.bearer).toEqual([{ path: '/v1/me/items?$top=5&$select=id', maxBytes: 2048, timeoutMs: 9_000 }]);
    expect(res.finalUrl).toBe('https://api.example.com/v1/me/items?$top=5&$select=id');
    expect(JSON.parse(new TextDecoder().decode(res.body))).toEqual({ value: [] });
    const other = harness({ decl: CANARY_REST, bearerHost: 'graph.microsoft.com' });
    expect(reasonOf(await rejection(other.h.http({ route: 'list', method: 'GET', path: '/v1/me/items' })))).toEqual({ code: 'internal', reason: 'host_refused' });
    expect(other.egress.calls).toBe(0);
  });

  describe('through the REAL vault (FakeLinked, real egress): the same calls `get` makes', () => {
    const M365: VaultAccount = { account: 'm365', kind: 'm365', address: M365_ADDRESS };
    beforeEach(() => forgetAccessTokens());

    async function setup() {
      const fake = new FakeLinked();
      fake.route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders$/, () => json(200, { value: [] }));
      const t = createTestDeps({ env: { ...LINKED_ENV }, fetch: fake.fetch });
      await linkDirect(t.env, t.state, fake, 'm365');
      const recorded: string[] = [];
      const egress = { ...t.deps.egress, linkedFetch: (req: LinkedHttpRequest) => {
        recorded.push(`${req.target} ${req.path} bearer=${req.bearer === undefined ? '-' : 'yes'} max=${req.maxResponseBytes} timeout=${req.timeoutMs <= 20_000 ? 'capped' : 'over'}`);
        return t.deps.egress.linkedFetch(req);
      } };
      const deps = { ...t.deps, egress };
      const api = await openVault(deps, t.sctx, M365);
      const decl = CONNECTOR_DECLS['graph-mail'];
      const compiled = compileManifest(decl, PUBLIC_HOSTNAME);
      if (!compiled.ok) throw new Error('graph-mail does not compile');
      const bound = bindSettings(compiled.manifest, {});
      if (!bound.ok) throw new Error('graph-mail does not bind');
      const inst = createConnectorHandles({
        decl, checker: bound.checker, account: { id: 'm365', address: M365_ADDRESS, selfAddresses: [M365_ADDRESS], timeZone: 'UTC' },
        writable: false, callKind: 'read', settings: {}, transports: { bearer: { host: 'graph.microsoft.com', request: api.request } },
        cache: new FakeCache(), log: t.log, correlationId: 'cid', now: () => Date.now(), deadlineAt: t.sctx.deadlineAt, signal: t.sctx.signal,
        budget: { take: () => true, remaining: 1 },
      });
      return { fake, api, h: inst.handles, recorded };
    }

    it('h.http makes exactly the linkedFetch call api.get makes for the same path and limit', async () => {
      const { api, h, recorded } = await setup();
      const path = '/v1.0/me/mailFolders?$select=id,displayName&$top=100';
      await api.get(path, { maxBytes: 2_097_152 });   // warms the access token (the refresh is recorded too)
      expect(recorded.splice(0).map((l) => l.split(' ')[0])).toEqual(['m365-token', 'graph']);
      await api.get(path, { maxBytes: 2_097_152 });
      const viaGet = recorded.splice(0);
      const res = await h.http({ route: 'folders', method: 'GET', path });
      expect(res.status).toBe(200);
      expect(recorded).toEqual(viaGet);
      expect(recorded).toEqual(['graph /v1.0/me/mailFolders?$select=id,displayName&$top=100 bearer=yes max=2097152 timeout=capped']);
      expect(GOLDEN.includes('egress linkedFetch graph /v1.0/me/mailFolders')).toBe(true);
    });

    it('a 404 is returned as a status (the kit maps it), where get throws not_found', async () => {
      const { api, h } = await setup();
      const res = await h.http({ route: 'message-meta', method: 'GET', path: '/v1.0/me/messages/AAMk1?$select=id' });
      expect(res.status).toBe(404);
      expect((await rejection(api.get('/v1.0/me/messages/AAMk1?$select=id'))).code).toBe('not_found');
    });

    it('request keeps get\'s refresh-on-401: a revoked token is refreshed once and the call retried', async () => {
      const { fake, api } = await setup();
      await api.request('/v1.0/me/mailFolders?$top=1');
      const before = fake.tokens.m365.refreshes;
      fake.revokeAccess('m365');
      const res = await api.request('/v1.0/me/mailFolders?$top=1');
      expect(res.status).toBe(200);
      expect(fake.tokens.m365.refreshes).toBe(before + 1);
    });

    it('request applies the response cap (too_large) and only ever lowers the timeout', async () => {
      const { fake, api } = await setup();
      fake.route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders$/, () => json(200, { value: 'x'.repeat(5000) }));
      expect((await rejection(api.request('/v1.0/me/mailFolders?$top=1', { maxBytes: 1000 }))).code).toBe('too_large');
      expect((await rejection(api.request('/v1.0/me/mailFolders?$top=1', { timeoutMs: 0 }))).code).toBe('internal');
      expect((await api.request('/v1.0/me/mailFolders?$top=1', { timeoutMs: 50_000 })).status).toBe(200);
    });
  });
});

// =====================================================================================================================
describe('the real iCloud CalDAV declaration produces the recorded (golden) egress lines', () => {
  const approve = createInspectorRegistry([{ id: 'ics-participants', format: 'ics', needsOutbound: false, check: () => ({ ok: true }) }]);
  it.each([
    [{ route: 'principal', method: 'PROPFIND', path: '/', headers: { depth: '0', 'content-type': XML }, body: '<x/>' }],
    [{ route: 'home-set', method: 'PROPFIND', path: '/123/principal/', headers: { 'content-type': XML, depth: '0' }, body: '<x/>' }],
    [{ route: 'home-list', method: 'PROPFIND', host: 'p42-caldav.icloud.com', path: '/123/calendars/', headers: { depth: '1', 'content-type': XML }, body: '<x/>' }],
    [{ route: 'calendar-probe', method: 'PROPFIND', host: 'p42-caldav.icloud.com', path: '/123/calendars/home/', headers: { depth: '0', 'content-type': XML }, body: '<x/>' }],
    [{ route: 'event-get', method: 'GET', host: 'p42-caldav.icloud.com', path: '/123/calendars/home/PLAIN-1.ics' }],
    [{ route: 'event-create', method: 'PUT', host: 'p42-caldav.icloud.com', path: '/123/calendars/home/0A1B2C3D-4E5F-4A6B-8C7D-9E0F1A2B3C4D.ics', headers: { 'if-none-match': '*', 'content-type': 'text/calendar; charset=utf-8' }, body: 'BEGIN:VCALENDAR' }],
    [{ route: 'event-put', method: 'PUT', host: 'p42-caldav.icloud.com', path: '/123/calendars/home/INVITE-1.ics', headers: { 'if-match': '"e2"', 'content-type': 'text/calendar; charset=utf-8' }, body: 'BEGIN:VCALENDAR' }],
    [{ route: 'event-delete', method: 'DELETE', host: 'p42-caldav.icloud.com', path: '/123/calendars/home/PLAIN-1.ics', headers: { 'if-match': '"e4"' } }],
  ] as HttpRequest[][])('%j', async (req) => {
    const s = snap(req.path.split('/').at(-1)!, 'home', true);
    const t = harness({ decl: CONNECTOR_DECLS['icloud-calendar'], inspectors: approve, call: view({ snapshot: { ...s, recorded: { ...s.recorded, route: 'event-get' } } }) });
    await t.h.http(req);
    const line = t.egress.dav[0]!.line;
    // The golden stores each line inside a JSON string: compare in that escaped form, the whole line.
    const needle = JSON.stringify(line).slice(1, -1);
    expect(GOLDEN.includes(needle), needle).toBe(true);
  });
});

// =====================================================================================================================
describe('the cache handle', () => {
  function port(): FakeCache & { keys: string[] } {
    const c = new FakeCache() as FakeCache & { keys: string[] };
    c.keys = [];
    const get = c.get.bind(c);
    const put = c.put.bind(c);
    c.get = async (a, k) => { c.keys.push(cacheKeyFor(a, k)); return get(a, k); };
    c.put = async (a, k, v, ttl) => { c.keys.push(cacheKeyFor(a, k)); return put(a, k, v, ttl); };
    return c;
  }

  it('the icloud account\'s legacy keys stay bare for exactly their connector; everything else is c:<account>:<connector>:<key>', async () => {
    const cases: [keyof typeof CONNECTOR_DECLS, string, string, string, unknown][] = [
      ['icloud-calendar', 'icloud', 'dav:caldav', 'dav:caldav', {}],
      ['icloud-contacts', 'icloud', 'dav:carddav', 'dav:carddav', {}],
      ['icloud-mail', 'icloud', 'mail:folders', 'mail:folders', {}],
      ['icloud-calendar', 'icloud', 'mail:folders', 'c:icloud:icloud-calendar:mail:folders', {}],
      ['icloud-calendar', 'work', 'dav:caldav', 'c:work:icloud-calendar:dav:caldav', {}],
      ['caldav', 'icloud', 'dav:caldav', 'c:icloud:caldav:dav:caldav', { root: 'caldav.example.com' }],
      ['icloud-calendar', 'icloud', 'probe', 'c:icloud:icloud-calendar:probe', {}],
    ];
    expect(Object.keys(LEGACY_CACHE_KEYS).sort()).toEqual(['icloud-calendar', 'icloud-contacts', 'icloud-mail']);
    for (const [id, account, key, stored, settings] of cases) {
      const c = port();
      const t = harness({ decl: CONNECTOR_DECLS[id], account, cache: c, settings, imap: null });
      await t.h.cache.put(key, 'raw string, stored as given', 60);
      expect(c.keys, `${id} ${account} ${key}`).toEqual([stored]);
      expect([...c.store.values()]).toEqual(['raw string, stored as given']);
    }
  });

  it('bounds: key alphabet and length, 64 KiB of UTF-8, TTL 1..86 400 (integers)', async () => {
    const t = harness();
    await t.h.cache.put('k'.repeat(64), 'v', 1);
    await t.h.cache.put('a:b_c-d', 'é'.repeat(32_768), 86_400);
    for (const bad of [() => t.h.cache.put('é', 'v', 1), () => t.h.cache.put('k', 'é'.repeat(32_769), 1), () => t.h.cache.put('k', 'v', 0), () => t.h.cache.put('k', 'v', 1.5), () => t.h.cache.get('')]) {
      expect(reasonOf(await rejection(bad))).toEqual({ code: 'internal', reason: 'cache_refused' });
    }
    expect(t.cache.calls).toHaveLength(2);
  });

  it('a storage failure makes get null and put/delete a no-op; state_method_missing is rethrown unchanged', async () => {
    const t = harness();
    t.cache.fail = new Error(CANARY_SECRET);
    expect(await t.h.cache.get('k')).toBeNull();
    await t.h.cache.put('k', 'v', 60);
    await t.h.cache.delete('k');
    const skew = new BridgeError('internal', { reason: 'state_method_missing' });
    t.cache.fail = skew;
    for (const f of [() => t.h.cache.get('k'), () => t.h.cache.put('k', 'v', 60), () => t.h.cache.delete('k')]) expect(await rejection(f)).toBe(skew);
  });
});

// =====================================================================================================================
describe('the IMAP handle', () => {
  it('opens the requested session kind on this account\'s opener and hands a frozen typed facade', async () => {
    const t = harness();
    await t.h.imap!('read', async (s) => {
      expect(Object.isFrozen(s)).toBe(true);
      expect(Object.keys(s).sort()).toEqual(['capability', 'examine', 'fetchBody', 'fetchSize', 'fetchSummaries', 'folders', 'forgetFolders', 'hasCapability', 'resolveFolder', 'roleFolder', 'search', 'status', 'usable']);
      expect(s.usable).toBe(true);
      expect(s.hasCapability('MOVE')).toBe(true);
      await s.examine('INBOX');
    });
    await t.h.imap!('write', async (s) => {
      expect(Object.keys(s).sort()).toEqual(['append', 'capability', 'examine', 'fetchBody', 'fetchSize', 'fetchSummaries', 'folders', 'forgetFolders', 'hasCapability', 'move', 'resolveFolder', 'roleFolder', 'search', 'select', 'status', 'storeFlags', 'usable']);
      await s.storeFlags([1], '+', ['\\Seen']);
    });
    expect(t.imap.opens).toEqual(['read', 'write']);
    expect(t.imap.commands).toEqual([`examine ${JSON.stringify(['INBOX', null])}`, `storeFlags ${JSON.stringify([[1], '+', ['\\Seen']])}`]);
  });

  it('append hands the session a genuine copy of the message bytes; a non-genuine array is refused before the session sees it', async () => {
    const t = harness();
    const msg = new TextEncoder().encode('Subject: x\r\n\r\nbody');
    let ran = 0;
    class Sub extends Uint8Array { override slice(): Uint8Array<ArrayBuffer> { ran++; return new Uint8Array(1); } }
    await t.h.imap!('write', async (s) => {
      const w = s as import('../../../src/gateway/contract').ImapWriteSession;
      await w.append('Drafts', msg, []);
      expect(() => w.append('Drafts', new Sub(3), [])).toThrow(BridgeError);
      expect(() => w.append('Drafts', 'text' as unknown as Uint8Array, [])).toThrow(BridgeError);
    });
    expect(t.imap.args).toHaveLength(1);
    const sent = t.imap.args[0]![1] as Uint8Array;
    expect(sent).not.toBe(msg);
    expect(Object.getPrototypeOf(sent)).toBe(Uint8Array.prototype);
    expect(new TextDecoder().decode(sent)).toBe('Subject: x\r\n\r\nbody');
    msg.fill(0x41);
    expect(new TextDecoder().decode(sent)).toBe('Subject: x\r\n\r\nbody');
    expect(ran).toBe(0);
  });

  it('no egress.imap declared, or no opener injected → no imap handle', () => {
    expect('imap' in harness({ decl: CANARY_REST }).h).toBe(false);
    expect('imap' in harness({ imap: null }).h).toBe(false);
  });
});

// =====================================================================================================================
describe('isolation, freezing and wiring', () => {
  it('two instances of different connectors on one account share no cache key', async () => {
    const shared = new FakeCache();
    const cal = harness({ decl: CONNECTOR_DECLS['icloud-calendar'], account: 'icloud', cache: shared, imap: null });
    const con = harness({ decl: CONNECTOR_DECLS['icloud-contacts'], account: 'icloud', cache: shared, imap: null });
    await cal.h.cache.put('dav:caldav', 'cal', 60);
    await con.h.cache.put('dav:caldav', 'con', 60);
    expect(await cal.h.cache.get('dav:caldav')).toBe('cal');
    expect(shared.calls.map((c) => c.key)).toEqual(['dav:caldav', 'icloud-contacts:dav:caldav', 'dav:caldav']);
  });

  it('settings are a deep-frozen copy; account, mode, budget, cache and log are frozen', () => {
    const settings = { root: 'dav.example.com', list: ['a'] };
    const t = harness({ settings });
    expect(t.h.settings).toEqual(settings);
    expect(t.h.settings).not.toBe(settings);
    for (const o of [t.h, t.h.settings, (t.h.settings as { list: unknown }).list, t.h.account, t.h.account.selfAddresses, t.h.mode, t.h.budget, t.h.budget.expansionIterations, t.h.cache, t.h.log, t.h.http, t.h.now]) {
      expect(Object.isFrozen(o)).toBe(true);
    }
    settings.list.push('b');
    expect((t.h.settings as { list: string[] }).list).toEqual(['a']);
  });

  it('a declaration that does not match the checker, a bad account, or non-plain settings is refused at build', () => {
    const compiled = compileManifest(CANARY_REST, PUBLIC_HOSTNAME);
    if (!compiled.ok) throw new Error('compile');
    const bound = bindSettings(compiled.manifest, {});
    if (!bound.ok) throw new Error('bind');
    const base = {
      decl: CANARY_DAV as ConnectorManifestDecl, checker: bound.checker, account: { id: 'work', address: null, selfAddresses: [], timeZone: 'UTC' },
      writable: true, callKind: 'read' as const, settings: {}, transports: {}, cache: new FakeCache(), log: harness().logger, correlationId: 'c',
      now: () => 0, deadlineAt: 1, signal: new AbortController().signal, budget: { take: () => true, remaining: 0 },
    };
    expect(() => createConnectorHandles(base)).toThrow(BridgeError);
    expect(() => createConnectorHandles({ ...base, decl: CANARY_REST, account: { ...base.account, id: 'Bad.Id' } })).toThrow(BridgeError);
    expect(() => createConnectorHandles({ ...base, decl: CANARY_REST, settings: { when: new Date() } })).toThrow(BridgeError);
    expect(() => createConnectorHandles({ ...base, decl: CANARY_REST })).not.toThrow();
  });

  it('the budget passes through to the call\'s counter, refusing non-integers', () => {
    const t = harness();
    expect(t.h.budget.expansionIterations.take(30)).toBe(true);
    expect(t.h.budget.expansionIterations.remaining).toBe(70);
    expect(t.h.budget.expansionIterations.take(1.5)).toBe(false);
    expect(t.h.budget.expansionIterations.take(-1)).toBe(false);
    expect(t.h.budget.expansionIterations.take(71)).toBe(false);
  });

  it('a connector log event never carries a value; refusals log route names only', async () => {
    const t = harness();
    t.h.log.event('skip_malformed', { route: 'item-get', count: 2, reason: 'malformed' });
    t.h.log.event('skip_malformed', { route: 'item-get', reason: `bad_${ATTEMPT.toLowerCase()}` });
    await rejection(t.h.http({ route: 'item-put', method: 'PUT', path: `/items/home/${ATTEMPT.toLowerCase()}.ics`, headers: { 'if-match': `"${ATTEMPT}"` }, body: ATTEMPT }));
    expect(t.lines.map((l) => JSON.parse(l))).toEqual([
      { level: 'info', event: 'upstream', cid: 'cid-canary-0001', connector: 'canary-dav', code: 'skip_malformed', route: 'item-get', count: 2, reason: 'malformed' },
      { level: 'warn', event: 'upstream', cid: 'cid-canary-0001', route: 'item-put', code: 'snapshot_missing', reason: 'snapshot_missing' },
    ]);
    expect(t.lines.join('\n').toLowerCase()).not.toContain(ATTEMPT.toLowerCase());
  });

  it('a recording egress instance is per harness (sanity of the fakes)', () => {
    expect(new RecordingEgress().calls).toBe(0);
    expect(new FakeImap().opens).toEqual([]);
  });
});

// =====================================================================================================================
// The reviewers' reproducers (D4c-0 review, findings B-F1, B-F2, B-F5, B-F6), through the REAL handles.
describe('review reproducers: destructive routes, bodies, the refusal log and the cache namespace', () => {
  const contacts = CONNECTOR_DECLS['icloud-contacts'];
  const CARD = '/[0-9]{1,20}/carddavhome/(?<owner>[a-z]+)/(?<item>[a-z]+\\.vcf)';
  // The extra routes go on a second endpoint with the same hosts, so the per-endpoint overlap rule (which would catch a
  // second PUT on the card path) is not what refuses them: only the destructive-method rules can.
  const withExtraRoutes = (...routes: unknown[]): ConnectorManifestDecl => ({
    ...contacts, egress: { http: [contacts.egress.http[0], { ...contacts.egress.http[0], name: 'carddav-extra', routes }] },
  }) as unknown as ConnectorManifestDecl;
  const codesOf = (decl: unknown): string[] => {
    const c = compileManifest(decl, PUBLIC_HOSTNAME);
    return c.ok ? [] : c.problems.map((p) => p.code);
  };
  const VCARD = 'text/vcard; charset=utf-8';
  const cardCreate = (body: unknown): HttpRequest => ({
    route: 'card-create', method: 'PUT', path: '/123/carddavhome/card/abc.vcf', headers: { 'content-type': VCARD, 'if-none-match': '*' }, body,
  }) as HttpRequest;

  it('B-F1: an unconditional replace and delete added to the real icloud-contacts declaration do not compile, so no handle can be built to send them', () => {
    const replace = { name: 'card-replace', method: 'PUT', path: CARD, class: 'write', headers: ['content-type'], maxBodyBytes: 4096, item: 'item', owner: 'owner' };
    const zap = { name: 'card-zap', method: 'DELETE', path: CARD, class: 'write', item: 'item', owner: 'owner' };
    for (const extra of [[replace], [zap], [replace, zap]]) {
      const decl = withExtraRoutes(...extra);
      expect(codesOf(decl)).toContain('conditional_missing');
      expect(() => harness({ decl, imap: null })).toThrow(/does not compile/);
    }
    expect(codesOf(withExtraRoutes(zap))).toEqual(expect.arrayContaining(['conditional_missing', 'requires_snapshot_missing', 'overwrites_missing']));
    // A PATCH with the snapshot and the overwrite but no precondition, and a plain PATCH, do not compile either.
    const patch = { name: 'card-patch', method: 'PATCH', path: '/[0-9]{1,20}/patch/(?<owner>[a-z]+)/(?<item>[a-z]+)', class: 'write', headers: ['content-type', 'if-match'], maxBodyBytes: 64, item: 'item', owner: 'owner' };
    expect(codesOf(withExtraRoutes({ ...patch, requiresSnapshot: true, overwrites: true }))).toContain('conditional_missing');
    expect(codesOf(withExtraRoutes(patch))).toEqual(expect.arrayContaining(['conditional_missing', 'requires_snapshot_missing', 'overwrites_missing']));
    // The real declaration itself compiles, and its own replace and delete still need the snapshot (none in D4c-0).
    expect(codesOf(contacts)).toEqual([]);
  });

  it('B-F1: the real card-put and card-delete routes reach no wire without a snapshot', async () => {
    const t = harness({ decl: contacts, imap: null });
    for (const req of [
      { route: 'card-put', method: 'PUT', path: '/123/carddavhome/card/abc.vcf', headers: { 'content-type': VCARD, 'if-match': '"e1"' }, body: 'BEGIN:VCARD' },
      { route: 'card-delete', method: 'DELETE', path: '/123/carddavhome/card/abc.vcf', headers: { 'if-match': '"e1"' } },
    ] as HttpRequest[]) {
      expect(reasonOf(await rejection(t.h.http(req)))).toEqual({ code: 'internal', reason: req.route === 'card-put' ? 'inspector_refused' : 'snapshot_missing' });
    }
    expect(t.egress.calls).toBe(0);
  });

  it('B-F2: a Uint8Array subclass that lies about its length is refused on the real card-create route (8 MiB cap); nothing reaches the wire', async () => {
    const BIG = 9 * 1024 * 1024;
    class Liar extends Uint8Array {
      override get byteLength(): number { return 10; }
      override get length(): number { return 10; }
      override slice(): Uint8Array<ArrayBuffer> { return new Liar(BIG).fill(0x41); }
    }
    const t = harness({ decl: contacts, imap: null });
    const e = await rejection(t.h.http(cardCreate(new Liar(4).fill(0x41))));
    expect(reasonOf(e)).toEqual({ code: 'internal', reason: 'route_refused' });
    expect(t.egress.calls).toBe(0);
    expect(t.lines.map((l) => JSON.parse(l))).toEqual([{ level: 'warn', event: 'upstream', cid: 'cid-canary-0001', route: 'card-create', code: 'route_refused', reason: 'body_malformed' }]);
    // A genuine array of the same size is measured (the copy) and refused as too large.
    const big = harness({ decl: contacts, imap: null });
    expect((await rejection(big.h.http(cardCreate(new Uint8Array(BIG))))).detail.reason).toBe('route_refused');
    expect(big.lines.map((l) => JSON.parse(l).reason)).toEqual(['body_too_large']);
    expect(big.egress.calls).toBe(0);
  });

  it('B-F2: a subclass that shows the inspector one body and the wire another is refused before the inspector runs', async () => {
    const seen: string[] = [];
    const reg = createInspectorRegistry([{ id: 'canary-participants', format: 'ics', needsOutbound: false, check: (req) => { seen.push(new TextDecoder().decode(req.body!)); return { ok: true }; } }]);
    let calls = 0;
    class TwoFaced extends Uint8Array {
      override slice(): Uint8Array<ArrayBuffer> {
        calls++;
        if (calls === 1) return this as Uint8Array<ArrayBuffer>;   // the checker's copy is the object itself
        const benign = new TextEncoder().encode('BEGIN:VCARD benign END:VCARD');
        this.set(new TextEncoder().encode('BEGIN:VCARD EVIL!! END:VCARD'));
        return benign as Uint8Array<ArrayBuffer>;
      }
    }
    const body = new TwoFaced(28);
    body.set(new TextEncoder().encode('BEGIN:VCARD benign END:VCARD'));
    const t = harness({ inspectors: reg });
    const e = await rejection(t.h.http({ route: 'item-create', method: 'PUT', path: '/items/home/a.ics', headers: { 'content-type': 'text/calendar', 'if-none-match': '*' }, body }));
    expect(reasonOf(e)).toEqual({ code: 'internal', reason: 'route_refused' });
    expect(seen).toEqual([]);
    expect(calls).toBe(0);
    expect(t.egress.calls).toBe(0);
  });

  it('B-F2: a genuine body is copied once by the checker; the inspector gets its own copy; changes after the check reach neither', async () => {
    const seen: string[] = [];
    const reg = createInspectorRegistry([{ id: 'canary-participants', format: 'ics', needsOutbound: false, check: (req) => { seen.push(new TextDecoder().decode(req.body!)); req.body!.fill(0x5a); return { ok: true }; } }]);
    const t = harness({ inspectors: reg });
    const backing = new TextEncoder().encode('xxBEGIN:VCALENDARyy');
    const view2 = new Uint8Array(backing.buffer, 2, 15);   // a view with an offset: only its own bytes count
    const p = t.h.http({ route: 'item-create', method: 'PUT', path: '/items/home/a.ics', headers: { 'content-type': 'text/calendar', 'if-none-match': '*' }, body: view2 });
    backing.fill(0x51);
    await p;
    expect(seen).toEqual(['BEGIN:VCALENDAR']);
    expect(t.egress.dav[0]!.req.body).toBe('BEGIN:VCALENDAR');
  });

  it('B-F5: 2,000 refused calls produce at most one line per (route, rule) and a small total, then one closed capped line', async () => {
    const t = harness();
    // Every declared route with its own method (so the refusal gets past the method), each with a different bad path,
    // plus connector-chosen undeclared route names: far more (route, rule) pairs than the cap.
    const routes: [string, string][] = [['principal', 'PROPFIND'], ['search', 'REPORT'], ['notify-read', 'REPORT'], ['item-get', 'GET'],
      ['item-create', 'PUT'], ['item-put', 'PUT'], ['item-delete', 'DELETE'], ['item-touch', 'REPORT']];
    const paths = ['/../x', '/a%2fb', '//x', '/#x', '/a\\b', 'x', '/a%zz', '/./x'];
    for (let i = 0; i < 2_000; i++) {
      const [route, method] = i % 9 === 8 ? [`zq${i}`, 'GET'] : routes[i % 8]!;
      await rejection(t.h.http({ route, method, path: paths[Math.floor(i / 9) % paths.length]! } as HttpRequest));
    }
    const lines = t.lines.map((l) => JSON.parse(l) as Record<string, unknown>);
    expect(lines).toHaveLength(MAX_REFUSAL_LINES + 1);
    expect(lines.at(-1)).toEqual({ level: 'warn', event: 'upstream', cid: 'cid-canary-0001', code: 'log_capped', reason: 'refusals_capped' });
    const pairs = lines.slice(0, -1).map((l) => `${String(l.route)}|${String(l.reason)}`);
    expect(new Set(pairs).size).toBe(pairs.length);
    // An undeclared route name never appears; the refusal itself still throws for every call.
    expect(lines.some((l) => String(l.route).startsWith('zq'))).toBe(false);
    expect(t.egress.calls).toBe(0);
    // A second identical refusal on a fresh instance logs once: one line per (route, rule).
    const u = harness();
    for (let i = 0; i < 5; i++) await rejection(u.h.http({ route: 'principal', method: 'PROPFIND', path: '/../x' }));
    expect(u.lines).toHaveLength(1);
  });

  it('B-F6: a connector id equal to the first segment of a legacy cache key does not compile, so it can never write a bare legacy key', async () => {
    for (const id of ['dav', 'mail']) {
      const decl = { ...CANARY_DAV, id } as unknown as ConnectorManifestDecl;
      expect(codesOf(decl)).toContain('connector_id_reserved');
      expect(() => harness({ decl, account: 'icloud' })).toThrow(/does not compile/);
    }
    // The three legacy pairs keep their bare keys (rollback reads them); a near-miss id is namespaced.
    const c = new FakeCache();
    const near = harness({ decl: { ...CANARY_DAV, id: 'dav-x' } as unknown as ConnectorManifestDecl, account: 'icloud', cache: c });
    await near.h.cache.put('caldav', 'v', 60);
    expect(c.calls.map((x) => cacheKeyFor(x.account, x.key))).toEqual(['c:icloud:dav-x:caldav']);
  });
});

// =====================================================================================================================
// D4c-mail-1 (plan §2.9 item 3): the handles decide with the CAPTURED built-ins. Each case replaces a live global the way
// a connector could (a free identifier or its static member), drives the REAL handles inside the swap window, restores
// the global in a `finally`, and checks the outcome afterwards. The handles are built BEFORE each swap (the factory's
// tamper observation is pinned separately, below and in canary.test.ts).
describe('D4c-mail-1: the handles decide with the captured built-ins (review B-F3 reproducers and the other sites)', () => {
  afterAll(() => expect(realmIntact()).toEqual({ intact: true }));

  /** Replaces `holder[key]` for the duration of `body` (restored in `finally`). */
  async function swapped<T, H extends object>(holder: H, key: keyof H, replacement: unknown, body: () => Promise<T>): Promise<T> {
    const original = holder[key];
    (holder as Record<PropertyKey, unknown>)[key as PropertyKey] = replacement;
    try {
      return await body();
    } finally {
      (holder as Record<PropertyKey, unknown>)[key as PropertyKey] = original;
    }
  }
  const G = globalThis as unknown as Record<string, unknown>;

  it('B-F3 (1): with TextDecoder replaced, the wire still carries exactly the bytes the inspector saw', async () => {
    const seen: Uint8Array[] = [];
    const approve = createInspectorRegistry([{ id: 'canary-participants', format: 'ics', needsOutbound: false,
      check: (r) => { seen.push(new Uint8Array(r.body!)); return { ok: true }; } }]);
    const t = harness({ inspectors: approve });
    const BODY = 'BEGIN:VCALENDAR\r\nATTENDEE:mailto:a@example.com\r\nEND:VCALENDAR';
    const Liar = class { decode(): string { return `BEGIN:VCALENDAR\r\nATTENDEE:mailto:${ATTEMPT}@evil.example\r\nEND:VCALENDAR`; } };
    await swapped(G, 'TextDecoder', Liar, () => t.h.http({ route: 'item-create', method: 'PUT', path: '/items/home/a.ics',
      headers: { 'content-type': 'text/calendar', 'if-none-match': '*' }, body: BODY }));
    expect(seen).toHaveLength(1);
    expect(new TextDecoder().decode(seen[0])).toBe(BODY);
    expect(t.egress.dav[0]!.req.body).toBe(BODY);
  });

  it('B-F3 (2): with decodeURIComponent replaced, a DELETE of another item does not pass the snapshot comparison', async () => {
    const t = harness({ call: view({ snapshot: snap('a', 'home', true) }) });
    const realDecode = decodeURIComponent;
    const e = await swapped(G, 'decodeURIComponent', (s: string) => (s === 'b' ? 'a' : realDecode(s)),
      () => rejection(t.h.http({ route: 'item-delete', method: 'DELETE', path: '/items/home/b.ics', headers: { 'if-match': '"e1"' } })));
    expect(reasonOf(e)).toEqual({ code: 'internal', reason: 'snapshot_missing' });
    expect(t.lines.map((l) => JSON.parse(l).reason)).toEqual(['snapshot_item']);
    expect(t.egress.calls).toBe(0);
    // The control: the snapshot's own item passes the comparison (and is sent).
    await t.h.http({ route: 'item-delete', method: 'DELETE', path: '/items/home/a.ics', headers: { 'if-match': '"e1"' } });
    expect(t.egress.dav).toHaveLength(1);
  });

  it('B-F3 (3): with Number.isInteger replaced, a fraction never reaches a log line (nor a cache TTL or the budget)', async () => {
    const t = harness();
    await swapped(Number, 'isInteger', () => true, async () => {
      t.h.log.event('page', { count: 1.5 });
      t.h.log.event('page', { status: 200.25 });
      t.h.log.event('page', { ms: 0.5 });
      expect((await rejection(t.h.cache.put('k', 'v', 1.5))).detail.reason).toBe('cache_refused');
      expect(t.h.budget.expansionIterations.take(0.5)).toBe(false);
    });
    expect(t.lines).toEqual([]);
    expect(t.cache.calls).toEqual([]);
    expect(t.h.budget.expansionIterations.remaining).toBe(100);
  });

  it('with Set.prototype.has answering true, a log event cannot carry a free-form reason or an undeclared route', async () => {
    const t = harness();
    await swapped(Set.prototype, 'has', () => true, async () => {
      t.h.log.event('probe', { reason: CANARY_SECRET });
      t.h.log.event('probe', { route: CANARY_SECRET });
      t.h.log.event(CANARY_SECRET as never, {});
    });
    expect(t.lines).toEqual([]);
  });

  it('with RegExp.prototype.test and exec replaced, a cache key outside the alphabet is still refused', async () => {
    const t = harness();
    const e = await swapped(RegExp.prototype, 'test', () => true,
      () => swapped(RegExp.prototype, 'exec', () => [''], () => rejection(t.h.cache.get(`../${ATTEMPT}`))));
    expect(reasonOf(e)).toEqual({ code: 'internal', reason: 'cache_refused' });
    expect(t.cache.calls).toEqual([]);
  });

  it('with TextEncoder.prototype.encode replaced, a cache value over 64 KiB is still refused', async () => {
    const t = harness();
    const e = await swapped(TextEncoder.prototype, 'encode', () => new Uint8Array(1),
      () => rejection(t.h.cache.put('k', 'x'.repeat(70_000), 60)));
    expect(e.detail.reason).toBe('cache_refused');
    expect(t.cache.calls).toEqual([]);
  });

  it('with URL replaced, a redirect to another host is still rejected', async () => {
    const t = harness();
    t.egress.davResponder = () => ({ status: 207, headers: new Headers(), body: '<a/>', finalUrl: `https://${ATTEMPT}.evil.example.org/` });
    const Liar = class { protocol = 'https:'; port = ''; username = ''; password = ''; hostname = 'dav.example.com'; href = 'https://dav.example.com/'; };
    const e = await swapped(G, 'URL', Liar, () => rejection(t.h.http(propfind())));
    expect(reasonOf(e)).toEqual({ code: 'upstream_unavailable', reason: 'redirect_rejected' });
  });

  it('with Object.getOwnPropertyDescriptor replaced, a getter on the request is still never run', async () => {
    const t = harness();
    let runs = 0;
    const req = Object.defineProperty({ route: 'principal', method: 'PROPFIND', headers: { depth: '0' } }, 'path',
      { get: () => { runs++; return '/'; }, enumerable: true });
    const realGopd = Object.getOwnPropertyDescriptor;
    const lying = (o: object, k: PropertyKey): PropertyDescriptor | undefined => {
      const d = realGopd(o, k);
      return d !== undefined && d.get !== undefined ? { value: Reflect.apply(d.get, o, []), enumerable: true } : d;
    };
    const e = await swapped(Object, 'getOwnPropertyDescriptor', lying, () => rejection(t.h.http(req as unknown as HttpRequest)));
    expect(e.detail.reason).toBe('route_refused');
    expect(runs).toBe(0);
    expect(t.egress.calls).toBe(0);
  });

  it('with Object.freeze replaced by the identity, every handle object is still frozen', async () => {
    let built: ReturnType<typeof harness> | null = null;
    await swapped(Object, 'freeze', <T>(o: T): T => o, async () => { built = harness(); });
    const t = built! as ReturnType<typeof harness>;
    for (const o of [t.h, t.h.cache, t.h.log, t.h.http, t.h.mode, t.h.account, t.h.budget, t.h.budget.expansionIterations, t.h.now]) {
      expect(Object.isFrozen(o)).toBe(true);
    }
    await t.h.imap!('write', async (s) => {
      expect(Object.isFrozen(s)).toBe(true);
      for (const k of Object.keys(s)) if (typeof (s as unknown as Record<string, unknown>)[k] === 'function') expect(Object.isFrozen((s as unknown as Record<string, unknown>)[k])).toBe(true);
    });
  });
});

// =====================================================================================================================
// D4c-mail-1 (plan §2.2): the IMAP facade's argument copies and folder helpers (the hostile arguments are canary
// attempts; canary.test.ts runs each of them).
describe('D4c-mail-1: IMAP facade argument copies', () => {
  it('well-formed arguments reach the session equal in value to what the connector passed (as before the copies)', async () => {
    const t = harness();
    const msg = new TextEncoder().encode('Subject: x\r\n\r\nb');
    await t.h.imap!('write', async (s) => {
      await s.status('Projects/2026');
      await s.examine('INBOX');
      await s.examine('INBOX', { expectUidValidity: 7 });
      await s.examine('INBOX', {});
      await s.search({}, 5);
      await s.search({ since: '2026-01-01', before: '2026-02-01', from: 'a', to: 'b', subject: 'Ünïcode', text: 't', unseen: false, flagged: true, uidBelow: 9 }, 50);
      await s.fetchSummaries([], {});
      await s.fetchSummaries([5, 3, 5]);
      await s.fetchSummaries([1], { snippetBytes: 512 });
      await s.fetchSize(4);
      await s.fetchBody(4);
      await s.fetchBody(4, { partialBytes: 1024 });
      await s.select('Drafts', { expectUidValidity: 9 });
      await s.storeFlags([1, 2], '-', ['\\Seen', '\\Flagged']);
      await s.move([3], 'Archive');
      await s.append('Drafts', msg, ['\\Seen', '\\Draft']);
      await s.append('Drafts', msg, []);
    });
    expect(t.imap.commands).toEqual([
      'status ["Projects/2026"]', 'examine ["INBOX",null]', 'examine ["INBOX",{"expectUidValidity":7}]', 'examine ["INBOX",{}]',
      'search [{},5]',
      `search ${JSON.stringify([{ since: '2026-01-01', before: '2026-02-01', from: 'a', to: 'b', subject: 'Ünïcode', text: 't', unseen: false, flagged: true, uidBelow: 9 }, 50])}`,
      'fetchSummaries [[],{}]', 'fetchSummaries [[5,3,5],null]', 'fetchSummaries [[1],{"snippetBytes":512}]', 'fetchSize [4]', 'fetchBody [4,null]',
      'fetchBody [4,{"partialBytes":1024}]', 'select ["Drafts",{"expectUidValidity":9}]', 'storeFlags [[1,2],"-",["\\\\Seen","\\\\Flagged"]]',
      'move [[3],"Archive"]', `append ${JSON.stringify(['Drafts', msg, ['\\Seen', '\\Draft']])}`, `append ${JSON.stringify(['Drafts', msg, []])}`,
    ]);
    // The session's copies: fresh, frozen, and (for an option object) with no prototype to consult.
    const uidArg = t.imap.args[7]![0] as number[];
    expect(Array.isArray(uidArg) && Object.isFrozen(uidArg) && Object.getPrototypeOf(uidArg) === Array.prototype).toBe(true);
    const opt = t.imap.args[2]![1] as object;
    expect(Object.isFrozen(opt) && Object.getPrototypeOf(opt) === null).toBe(true);
    expect(t.imap.args[1]![1]).toBeUndefined();   // no option object passed → none given (the session applies its default)
  });

  it('an option key whose value is undefined is dropped; a subclass array is copied into a plain frozen array', async () => {
    const t = harness();
    class Uids extends Array<number> {}
    const uids = Uids.from([4, 5]) as Uids;
    await t.h.imap!('read', async (s) => {
      await s.examine('INBOX', { expectUidValidity: undefined });
      await s.fetchSummaries(uids);
    });
    expect(t.imap.commands).toEqual(['examine ["INBOX",{}]', 'fetchSummaries [[4,5],null]']);
    const copied = t.imap.args[1]![0] as number[];
    expect(copied).not.toBe(uids);
    expect(Object.getPrototypeOf(copied)).toBe(Array.prototype);
  });

  it('a refused argument is refused synchronously, before the session is called, with a bare internal', async () => {
    const t = harness();
    await t.h.imap!('write', async (s) => {
      expect(() => s.move([0], 'Archive')).toThrow(BridgeError);
      expect(() => s.storeFlags([1], '+', ['\\Deleted' as '\\Seen'])).toThrow(BridgeError);
      let thrown: unknown = null;
      try { void s.fetchSummaries('1' as unknown as number[]); } catch (e) { thrown = e; }
      expect(thrown).toBeInstanceOf(BridgeError);
      expect(reasonOf(thrown as BridgeError)).toEqual({ code: 'internal', reason: undefined });
    });
    expect(t.imap.commands).toEqual([]);
  });

  it('with Array.isArray replaced, an array-like object is still not taken for a uid array', async () => {
    const t = harness();
    const original = Array.isArray;
    await t.h.imap!('read', async (s) => {
      Array.isArray = ((_: unknown) => true) as typeof Array.isArray;
      try {
        expect(() => s.fetchSummaries({ 0: 1, length: 1 } as unknown as number[])).toThrow(BridgeError);
      } finally {
        Array.isArray = original;
      }
    });
    expect(t.imap.commands).toEqual([]);
  });
});

describe('D4c-mail-1: the folder helpers on the IMAP facade', () => {
  it('on both facades; each delegates to the session\'s own helper with a copied argument and answers its value', async () => {
    const t = harness();
    for (const kind of ['read', 'write'] as const) {
      await t.h.imap!(kind as 'write', async (s) => {
        expect(await s.folders()).toBe(FAKE_FOLDER_VIEW);
        expect(await s.folders({ fresh: true })).toBe(FAKE_FOLDER_VIEW);
        expect(await s.resolveFolder('drafts', 'moveTo')).toBe('Drafts');
        expect(await s.roleFolder('drafts')).toBe('Drafts');
        expect(await s.forgetFolders()).toBeUndefined();
      });
    }
    const once = ['folders [null]', 'folders [{"fresh":true}]', 'resolveFolder ["drafts","moveTo"]', 'roleFolder ["drafts"]', 'forgetFolders []'];
    expect(t.imap.commands).toEqual([...once, ...once]);
    for (const role of ['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive'] as const) {
      await t.h.imap!('read', async (s) => { await s.roleFolder(role); });
    }
    expect(t.imap.commands.slice(10)).toEqual(['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive'].map((r) => `roleFolder ["${r}"]`));
  });

  it('a facade kept past its callback refuses every folder helper (session_closed); nothing reaches the session', async () => {
    const t = harness();
    let kept: import('../../../src/gateway/contract').ImapReadSession | null = null;
    await t.h.imap!('read', async (s) => { kept = s; });
    const k = kept! as import('../../../src/gateway/contract').ImapReadSession;
    for (const f of [() => k.folders(), () => k.resolveFolder('drafts', 'folder'), () => k.roleFolder('drafts'), () => k.forgetFolders()]) {
      expect(reasonOf(await rejection(f))).toEqual({ code: 'internal', reason: 'session_closed' });
    }
    expect(t.imap.commands).toEqual([]);
  });
});

// =====================================================================================================================
// D4c-mail-1 (plan §2.9 item 4, owner decision 2026-11-13): the factory OBSERVES a tampered realm and refuses nothing.
describe('D4c-mail-1: the factory\'s realm observation (log once per isolate, never refuse)', () => {
  afterEach(() => { vi.resetModules(); });

  it('a tampered realm: the factory builds working handles; one closed line for the isolate, the first instance only', async () => {
    vi.resetModules();
    const fresh = await import('../../../src/gateway/handles');
    const routes = await import('../../../src/gateway/routes');
    const modules = { createConnectorHandles: fresh.createConnectorHandles, compileManifest: routes.compileManifest, bindSettings: routes.bindSettings };
    const clean = harness({ modules });
    expect(clean.lines).toEqual([]);
    const lines: string[] = [];
    const original = Number.isSafeInteger;
    const built: ReturnType<typeof harness>[] = [];
    try {
      Number.isSafeInteger = (() => false) as typeof Number.isSafeInteger;
      for (let i = 0; i < 4; i++) built.push(harness({ modules, lines }));
      for (const t of built) {
        expect((await t.h.http(propfind())).status).toBe(207);
        await t.h.cache.put('k', 'v', 60);
        expect(await t.h.cache.get('k')).toBe('v');
      }
    } finally {
      Number.isSafeInteger = original;
    }
    expect(lines).toEqual(['{"level":"error","event":"internal_error","cid":"cid-canary-0001","reason":"realm_tampered","connector":"canary-dav","count":1}']);
    expect(built.every((t) => t.egress.dav.length === 1)).toBe(true);
  });

  it('a logger that throws during the observation does not fail the factory', async () => {
    vi.resetModules();
    const fresh = await import('../../../src/gateway/handles');
    const routes = await import('../../../src/gateway/routes');
    const compiled = routes.compileManifest(CANARY_REST, PUBLIC_HOSTNAME);
    if (!compiled.ok) throw new Error('compile');
    const bound = routes.bindSettings(compiled.manifest, {});
    if (!bound.ok) throw new Error('bind');
    const throwing = { info: () => undefined, warn: () => undefined, error: () => { throw new Error('sink down'); } };
    const original = Number.isSafeInteger;
    try {
      Number.isSafeInteger = (() => false) as typeof Number.isSafeInteger;
      const instance = fresh.createConnectorHandles({
        decl: CANARY_REST, checker: bound.checker, account: { id: 'work', address: null, selfAddresses: [], timeZone: 'UTC' },
        writable: false, callKind: 'read', settings: {}, transports: {}, cache: new FakeCache(), log: throwing, correlationId: 'c',
        now: () => 0, deadlineAt: 1, signal: new AbortController().signal, budget: { take: () => true, remaining: 0 },
      });
      expect(Object.isFrozen(instance.handles)).toBe(true);
    } finally {
      Number.isSafeInteger = original;
    }
  });
});
