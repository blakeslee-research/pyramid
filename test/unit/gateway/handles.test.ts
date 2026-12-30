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
import { forgetAccessTokens, openRestVault, type RestVaultAccount } from '../../../src/gateway/oauth/access';
import { CONNECTOR_DECLS } from '../../../src/gateway/registry';
import { bindSettings, compileManifest } from '../../../src/gateway/routes';
import { FakeLinked, json, LINKED_ACCOUNTS, linkDirect, linkedEnvFor, M365_ADDRESS } from '../../fakes/fake-linked';
import { FakeState } from '../../fakes/fake-state';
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
/** S2 (finding C-4, fail closed): a REST write call's state recording write targets as the category does (lists read live). */
function recording(rec: { targets: string[]; resolved: string[] }): CallStateView {
  return {
    outbound: () => null, snapshot: () => null, resolved: () => [...rec.resolved], composed: () => [], composedDrafts: () => [], threadRefs: () => [],
    targets: () => [...rec.targets],
  };
}
const snap = (item: string, owner: string, backedUp: boolean, parsed: unknown = { attendees: ['a@example.com'] }): SnapshotState => ({
  recorded: { route: 'item-get', item, owner, host: 'dav.example.com', collection: `/items/${owner}`, path: `/items/${owner}/${item}.ics`, container: null, status: 200, etag: '"e1"', parsed: parsed as never }, backedUp,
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
    // D4c-calendar: the snapshot carries the request's own entity tag, host and collection (the old code always sends the
    // tag it just read, from the host and collection it read it at).
    const recorded = {
      ...snap('PLAIN-1.ics', 'a@b', true).recorded, route: 'event-get', host: 'p42-caldav.icloud.com', collection: '/123/calendars/a%40b',
      path: '/123/calendars/a%40b/PLAIN-1.ics', etag: '"e4"',
    };
    const t = harness({ decl, call: view({ snapshot: { ...snap('PLAIN-1.ics', 'a@b', true), recorded } }) });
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

  it('a DAV response is not measured again after the transport decoded it (D4c-calendar: the transport\'s own cap is the route limit)', async () => {
    const t = harness();
    t.egress.davResponder = (r) => ({ status: 200, headers: new Headers(), body: 'é'.repeat(600), finalUrl: r.url });
    const res = await t.h.http({ route: 'item-get', method: 'GET', path: '/items/home/a.ics' });
    expect(res.body.byteLength).toBe(1_200);
    expect(new TextDecoder().decode(res.body)).toBe('é'.repeat(600));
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
    const M365: RestVaultAccount = { account: LINKED_ACCOUNTS.m365.id, app: LINKED_ACCOUNTS.m365.app };
    beforeEach(() => forgetAccessTokens());

    async function setup() {
      const fake = new FakeLinked();
      fake.route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders$/, () => json(200, { value: [] }));
      const state = new FakeState();
      const t = createTestDeps({ env: linkedEnvFor(state), state, fetch: fake.fetch });
      await linkDirect(t.env, t.state, fake, 'm365');
      const recorded: string[] = [];
      const egress = { ...t.deps.egress, linkedFetch: (req: LinkedHttpRequest) => {
        recorded.push(`${req.target} ${req.path} bearer=${req.bearer === undefined ? '-' : 'yes'} max=${req.maxResponseBytes} timeout=${req.timeoutMs <= 20_000 ? 'capped' : 'over'}`);
        return t.deps.egress.linkedFetch(req);
      } };
      const deps = { ...t.deps, egress };
      const api = await openRestVault(deps, t.sctx, M365, { write: false, send: false });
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
      // S2 (plan 3.8): the Microsoft token target is 'ms-token' (the app's authority in the path), no longer 'm365-token'.
      expect(recorded.splice(0).map((l) => l.split(' ')[0])).toEqual(['ms-token', 'graph']);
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
    // D4c-calendar: the snapshot carries the request's own entity tag, host and collection (the old code always sends the
    // tag it just read, from the host and collection it read it at).
    const recorded = {
      ...s.recorded, route: 'event-get', host: req.host ?? 'caldav.icloud.com', collection: req.path.split('/').slice(0, 4).join('/'), path: req.path,
      etag: req.headers?.['if-match'] ?? s.recorded.etag,
    };
    const t = harness({ decl: CONNECTOR_DECLS['icloud-calendar'], inspectors: approve, call: view({ snapshot: { ...s, recorded } }) });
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

// =====================================================================================================================
// Linked mail through the handles (C§21 A-M14 and A-M16): the `status` connector log code, which the core renders as
// the token vault's own status line, and the error-recording hook the linked call path hands the factory.
import { CONNECTOR_LOG_CODES, type ConnectorInstanceInput, MAX_LOG_EVENTS } from '../../../src/gateway/handles';
import { GMAIL_ADDRESS } from '../../fakes/fake-linked';
import { BEARER_ACCOUNT, bearerResponse, fakeBearer } from '../../kit/fake-bearer';

const GRAPH_DECL = CONNECTOR_DECLS['graph-mail'];
const GMAIL_DECL = CONNECTOR_DECLS['gmail-mail'];
const GMAIL_ACCOUNT = { ...BEARER_ACCOUNT, id: 'gmail', address: GMAIL_ADDRESS };
const statusLine = (cid: string, upstream: string, status: number): string =>
  `{"level":"warn","event":"upstream","cid":"${cid}","upstream":"${upstream}","reason":"status","status":${status}}`;

describe('the `status` connector log code: the core renders the token vault\'s own status line', () => {
  const STATUSES = [400, 401, 403, 404, 405, 409, 410, 413, 418, 422, 429, 451, 500, 501, 502, 503, 504, 599] as const;
  const PROVIDERS = [
    {
      p: 'm365', host: 'graph.microsoft.com', decl: GRAPH_DECL, route: 'folders', upstream: 'graph', address: M365_ADDRESS,
      path: '/v1.0/me/mailFolders?$select=id,displayName&$top=100', re: /^\/v1\.0\/me\/mailFolders$/,
    },
    {
      p: 'gmail', host: 'gmail.googleapis.com', decl: GMAIL_DECL, route: 'labels', upstream: 'gmail', address: GMAIL_ADDRESS,
      path: '/gmail/v1/users/me/labels', re: /^\/gmail\/v1\/users\/me\/labels$/,
    },
  ] as const;
  beforeEach(() => forgetAccessTokens());

  it.each(PROVIDERS)('$p: byte-equal to the line today\'s api.get writes, for every status of the table', async (pv) => {
    const fake = new FakeLinked();
    let status = 500;
    // A Retry-After on every answer keeps the vault from its one transient retry (and its 300 ms pause); the status line
    // does not depend on it.
    fake.route(pv.host, pv.re, () => json(status, { error: { code: 'X' } }, { 'retry-after': '1' }));
    const state = new FakeState();
    const t = createTestDeps({ env: linkedEnvFor(state), state, fetch: fake.fetch });
    await linkDirect(t.env, t.state, fake, pv.p);
    const api = await openRestVault(t.deps, t.sctx, { account: LINKED_ACCOUNTS[pv.p].id, app: LINKED_ACCOUNTS[pv.p].app }, { write: false, send: false });
    const compiled = compileManifest(pv.decl, PUBLIC_HOSTNAME);
    if (!compiled.ok) throw new Error('does not compile');
    const bound = bindSettings(compiled.manifest, {});
    if (!bound.ok) throw new Error('does not bind');
    const { handles: h } = createConnectorHandles({
      decl: pv.decl, checker: bound.checker, account: { id: pv.p, address: pv.address, selfAddresses: [], timeZone: 'UTC' },
      writable: false, callKind: 'read', settings: {}, transports: { bearer: { host: pv.host, request: api.request } },
      cache: new FakeCache(), log: t.log, correlationId: t.sctx.correlationId, now: () => Date.now(), deadlineAt: t.sctx.deadlineAt,
      signal: t.sctx.signal, budget: { take: () => true, remaining: 1 },
    });
    const statusLines = (from: number): string[] => t.logs.slice(from).filter((l) => JSON.parse(l).reason === 'status');
    for (const s of STATUSES) {
      status = s;
      let mark = t.logs.length;
      await rejection(api.get(pv.path));                     // today: the vault maps the status and writes the line
      const today = statusLines(mark);
      expect(today).toEqual([statusLine(t.sctx.correlationId, pv.upstream, s)]);
      mark = t.logs.length;
      const res = await h.http({ route: pv.route, method: 'GET', path: pv.path });
      expect(res.status).toBe(s);
      expect(statusLines(mark)).toEqual([]);                 // the raw request writes none: the connector asks for it
      h.log.event('status', { route: pv.route, status: res.status });
      expect(statusLines(mark)).toEqual(today);
    }
  });

  it('any integer 100..599 on any route of the declaration; `upstream` is the name of that route\'s endpoint', () => {
    const f = fakeBearer(GRAPH_DECL, []);
    const graph: [string, number][] = [['folders', 100], ['well-known', 302], ['message-raw', 599], ['attachments', 200], ['messages-list', 404]];
    for (const [route, status] of graph) f.handles.log.event('status', { route, status });
    // Key order, and a null-prototype object, do not matter.
    f.handles.log.event('status', { status: 503, route: 'folder-get' });
    f.handles.log.event('status', Object.assign(Object.create(null) as object, { route: 'message-meta', status: 429 }) as never);
    expect(f.lines).toEqual([...graph.map(([, s]) => statusLine(f.correlationId, 'graph', s)), statusLine(f.correlationId, 'graph', 503), statusLine(f.correlationId, 'graph', 429)]);
    const g = fakeBearer(GMAIL_DECL, [], { account: GMAIL_ACCOUNT });
    g.handles.log.event('status', { route: 'messages-list', status: 500 });   // a route name both declarations use: its own endpoint
    g.handles.log.event('status', { route: 'label', status: 401 });
    expect(g.lines).toEqual([statusLine(g.correlationId, 'gmail', 500), statusLine(g.correlationId, 'gmail', 401)]);
  });

  it('dropped: an undeclared or another declaration\'s route, a status that is not an integer 100..599, any other field, an accessor, a non-plain object', () => {
    const f = fakeBearer(GRAPH_DECL, []);
    let reads = 0;
    const cases: unknown[] = [
      undefined, null, 'folders', 503, [], ['folders', 503], {}, { route: 'folders' }, { status: 503 },
      { route: 'nope', status: 503 }, { route: 'labels', status: 503 }, { route: 'label', status: 503 }, { route: 'FOLDERS', status: 503 },
      { route: '', status: 503 }, { route: 7, status: 503 }, { route: null, status: 503 }, { route: undefined, status: 503 },
      { route: 'folders', status: 503.5 }, { route: 'folders', status: 99 }, { route: 'folders', status: 600 }, { route: 'folders', status: 0 },
      { route: 'folders', status: -503 }, { route: 'folders', status: Number.NaN }, { route: 'folders', status: Number.POSITIVE_INFINITY },
      { route: 'folders', status: '503' }, { route: 'folders', status: 503n }, { route: 'folders', status: new Number(503) },
      { route: 'folders', status: undefined }, { route: 'folders', status: null },
      { route: 'folders', status: 503, upstream: 'gmail' }, { route: 'folders', status: 503, reason: 'status' },
      { route: 'folders', status: 503, count: 1 }, { route: 'folders', status: 503, ms: 1 }, { route: 'folders', status: 503, code: 'status' },
      { route: 'folders', status: 503, connector: 'gmail-mail' }, { route: 'folders', status: 503, extra: undefined },
      { route: 'folders', get status() { reads++; return 503; } }, { get route() { reads++; return 'folders'; }, status: 503 },
      Object.defineProperty({ route: 'folders' }, 'status', { value: 503, enumerable: false }),   // still an own data key: fine
      Object.assign(Object.create({ inherited: true }) as object, { route: 'folders', status: 503 }),
      Object.assign(Object.create({ route: 'folders' }) as object, { status: 503 }),
      new (class Fields { route = 'folders'; status = 503; })(),
      { route: 'folders', status: 503, [Symbol('s')]: 1 },
    ];
    for (const c of cases) f.handles.log.event('status', c as never);
    // The one accepted entry above is the non-enumerable own data property (own names, not enumerability, decide).
    expect(f.lines).toEqual([statusLine(f.correlationId, 'graph', 503)]);
    expect(reads).toBe(0);
    const g = fakeBearer(GMAIL_DECL, [], { account: GMAIL_ACCOUNT });
    for (const route of ['folders', 'folder-children', 'well-known', 'folder-get', 'message-meta', 'attachments']) g.handles.log.event('status', { route, status: 503 });
    expect(g.lines).toEqual([]);
  });

  it('counts against MAX_LOG_EVENTS as any connector event does; dropped once the call ended', () => {
    const f = fakeBearer(GRAPH_DECL, []);
    for (let i = 0; i < MAX_LOG_EVENTS - 1; i++) f.handles.log.event('page', { reason: 'truncated' });
    f.handles.log.event('status', { route: 'folders', status: 503 });
    f.handles.log.event('status', { route: 'folders', status: 504 });
    f.handles.log.event('page', { reason: 'truncated' });
    expect(f.lines).toHaveLength(MAX_LOG_EVENTS);
    expect(f.lines.at(-1)).toBe(statusLine(f.correlationId, 'graph', 503));
    const g = fakeBearer(GRAPH_DECL, []);
    for (let i = 0; i < MAX_LOG_EVENTS; i++) g.handles.log.event('status', { route: 'folders', status: 500 + (i % 100) });
    g.handles.log.event('page', { reason: 'truncated' });
    g.handles.log.event('status', { route: 'folders', status: 503 });
    expect(g.lines).toHaveLength(MAX_LOG_EVENTS);
    expect(g.lines.every((l) => JSON.parse(l).reason === 'status')).toBe(true);
    const e = fakeBearer(GRAPH_DECL, []);
    e.end();
    e.handles.log.event('status', { route: 'folders', status: 503 });
    expect(e.lines).toEqual([]);
  });

  it('`status` joins the closed codes; every other code keeps its info rendering, a `status` field included', () => {
    expect(CONNECTOR_LOG_CODES).toEqual(['page', 'retry', 'fallback', 'skip_malformed', 'probe', 'mapping_gap', 'status']);
    expect(Object.isFrozen(CONNECTOR_LOG_CODES)).toBe(true);
    const f = fakeBearer(GRAPH_DECL, []);
    f.handles.log.event('retry', { route: 'folders', status: 503, reason: 'status' });
    expect(f.lines).toEqual([`{"level":"info","event":"upstream","cid":"${f.correlationId}","route":"folders","code":"retry","reason":"status","connector":"graph-mail","status":503}`]);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
describe('the error-recording hook: every error the handle itself raises on the http path, by identity', () => {
  type Hook = NonNullable<ConnectorInstanceInput<unknown>['recordError']>;
  function recorder(): { seen: unknown[]; hook: Hook } {
    const seen: unknown[] = [];
    return { seen, hook: (e: BridgeError): void => { seen.push(e); } };
  }
  const hooked = (hook: Hook): NonNullable<Parameters<typeof harness>[0]>['modules'] => ({
    createConnectorHandles: <S,>(i: ConnectorInstanceInput<S>) => createConnectorHandles<S>({ ...i, recordError: hook }), compileManifest, bindSettings,
  });
  /** The rejection; the hook saw exactly that object, once. Clears the record. */
  async function raised(p: Promise<unknown>, seen: unknown[]): Promise<{ code: string; reason: string | undefined }> {
    const e = await rejection(p);
    expect(seen).toHaveLength(1);
    expect(seen[0]).toBe(e);
    seen.length = 0;
    return reasonOf(e);
  }
  const folders = (o: Partial<HttpRequest> = {}): HttpRequest => ({ route: 'folders', method: 'GET', path: '/v1.0/me/mailFolders', ...o });
  const hang = (): { answer: (path: string) => Promise<LinkedHttpResponseLike>; release: () => void } => {
    const waiting: (() => void)[] = [];
    return {
      answer: () => new Promise((resolve) => { waiting.push(() => resolve(bearerResponse(200, { value: [] }))); }),
      release: () => { for (const w of waiting.splice(0)) w(); },
    };
  };
  type LinkedHttpResponseLike = ReturnType<typeof bearerResponse>;

  it('bearer: the checker\'s refusals, an unreadable request, the transport host, a missing transport', async () => {
    const { seen, hook } = recorder();
    const f = fakeBearer(GRAPH_DECL, [], { recordError: hook });
    expect(await raised(f.handles.http(folders({ path: '/v1.0/me/contacts' })), seen)).toEqual({ code: 'internal', reason: 'route_refused' });
    expect(await raised(f.handles.http(folders({ host: 'graph.microsoft.com.evil.example' })), seen)).toEqual({ code: 'internal', reason: 'host_refused' });
    expect(await raised(f.handles.http({ route: 'folders', method: 'GET', get path() { return '/v1.0/me/mailFolders'; } } as HttpRequest), seen))
      .toEqual({ code: 'internal', reason: 'route_refused' });
    const other = fakeBearer(GRAPH_DECL, [], { recordError: hook, host: 'gmail.googleapis.com' });
    expect(await raised(other.handles.http(folders()), seen)).toEqual({ code: 'internal', reason: 'host_refused' });
    const none = createConnectorHandles({ ...f.input, transports: {} });
    expect(await raised(none.handles.http(folders()), seen)).toEqual({ code: 'internal', reason: 'route_refused' });
    expect([...f.calls, ...other.calls]).toEqual([]);
    // The refusal lines are unchanged by the hook (the `none` instance shares f's logger).
    expect(f.lines.map((l) => JSON.parse(l).code)).toEqual(['route_refused', 'host_refused', 'route_refused', 'route_refused']);
    expect(f.lines.slice(2).map((l) => JSON.parse(l).reason)).toEqual(['request_unreadable', 'transport_unavailable']);
  });

  it('bearer: the deadline and an aborted signal before sending; the call ended before the request, after the slot, while waiting for one', async () => {
    const { seen, hook } = recorder();
    const late = fakeBearer(GRAPH_DECL, [], { recordError: hook, deadlineMs: 10 });
    late.clock.advance(10);
    expect(await raised(late.handles.http(folders()), seen)).toEqual({ code: 'upstream_unavailable', reason: 'deadline' });
    const ac = new AbortController();
    const aborted = fakeBearer(GRAPH_DECL, [], { recordError: hook, signal: ac.signal });
    ac.abort();
    expect(await raised(aborted.handles.http(folders()), seen)).toEqual({ code: 'upstream_unavailable', reason: 'deadline' });
    const ended = fakeBearer(GRAPH_DECL, [], { recordError: hook });
    ended.end();
    expect(await raised(ended.handles.http(folders()), seen)).toEqual({ code: 'internal', reason: 'session_closed' });
    const between = fakeBearer(GRAPH_DECL, [], { recordError: hook });
    const p = between.handles.http(folders());              // runs up to the slot synchronously
    between.end();
    expect(await raised(p, seen)).toEqual({ code: 'internal', reason: 'session_closed' });
    expect([...late.calls, ...aborted.calls, ...ended.calls, ...between.calls]).toEqual([]);

    // The graph-mail declaration's request ceiling (7): that many requests take the slots, one more waits.
    const ceiling = GRAPH_DECL.limits.concurrency;
    expect(ceiling).toBe(7);
    const h1 = hang();
    const waiting = fakeBearer(GRAPH_DECL, h1.answer, { recordError: hook });
    const full = Array.from({ length: ceiling }, () => waiting.handles.http(folders()));
    const past = waiting.handles.http(folders());
    await flush();
    expect(waiting.calls).toHaveLength(ceiling);
    waiting.end();
    expect(await raised(past, seen)).toEqual({ code: 'internal', reason: 'session_closed' });
    h1.release();
    await Promise.all(full);
    expect(seen).toEqual([]);

    const h2 = hang();
    const slow = fakeBearer(GRAPH_DECL, h2.answer, { recordError: hook, deadlineMs: 30 });
    const busy = Array.from({ length: ceiling }, () => slow.handles.http(folders()));
    expect(await raised(slow.handles.http(folders()), seen)).toEqual({ code: 'upstream_unavailable', reason: 'deadline' });   // the slot wait's timer
    h2.release();
    await Promise.all(busy);
    expect(slow.calls).toHaveLength(ceiling);
    expect(seen).toEqual([]);
  });

  it('bearer: a response over the route limit, and the network error made from a thrown non-BridgeError (the thrown value is never handed on)', async () => {
    const { seen, hook } = recorder();
    const thrown = new TypeError(CANARY_SECRET);
    const f = fakeBearer(GRAPH_DECL, [bearerResponse(200, new Uint8Array(2_097_153)), thrown, () => { throw 'a string'; }], { recordError: hook });
    expect(await raised(f.handles.http(folders()), seen)).toEqual({ code: 'too_large', reason: undefined });
    const e = await rejection(f.handles.http(folders()));
    expect(reasonOf(e)).toEqual({ code: 'upstream_unavailable', reason: 'network' });
    expect(seen).toEqual([e]);
    expect(seen[0]).toBe(e);
    expect(seen).not.toContain(thrown);
    seen.length = 0;
    expect(await raised(f.handles.http(folders()), seen)).toEqual({ code: 'upstream_unavailable', reason: 'network' });
    expect(f.calls).toHaveLength(3);
  });

  it('NOT called: a BridgeError the bearer transport throws (passed through as the same object), a status, a malformed transport answer', async () => {
    const { seen, hook } = recorder();
    const own = new BridgeError('upstream_unavailable', { reason: 'timeout' });
    const relink = new BridgeError('disabled', { reason: 'relink_required', hint: 'x' });
    const f = fakeBearer(GRAPH_DECL, [own, relink, bearerResponse(503, '', { 'retry-after': '1' }), () => undefined as never], { recordError: hook });
    expect(await rejection(f.handles.http(folders()))).toBe(own);
    expect(await rejection(f.handles.http(folders()))).toBe(relink);
    expect((await f.handles.http(folders())).status).toBe(503);
    // A transport that breaks its contract (resolves with no response) surfaces as the engine's TypeError, unrecorded: no
    // BridgeError is raised by the handle there.
    await expect(f.handles.http(folders())).rejects.toBeInstanceOf(TypeError);
    expect(seen).toEqual([]);
    expect(f.lines).toEqual([]);
  });

  it('NOT called: anything outside the http path (cache, clock, log), and the DAV transport\'s own errors', async () => {
    const { seen, hook } = recorder();
    const f = fakeBearer(GRAPH_DECL, [], { recordError: hook });
    f.end();
    expect(() => f.handles.now()).toThrow(BridgeError);
    expect((await rejection(f.handles.cache.get('k'))).detail.reason).toBe('session_closed');
    expect((await rejection(createConnectorHandles({ ...f.input }).handles.cache.put('K!', 'v', 1))).detail.reason).toBe('cache_refused');
    f.handles.log.event('status', { route: 'nope', status: 1 });
    const t = harness({ modules: hooked(hook) });
    t.egress.davResponder = () => { throw new BridgeError('too_large', { reason: 'dav_response' }); };
    expect(reasonOf(await rejection(t.h.http(propfind())))).toEqual({ code: 'too_large', reason: 'dav_response' });
    t.egress.davResponder = () => { throw new TypeError(CANARY_SECRET); };
    const network = await rejection(t.h.http(propfind()));
    expect(reasonOf(network)).toEqual({ code: 'upstream_unavailable', reason: 'network' });
    // D4c-calendar (C§23.5): the network error the DAV sender ITSELF makes of a thrown non-BridgeError is
    // recorded, as on the bearer path; the transport's own BridgeError above is not.
    expect(seen).toHaveLength(1);
    expect(seen[0]).toBe(network);
  });

  it('every refusal goes through the one refusal function, so the DAV path\'s refusals are recorded too (when a hook is given)', async () => {
    const { seen, hook } = recorder();
    const modules = hooked(hook);
    const create: HttpRequest = { route: 'item-create', method: 'PUT', path: '/items/home/a.ics', headers: { 'content-type': 'text/calendar', 'if-none-match': '*' }, body: 'B' };
    const approve = createInspectorRegistry([{ id: 'canary-participants', format: 'ics', needsOutbound: false, check: () => ({ ok: true }) }]);
    const refuseAll = createInspectorRegistry([{ id: 'canary-participants', format: 'ics', needsOutbound: false, check: () => ({ ok: false, reason: 'forbidden_field' }) }]);
    const needs = createInspectorRegistry([{ id: 'canary-participants', format: 'ics', needsOutbound: true, check: () => ({ ok: true }) }]);
    expect(await raised(harness({ modules, writable: false, inspectors: approve }).h.http(create), seen)).toEqual({ code: 'disabled', reason: 'read_only' });
    expect(await raised(harness({ modules, callKind: 'read', inspectors: approve }).h.http(create), seen)).toEqual({ code: 'internal', reason: 'route_refused' });
    expect(await raised(harness({ modules, inspectors: refuseAll }).h.http(create), seen)).toEqual({ code: 'internal', reason: 'inspector_refused' });
    expect(await raised(harness({ modules, inspectors: needs }).h.http(create), seen)).toEqual({ code: 'internal', reason: 'gate_missing' });
    expect(await raised(harness({ modules }).h.http({ route: 'item-delete', method: 'DELETE', path: '/items/home/a.ics', headers: { 'if-match': '"e1"' } }), seen))
      .toEqual({ code: 'internal', reason: 'snapshot_missing' });
    expect(await raised(harness({ modules }).h.http(propfind({ body: new Uint8Array([0xc3, 0x28]) })), seen)).toEqual({ code: 'internal', reason: 'route_refused' });
    const redirected = harness({ modules });
    redirected.egress.davResponder = () => ({ status: 207, headers: new Headers(), body: '', finalUrl: 'https://evil.example.org/' });
    expect(await raised(redirected.h.http(propfind()), seen)).toEqual({ code: 'upstream_unavailable', reason: 'redirect_rejected' });
    // (D4c-calendar: a DAV body is no longer measured again after decoding, so the former too_large case raises nothing.)
    const noneDecl = {
      ...CANARY_REST, id: 'canary-none', auth: { kind: 'password', protocols: ['imap'] },
      egress: { http: [{ name: 'open', host: { fixed: 'open.example.com' }, auth: 'none', routes: [{ name: 'r', method: 'GET', path: '/x', class: 'read' }] }] },
    } as unknown as ConnectorManifestDecl;
    expect(await raised(harness({ modules, decl: noneDecl }).h.http({ route: 'r', method: 'GET', path: '/x' }), seen)).toEqual({ code: 'internal', reason: 'route_refused' });
  });

  // A secret header (rule header_secret) is not covered here: `secretHeaders` compile only on `custom` endpoints
  // (secret_headers_not_custom), which have no transport; that refusal also goes through the one refusal function.
  it('the bearer preparation refusals the real checker never reaches (a method, header or body the vault cannot carry) are recorded too', async () => {
    let forged: Record<string, unknown> | null = null;
    vi.resetModules();
    vi.doMock('../../../src/gateway/routes', async (importOriginal) => {
      const real = await importOriginal<typeof import('../../../src/gateway/routes')>();
      return {
        ...real,
        checkRequest: (...args: Parameters<typeof real.checkRequest>) => {
          const r = real.checkRequest(...args);
          return r.ok && forged !== null ? Object.freeze({ ...r, ...forged }) : r;
        },
      };
    });
    try {
      const fresh = await import('../../../src/gateway/handles');
      const routes = await import('../../../src/gateway/routes');
      const decl = GRAPH_DECL;
      const compiled = routes.compileManifest(decl, PUBLIC_HOSTNAME);
      if (!compiled.ok) throw new Error(`does not compile: ${JSON.stringify(compiled.problems)}`);
      const bound = routes.bindSettings(compiled.manifest, {});
      if (!bound.ok) throw new Error('does not bind');
      const seen: unknown[] = [];
      const sent: string[] = [];
      const f = fakeBearer(GRAPH_DECL, []);
      // A write call of a writable binding (S2), so a forged write match reaches the transport preparation.
      const { handles: h } = fresh.createConnectorHandles({
        ...f.input, decl, checker: bound.checker, recordError: (e) => { seen.push(e); }, writable: true, callKind: 'write',
        transports: { bearer: { host: 'graph.microsoft.com', request: async (path) => { sent.push(path); return bearerResponse(200); } } },
      });
      const cases: [Record<string, unknown>, string][] = [
        [{ method: 'POST' }, 'transport_method'], [{ headers: Object.freeze({ accept: 'x' }) }, 'transport_header'],
        [{ body: new Uint8Array(1) }, 'transport_body'],
        // S2: a match the compiler could never produce: a PUT or DELETE write with a body kind, a POST write without one,
        // a json write without its body, an empty write with one.
        [{ method: 'PUT', class: 'write', bodyType: 'json', body: new Uint8Array(1) }, 'transport_method'],
        [{ method: 'DELETE', class: 'write', bodyType: 'empty' }, 'transport_method'],
        [{ method: 'POST', class: 'write', bodyType: null, body: new Uint8Array(1) }, 'transport_method'],
        [{ method: 'POST', class: 'write', bodyType: 'json', body: null }, 'transport_body'],
        [{ method: 'POST', class: 'write', bodyType: 'empty', body: new Uint8Array(1) }, 'transport_body'],
      ];
      for (const [over, rule] of cases) {
        forged = over;
        let caught: unknown = null;
        await h.http(folders()).catch((e: unknown) => { caught = e; });
        expect((caught as { code?: string }).code, rule).toBe('internal');
        expect((caught as { detail: { reason?: string } }).detail.reason, rule).toBe('route_refused');
        expect(seen, rule).toHaveLength(1);
        expect(seen[0], rule).toBe(caught);
        seen.length = 0;
      }
      expect(sent).toEqual([]);
      forged = null;
      await h.http(folders());
      expect(sent).toEqual(['/v1.0/me/mailFolders']);
      expect(seen).toEqual([]);
    } finally {
      vi.doUnmock('../../../src/gateway/routes');
      vi.resetModules();
    }
  });

  it('a hook that throws changes nothing: the same error, the same lines, nothing sent; a non-function hook is never called', async () => {
    const scenario = async (recordError: unknown): Promise<{ results: unknown[]; lines: readonly string[]; calls: number }> => {
      const f = fakeBearer(GRAPH_DECL, [new TypeError('x'), bearerResponse(200, new Uint8Array(2_097_153))],
        { ...(recordError !== undefined ? { recordError: recordError as Hook } : {}) });
      const results: unknown[] = [];
      for (const req of [folders({ path: '/v1.0/me/contacts' }), folders(), folders(), folders({ host: 'x.example.org' })]) {
        results.push(reasonOf(await rejection(f.handles.http(req))));
      }
      f.end();
      results.push(reasonOf(await rejection(f.handles.http(folders()))));
      return { results, lines: f.lines, calls: f.calls.length };
    };
    let thrownBy = 0;
    const baseline = await scenario(undefined);
    expect(baseline.results).toEqual([
      { code: 'internal', reason: 'route_refused' }, { code: 'upstream_unavailable', reason: 'network' }, { code: 'too_large', reason: undefined },
      { code: 'internal', reason: 'host_refused' }, { code: 'internal', reason: 'session_closed' },
    ]);
    expect(await scenario(() => { thrownBy++; throw new Error('recorder down'); })).toEqual(baseline);
    expect(await scenario(() => { thrownBy++; throw new BridgeError('internal', { reason: 'session_closed' }); })).toEqual(baseline);
    expect(thrownBy).toBe(10);
    expect(await scenario('not a function')).toEqual(baseline);
    expect(await scenario({ call: () => { throw new Error('never'); } })).toEqual(baseline);
  });

  it('the hook is read once, when the instance is built, and called without a receiver', async () => {
    const receivers: unknown[] = [];
    const input = { ...fakeBearer(GRAPH_DECL, []).input, recordError: function (this: unknown): void { receivers.push(this); } };
    const { handles: h } = createConnectorHandles(input);
    (input as { recordError: unknown }).recordError = (): void => { throw new Error('swapped'); };
    await rejection(h.http(folders({ path: '/v1.0/me/contacts' })));
    expect(receivers).toEqual([undefined]);
  });
});

// =====================================================================================================================
// The per-call request ceiling (LimitsDecl.requestsPerCall): the handle counts every request it ACCEPTS for sending on
// one instance (after every check, before the slot and the transport) and refuses the first one past the ceiling with
// internal{route_refused}, rule requests_capped, through the one refusal function (one line per route, the hook called).
import { createGraphMail } from '../../../src/connectors/graph-mail/index';
import { gmailMailImpl } from '../../../src/connectors/gmail-mail/index';
import type { MailConnector } from '../../../src/categories/mail/dto';

describe('the per-call request ceiling (limits.requestsPerCall)', () => {
  const capped = (n: number | undefined): ConnectorManifestDecl => {
    const { concurrency, requestMs, maxResponseBytes } = GRAPH_DECL.limits;
    return { ...GRAPH_DECL, limits: { concurrency, requestMs, maxResponseBytes, ...(n === undefined ? {} : { requestsPerCall: n }) } } as ConnectorManifestDecl;
  };
  const ok200 = (): ReturnType<typeof bearerResponse> => bearerResponse(200, { value: [] });
  const get = (route: string, path: string): HttpRequest => ({ route, method: 'GET', path });
  const FOLDERS = get('folders', '/v1.0/me/mailFolders');
  const WK = get('well-known', '/v1.0/me/mailFolders/inbox?$select=id,displayName');
  const META = get('message-meta', '/v1.0/me/messages/AAMkQQ');
  const REFUSED = get('folders', '/v1.0/me/contacts');
  const cappedLine = (route: string): Record<string, unknown> => ({ level: 'warn', event: 'upstream', cid: 'cid-kit-0001', route, code: 'route_refused', reason: 'requests_capped' });

  it('counts accepted requests across every route of the instance; the first past the ceiling is refused before the transport, logged once, handed to the hook', async () => {
    const seen: BridgeError[] = [];
    const f = fakeBearer(capped(3), ok200, { recordError: (e) => { seen.push(e); } });
    await f.handles.http(FOLDERS);
    await f.handles.http(WK);
    await f.handles.http(META);
    expect(f.calls).toHaveLength(3);
    expect(seen).toEqual([]);
    const e = await rejection(f.handles.http(FOLDERS));
    expect(reasonOf(e)).toEqual({ code: 'internal', reason: 'route_refused' });
    expect(seen).toEqual([e]);   // the very object thrown
    expect(f.calls).toHaveLength(3);
    expect(f.lines.map((l) => JSON.parse(l))).toEqual([cappedLine('folders')]);
    // Every later accepted request is refused too: each one handed to the hook, one line per (route, rule).
    for (const r of [FOLDERS, WK, META, META]) expect(reasonOf(await rejection(f.handles.http(r)))).toEqual({ code: 'internal', reason: 'route_refused' });
    expect(seen).toHaveLength(5);
    expect(f.calls).toHaveLength(3);
    expect(f.lines.map((l) => JSON.parse(l))).toEqual([cappedLine('folders'), cappedLine('well-known'), cappedLine('message-meta')]);
    expect(f.exhausted).toBe(0);
  });

  it('a request a check refuses is NOT counted (so a connector cannot starve its own legitimate requests), and keeps its own rule', async () => {
    const f = fakeBearer(capped(2), ok200);
    for (let i = 0; i < 50; i++) expect(reasonOf(await rejection(f.handles.http(REFUSED)))).toEqual({ code: 'internal', reason: 'route_refused' });
    expect(reasonOf(await rejection(f.handles.http({ ...FOLDERS, host: 'evil.example' })))).toEqual({ code: 'internal', reason: 'host_refused' });
    await f.handles.http(FOLDERS);
    await f.handles.http(WK);
    expect(f.calls).toHaveLength(2);
    await rejection(f.handles.http(META));
    expect(f.lines.map((l) => JSON.parse(l).reason)).toEqual(['path_unmatched', 'host_not_declared', 'requests_capped']);
  });

  it('an accepted request counts whatever its outcome: a non-2xx status, a transport error, a response over the route limit', async () => {
    const f = fakeBearer(capped(3), [bearerResponse(401, ''), new TypeError('socket'), bearerResponse(200, new Uint8Array(2_097_153))]);
    expect((await f.handles.http(FOLDERS)).status).toBe(401);
    expect(reasonOf(await rejection(f.handles.http(FOLDERS)))).toEqual({ code: 'upstream_unavailable', reason: 'network' });
    expect((await rejection(f.handles.http(FOLDERS))).code).toBe('too_large');
    expect(f.calls).toHaveLength(3);
    expect(f.lines.some((l) => JSON.parse(l).reason === 'requests_capped')).toBe(false);
    await rejection(f.handles.http(FOLDERS));
    expect(f.calls).toHaveLength(3);
    expect(JSON.parse(f.lines.at(-1)!).reason).toBe('requests_capped');
  });

  it('requests in flight at once are counted when accepted, not when answered: five started together under a ceiling of 3 send three', async () => {
    const waiting: (() => void)[] = [];
    const f = fakeBearer(capped(3), () => new Promise((resolve) => { waiting.push(() => resolve(ok200())); }));
    const results = [1, 2, 3, 4, 5].map(() => f.handles.http(FOLDERS).then(() => 'sent', (e: BridgeError) => e.detail.reason ?? e.code));
    await flush();
    expect(f.calls).toHaveLength(3);   // refused before any answer arrived
    for (const w of waiting.splice(0)) w();
    expect(await Promise.all(results)).toEqual(['sent', 'sent', 'sent', 'route_refused', 'route_refused']);
    expect(f.calls).toHaveLength(3);
  });

  it('requests queued behind the in-flight ceiling are counted too (a ceiling of 9 over concurrency 7: the 10th is refused at once)', async () => {
    const waiting: (() => void)[] = [];
    const f = fakeBearer(capped(9), () => new Promise((resolve) => { waiting.push(() => resolve(ok200())); }));
    const results = Array.from({ length: 10 }, () => f.handles.http(FOLDERS).then(() => 'sent', (e: BridgeError) => e.detail.reason ?? e.code));
    await flush();
    expect(f.calls).toHaveLength(7);
    expect(await Promise.race([results[9]!, flush().then(() => 'pending')])).toBe('route_refused');
    while (waiting.length > 0) { for (const w of waiting.splice(0)) w(); await flush(); }
    expect(await Promise.all(results)).toEqual([...Array(9).fill('sent'), 'route_refused']);
    expect(f.calls).toHaveLength(9);
  });

  it('the count is per instance: a second instance of the same declaration starts at zero', async () => {
    const a = fakeBearer(capped(1), ok200);
    const b = fakeBearer(capped(1), ok200);
    await a.handles.http(FOLDERS);
    await rejection(a.handles.http(WK));
    await b.handles.http(WK);
    expect([a.calls.length, b.calls.length]).toEqual([1, 1]);
  });

  it('without the field nothing is counted: 300 requests on one instance all reach the transport, no line (the six other declarations)', async () => {
    const f = fakeBearer(capped(undefined), ok200);
    for (let i = 0; i < 300; i++) await f.handles.http(i % 2 === 0 ? FOLDERS : META);
    expect(f.calls).toHaveLength(300);
    expect(f.lines).toEqual([]);
  });

  it('the iCloud path (a declaration without the field, through the same factory): 200 DAV requests on one instance are all sent, as before', async () => {
    expect((CANARY_DAV as ConnectorManifestDecl).limits.requestsPerCall).toBeUndefined();
    expect((CONNECTOR_DECLS['icloud-mail'] as ConnectorManifestDecl).limits.requestsPerCall).toBeUndefined();
    const t = harness();
    for (let i = 0; i < 200; i++) await t.h.http(propfind());
    expect(t.egress.dav).toHaveLength(200);
    expect(t.lines).toEqual([]);
  });

  it('a malformed ceiling handed to the factory directly is a wiring mistake (internal), before any handle exists', () => {
    const base = fakeBearer(GRAPH_DECL, []).input;
    for (const v of [0, -1, 1.5, '3', Number.NaN, null]) {
      const decl = { ...GRAPH_DECL, limits: { ...GRAPH_DECL.limits, requestsPerCall: v } } as unknown as ConnectorManifestDecl;
      expect(() => createConnectorHandles({ ...base, decl }), String(v)).toThrow(BridgeError);
    }
  });

  it('what bounds REFUSED attempts: none is counted or sent; a loop of 20,000 costs CPU only, with at most MAX_REFUSAL_LINES + 1 lines', async () => {
    const seen: unknown[] = [];
    const f = fakeBearer(capped(66), ok200, { recordError: (e) => { seen.push(e); } });
    const routes = ['folders', 'folder-children', 'well-known', 'folder-get', 'messages-list', 'message-meta', 'message-raw', 'attachments'];
    const t0 = performance.now();
    for (let i = 0; i < 20_000; i++) await f.handles.http(get(routes[i % routes.length]!, `/v1.0/me/contacts/${i}`)).catch(() => undefined);
    const perRefusalMs = (performance.now() - t0) / 20_000;
    expect(f.calls).toEqual([]);
    expect(seen).toHaveLength(20_000);
    expect(f.lines.length).toBeLessThanOrEqual(MAX_REFUSAL_LINES + 1);
    expect(perRefusalMs).toBeLessThan(1);   // measured well under 0.1 ms each: bounded by the call's deadline and CPU limit
    // The legitimate requests are all still available after the loop.
    for (let i = 0; i < 66; i++) await f.handles.http(FOLDERS);
    expect(f.calls).toHaveLength(66);
  });
});

describe('the per-call request ceiling admits the largest legitimate call of each REAL linked connector, exactly', () => {
  const GRAPH_WK: Record<string, [string, string]> = {
    inbox: ['AAMkInbox', 'Inbox'], sentitems: ['AAMkSent', 'Sent Items'], drafts: ['AAMkDrafts', 'Drafts'],
    deleteditems: ['AAMkDeleted', 'Deleted Items'], junkemail: ['AAMkJunk', 'Junk Email'], archive: ['AAMkArchive', 'Archive'],
  };
  /** A Graph mailbox whose folder walk takes exactly `walk` listing requests: a root listing of walk - 1 folders, each
   *  with one child folder listing (empty). Plus the six well-known folders. */
  function graphTree(walk: number): (path: string) => ReturnType<typeof bearerResponse> {
    return (path) => {
      const p = path.split('?')[0]!;
      if (p === '/v1.0/me/mailFolders') {
        return bearerResponse(200, { value: Array.from({ length: walk - 1 }, (_, i) => ({ id: `AAMkF${i}`, displayName: `F${i}`, totalItemCount: 1, unreadItemCount: 0, childFolderCount: 1 })) });
      }
      if (p.endsWith('/childFolders')) return bearerResponse(200, { value: [] });
      const wk = GRAPH_WK[p.split('/').pop()!];
      if (wk !== undefined) return bearerResponse(200, { id: wk[0], displayName: wk[1] });
      return bearerResponse(404, '');
    };
  }

  it('graph-mail mail_list_folders at the read maximum: the 60-request walk and the six well-known reads (66) pass; the write ceiling is 290, a 291st is refused', async () => {
    const f = fakeBearer(GRAPH_DECL, graphTree(60));
    const list = await createGraphMail(f.handles).listContainers({ counts: true });
    expect(list).toHaveLength(59);
    expect(f.calls).toHaveLength(66);
    expect(GRAPH_DECL.limits.requestsPerCall).toBe(290);
    expect(f.lines).toEqual([]);
    for (let i = 66; i < 290; i++) await f.handles.http({ route: 'folders', method: 'GET', path: '/v1.0/me/mailFolders' });
    expect(f.calls).toHaveLength(290);
    expect(reasonOf(await rejection(f.handles.http({ route: 'folders', method: 'GET', path: '/v1.0/me/mailFolders' })))).toEqual({ code: 'internal', reason: 'route_refused' });
    expect(f.calls).toHaveLength(290);
    expect(JSON.parse(f.lines.at(-1)!).reason).toBe('requests_capped');
  });

  // S2 review finding C-3: a destination typed by path also reads the well-known Outbox (one request more: 233, was 232).
  it('S2 graph-mail: the largest write call (a listing, a destination by path with its role and Outbox reads, 50 ids flagged and moved: 233) passes', async () => {
    const tree = graphTree(60);
    const answer = (path: string, o: { method?: string }): ReturnType<typeof bearerResponse> => {
      if (o.method === 'PATCH') return bearerResponse(200, { id: path.split('/').pop()! });
      if (o.method === 'POST') return bearerResponse(201, { id: `moved-${path.split('/')[4]}` });
      return tree(path);
    };
    const rec = { targets: [] as string[], resolved: [] as string[] };
    const f = fakeBearer(GRAPH_DECL, answer, { callKind: 'write', writable: true, call: recording(rec) });
    const conn = createGraphMail(f.handles);
    await conn.listContainers({ counts: true });
    const dest = await conn.resolveContainer({ ref: 'F7', field: 'moveTo' });
    const ids = Array.from({ length: 50 }, (_, i) => `AAMkMsg${i}`) as never[];
    rec.targets.push(...(ids as string[]));
    rec.resolved.push(dest.local);
    const out = await conn.update!(ids, { markRead: true, moveTo: { local: dest.local } });
    expect(out.results.every((r) => r.ok)).toBe(true);
    expect(f.calls).toHaveLength(66 + 67 + 100);
    expect(f.lines).toEqual([]);
  });

  it('graph-mail: a walk that needs a 61st request stops at the walk\'s own cap (too_many_folders), as the old code did, never at the ceiling', async () => {
    const f = fakeBearer(GRAPH_DECL, graphTree(61));
    const e = await rejection(createGraphMail(f.handles).listContainers({ counts: true }));
    expect([e.code, e.detail.reason]).toEqual(['too_large', 'too_many_folders']);
    expect(f.calls).toHaveLength(66);
    expect(f.lines.some((l) => JSON.parse(l).reason === 'requests_capped')).toBe(false);
  });

  it('graph-mail mail_search by folder path after the full walk (61) and mail_get on the large path (5) pass in their own calls', async () => {
    const answer = graphTree(60);
    const f = fakeBearer(GRAPH_DECL, (path) => (path.startsWith('/v1.0/me/mailFolders/AAMkF58/messages') ? bearerResponse(200, { value: [] }) : answer(path)));
    const conn = createGraphMail(f.handles);
    const c = await conn.resolveContainer({ ref: 'F58', field: 'folder' });
    await conn.search({ container: c.local, includeSnippets: false } as never, { limit: 50, position: null });
    expect(f.calls).toHaveLength(61);
    const g = fakeBearer(GRAPH_DECL, [
      bearerResponse(200, { id: 'AAMkM', parentFolderId: 'AAMkInbox' }), bearerResponse(200, { displayName: 'Inbox' }),
      bearerResponse(200, new Uint8Array(4_194_305)), bearerResponse(200, { body: { contentType: 'text', content: 'x' } }), bearerResponse(200, { value: [] }),
    ]);
    await createGraphMail(g.handles).fetchMessage('AAMkM' as never, { mode: 'get' });
    expect(g.calls).toHaveLength(5);
  });

  const GMAIL_IDS = Array.from({ length: 50 }, (_, i) => `18c2f0a1b2c3${(0x1000 + i).toString(16)}`);
  function gmailWorld(path: string): ReturnType<typeof bearerResponse> {
    const p = path.split('?')[0]!;
    if (p === '/gmail/v1/users/me/labels') {
      return bearerResponse(200, { labels: [{ id: 'Label_7', name: 'Clients/Acme', type: 'user' },
        ...Array.from({ length: 60 }, (_, i) => ({ id: `Label_${100 + i}`, name: `L${i}`, type: 'user' }))] });
    }
    if (p.startsWith('/gmail/v1/users/me/labels/')) return bearerResponse(200, { messagesTotal: 3, messagesUnread: 1 });
    if (p === '/gmail/v1/users/me/messages') return bearerResponse(200, { messages: GMAIL_IDS.map((id) => ({ id })) });
    const id = p.split('/').pop()!;
    return bearerResponse(200, { id, labelIds: ['INBOX'], snippet: 's', sizeEstimate: 10, internalDate: '1794400000000', payload: { mimeType: 'text/plain', headers: [] } });
  }

  it('gmail-mail mail_search by label name with 50 hits at the read maximum (labels, one page, 50 reads: 52) passes; the S2 ceiling is 160, a 161st is refused', async () => {
    const f = fakeBearer(GMAIL_DECL, gmailWorld, { account: GMAIL_ACCOUNT });
    const conn = gmailMailImpl().create(f.handles) as MailConnector;
    const c = await conn.resolveContainer({ ref: 'Clients/Acme', field: 'folder' });
    const page = await conn.search({ container: c.local, includeSnippets: false } as never, { limit: 50, position: null });
    expect(page.items).toHaveLength(50);
    expect(f.calls).toHaveLength(52);
    expect(GMAIL_DECL.limits.requestsPerCall).toBe(160);
    expect(f.lines).toEqual([]);
    for (let i = 52; i < 160; i++) await f.handles.http({ route: 'labels', method: 'GET', path: '/gmail/v1/users/me/labels' });
    expect(reasonOf(await rejection(f.handles.http({ route: 'labels', method: 'GET', path: '/gmail/v1/users/me/labels' })))).toEqual({ code: 'internal', reason: 'route_refused' });
    expect(f.calls).toHaveLength(160);
    expect(JSON.parse(f.lines.at(-1)!).reason).toBe('requests_capped');
  });

  it('S2 gmail-mail: the largest write call (a listing with counts, the label list, 50 ids starred and trashed: 151) passes', async () => {
    const answer = (path: string, o: { method?: string }): ReturnType<typeof bearerResponse> =>
      (o.method === 'POST' ? bearerResponse(200, { id: path.split('/')[6]!, labelIds: [] }) : gmailWorld(path));
    const rec = { targets: [...GMAIL_IDS], resolved: [] as string[] };
    const f = fakeBearer(GMAIL_DECL, answer, { account: GMAIL_ACCOUNT, callKind: 'write', writable: true, call: recording(rec) });
    const conn = gmailMailImpl().create(f.handles) as MailConnector;
    await conn.listContainers({ counts: true });
    const trash = await conn.resolveContainer({ role: 'trash' });
    rec.resolved.push(trash.local);
    const out = await conn.update!(GMAIL_IDS as never[], { flagged: true, moveTo: { local: trash.local } });
    expect(out.results.every((r) => r.ok)).toBe(true);
    expect(f.calls).toHaveLength(51 + 100);
    expect(f.lines).toEqual([]);
  });

  it('gmail-mail mail_list_folders with more labels than the count cap: the listing and 50 count reads (51) pass', async () => {
    const f = fakeBearer(GMAIL_DECL, gmailWorld, { account: GMAIL_ACCOUNT });
    const list = await (gmailMailImpl().create(f.handles) as MailConnector).listContainers({ counts: true });
    expect(list.length).toBeGreaterThan(50);
    expect(f.calls).toHaveLength(51);
    expect(f.lines).toEqual([]);
  });
});

// =====================================================================================================================
// S2, the bearer write transport: a POST or PATCH of a write route carries the method, the checked body (the checker's
// private copy) and the route's body kind; a GET still passes exactly `{maxBytes, timeoutMs}`; write routes exist only in
// a write call of a writable binding.

describe('S2: bearer writes through the vault\'s raw request', () => {
  const DRAFT = new TextEncoder().encode('Subject: Hi\r\nMessage-ID: <d1@work.example>\r\n\r\nHello\r\n');
  // The write targets these requests name, recorded as the category records them (the update inspectors fail closed).
  const writeState = (): CallStateView => ({
    outbound: () => null, snapshot: () => null, resolved: () => ['wk:inbox', 'TRASH'], composed: () => [], composedDrafts: () => [DRAFT], threadRefs: () => [],
    targets: () => ['AAMkX', '18c2f0a1b2c3d4e5'],
  });

  it('a GET passes exactly {maxBytes, timeoutMs}; a PATCH adds method, body and body kind; an empty POST a zero-length body', async () => {
    const seen: Record<string, unknown>[] = [];
    const answer = (_p: string, o: object): ReturnType<typeof bearerResponse> => { seen.push({ ...o }); return bearerResponse(200, { id: 'AAMkX' }); };
    const g = fakeBearer(GRAPH_DECL, answer, { callKind: 'write', writable: true, call: writeState() });
    await g.handles.http({ route: 'folders', method: 'GET', path: '/v1.0/me/mailFolders' });
    await g.handles.http({ route: 'message-flags', method: 'PATCH', path: '/v1.0/me/messages/AAMkX', body: '{"isRead":true}' });
    expect(Object.keys(seen[0]!).sort()).toEqual(['maxBytes', 'timeoutMs']);
    expect(Object.keys(seen[1]!).sort()).toEqual(['body', 'bodyType', 'maxBytes', 'method', 'timeoutMs']);
    expect(seen[1]).toMatchObject({ method: 'PATCH', bodyType: 'json', maxBytes: 4_194_304 });
    expect(new TextDecoder().decode(seen[1]!.body as Uint8Array)).toBe('{"isRead":true}');
    g.end();
    const m = fakeBearer(GMAIL_DECL, answer, { account: GMAIL_ACCOUNT, callKind: 'write', writable: true, call: writeState() });
    await m.handles.http({ route: 'message-trash', method: 'POST', path: '/gmail/v1/users/me/messages/18c2f0a1b2c3d4e5/trash' });
    expect(m.calls).toEqual([{ path: '/gmail/v1/users/me/messages/18c2f0a1b2c3d4e5/trash', maxBytes: 2_097_152, timeoutMs: 20_000, method: 'POST', body: new Uint8Array(0), bodyType: 'empty' }]);
    m.end();
  });

  it('the body sent is the checker\'s copy: changing the connector\'s bytes after the call started changes nothing on the wire', async () => {
    const graphB = await import('../../../src/protocols/mailrest/graph');
    let release: () => void = () => undefined;
    const gate = new Promise<void>((r) => { release = r; });
    const sentBodies: Uint8Array[] = [];
    const f = fakeBearer(GRAPH_DECL, async (_p, o) => { await gate; sentBodies.push(new Uint8Array(o.body!)); return bearerResponse(201, { id: 'AAMkD' }); },
      { callKind: 'write', writable: true, call: writeState() });
    const body = new TextEncoder().encode(graphB.draftMimeBody(DRAFT));
    const pending = f.handles.http({ route: 'draft-create', method: 'POST', path: '/v1.0/me/messages', body });
    body.fill(0x41);
    release();
    await pending;
    expect(new TextDecoder().decode(sentBodies[0])).toBe(graphB.draftMimeBody(DRAFT));
    f.end();
  });

  it('a write route of a writable binding in a read call, and of a binding that is not writable, never reaches the vault', async () => {
    const req = { route: 'message-move', method: 'POST', path: '/v1.0/me/messages/AAMkX/move', body: '{"destinationId":"deleteditems"}' } as const;
    const a = fakeBearer(GRAPH_DECL, () => bearerResponse(201, {}), { callKind: 'read', writable: true });
    expect(reasonOf(await rejection(a.handles.http(req)))).toEqual({ code: 'internal', reason: 'route_refused' });
    expect(JSON.parse(a.lines.at(-1)!).reason).toBe('write_in_read_call');
    const b = fakeBearer(GRAPH_DECL, () => bearerResponse(201, {}), { callKind: 'write', writable: false });
    expect(reasonOf(await rejection(b.handles.http(req)))).toEqual({ code: 'disabled', reason: 'read_only' });
    expect([...a.calls, ...b.calls]).toEqual([]);
    a.end();
    b.end();
  });

  it('a BridgeError the vault throws for a write (its own status mapping) passes through by identity, unrecorded by the handle', async () => {
    const own = new BridgeError('outcome_unknown');
    const seen: unknown[] = [];
    const f = fakeBearer(GRAPH_DECL, [own], { callKind: 'write', writable: true, call: writeState(), recordError: (e) => { seen.push(e); } });
    const e = await rejection(f.handles.http({ route: 'message-move', method: 'POST', path: '/v1.0/me/messages/AAMkX/move', body: '{"destinationId":"inbox"}' }));
    expect(e).toBe(own);
    expect(seen).toEqual([]);
    f.end();
  });
});

// =====================================================================================================================
// S2, review finding C-2: inside a write call, the tool's write routes only (writeRoutes) and only while the checked
// connector's write gate is open (writeGate: inside update or saveDraft). Both refusals come before the inspector and the
// transport, as internal{route_refused} with a closed rule; read routes and calls without the two inputs are unchanged.

describe('S2 C-2: the write-route set and the write gate', () => {
  const DRAFT = new TextEncoder().encode('Subject: Hi\r\nMessage-ID: <d1@work.example>\r\n\r\nHello\r\n');
  // The write targets these requests name, recorded as the category records them (the update inspectors fail closed).
  const state = (): CallStateView => ({
    outbound: () => null, snapshot: () => null, resolved: () => ['wk:deleteditems', 'TRASH'], composed: () => [], composedDrafts: () => [DRAFT], threadRefs: () => [],
    targets: () => ['AAMkX', '18c2f0a1b2c3d4e5'],
  });
  const gate = (): { isOpen: () => boolean; open: () => void; close: () => void } => {
    let n = 0;
    return { isOpen: () => n > 0, open: () => { n++; }, close: () => { n--; } };
  };
  const ok = () => bearerResponse(201, { id: 'AAMkX' });
  const MOVE = { route: 'message-move', method: 'POST', path: '/v1.0/me/messages/AAMkX/move', body: '{"destinationId":"deleteditems"}' } as const;
  const FLAGS = { route: 'message-flags', method: 'PATCH', path: '/v1.0/me/messages/AAMkX', body: '{"isRead":true}' } as const;
  const lastRule = (lines: readonly string[]): unknown => JSON.parse(lines.at(-1)!).reason;

  it('mail_send / mail_draft (draft-create only): a move and a flag change are refused (write_route_not_allowed) even with the gate open', async () => {
    const g = gate();
    g.open();
    const f = fakeBearer(GRAPH_DECL, ok, { callKind: 'write', writable: true, call: state(), writeRoutes: ['draft-create'], writeGate: { isOpen: g.isOpen } });
    for (const r of [MOVE, FLAGS]) {
      expect(reasonOf(await rejection(f.handles.http(r)))).toEqual({ code: 'internal', reason: 'route_refused' });
      expect(lastRule(f.lines)).toBe('write_route_not_allowed');
    }
    expect(f.calls).toEqual([]);
    // The tool's own write route passes (the draft composed in the call).
    const graphB = await import('../../../src/protocols/mailrest/graph');
    expect((await f.handles.http({ route: 'draft-create', method: 'POST', path: '/v1.0/me/messages', body: graphB.draftMimeBody(DRAFT) })).status).toBe(201);
    expect(f.calls).toHaveLength(1);
    f.end();
  });

  it('mail_update (flags, move, modify, trash): draft-create is refused (write_route_not_allowed); its own routes pass', async () => {
    const g = gate();
    g.open();
    const graphB = await import('../../../src/protocols/mailrest/graph');
    const f = fakeBearer(GRAPH_DECL, ok, { callKind: 'write', writable: true, call: state(), writeRoutes: ['message-flags', 'message-move'], writeGate: { isOpen: g.isOpen } });
    expect(reasonOf(await rejection(f.handles.http({ route: 'draft-create', method: 'POST', path: '/v1.0/me/messages', body: graphB.draftMimeBody(DRAFT) })))).toEqual({ code: 'internal', reason: 'route_refused' });
    expect(lastRule(f.lines)).toBe('write_route_not_allowed');
    expect(f.calls).toEqual([]);
    for (const r of [MOVE, FLAGS]) expect((await f.handles.http(r)).status).toBe(201);
    expect(f.calls).toHaveLength(2);
    f.end();
    const gm = fakeBearer(GMAIL_DECL, () => bearerResponse(200, { id: '18c2f0a1b2c3d4e5' }), {
      account: GMAIL_ACCOUNT, callKind: 'write', writable: true, call: state(), writeRoutes: ['message-modify', 'message-trash'], writeGate: { isOpen: g.isOpen },
    });
    const gmailB = await import('../../../src/protocols/mailrest/gmail');
    expect(reasonOf(await rejection(gm.handles.http({ route: 'draft-create', method: 'POST', path: gmailB.GMAIL_DRAFTS_PATH, body: gmailB.draftBody(DRAFT, null) })))).toEqual({ code: 'internal', reason: 'route_refused' });
    expect((await gm.handles.http({ route: 'message-trash', method: 'POST', path: gmailB.trashPath('18c2f0a1b2c3d4e5') })).status).toBe(200);
    gm.end();
  });

  it('a write route while the gate is closed (a read method of the connector) is refused (write_gate_closed), before the inspector; reads pass', async () => {
    const g = gate();
    const f = fakeBearer(GRAPH_DECL, ok, { callKind: 'write', writable: true, call: state(), writeRoutes: ['message-flags', 'message-move'], writeGate: { isOpen: g.isOpen } });
    for (const r of [MOVE, FLAGS]) {
      expect(reasonOf(await rejection(f.handles.http(r)))).toEqual({ code: 'internal', reason: 'route_refused' });
      expect(lastRule(f.lines)).toBe('write_gate_closed');
    }
    // Even a body no inspector would accept is refused by the gate first (the gate is checked before any inspector).
    expect(reasonOf(await rejection(f.handles.http({ ...MOVE, body: '{"destinationId":"sentitems"}' })))).toEqual({ code: 'internal', reason: 'route_refused' });
    expect(lastRule(f.lines)).toBe('write_gate_closed');
    expect(f.calls).toEqual([]);
    expect((await f.handles.http({ route: 'folders', method: 'GET', path: '/v1.0/me/mailFolders' })).status).toBe(201);
    g.open();
    expect((await f.handles.http(MOVE)).status).toBe(201);
    g.close();
    expect(reasonOf(await rejection(f.handles.http(MOVE)))).toEqual({ code: 'internal', reason: 'route_refused' });
    expect(f.calls).toHaveLength(2);
    f.end();
  });

  it('a gate whose isOpen throws or answers anything but true is closed; malformed inputs are a wiring error', async () => {
    for (const isOpen of [() => { throw new Error('x'); }, () => 1, () => 'true']) {
      const f = fakeBearer(GRAPH_DECL, ok, { callKind: 'write', writable: true, call: state(), writeGate: { isOpen: isOpen as unknown as () => boolean } });
      expect(reasonOf(await rejection(f.handles.http(MOVE)))).toEqual({ code: 'internal', reason: 'route_refused' });
      expect(f.calls).toEqual([]);
      f.end();
    }
    for (const bad of [{ writeRoutes: 'draft-create' as unknown as string[] }, { writeRoutes: [1] as unknown as string[] }, { writeGate: {} as { isOpen: () => boolean } }]) {
      expect(() => fakeBearer(GRAPH_DECL, ok, { callKind: 'write', writable: true, ...bad })).toThrow(BridgeError);
    }
  });

  it('without the two inputs nothing changes (iCloud, DAV, the kit): a write route of a write call is sent as before', async () => {
    // With recorded write targets (the update inspectors fail closed without them): only writeRoutes and writeGate are absent.
    const f = fakeBearer(GRAPH_DECL, ok, { callKind: 'write', writable: true, call: state() });
    expect((await f.handles.http(MOVE)).status).toBe(201);
    expect(f.calls).toHaveLength(1);
    f.end();
  });
});
