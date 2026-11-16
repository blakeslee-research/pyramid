// DavClient.send (src/protocols/dav/client.ts; GATEWAY-CONTRACTS C§23.5): the one method through which the
// connector handles reach CalDAV, with the old client's machinery. For every operation the old calendar and contacts
// services perform, and every fixture family of test/unit/dav (statuses, retries, network faults before and after a write,
// redirects within and out of the service, deadlines, the circuit, auth failures, entity-tag styles, skipped and hostile
// multistatus bodies, oversized answers), `send` with the same request, followed by the caller's own parse, produces
// exactly what the FROZEN client (test/oracle/dav-client-head.ts, the client at e06082c) produces with the old method: the
// same egress requests in the same order, the same wire requests, the same state calls, the same outcome and the same log
// lines. The live client's existing methods give the same (no method changed by a byte in behaviour).
//
// Two differences are deliberate and pinned here: the old put/delete refuse an empty or `*` tag before any request, while
// send carries whatever header it is given (in the new path the connector, the route checker and the handle refuse those
// first: test/unit/gateway/handles-snapshot.test.ts); and reportDetailed's special 403 (an invalid sync token) is not
// send's (no declared route sends a sync-collection REPORT; send maps that 403 as `report` does).
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ServiceContext } from '../../../src/core/context';
import type { DavHttpRequest, Egress } from '../../../src/core/egress';
import { BridgeError } from '../../../src/core/errors';
import { strongEtag, strongEtagOrNull } from '../../../src/core/etag';
import { LIMITS } from '../../../src/core/limits';
import type { Logger } from '../../../src/core/log';
import { secretFingerprint } from '../../../src/core/secrets';
import { davCircuitPort, LEGACY_ACCOUNT } from '../../../src/gateway/account-state';
import { DavClient } from '../../../src/protocols/dav/client';
import { parseMultistatus, parseMultistatusDetailed } from '../../../src/protocols/dav/multistatus';
import { DavClient as FrozenDavClient } from '../../oracle/dav-client-head';
import { FakeDav } from '../../fakes/fake-dav';
import { createTestDeps, TEST_PASSWORD, type TestDeps } from '../../fakes/test-deps';

beforeEach(() => {
  vi.spyOn(Math, 'random').mockReturnValue(0);
});
afterEach(() => {
  vi.restoreAllMocks();
});

const HOST = 'https://p42-caldav.icloud.com';
const CAL = '/123/calendars/home/';
const EV = `${CAL}A.ics`;
const NEW = `${CAL}0A1B2C3D-4E5F-4A6B-8C7D-9E0F1A2B3C4D.ics`;
const ICS = 'BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n';
const ICS2 = 'BEGIN:VCALENDAR\r\nX-CHANGED:1\r\nEND:VCALENDAR\r\n';
const TYPE = 'text/calendar; charset=utf-8';
const XML = 'application/xml; charset=utf-8';
const PROPFIND = '<d:propfind xmlns:d="DAV:"><d:prop><d:getetag/><d:displayname/></d:prop></d:propfind>';
const QUERY = '<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><d:getetag/></d:prop></c:calendar-query>';
const SYNC = '<d:sync-collection xmlns:d="DAV:"><d:sync-token/><d:sync-level>1</d:sync-level><d:prop><d:getetag/></d:prop></d:sync-collection>';
const SKIPPING = '<d:multistatus xmlns:d="DAV:"><d:response><d:href>/123/calendars/home/../../../etc/x.ics</d:href><d:status>HTTP/1.1 200 OK</d:status></d:response>'
  + '<d:response><d:href>/123/calendars/home/ok.ics</d:href><d:propstat><d:prop><d:getetag>"e9"</d:getetag></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>'
  + '<d:response><d:href>/123/calendars/home/a b.ics</d:href><d:status>HTTP/1.1 200 OK</d:status></d:response></d:multistatus>';
const DOCTYPE = '<!DOCTYPE x [<!ENTITY a "b">]><d:multistatus xmlns:d="DAV:">&a;</d:multistatus>';
const SYNC_403 = '<d:error xmlns:d="DAV:"><d:valid-sync-token/></d:error>';

interface Bed { readonly dav: FakeDav; readonly t: TestDeps; readonly seen: string[]; readonly egress: Egress; sctx: ServiceContext }

/** One fresh world: the iCloud fake with one calendar and one event, real egress and state, a recording egress view. */
function bed(): Bed {
  const dav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD });
  dav.addCalendar(CAL, { displayname: 'Home' });
  dav.putResource(EV, ICS);
  const t = createTestDeps({ dav });
  const seen: string[] = [];
  const egress: Egress = {
    ...t.egress,
    davFetch: (req: DavHttpRequest) => {
      const { timeoutMs, onRedirect, ...rest } = req;
      seen.push(JSON.stringify({ ...rest, timeoutMs: timeoutMs > 0 && timeoutMs <= LIMITS.davRequestMs ? 'capped' : timeoutMs, onRedirect: typeof onRedirect }));
      return t.egress.davFetch(req);
    },
  };
  return { dav, t, seen, egress, sctx: t.sctx };
}

type Kind = 'frozen' | 'live';
function client(b: Bed, kind: Kind): DavClient {
  const o = { egress: b.egress, service: 'caldav' as const, circuit: davCircuitPort(b.t.deps.state, LEGACY_ACCOUNT, () => secretFingerprint(b.t.env, 'APPLE_APP_PASSWORD')), log: b.t.log, sctx: b.sctx };
  // The frozen class has no `send`; the operations call only the methods both classes have, except viaSend (live only).
  return (kind === 'frozen' ? new FrozenDavClient(o) : new DavClient(o)) as unknown as DavClient;
}

/** One operation: the old method, and the same request through send followed by the caller's own processing. */
interface Op {
  readonly name: string;
  readonly old: (c: DavClient) => Promise<unknown>;
  readonly viaSend: (c: DavClient, log: Logger) => Promise<unknown>;
}
const TAG = '"e1"';
const OPS: readonly Op[] = [
  { name: 'propfind depth 0', old: (c) => c.propfind(HOST + CAL, 0, PROPFIND),
    viaSend: async (c, log) => parseMultistatus((await c.send('PROPFIND', HOST + CAL, { Depth: '0', 'Content-Type': XML }, PROPFIND)).body, log) },
  { name: 'propfind depth 1', old: (c) => c.propfind(HOST + CAL, 1, PROPFIND),
    viaSend: async (c, log) => parseMultistatus((await c.send('PROPFIND', HOST + CAL, { Depth: '1', 'Content-Type': XML }, PROPFIND)).body, log) },
  { name: 'propfindDetailed', old: (c) => c.propfindDetailed(HOST + CAL, 1, PROPFIND),
    viaSend: async (c, log) => {
      const r = await c.send('PROPFIND', HOST + CAL, { Depth: '1', 'Content-Type': XML }, PROPFIND);
      return { responses: parseMultistatus(r.body, log), finalUrl: r.finalUrl };
    } },
  { name: 'report', old: (c) => c.report(HOST + CAL, 1, QUERY),
    viaSend: async (c, log) => parseMultistatus((await c.send('REPORT', HOST + CAL, { Depth: '1', 'Content-Type': XML }, QUERY)).body, log) },
  { name: 'reportDetailed', old: (c) => c.reportDetailed(HOST + CAL, 1, SYNC),
    viaSend: async (c, log) => {
      const r = await c.send('REPORT', HOST + CAL, { Depth: '1', 'Content-Type': XML }, SYNC);
      const p = parseMultistatusDetailed(r.body, log);
      return { responses: p.responses, finalUrl: r.finalUrl, syncToken: p.syncToken };
    } },
  { name: 'get', old: (c) => c.get(HOST + EV),
    viaSend: async (c) => {
      const r = await c.send('GET', HOST + EV, {}, undefined);
      return { body: r.body, etag: strongEtagOrNull(r.headers.get('etag')) };
    } },
  { name: 'put create', old: (c) => c.put(HOST + NEW, ICS, TYPE, { ifNoneMatch: '*' }),
    viaSend: async (c) => ({ etag: strongEtagOrNull((await c.send('PUT', HOST + NEW, { 'Content-Type': TYPE, 'If-None-Match': '*' }, ICS)).headers.get('etag')) }) },
  { name: 'put update', old: (c) => c.put(HOST + EV, ICS2, TYPE, { ifMatch: TAG }),
    viaSend: async (c) => ({ etag: strongEtagOrNull((await c.send('PUT', HOST + EV, { 'Content-Type': TYPE, 'If-Match': strongEtag(TAG) }, ICS2)).headers.get('etag')) }) },
  { name: 'put update, weak tag', old: (c) => c.put(HOST + EV, ICS2, TYPE, { ifMatch: `W/${TAG}` }),
    viaSend: async (c) => ({ etag: strongEtagOrNull((await c.send('PUT', HOST + EV, { 'Content-Type': TYPE, 'If-Match': strongEtag(`W/${TAG}`) }, ICS2)).headers.get('etag')) }) },
  { name: 'delete', old: (c) => c.delete(HOST + EV, TAG),
    viaSend: async (c) => { await c.send('DELETE', HOST + EV, { 'If-Match': strongEtag(TAG) }, undefined); } },
];

type Fault = (b: Bed) => void | Promise<void>;
const everywhere = (b: Bed, to: (p: string) => string, status: 301 | 302 | 307 | 308 = 301): void => {
  for (const p of [CAL, EV, NEW]) b.dav.redirect({ host: 'p42-caldav.icloud.com', path: p, to: to(p), status });
};
const FAULTS: readonly (readonly [string, Fault])[] = [
  ['ok', () => undefined],
  ...[400, 401, 403, 404, 405, 409, 412, 413, 418, 429, 500, 502, 503, 504, 303].map((status) => [
    `status ${status} always`, (b: Bed) => b.dav.inject({ status, times: Infinity, headers: { 'Retry-After': '0' }, body: `upstream says ${TEST_PASSWORD}` }),
  ] as const),
  ['503 once', (b) => b.dav.inject({ status: 503, headers: { 'Retry-After': '0' } })],
  ['429 once, Retry-After as a date', (b) => b.dav.inject({ status: 429, headers: { 'Retry-After': new Date(Date.now() - 10_000).toUTCString() } })],
  ['502 once', (b) => b.dav.inject({ status: 502 })],
  ['network before', (b) => b.dav.inject({ network: 'before' })],
  ['network after', (b) => b.dav.inject({ network: 'after' })],
  ['network before, three times', (b) => b.dav.inject({ network: 'before', times: 3 })],
  ['redirect to another partition', (b) => everywhere(b, (p) => `https://p43-caldav.icloud.com${p}`)],
  ['redirect to another path (308)', (b) => everywhere(b, () => `https://p42-caldav.icloud.com/123/calendars/work/`, 308)],
  ['redirect to the contacts host', (b) => everywhere(b, () => 'https://p42-contacts.icloud.com/123/carddavhome/card/')],
  ['redirect to a foreign host', (b) => everywhere(b, () => 'https://evil.tld/123/')],
  ['redirect loop', (b) => everywhere(b, (p) => `https://p42-caldav.icloud.com${p}`, 302)],
  ['auth failure', (b) => { b.dav.authFailure = true; }],
  ['circuit open', async (b) => {
    b.t.state.circuit = { open: true, consecutiveFailures: 3, openedAt: 1 };
    b.t.state.circuitFingerprint = await secretFingerprint(b.t.env, 'APPLE_APP_PASSWORD');
  }],
  ['circuit open with an old credential', (b) => { b.t.state.circuit = { open: true, consecutiveFailures: 3, openedAt: 1 }; b.t.state.circuitFingerprint = 'old-fingerprint0'; }],
  ['circuit check fails once', (b) => b.t.state.failNext('checkCircuitFor', 1)],
  ['auth note fails once', (b) => b.t.state.failNext('noteAuthFor', 1)],
  ['weak tag on GET only', (b) => { b.dav.etagStyle = 'weak-get'; }],
  ['weak tags everywhere', (b) => { b.dav.etagStyle = 'weak-all'; }],
  ['weak validator only', (b) => { b.dav.etagStyle = 'weak-only'; }],
  ['no ETag on PUT', (b) => { b.dav.omitPutEtag = true; }],
  ['skipped hrefs', (b) => { b.dav.fixture('PROPFIND', CAL, SKIPPING); b.dav.fixture('REPORT', CAL, SKIPPING); }],
  ['DOCTYPE body', (b) => { b.dav.fixture('PROPFIND', CAL, DOCTYPE); b.dav.fixture('REPORT', CAL, DOCTYPE); }],
  ['create applied, then 503, then 412', (b) => {
    let first = true;
    b.dav.route('PUT', NEW, (r, d) => {
      if (!first) return null;
      first = false;
      d.putResource(NEW, r.body);
      return new Response(null, { status: 503, headers: { 'Retry-After': '0' } });
    });
  }],
  ['update: 503, then changed, then 412', (b) => {
    let first = true;
    b.dav.route('PUT', EV, (_r, d) => {
      if (!first) return null;
      first = false;
      d.putResource(EV, 'changed');
      return new Response(null, { status: 503, headers: { 'Retry-After': '0' } });
    });
  }],
  ['deadline passed', (b) => { b.sctx = { ...b.t.sctx, deadlineAt: Date.now() - 1 }; }],
  ['signal aborted', (b) => { const ac = new AbortController(); ac.abort(); b.sctx = { ...b.t.sctx, signal: ac.signal }; }],
];

/** Everything observable about one run, as plain data. */
async function observe(fault: Fault, run: (c: DavClient, b: Bed) => Promise<unknown>, kind: Kind): Promise<Record<string, unknown>> {
  const b = bed();
  await fault(b);
  const c = client(b, kind);
  let outcome: unknown;
  try {
    outcome = { ok: JSON.parse(JSON.stringify(await run(c, b), (_k, x: unknown) => (x instanceof Map ? [...x.entries()] : x)) ?? 'null') };
  } catch (e) {
    outcome = e instanceof BridgeError ? { code: e.code, detail: e.detail } : { thrown: String(e) };
  }
  const wire = b.dav.requests.map((r) => {
    const h: string[] = [];
    r.headers.forEach((v, k) => h.push(k === 'authorization' ? `${k}=<${v === `Basic ${btoa(`owner@example.com:${TEST_PASSWORD}`)}` ? 'credential' : 'other'}>` : `${k}=${v}`));
    return `${r.method} ${r.host} ${r.path} ${h.sort().join(';')} ${r.body}`;
  });
  return {
    outcome, egress: b.seen, wire, state: b.t.state.calls.map((x) => `${x.method} ${JSON.stringify(x.args)}`), logs: b.t.logs,
    store: [...b.dav.resources.values()].map((r) => `${r.path} ${r.etag} ${r.body}`).sort(),
  };
}

// =====================================================================================================================
describe('send, then the caller\'s parse, equals the frozen client\'s method; the live methods are unchanged', () => {
  for (const [fname, fault] of FAULTS) {
    it(`${fname}: every operation`, async () => {
      for (const op of OPS) {
        const frozen = await observe(fault, (c) => op.old(c), 'frozen');
        const live = await observe(fault, (c) => op.old(c), 'live');
        const viaSend = await observe(fault, (c, b) => op.viaSend(c, b.t.log), 'live');
        expect(live, `${fname} / ${op.name}: live method`).toEqual(frozen);
        if (op.name === 'reportDetailed' && fname === 'status 403 always') continue;   // see the next describe block
        expect(viaSend, `${fname} / ${op.name}: send`).toEqual(frozen);
      }
    });
  }

  it('an answer over the 8 MiB cap: too_large, equal for report and send', async () => {
    const big = (b: Bed): void => b.dav.fixture('REPORT', CAL, 'x'.repeat(LIMITS.davMaxResponseBytes + 1));
    const op = OPS.find((o) => o.name === 'report')!;
    const frozen = await observe(big, (c) => op.old(c), 'frozen');
    expect(frozen.outcome).toEqual({ code: 'too_large', detail: { reason: 'dav_response' } });
    expect(await observe(big, (c, b) => op.viaSend(c, b.t.log), 'live')).toEqual(frozen);
  });

  it('the comparison is not vacuous: retries, warn lines, redirects, circuit calls and the skipped-entries line all occur', async () => {
    const busy = await observe(FAULTS.find(([n]) => n === 'status 503 always')![1], (c) => OPS[0]!.old(c), 'frozen');
    expect((busy.egress as string[]).length).toBe(4);
    expect((busy.logs as string[]).filter((l) => l.includes('"event":"upstream"'))).toHaveLength(4);
    const moved = await observe(FAULTS.find(([n]) => n === 'redirect to another partition')![1], (c) => OPS[5]!.old(c), 'frozen');
    expect((moved.wire as string[]).map((w) => w.split(' ')[1])).toEqual(['p42-caldav.icloud.com', 'p43-caldav.icloud.com']);
    const skipped = await observe(FAULTS.find(([n]) => n === 'skipped hrefs')![1], (c) => OPS[3]!.old(c), 'frozen');
    expect(skipped.logs).toContain('{"level":"warn","event":"upstream","reason":"href_skipped","count":2}');
    const ok = await observe(() => undefined, (c) => OPS[5]!.old(c), 'frozen');
    expect((ok.state as string[]).map((s) => s.split(' ')[0])).toEqual(['checkCircuitFor', 'noteAuthFor']);
  });
});

// =====================================================================================================================
describe('the deliberate differences', () => {
  it('reportDetailed maps an invalid sync token\'s 403 to not_found{sync_token_invalid}; send maps it as report does (no declared route sends one)', async () => {
    const fault: Fault = (b) => b.dav.inject({ method: 'REPORT', status: 403, body: SYNC_403 });
    const op = OPS.find((o) => o.name === 'reportDetailed')!;
    expect((await observe(fault, (c) => op.old(c), 'frozen')).outcome).toEqual({ code: 'not_found', detail: { reason: 'sync_token_invalid' } });
    expect((await observe(fault, (c, b) => op.viaSend(c, b.t.log), 'live')).outcome).toEqual({ code: 'not_found', detail: {} });
    expect((await observe(fault, (c) => OPS.find((o) => o.name === 'report')!.old(c), 'frozen')).outcome).toEqual({ code: 'not_found', detail: {} });
  });

  it('the old put and delete refuse an empty or `*` tag before any request; send carries the header it is given (the handle refuses `*` first)', async () => {
    for (const tag of ['', '*', ' * ']) {
      const old = await observe(() => undefined, (c) => c.put(HOST + EV, ICS2, TYPE, { ifMatch: tag }), 'frozen');
      expect(old.outcome, JSON.stringify(tag)).toEqual({ code: 'internal', detail: {} });
      expect(old.egress, JSON.stringify(tag)).toEqual([]);
      const del = await observe(() => undefined, (c) => c.delete(HOST + EV, tag), 'frozen');
      expect(del.egress, JSON.stringify(tag)).toEqual([]);
    }
    const sent = await observe(() => undefined, (c) => c.send('PUT', HOST + EV, { 'Content-Type': TYPE, 'If-Match': '*' }, ICS2), 'live');
    expect(sent.egress).toHaveLength(1);
  });
});

// =====================================================================================================================
describe('send itself', () => {
  it('If-None-Match: * selects put\'s create semantics: a 412 after an applied first attempt is outcome_unknown, never conflict', async () => {
    const fault = FAULTS.find(([n]) => n === 'create applied, then 503, then 412')![1];
    const r = await observe(fault, (c) => c.send('PUT', HOST + NEW, { 'Content-Type': TYPE, 'If-None-Match': '*' }, ICS), 'live');
    expect(r.outcome).toEqual({ code: 'outcome_unknown', detail: {} });
    // The same sequence with If-Match is an update: conflict.
    const u = await observe(FAULTS.find(([n]) => n === 'update: 503, then changed, then 412')![1],
      (c) => c.send('PUT', HOST + EV, { 'Content-Type': TYPE, 'If-Match': TAG }, ICS2), 'live');
    expect(u.outcome).toEqual({ code: 'conflict', detail: {} });
  });

  it('without `o` the egress request has exactly the old methods\' keys; with o.onRedirect the hook reaches the egress and nothing else changes', async () => {
    const plain = await observe(() => undefined, (c) => c.send('GET', HOST + EV, {}, undefined), 'live');
    const old = await observe(() => undefined, (c) => c.get(HOST + EV), 'frozen');
    expect(plain.egress).toEqual(old.egress);
    expect(JSON.parse((plain.egress as string[])[0]!)).toMatchObject({ onRedirect: 'undefined' });
    const shown: string[] = [];
    const withHook = await observe(() => undefined, (c) => c.send('GET', HOST + EV, {}, undefined, { onRedirect: (n) => { shown.push(n); return true; } }), 'live');
    expect(JSON.parse((withHook.egress as string[])[0]!)).toMatchObject({ onRedirect: 'function' });
    expect({ ...withHook, egress: null }).toEqual({ ...plain, egress: null });
    expect(shown).toEqual([]);
  });

  it('a refusing hook ends a redirected write with redirect_rejected: one request, no retry, no warn line, no circuit failure', async () => {
    const shown: string[] = [];
    const r = await observe((b) => everywhere(b, (p) => `https://p43-caldav.icloud.com${p}`), (c) => c.send('PUT', HOST + EV, { 'Content-Type': TYPE, 'If-Match': TAG }, ICS2,
      { onRedirect: (n) => { shown.push(n); return false; } }), 'live');
    expect(r.outcome).toEqual({ code: 'upstream_unavailable', detail: { reason: 'redirect_rejected' } });
    expect(shown).toEqual([`https://p43-caldav.icloud.com${EV}`]);
    expect(r.wire).toHaveLength(1);
    expect(r.logs).toEqual([]);
    expect((r.state as string[]).map((s) => s.split(' ')[0])).toEqual(['checkCircuitFor']);
    expect(r.store).toEqual([`${EV} "e1" ${ICS}`]);
    // An admitting hook: the write lands on the other partition, as without a hook.
    const ok = await observe((b) => everywhere(b, (p) => `https://p43-caldav.icloud.com${p}`), (c) => c.send('PUT', HOST + EV, { 'Content-Type': TYPE, 'If-Match': TAG }, ICS2,
      { onRedirect: () => true }), 'live');
    const old = await observe((b) => everywhere(b, (p) => `https://p43-caldav.icloud.com${p}`), (c) => c.put(HOST + EV, ICS2, TYPE, { ifMatch: TAG }), 'frozen');
    expect({ ...ok, egress: null, outcome: null }).toEqual({ ...old, egress: null, outcome: null });
  });

  it('the URL checks run first, as in the old methods: another service, a foreign host, a port, http, a traversal, a query → internal, no state, no egress', async () => {
    for (const url of [
      'https://p42-contacts.icloud.com/123/carddavhome/card/', 'https://evil.tld/123/calendars/home/', 'https://p42-caldav.icloud.com:8443/123/calendars/home/',
      'http://p42-caldav.icloud.com/123/calendars/home/', 'https://p42-caldav.icloud.com/123/calendars/../../x/', 'https://p42-caldav.icloud.com/123/calendars/home/?x=1',
    ]) {
      const viaSend = await observe(() => undefined, (c) => c.send('PROPFIND', url, { Depth: '0', 'Content-Type': XML }, PROPFIND), 'live');
      const old = await observe(() => undefined, (c) => c.propfind(url, 0, PROPFIND), 'frozen');
      expect(viaSend, url).toEqual(old);
      expect(viaSend.outcome, url).toEqual({ code: 'internal', detail: {} });
      expect(viaSend.egress, url).toEqual([]);
      expect(viaSend.state, url).toEqual([]);
    }
  });
});
