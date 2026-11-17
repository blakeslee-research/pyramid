// Test kit (GATEWAY-CONTRACTS C§15, C§23.8): the scripted calendar server of the conformance kit's `dav`
// world. Test code.
//
//   const server = new ScriptedDavWorld(CALENDAR_WORLD_SEED);          // the calendars and events of the seed
//   server.fault({ at: 3, status: 404 });                             // the third request answers 404
//   const f = fakeDavHandles(icloudCalendar, { server, recorder });   // test/kit/fake-handles.ts, the basic mode
//   ...
//   server.requests(); server.cacheOps(); server.storedEvent(path);
//
// WHAT IT IS. The existing in-memory CalDAV server (test/fakes/fake-dav.ts, FakeDav: PROPFIND, REPORT, GET, conditional PUT
// and DELETE, entity-tag styles, injected faults, redirects, fixed answers, Basic auth) seeded from a plain-data world
// (src/categories/calendar/conformance.ts CalendarWorldSeed) in iCloud's layout: principal `/123/principal/`, calendar home
// `/123/calendars/` on the partition host `p42-caldav.icloud.com` (discovery's answer), entry host `caldav.icloud.com`; and
// the Durable Object fake (test/fakes/fake-state.ts) that holds the discovery cache. It is not a second server: the basic
// mode of the fake handles puts the REAL egress and the REAL DAV client in front of it.
//
// WHAT A CASE SCRIPTS (the world interface, CalendarConformanceWorld): calendars and events (with any of the sharing
// properties, which the server answers only when a PROPFIND asks for them); fixed answers for a method and
// path (odd hrefs, repeated entries, foreign origins, skipped hrefs, malformed XML, a body of any bytes); faults by
// method, path, host or POSITION (`at`, the 1-based index among every request the server received: FakeDav's additive
// `InjectRule.at`); redirects; a failed authentication; the entity-tag style and PUT answers without a tag; failures of
// the discovery cache's three state methods (a store error, or the missing-state-method error). What a case ASSERTS: the
// requests in order (method, host, path, Depth, headers, body), the cache operations in order (op, key, value, ttl, and
// whether it failed) and the stored events afterwards.
import type {
  CalendarCacheOp, CalendarWorldCalendarSeed, CalendarWorldFault, CalendarWorldRequest, CalendarWorldSeed,
} from '../../src/categories/calendar/conformance';
import type { ContactsWorldSeed } from '../../src/categories/contacts/conformance';
import { BridgeError } from '../../src/core/errors';
import { FakeDav } from '../fakes/fake-dav';
import { FakeState } from '../fakes/fake-state';
import { TEST_PASSWORD } from '../fakes/test-deps';

/** The Basic credentials the server expects: the test configuration's Apple ID and the test password (itself a canary
 *  the runner looks for). */
export const DAV_WORLD_USER = 'owner@example.com';
const CS_SHARED = '{http://calendarserver.org/ns/}shared';
const SCHEDULE_INBOX = '{urn:ietf:params:xml:ns:caldav}schedule-inbox';
const STATE_METHOD: Readonly<Record<'get' | 'put' | 'delete', 'cacheGet' | 'cachePut' | 'cacheDelete'>> = { get: 'cacheGet', put: 'cachePut', delete: 'cacheDelete' };
const OP_OF: Readonly<Record<string, 'get' | 'put' | 'delete'>> = { cacheGet: 'get', cachePut: 'put', cacheDelete: 'delete' };

/** The scripted calendar server and the discovery cache's state, for one call. */
export class ScriptedDavWorld {
  readonly dav: FakeDav;
  readonly state: FakeState;
  private readonly planted: string[];
  /** state.calls index from which cacheOps() reports. */
  private cacheMark = 0;
  /** state.calls indices of cache calls that failed by a scripted failure. */
  private readonly failedAt = new Set<number>();
  private readonly pendingFailures: Record<'cacheGet' | 'cachePut' | 'cacheDelete', number> = { cacheGet: 0, cachePut: 0, cacheDelete: 0 };

  constructor(seed: CalendarWorldSeed | ContactsWorldSeed, o: { readonly now?: () => number } = {}) {
    this.dav = FakeDav.icloud({ user: DAV_WORLD_USER, password: TEST_PASSWORD });
    this.state = new FakeState(o.now !== undefined ? { now: o.now } : {});
    this.planted = [...seed.canaries];
    if ('cards' in seed) {
      // D4c-contacts: the address books and cards of a contacts seed (the iCloud layout's own book `card/` is already there).
      for (const b of seed.books) this.dav.addCollection(b.path, b.displayname !== null ? { displayname: b.displayname } : {}, 'addressbook');
      for (const c of seed.cards) this.dav.putResource(c.path, c.vcf, c.contentType);
    } else {
      for (const c of seed.calendars) this.addCalendar(c);
      for (const e of seed.events) this.dav.putResource(e.path, e.ics);
    }
    this.dav.requests.length = 0;
    this.watchState();
  }

  /** Marks each cache call that a scripted failure made fail (the state fake records the call, then throws). */
  private watchState(): void {
    const s = this.state as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    for (const m of ['cacheGet', 'cachePut', 'cacheDelete'] as const) {
      const original = s[m]!.bind(this.state);
      s[m] = async (...args: unknown[]): Promise<unknown> => {
        const at = this.state.calls.length;
        const scripted = this.pendingFailures[m] > 0;
        if (scripted) this.pendingFailures[m]--;
        try {
          return await original(...args);
        } catch (e) {
          if (scripted) this.failedAt.add(at);
          throw e;
        }
      };
    }
  }

  // ---- set-up ----

  addCalendar(c: CalendarWorldCalendarSeed): void {
    if (c.kind === 'collection') {
      this.dav.addCollection(c.path, c.displayname !== null ? { displayname: c.displayname } : {});
      return;
    }
    this.dav.addCalendar(c.path, {
      ...(c.displayname !== null ? { displayname: c.displayname } : {}),
      ...(c.color !== null ? { color: c.color } : {}),
      ...(c.order !== null ? { order: c.order } : {}),
      readOnly: c.readOnly,
      ...(c.components !== null ? { components: [...c.components] } : {}),
      resourcetype: [...(c.kind === 'inbox' ? [SCHEDULE_INBOX] : []), ...(c.shared ? [CS_SHARED] : [])],
      ...(c.publishUrl !== null || c.prePublishUrl !== null || c.inviteUsers !== undefined || c.sharedUrl !== undefined || c.source !== undefined ? {
        sharing: {
          ...(c.publishUrl !== null ? { publishUrl: c.publishUrl } : {}), ...(c.prePublishUrl !== null ? { prePublishUrl: c.prePublishUrl } : {}),
          ...(c.inviteUsers !== undefined ? { inviteUsers: [...c.inviteUsers] } : {}), ...(c.sharedUrl !== undefined ? { sharedUrl: c.sharedUrl } : {}),
          ...(c.source !== undefined ? { source: c.source } : {}),
        },
      } : {}),
    });
  }

  putEvent(path: string, ics: string): string {
    return this.dav.putResource(path, ics);
  }

  removeEvent(path: string): void {
    this.dav.deleteResource(path);
  }

  answer(method: string, path: string, a: { readonly status?: number; readonly headers?: Readonly<Record<string, string>>; readonly body?: string | Uint8Array; readonly depth?: '0' | '1' }): void {
    this.dav.route(method, path, (req) => {
      if (a.depth !== undefined && req.depth !== a.depth) return null;
      const headers: Record<string, string> = { ...(typeof a.body === 'string' && (a.status ?? 207) === 207 ? { 'Content-Type': 'application/xml; charset=utf-8' } : {}), ...(a.headers ?? {}) };
      return new Response(a.body ?? null, { status: a.status ?? 207, headers });
    });
  }

  fault(f: CalendarWorldFault): void {
    this.dav.inject({
      ...(f.method !== undefined ? { method: f.method } : {}), ...(f.path !== undefined ? { path: f.path } : {}),
      ...(f.host !== undefined ? { host: f.host } : {}), ...(f.at !== undefined ? { at: f.at } : {}),
      times: f.times ?? 1, ...(f.status !== undefined ? { status: f.status } : {}), ...(f.headers !== undefined ? { headers: { ...f.headers } } : {}),
      ...(f.body !== undefined ? { body: f.body } : {}), ...(f.network !== undefined ? { network: f.network } : {}),
    });
  }

  redirect(r: { readonly path: string; readonly to: string; readonly host?: string; readonly status?: 301 | 302 | 307 | 308; readonly times?: number }): void {
    this.dav.redirect({ ...r });
  }

  failAuth(): void {
    this.dav.authFailure = true;
  }

  etagStyle(s: 'strong' | 'weak-get'): void {
    this.dav.etagStyle = s;
  }

  omitPutEtag(on: boolean): void {
    this.dav.omitPutEtag = on;
  }

  failCache(op: 'get' | 'put' | 'delete', times: number, kind: 'error' | 'missing-method'): void {
    const m = STATE_METHOD[op];
    this.pendingFailures[m] += times;
    this.state.failNext(m, times, kind === 'missing-method'
      ? () => new BridgeError('internal', { reason: 'state_method_missing' })
      : () => new Error(`scripted ${m} failure`));
  }

  /** Forgets the cache operations seen so far (after a case seeded the cache). */
  markCache(): void {
    this.cacheMark = this.state.calls.length;
  }

  // ---- inspection ----

  requests(): readonly CalendarWorldRequest[] {
    return this.dav.requests.map((r) => Object.freeze({
      method: r.method, host: r.host, path: r.path, depth: r.depth, headers: Object.freeze([...r.headers].map(([k, v]) => Object.freeze([k.toLowerCase(), v] as const))), body: r.body,
    }));
  }

  cacheOps(): readonly CalendarCacheOp[] {
    const out: CalendarCacheOp[] = [];
    this.state.calls.forEach((c, i) => {
      if (i < this.cacheMark) return;
      const op = OP_OF[c.method];
      if (op === undefined) return;
      out.push(Object.freeze({
        op, key: String(c.args[0]), value: op === 'put' ? String(c.args[1]) : null, ttl: op === 'put' ? Number(c.args[2]) : null, failed: this.failedAt.has(i),
      }));
    });
    return out;
  }

  storedEvent(path: string): { readonly body: string; readonly etag: string } | null {
    const r = this.dav.getResource(path);
    return r === undefined ? null : Object.freeze({ body: r.body, etag: r.etag });
  }

  canaries(): readonly string[] {
    return [...this.planted];
  }
}
