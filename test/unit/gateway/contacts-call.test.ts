// The contacts call entry (src/gateway/contacts-call.ts runContactsCall, its call context and its test seam) over the
// shared DAV call wiring (src/gateway/dav-call.ts).
//
// Every call runs over the REAL connector handles, route checker, call state and checked connector, with the REAL
// `icloud-contacts` declaration. The concurrency block drives a stub connector built with the real kit over a scripted
// transport (a `dav` whose `send` answers when the test says so), so two requests are in flight at once; the other blocks
// run over the REAL egress and the scripted CardDAV server (test/fakes/fake-dav.ts) with the REAL DAV client built
// exactly as the old contacts service builds its own. "The old service" is the frozen copy of the contacts service as it
// was before it became a facade (test/oracle/contacts-service-head.ts): the quota and backup branches are compared with
// it on identical worlds: the same storage calls with the same arguments, the same log lines, the same errors.
import { afterEach, describe, expect, it } from 'vitest';
import { CONTACTS_CAPABILITIES, CONTACTS_CONNECTOR_ERRORS, type ContactsConnector } from '../../../src/categories/contacts/dto';
import { CONTACTS_CONNECTOR_METHODS } from '../../../src/categories/contacts/module';
import { requireBindingPolicy } from '../../../src/config/binding-policy';
import { getGatewayConfigFor } from '../../../src/config/load';
import { icloudCalendar } from '../../../src/connectors/icloud-calendar/manifest';
import { icloudContacts } from '../../../src/connectors/icloud-contacts/manifest';
import type { Env } from '../../../src/core/env';
import { BridgeError } from '../../../src/core/errors';
import { encodePathId } from '../../../src/core/ids';
import { LIMITS } from '../../../src/core/limits';
import { capFor } from '../../../src/core/policy';
import { secretFingerprint } from '../../../src/core/secrets';
import { davCircuitPort, LEGACY_ACCOUNT } from '../../../src/gateway/account-state';
import {
  __setContactsConnectorsForTest, CONTACTS_CONNECTORS, type ContactsCallContext, type ContactsCallSpec, type ContactsOperation, runContactsCall,
} from '../../../src/gateway/contacts-call';
import type { AnyConnectorManifest, ConnectorHandles, ConnectorManifestDecl, HttpRequest } from '../../../src/gateway/contract';
import { defineConnector, defineConnectorDecl } from '../../../src/gateway/kit';
import { DavClient } from '../../../src/protocols/dav/client';
import { FakeDav } from '../../fakes/fake-dav';
import { FakeState } from '../../fakes/fake-state';
import { createTestDeps, TEST_PASSWORD, type TestDeps } from '../../fakes/test-deps';
import { createContactsService as frozenContactsService } from '../../oracle/contacts-service-head';

// =====================================================================================================================
// Shared helpers

const CID = 'cid-test-0001';
const CARD_HOST = 'p42-contacts.icloud.com';
const BOOK = '/123/carddavhome/card/';
const CARD = `${BOOK}AAAA-1.vcf`;
const CARD_ID = encodePathId('c1', CARD);
const VCF = 'BEGIN:VCARD\r\nVERSION:3.0\r\nUID:AAAA-1\r\nFN:Ada Lovelace\r\nN:Lovelace;Ada;;;\r\nEMAIL;TYPE=INTERNET:ada@example.org\r\nEND:VCARD\r\n';

/** What `p` rejected with (the test fails if it resolves). */
async function failure(p: Promise<unknown>): Promise<unknown> {
  try {
    await p;
  } catch (e) {
    return e;
  }
  throw new Error('expected a rejection');
}

/** An error as the client would compare it: its class, code, detail (with key order) and message. */
function shapeOf(e: unknown): unknown {
  if (e instanceof BridgeError) return { cls: 'BridgeError', code: e.code, detail: JSON.stringify(e.detail), message: e.message };
  if (e instanceof Error) return { cls: e.constructor.name, message: e.message };
  return { thrown: typeof e };
}

/** The parsed log lines (optionally of one event). */
function lines(w: TestDeps, event?: string): Record<string, string | number>[] {
  return w.records().filter((r) => event === undefined || r.event === event);
}

/** The storage calls of the given methods, in order (method and cloned arguments). */
function callsOf(w: TestDeps, ...methods: string[]): { method: string; args: unknown[] }[] {
  return w.state.calls.filter((c) => methods.includes(c.method)).map((c) => ({ method: c.method, args: c.args }));
}

/** Lets every pending microtask and timer of the current turn run. */
const settle = (): Promise<void> => new Promise((r) => { setTimeout(r, 0); });

function useManifest(m: unknown): void {
  __setContactsConnectorsForTest({ 'icloud-contacts': m as AnyConnectorManifest });
}

afterEach(() => {
  __setContactsConnectorsForTest(null);
});

// =====================================================================================================================
// Concurrency: two connector calls in flight at once through the checked connector, the handles and the call state

/** One request the scripted transport holds until the test answers it. */
interface Held {
  readonly method: string;
  readonly url: string;
  readonly body: string | undefined;
  answer(status: number, body: string, headers?: Record<string, string>): void;
  fail(e: unknown): void;
}

/** A DAV client stand-in whose `send` holds every request until the test answers it (the DavClient throws on a non-2xx
 *  status; `fail` stands for that). */
function scriptedTransport(): { readonly dav: DavClient; readonly held: Held[] } {
  const held: Held[] = [];
  const dav = {
    send: (method: string, url: string, _headers: Record<string, string>, body: string | undefined): Promise<unknown> => new Promise((resolve, reject) => {
      held.push({
        method, url, body,
        answer: (status, text, headers = {}) => resolve({ status, headers: new Headers(headers), body: text, finalUrl: url }),
        fail: reject,
      });
    }),
  };
  return { dav: dav as unknown as DavClient, held };
}

const DAV_XML = { depth: '1', 'content-type': 'application/xml; charset=utf-8' } as const;

/**
 * A stub connector over `decl` (default: the real icloud-contacts declaration): multiget sends ONE REPORT on the
 * `multiget` route naming its paths, reports `skips` card_href_skipped events after the answer, and returns every wanted
 * path with the answer's text; snapshot GETs the card on `card-get`. Nothing else is used here.
 */
function concurrentStub(o: { readonly decl?: ConnectorManifestDecl; readonly skips?: number } = {}): AnyConnectorManifest {
  const decl = o.decl ?? icloudContacts;
  return defineConnector(decl as typeof icloudContacts, {
    capabilities: async () => [...icloudContacts.baseCapabilities],
    create: (h) => {
      const fail = async (): Promise<never> => { throw new BridgeError('internal'); };
      const conn: ContactsConnector = {
        book: async () => BOOK,
        listCards: fail,
        multiget: async (book, paths) => {
          const req: HttpRequest = { route: 'multiget', method: 'REPORT', host: CARD_HOST, path: book, headers: { ...DAV_XML }, body: `<m>${paths.join('|')}</m>` };
          const res = await h.http(req);
          for (let i = 0; i < (o.skips ?? 1); i++) h.log.event('card_href_skipped', { count: paths.length });
          const text = new TextDecoder().decode(res.body);
          return { cards: paths.map((path) => ({ path, etag: '"e"', data: text })), missing: [] };
        },
        snapshot: async (card) => {
          await h.http({ route: 'card-get', method: 'GET', host: CARD_HOST, path: card });
          return null;
        },
      };
      return conn;
    },
  }) as unknown as AnyConnectorManifest;
}

describe('concurrency: two connector calls in flight at once (contacts multiget runs two batches concurrently)', () => {
  const A = `${BOOK}A.vcf`;
  const B1 = `${BOOK}B1.vcf`;
  const B2 = `${BOOK}B2.vcf`;
  type Conn = Parameters<ContactsOperation<unknown>>[1];

  /** One read call of the stub over the scripted transport; `steps` gets the context, the connector and the held list. */
  async function concurrentCall<T>(steps: (ctx: ContactsCallContext, conn: Conn, held: Held[]) => Promise<T>,
    o: { readonly decl?: ConnectorManifestDecl; readonly skips?: number } = {}): Promise<{ w: TestDeps; got: T }> {
    const w = createTestDeps({});
    const t = scriptedTransport();
    useManifest(concurrentStub(o));
    const got = await runContactsCall(w.deps, w.sctx, { tool: 'contacts_search', kind: 'read', dav: t.dav }, (ctx, conn) => steps(ctx, conn, t.held));
    return { w, got };
  }

  it('both requests are in flight before either is answered; answered in reverse order, each call gets its own result through the checked connector, and each answer gives its own legacy line in completion order', async () => {
    const { w, got } = await concurrentCall(async (_ctx, conn, held) => {
      const p1 = conn.multiget(BOOK, [A]);
      const p2 = conn.multiget(BOOK, [B1, B2]);
      await settle();
      const inFlight = held.map((h) => `${h.method} ${h.url} ${h.body ?? ''}`);
      held[1]!.answer(207, 'second');
      const r2 = await p2;
      held[0]!.answer(207, 'first');
      const r1 = await p1;
      return { inFlight, r1, r2 };
    });
    expect(got.inFlight).toEqual([
      `REPORT https://${CARD_HOST}${BOOK} <m>${A}</m>`, `REPORT https://${CARD_HOST}${BOOK} <m>${B1}|${B2}</m>`,
    ]);
    expect(got.r1).toEqual({ cards: [{ path: A, etag: '"e"', data: 'first' }], missing: [] });
    expect(got.r2).toEqual({ cards: [{ path: B1, etag: '"e"', data: 'second' }, { path: B2, etag: '"e"', data: 'second' }], missing: [] });
    expect(w.logs).toEqual([
      JSON.stringify({ level: 'warn', event: 'upstream', upstream: 'carddav', reason: 'card_href_skipped', count: 2 }),
      JSON.stringify({ level: 'warn', event: 'upstream', upstream: 'carddav', reason: 'card_href_skipped', count: 1 }),
    ]);
    expect(w.state.calls).toEqual([]);
  });

  it('a third concurrent call waits for a slot (concurrency 2) and is sent once one answer arrived', async () => {
    const { got } = await concurrentCall(async (_ctx, conn, held) => {
      const ps = [conn.multiget(BOOK, [A]), conn.multiget(BOOK, [B1]), conn.multiget(BOOK, [B2])];
      await settle();
      const before = held.length;
      held[0]!.answer(207, 'a');
      await settle();
      const after = held.length;
      held[1]!.answer(207, 'b');
      held[2]!.answer(207, 'c');
      const rs = await Promise.all(ps);
      return { before, after, data: rs.map((r) => r.cards[0]?.data) };
    });
    expect(got).toEqual({ before: 2, after: 3, data: ['a', 'b', 'c'] });
  });

  it('one call fails while the other is in flight: the error reaches its caller by identity (recorded, so frozen) and the other result is intact', async () => {
    const thrown = new BridgeError('upstream_unavailable', { reason: 'network' });
    const { got } = await concurrentCall(async (_ctx, conn, held) => {
      const p1 = conn.multiget(BOOK, [A]);
      const p2 = conn.multiget(BOOK, [B1]);
      await settle();
      held[0]!.fail(thrown);
      const e1 = await failure(p1);
      held[1]!.answer(207, 'b');
      return { e1, r2: await p2 };
    });
    expect(got.e1).toBe(thrown);
    expect(Object.isFrozen(got.e1)).toBe(true);
    expect(got.r2.cards.map((c) => c.data)).toEqual(['b']);
  });

  it('the request ceiling counts concurrent requests: with requestsPerCall 3, four concurrent calls send three and the fourth is refused internal{route_refused} before it is sent', async () => {
    const decl = defineConnectorDecl({ ...icloudContacts, limits: { ...icloudContacts.limits, requestsPerCall: 3 } } as never) as ConnectorManifestDecl;
    const { w, got } = await concurrentCall(async (_ctx, conn, held) => {
      const ps = [A, B1, B2, `${BOOK}D.vcf`].map((p) => conn.multiget(BOOK, [p]).then((r) => r.cards[0]?.data, (e: unknown) => e));
      await settle();
      const first = held.length;
      held[0]!.answer(207, 'x');
      await settle();
      for (const h of held.slice(1)) h.answer(207, 'x');
      return { results: await Promise.all(ps), first, sent: held.length };
    }, { decl });
    expect(got.first).toBe(2);
    expect(got.sent).toBe(3);
    expect(got.results.slice(0, 3)).toEqual(['x', 'x', 'x']);
    expect(shapeOf(got.results[3])).toEqual(shapeOf(new BridgeError('internal', { reason: 'route_refused' })));
    expect(lines(w).filter((l) => l.reason === 'card_href_skipped')).toHaveLength(3);
    expect(lines(w).filter((l) => l.reason === 'requests_capped')).toEqual([
      { level: 'warn', event: 'upstream', cid: CID, route: 'multiget', code: 'route_refused', reason: 'requests_capped' },
    ]);
  });

  it('the legacy line allowance counts answered responses: a connector reporting three times per answer gets at most one line per answer in all (the allowance is a bound shared across concurrent answers, not attributed per request, as for the calendar)', async () => {
    const { w } = await concurrentCall(async (_ctx, conn, held) => {
      const ps = [conn.multiget(BOOK, [A]), conn.multiget(BOOK, [B1, B2])];
      await settle();
      held[0]!.answer(207, 'a');
      held[1]!.answer(207, 'b');
      return Promise.all(ps);
    }, { skips: 3 });
    expect(lines(w).filter((l) => l.reason === 'card_href_skipped')).toHaveLength(2);
    // Answered one at a time, each answer's own events get its line.
    const { w: v } = await concurrentCall(async (_ctx, conn, held) => {
      const p1 = conn.multiget(BOOK, [A]);
      const p2 = conn.multiget(BOOK, [B1, B2]);
      await settle();
      held[0]!.answer(207, 'a');
      await p1;
      held[1]!.answer(207, 'b');
      return p2;
    }, { skips: 3 });
    expect(lines(v).filter((l) => l.reason === 'card_href_skipped').map((l) => l.count)).toEqual([1, 2]);
  });

  it('a snapshot GET concurrent with a multiget: the call state records the GET alone, with its own text, whatever order the answers come in', async () => {
    for (const order of [[0, 1], [1, 0]] as const) {
      const { got } = await concurrentCall(async (ctx, conn, held) => {
        const pm = conn.multiget(BOOK, [A]);
        const ps = conn.snapshot(CARD);
        await settle();
        const answers = [(): void => held[0]!.answer(207, 'multistatus'), (): void => held[1]!.answer(200, VCF, { etag: '"v1"' })];
        answers[order[0]]!();
        answers[order[1]]!();
        await Promise.all([pm, ps]);
        return { snap: ctx.snapshotOf(), text: ctx.snapshotText() };
      });
      expect(got.snap, `order ${order.join('')}`).toMatchObject({ route: 'card-get', path: CARD, host: CARD_HOST, status: 200, etag: '"v1"' });
      expect(got.text).toBe(VCF);
    }
  });
});

// =====================================================================================================================
// The world over the real egress and the scripted CardDAV server

interface World extends TestDeps {
  readonly dav: FakeDav;
  /** The DAV client, built exactly as the old contacts service builds its per-instance client. */
  readonly client: DavClient;
  /** The stored entity tag of CARD. */
  readonly etag: string;
}

interface WorldOptions {
  readonly env?: Partial<Env>;
  readonly state?: FakeState;
  readonly vcf?: string;
  /** Prepares the server before the client exists. */
  readonly server?: (dav: FakeDav) => void;
}

/** The iCloud layout (principal, CardDAV home, the address book `card` holding CARD) behind the real egress. */
function world(o: WorldOptions = {}): World {
  const dav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD });
  const etag = dav.putResource(CARD, o.vcf ?? VCF, 'text/vcard; charset=utf-8');
  o.server?.(dav);
  const t = createTestDeps({ dav, ...(o.env !== undefined ? { env: o.env } : {}), ...(o.state !== undefined ? { state: o.state } : {}) });
  const client = new DavClient({
    egress: t.deps.egress, service: 'carddav',
    circuit: davCircuitPort(t.deps.state, LEGACY_ACCOUNT, () => secretFingerprint(t.deps.env, 'APPLE_APP_PASSWORD')), log: t.sctx.log, sctx: t.sctx,
  });
  return { ...t, dav, client, etag };
}

const READ_TOOLS = ['contacts_search', 'contacts_get'] as const;
const WRITE_TOOLS = ['contacts_upsert', 'contacts_delete'] as const;

function readSpec(w: World, tool: (typeof READ_TOOLS)[number] = 'contacts_get'): ContactsCallSpec {
  return { tool, kind: 'read', dav: w.client };
}

/** A write call's spec: the policy the facade resolves (its writePolicy()), the client's c1 id as the backup target. */
function writeSpec(w: World, tool: (typeof WRITE_TOOLS)[number] = 'contacts_upsert', backupTarget: string = CARD_ID): ContactsCallSpec {
  return { tool, kind: 'write', policy: requireBindingPolicy(w.deps, 'contacts'), dav: w.client, backupTarget };
}

/** The cap the old service charged with: capFor(writePolicy(), key). */
function capOf(w: World, key: 'contact-writes' | 'deletes'): number | null {
  return capFor(requireBindingPolicy(w.deps, 'contacts'), key);
}

/** The wire requests the server received: method, URL, the DAV headers and the body. */
function wire(w: World): string[] {
  return w.dav.requests.map((r) => JSON.stringify([r.method, r.url.href, r.headers.get('depth'), r.headers.get('content-type'), r.headers.get('if-match'),
    r.headers.get('if-none-match'), r.body]));
}

/** A FakeState whose `hidden` method does not exist; every other member is the fake's own, bound to it. */
function stateWithout(hidden: string): FakeState {
  const fake = new FakeState();
  return new Proxy(fake, {
    get: (t, p) => {
      if (p === hidden) return undefined;
      const v: unknown = Reflect.get(t, p, t);
      return typeof v === 'function' ? (v as (...a: unknown[]) => unknown).bind(t) : v;
    },
  });
}

/** A FakeState whose `method` is `impl` over the fake; every other member is the fake's own, bound to it. */
function stateWith(method: 'consumeQuota' | 'putBackup', impl: (fake: FakeState, ...args: unknown[]) => Promise<unknown>): FakeState {
  const fake = new FakeState();
  return new Proxy(fake, {
    get: (t, p) => {
      if (p === method) return (...args: unknown[]): Promise<unknown> => impl(t, ...args);
      const v: unknown = Reflect.get(t, p, t);
      return typeof v === 'function' ? (v as (...a: unknown[]) => unknown).bind(t) : v;
    },
  });
}

type Ctx = Parameters<ContactsOperation<unknown>>[0];
type Conn = Parameters<ContactsOperation<unknown>>[1];

/** The steps of a write that starts from the card: the book, the snapshot GET, the text read. */
async function readCard(ctx: Ctx, conn: Conn, card = CARD): Promise<{ etag: string; text: string }> {
  await conn.book();
  await conn.snapshot(card);
  const snap = ctx.snapshotOf();
  const text = ctx.snapshotText();
  if (snap === null || snap.etag === null || text === null) throw new Error('no snapshot');
  return { etag: snap.etag, text };
}

/** The snapshot's text with one line added (an add-only edit the `vcard-contact` inspector admits). */
const edited = (text: string): string => text.replace('END:VCARD', 'NOTE:added\r\nEND:VCARD');

// =====================================================================================================================
// The spec and the wiring

describe('the spec and the wiring are refused before any I/O', () => {
  function nothingHappened(w: World): void {
    expect(w.dav.requests).toEqual([]);
    expect(w.egressCalls).toEqual([]);
    expect(w.state.calls).toEqual([]);
  }

  it('a malformed spec is the bare internal error with no log line (an unknown tool, a calendar tool, the other kind, no kind, no client, a client without send, a non-string backup target, no operation, an accessor)', async () => {
    const w = world();
    let ran = false;
    const fn: ContactsOperation<string> = async () => { ran = true; return 'ran'; };
    let getterRan = false;
    const accessor = Object.defineProperty({ kind: 'read', dav: w.client }, 'tool', { get: () => { getterRan = true; return 'contacts_get'; }, enumerable: true });
    const cases: [string, unknown, unknown][] = [
      ['an unknown tool', { tool: 'mail_get', kind: 'read', dav: w.client }, fn],
      ['a calendar tool', { tool: 'calendar_get_event', kind: 'read', dav: w.client }, fn],
      ['a read tool as a write', { ...writeSpec(w), tool: 'contacts_search' }, fn],
      ['a write tool as a read', { tool: 'contacts_upsert', kind: 'read', dav: w.client }, fn],
      ['no kind', { tool: 'contacts_get', dav: w.client }, fn],
      ['no client', { tool: 'contacts_get', kind: 'read' }, fn],
      ['a client without send', { tool: 'contacts_get', kind: 'read', dav: {} }, fn],
      ['a backup target that is not a string', { ...writeSpec(w), backupTarget: 7 }, fn],
      ['no operation', readSpec(w), 'not a function'],
      ['no spec', null, fn],
      ['the tool behind an accessor', accessor, fn],
    ];
    for (const [label, spec, op] of cases) {
      expect(shapeOf(await failure(runContactsCall(w.deps, w.sctx, spec as ContactsCallSpec, op as ContactsOperation<string>))), label).toEqual(shapeOf(new BridgeError('internal')));
    }
    expect(ran).toBe(false);
    expect(getterRan).toBe(false);
    expect(w.logs).toEqual([]);
    nothingHappened(w);
  });

  it('a write call without a policy is internal{policy_unavailable}; a read call needs none', async () => {
    const w = world();
    for (const tool of WRITE_TOOLS) {
      const { policy: _policy, ...noPolicy } = writeSpec(w, tool);
      expect(shapeOf(await failure(runContactsCall(w.deps, w.sctx, noPolicy, async () => 'ran'))), tool).toEqual(shapeOf(new BridgeError('internal', { reason: 'policy_unavailable' })));
    }
    for (const tool of READ_TOOLS) expect(await runContactsCall(w.deps, w.sctx, readSpec(w, tool), async () => tool)).toBe(tool);
    expect(w.logs).toEqual([]);
    nothingHappened(w);
  });

  it('the account table maps the legacy account to icloud-contacts, as the synthesized gateway model binds it', () => {
    expect(Object.keys(CONTACTS_CONNECTORS)).toEqual([LEGACY_ACCOUNT]);
    expect(CONTACTS_CONNECTORS.icloud).toBe('icloud-contacts');
    expect(Object.isFrozen(CONTACTS_CONNECTORS)).toBe(true);
    const w = world();
    expect(getGatewayConfigFor(w.env, w.cfg).accounts.find((a) => a.id === LEGACY_ACCOUNT)?.services.contacts?.connector).toBe('icloud-contacts');
  });

  it('each wiring failure writes ONE internal_error line with its closed reason and answers the bare internal error; nothing is sent or stored', async () => {
    const parts = { capabilities: async () => [], create: () => ({}) };
    const notCompiling = defineConnectorDecl({ ...icloudContacts, limits: { ...icloudContacts.limits, concurrency: 0 } } as never) as ConnectorManifestDecl;
    const cases: [string, unknown, string][] = [
      ['no entry', undefined, 'connector_unavailable'],
      ['a null entry', null, 'connector_unavailable'],
      ['create is not a function', { ...parts, decl: icloudContacts, create: 'x' }, 'connector_malformed'],
      ['no capabilities function', { decl: icloudContacts, create: parts.create }, 'connector_malformed'],
      ['the declaration behind an accessor', Object.defineProperty({ ...parts }, 'decl', { get: () => icloudContacts, enumerable: true }), 'connector_malformed'],
      ['a calendar declaration under the id', { ...parts, decl: defineConnectorDecl({ ...icloudCalendar, id: 'icloud-contacts' } as never) }, 'connector_mismatch'],
      ['the calendar connector itself', { ...parts, decl: icloudCalendar }, 'connector_mismatch'],
      ['a declaration that does not compile', { ...parts, decl: notCompiling }, 'checker_unavailable'],
      ['a base capability outside the contacts vocabulary', { ...parts, decl: defineConnectorDecl({ ...icloudContacts, baseCapabilities: ['contacts.provenance.marker', 'cal.respond'] } as never) },
        'capabilities_invalid'],
    ];
    for (const [label, manifest, reason] of cases) {
      const w = world();
      useManifest(manifest);
      let ran = false;
      expect(shapeOf(await failure(runContactsCall(w.deps, w.sctx, readSpec(w), async () => { ran = true; return 'ran'; }))), label).toEqual(shapeOf(new BridgeError('internal')));
      expect(ran, label).toBe(false);
      const got = lines(w);
      expect(got.map(({ code: _c, ...rest }) => rest), label).toEqual([{ level: 'error', event: 'internal_error', cid: CID, tool: 'contacts_get', reason, connector: 'icloud-contacts' }]);
      nothingHappened(w);
    }
    expect([...CONTACTS_CAPABILITIES]).toContain('contacts.provenance.marker');
    expect(Object.keys(CONTACTS_CONNECTOR_METHODS).sort()).toEqual(['book', 'createCard', 'deleteCard', 'listBooks', 'listCards', 'multiget', 'putCard', 'snapshot']);
  });

  it('a connector whose create throws: the bare internal error and one connector_error line; the handles are ended', async () => {
    let handles: ConnectorHandles<unknown> | null = null;
    const w = world();
    useManifest(defineConnector(icloudContacts, { capabilities: async () => [], create: (h) => { handles = h; throw new Error('zq-canary'); } }));
    expect(shapeOf(await failure(runContactsCall(w.deps, w.sctx, readSpec(w), async () => 'ran')))).toEqual(shapeOf(new BridgeError('internal')));
    expect(lines(w)).toEqual([{ level: 'error', event: 'internal_error', cid: CID, method: 'create', tool: 'contacts_get', reason: 'connector_error', errName: 'error', connector: 'icloud-contacts' }]);
    expect(w.logs.join('\n')).not.toContain('canary');
    nothingHappened(w);
    expect((handles as unknown as ConnectorHandles<unknown>).signal.aborted).toBe(true);
  });
});

// =====================================================================================================================
// End to end over the real handles and the real icloud-contacts connector

describe('end to end over the real handles and the real icloud-contacts connector', () => {
  it('a read: the book, the snapshot GET (recorded with its exact text) and the index read through account-state; no line', async () => {
    const w = world();
    const got = await runContactsCall(w.deps, w.sctx, readSpec(w), async (ctx, conn) => {
      const book = await conn.book();
      await conn.snapshot(CARD);
      return { book, snap: ctx.snapshotOf(), text: ctx.snapshotText(), index: await ctx.indexGet(book) };
    });
    expect(got.book).toBe(BOOK);
    expect(got.snap).toMatchObject({ route: 'card-get', item: 'AAAA-1.vcf', owner: 'card', host: CARD_HOST, collection: '/123/carddavhome/card', path: CARD, status: 200, etag: w.etag });
    expect(got.text).toBe(VCF);
    expect(got.index).toEqual([]);
    expect(callsOf(w, 'cardIndex2Get')).toEqual([{ method: 'cardIndex2Get', args: [LEGACY_ACCOUNT, BOOK] }]);
    expect(w.logs).toEqual([]);
  });

  it('a contacts call never reads the config\'s timeZone (the e2e "a service group failing to construct" test makes that getter throw and needs contacts to keep working)', async () => {
    const w = world();
    const cfg = new Proxy(w.deps.cfg, { get: (t, p, r) => { if (p === 'timeZone') throw new TypeError('timeZone read'); return Reflect.get(t, p, r); } });
    const got = await runContactsCall({ ...w.deps, cfg }, w.sctx, readSpec(w), async (_ctx, conn) => conn.book());
    expect(got).toBe(BOOK);
    expect(w.logs).toEqual([]);
  });

  it('a read call writes nothing: the charge and the backup of its context and the write methods of its connector are refused (internal{read_session}) before anything is sent or stored', async () => {
    const w = world();
    const got = await runContactsCall(w.deps, w.sctx, readSpec(w), async (ctx, conn) => {
      const { etag, text } = await readCard(ctx, conn);
      const stored = w.state.calls.length;
      const sent = w.dav.requests.length;
      const refusals = [
        await failure(ctx.quota('contact-writes', null)),
        await failure(ctx.backup('update')),
        await failure(conn.putCard!(CARD, edited(text), etag)),
        await failure(conn.deleteCard!(CARD, etag)),
        await failure(conn.createCard!(BOOK, 'A0A0A0A0-0000-4000-8000-000000000000', VCF)),
      ];
      return { refusals: refusals.map(shapeOf), stored: w.state.calls.length - stored, sent: w.dav.requests.length - sent };
    });
    for (const r of got.refusals) expect(r).toEqual(shapeOf(new BridgeError('internal', { reason: 'read_session' })));
    expect(got.stored).toBe(0);
    expect(got.sent).toBe(0);
    expect(w.logs).toEqual([]);
  });

  it("a delete makes the old delete's requests, charges (contact-writes, then deletes) and backup argument object", async () => {
    const old = world();
    await frozenContactsService(old.deps, old.sctx).delete({ id: CARD_ID, etag: old.etag });
    const w = world();
    const id = await runContactsCall(w.deps, w.sctx, writeSpec(w, 'contacts_delete'), async (ctx, conn) => {
      await ctx.quota('contact-writes', capOf(w, 'contact-writes'));
      const { etag } = await readCard(ctx, conn);
      await ctx.quota('deletes', capOf(w, 'deletes'));
      const backupId = await ctx.backup('delete');
      await conn.deleteCard!(CARD, etag);
      return backupId;
    });
    expect(id).toBe(1);
    expect(w.dav.getResource(CARD)).toBeUndefined();
    expect(wire(w)).toEqual(wire(old));
    expect(callsOf(w, 'countQuota', 'consumeQuota', 'putBackup').map((c) => JSON.stringify(c))).toEqual(callsOf(old, 'countQuota', 'consumeQuota', 'putBackup').map((c) => JSON.stringify(c)));
    expect(callsOf(w, 'putBackup').map((c) => JSON.stringify(c.args))).toEqual([JSON.stringify([{ cid: CID, kind: 'contact', target: CARD_ID, op: 'delete', body: VCF }])]);
    expect(w.logs).toEqual(old.logs);
  });

  it('an update: snapshot, charge, backup, then the add-only overwrite with the strong tag; the vcard-contact inspector admits it', async () => {
    const w = world();
    const put = await runContactsCall(w.deps, w.sctx, writeSpec(w), async (ctx, conn) => {
      await ctx.quota('contact-writes', null);
      const { etag, text } = await readCard(ctx, conn);
      await ctx.backup('update');
      return conn.putCard!(CARD, edited(text), etag);
    });
    expect(w.dav.getResource(CARD)?.body).toBe(edited(VCF));
    expect(put.etag).toBe(w.dav.getResource(CARD)?.etag);
    expect(w.dav.requestsFor('PUT').map((r) => r.headers.get('if-match'))).toEqual([w.etag]);
    expect(w.logs).toEqual([]);
  });
});

// =====================================================================================================================
// The charge

type Prep = (s: FakeState) => void | Promise<void>;
interface Case { readonly label: string; readonly env?: Partial<Env>; readonly make?: () => FakeState; readonly prep?: Prep; readonly vcf?: string }
interface Side { readonly err: unknown; readonly w: World }

async function preparedState(make: (() => FakeState) | undefined, prep: Prep | undefined): Promise<FakeState> {
  const s = (make ?? (() => new FakeState()))();
  if (prep !== undefined) await prep(s);
  s.calls.length = 0;
  return s;
}

async function sideOf(c: Case, run: (w: World) => Promise<unknown>): Promise<Side> {
  const w = world({ ...(c.env !== undefined ? { env: c.env } : {}), ...(c.vcf !== undefined ? { vcf: c.vcf } : {}), state: await preparedState(c.make, c.prep) });
  try {
    await run(w);
    return { err: null, w };
  } catch (e) {
    return { err: e, w };
  }
}

class QuotaStoreError extends Error {}
const COUNT_FAILURES: readonly (readonly [string, () => unknown])[] = [
  ['an Error', () => new Error('zq')], ['a TypeError', () => new TypeError('zq')], ['a BridgeError', () => new BridgeError('internal', { reason: 'state_unavailable' })],
  ['an Error subclass', () => new QuotaStoreError('zq')], ['a string', () => 'zq'], ['a number', () => 42], ['null', () => null], ['undefined', () => undefined],
  ['a plain object', () => ({ code: 'internal' })], ['an object without a prototype', () => Object.create(null) as unknown],
];

describe("ctx.quota(key, limit) is the old service's consume(), branch by branch, beside the frozen service", () => {
  /** The old delete (contact-writes, the GET, then deletes) and the entry's two charges with the old caps. */
  async function compareDelete(c: Case): Promise<{ old: Side; now: Side }> {
    const old = await sideOf(c, (w) => frozenContactsService(w.deps, w.sctx).delete({ id: CARD_ID, etag: w.etag }));
    const now = await sideOf(c, (w) => runContactsCall(w.deps, w.sctx, writeSpec(w, 'contacts_delete'), async (ctx) => {
      await ctx.quota('contact-writes', capOf(w, 'contact-writes'));
      await ctx.quota('deletes', capOf(w, 'deletes'));
      return null;
    }));
    expect(callsOf(now.w, 'countQuota', 'consumeQuota'), c.label).toEqual(callsOf(old.w, 'countQuota', 'consumeQuota'));
    expect(lines(now.w, 'quota'), c.label).toEqual(lines(old.w, 'quota'));
    expect(lines(now.w).filter((l) => l.event !== 'quota'), c.label).toEqual([]);
    return { old, now };
  }

  it('no cap: both counted on the state itself (countQuota(key, 1)), no line', async () => {
    const { now } = await compareDelete({ label: 'counted' });
    expect(callsOf(now.w, 'countQuota', 'consumeQuota')).toEqual([{ method: 'countQuota', args: ['contact-writes', 1] }, { method: 'countQuota', args: ['deletes', 1] }]);
    expect(now.err).toBeNull();
  });

  it('no cap: a count that fails with any kind of value is only logged (the old warn line, its errName) and the call goes on', async () => {
    for (const [label, value] of COUNT_FAILURES) {
      const { old, now } = await compareDelete({ label, prep: (s) => s.failNext('countQuota', 1, value as () => Error) });
      expect(now.err, label).toBeNull();
      expect(old.err, label).toBeNull();
      expect(lines(now.w, 'quota'), label).toHaveLength(1);
    }
    const { now } = await compareDelete({ label: 'a state without countQuota', make: () => stateWithout('countQuota') });
    expect(lines(now.w, 'quota')[0]).toEqual({ level: 'warn', event: 'quota', cid: CID, decision: 'count_failed', reason: 'contact-writes', errName: 'TypeError' });
  });

  it('a cap: allowed (consumeQuota(key, 1, cap, utc-day)); refused (the old warn line with the count, then daily_cap_reached{limit}, as the old error)', async () => {
    const allowed = await compareDelete({ label: 'allowed', env: { LIMIT_CONTACT_WRITES_PER_DAY: '5', LIMIT_DELETES_PER_DAY: '3' } });
    expect(callsOf(allowed.now.w, 'countQuota', 'consumeQuota')).toEqual([
      { method: 'consumeQuota', args: ['contact-writes', 1, 5, 'utc-day'] }, { method: 'consumeQuota', args: ['deletes', 1, 3, 'utc-day'] },
    ]);
    const reached = await compareDelete({
      label: 'reached', env: { LIMIT_CONTACT_WRITES_PER_DAY: '1' }, prep: async (s) => { await s.consumeQuota('contact-writes', 1, 1, 'utc-day'); },
    });
    expect(shapeOf(reached.now.err)).toEqual(shapeOf(new BridgeError('daily_cap_reached', { limit: 1 })));
    expect(shapeOf(reached.now.err)).toEqual(shapeOf(reached.old.err));
    expect(lines(reached.now.w, 'quota')).toEqual([{ level: 'warn', event: 'quota', cid: CID, reason: 'contact-writes', count: 1 }]);
    const deletes = await compareDelete({ label: 'deletes reached', env: { LIMIT_DELETES_PER_DAY: '0' } });
    expect(shapeOf(deletes.now.err)).toEqual(shapeOf(new BridgeError('daily_cap_reached', { limit: 0 })));
    expect(shapeOf(deletes.now.err)).toEqual(shapeOf(deletes.old.err));
  });

  it("a cap: whatever consumeQuota throws propagates as the very value (the old consume did not catch it; the facade's guarded() maps it, as the old one did)", async () => {
    const thrown: unknown[] = [];
    const typed = (): Error => { const e = new BridgeError('internal', { reason: 'state_method_missing' }); thrown.push(e); return e; };
    const t = await compareDelete({ label: 'typed', env: { LIMIT_CONTACT_WRITES_PER_DAY: '5' }, prep: (s) => s.failNext('consumeQuota', 1, typed) });
    expect(t.now.err).toBe(thrown[1]);
    expect(t.old.err).toBe(thrown[0]);
    const plain = new Error('zq');
    const p = await sideOf({ label: 'plain', env: { LIMIT_CONTACT_WRITES_PER_DAY: '5' }, prep: (s) => s.failNext('consumeQuota', 1, () => plain) },
      (w) => runContactsCall(w.deps, w.sctx, writeSpec(w), async (ctx) => ctx.quota('contact-writes', 5)));
    expect(p.err).toBe(plain);
    expect(p.w.logs).toEqual([]);
    const missing = await sideOf({ label: 'missing', make: () => stateWithout('consumeQuota') },
      (w) => runContactsCall(w.deps, w.sctx, writeSpec(w), async (ctx) => ctx.quota('contact-writes', 5)));
    expect(missing.err).toBeInstanceOf(TypeError);
    const nullAnswer = await sideOf({ label: 'null answer', make: () => stateWith('consumeQuota', async () => null) },
      (w) => runContactsCall(w.deps, w.sctx, writeSpec(w), async (ctx) => ctx.quota('contact-writes', 5)));
    expect(nullAnswer.err).toBeInstanceOf(TypeError);
  });

  it('an unknown key is the bare internal error before any storage call', async () => {
    const w = world();
    const e = await failure(runContactsCall(w.deps, w.sctx, writeSpec(w), async (ctx) => ctx.quota('calendar-writes' as never, null)));
    expect(shapeOf(e)).toEqual(shapeOf(new BridgeError('internal')));
    expect(w.state.calls).toEqual([]);
  });
});

// =====================================================================================================================
// The backup

describe("ctx.backup is the old service's backup(), beside the frozen service, behind two checks of its own", () => {
  async function compareBackup(c: Case): Promise<{ old: Side; now: Side; newId: unknown }> {
    const old = await sideOf(c, (w) => frozenContactsService(w.deps, w.sctx).delete({ id: CARD_ID, etag: w.etag }));
    let newId: unknown = null;
    const now = await sideOf(c, async (w) => {
      newId = await runContactsCall(w.deps, w.sctx, writeSpec(w, 'contacts_delete'), async (ctx, conn) => {
        await ctx.quota('contact-writes', null);
        await readCard(ctx, conn);
        await ctx.quota('deletes', null);
        return ctx.backup('delete');
      });
    });
    expect(callsOf(now.w, 'putBackup').map((x) => JSON.stringify(x.args)), c.label).toEqual(callsOf(old.w, 'putBackup').map((x) => JSON.stringify(x.args)));
    expect(lines(now.w, 'internal_error'), c.label).toEqual(lines(old.w, 'internal_error'));
    expect(shapeOf(now.err), c.label).toEqual(shapeOf(old.err));
    return { old, now, newId };
  }

  it("the write succeeds: today's argument object {cid, kind: 'contact', target: the client's id, op, body: the snapshot's exact text}; the state's answer returned", async () => {
    const { now, newId } = await compareBackup({ label: 'stored' });
    expect(newId).toBe(1);
    expect(now.w.state.backups.map((b) => b.body)).toEqual([VCF]);
  });

  it("the write fails (an Error, a typed error, a state without putBackup): the old internal_error line {cid, upstream: 'carddav', reason: 'backup_failed'}, then internal{backup_failed}", async () => {
    for (const c of [
      { label: 'an Error', prep: (s: FakeState) => s.failNext('putBackup', 1, () => new Error('zq-disk')) },
      { label: 'a typed error', prep: (s: FakeState) => s.failNext('putBackup', 1, () => new BridgeError('internal', { reason: 'state_unavailable' })) },
      { label: 'a state without putBackup', make: () => stateWithout('putBackup') },
    ]) {
      const { now } = await compareBackup(c);
      expect(shapeOf(now.err), c.label).toEqual(shapeOf(new BridgeError('internal', { reason: 'backup_failed' })));
      expect(lines(now.w, 'internal_error'), c.label).toEqual([{ level: 'error', event: 'internal_error', cid: CID, upstream: 'carddav', reason: 'backup_failed' }]);
    }
  });

  it('a body over the backup limit: too_large{backup_too_large, limit} as the old one, before any write', async () => {
    const big = VCF.replace('END:VCARD', `NOTE:${'x'.repeat(LIMITS.maxBackupChars)}\r\nEND:VCARD`);
    const { now } = await compareBackup({ label: 'too large', vcf: big });
    expect(shapeOf(now.err)).toEqual(shapeOf(new BridgeError('too_large', { reason: 'backup_too_large', limit: LIMITS.maxBackupChars })));
    expect(callsOf(now.w, 'putBackup')).toEqual([]);
  });

  async function own(steps: (ctx: Ctx, conn: Conn) => Promise<unknown>, o: { readonly spec?: (s: ContactsCallSpec) => ContactsCallSpec; readonly world?: WorldOptions } = {}): Promise<{ w: World; err: unknown }> {
    const w = world(o.world ?? {});
    const base = writeSpec(w);
    try {
      await runContactsCall(w.deps, w.sctx, o.spec?.(base) ?? base, steps);
      return { w, err: null };
    } catch (e) {
      return { w, err: e };
    }
  }

  it('no snapshot recorded in this call: internal{snapshot_missing}; nothing stored, nothing logged', async () => {
    const { w, err } = await own(async (ctx) => ctx.backup('update'));
    expect(shapeOf(err)).toEqual(shapeOf(new BridgeError('internal', { reason: 'snapshot_missing' })));
    expect(callsOf(w, 'putBackup')).toEqual([]);
    expect(w.logs).toEqual([]);
  });

  it('the target must decode (c1) to the snapshot path, raw and byte for byte: another card, another letter case, @ against %40, no target, an id that does not decode, an event id are each the bare internal error', async () => {
    const AT = `${BOOK}a%40b.vcf`;
    const cases: [string, (s: ContactsCallSpec) => ContactsCallSpec, string][] = [
      ['another card', (s) => ({ ...s, backupTarget: encodePathId('c1', `${BOOK}OTHER.vcf`) }), CARD],
      ['another letter case', (s) => ({ ...s, backupTarget: encodePathId('c1', `${BOOK}aaaa-1.vcf`) }), CARD],
      ['@ where the path has %40', (s) => ({ ...s, backupTarget: encodePathId('c1', `${BOOK}a@b.vcf`) }), AT],
      ['no target', ({ backupTarget: _t, ...s }) => s, CARD],
      ['an id that does not decode', (s) => ({ ...s, backupTarget: 'c1.!!' }), CARD],
      ['an event id of the same path', (s) => ({ ...s, backupTarget: encodePathId('e1', CARD) }), CARD],
    ];
    for (const [label, spec, path] of cases) {
      const { w, err } = await own(async (ctx, conn) => {
        await conn.snapshot(path);
        expect(ctx.snapshotOf()?.path, label).toBe(path);
        return ctx.backup('update');
      }, { spec, world: { server: (dav) => { dav.putResource(AT, VCF, 'text/vcard'); } } });
      expect(shapeOf(err), label).toEqual(shapeOf(new BridgeError('internal')));
      expect(callsOf(w, 'putBackup'), label).toEqual([]);
    }
    const { w, err } = await own(async (ctx, conn) => {
      await conn.snapshot(AT);
      return ctx.backup('update');
    }, { spec: (s) => ({ ...s, backupTarget: encodePathId('c1', AT) }), world: { server: (dav) => { dav.putResource(AT, VCF, 'text/vcard'); } } });
    expect(err).toBeNull();
    expect(callsOf(w, 'putBackup')).toHaveLength(1);
  });
});

// =====================================================================================================================
// The order of the backup and the overwrite

function delayedBackups(): { readonly state: FakeState; release(): void } {
  let release!: () => void;
  const gate = new Promise<void>((r) => { release = r; });
  const state = stateWith('putBackup', async (fake, b) => {
    await gate;
    return fake.putBackup(b as Parameters<FakeState['putBackup']>[0]);
  });
  return { state, release: () => release() };
}

describe('the order: the text is read, the backup write is awaited, and only then is the snapshot marked', () => {
  it('an overwrite attempted while the backup write is pending is refused (internal{backup_missing}); once it resolved the same overwrite is sent', async () => {
    const d = delayedBackups();
    const w = world({ state: d.state });
    const got = await runContactsCall(w.deps, w.sctx, writeSpec(w), async (ctx, conn) => {
      const { etag, text } = await readCard(ctx, conn);
      const pending = ctx.backup('update');
      await settle();
      const early = await failure(conn.putCard!(CARD, edited(text), etag));
      const sentEarly = w.dav.requestsFor('PUT').length;
      d.release();
      const id = await pending;
      const late = await conn.putCard!(CARD, edited(text), etag);
      return { early, sentEarly, id, late };
    });
    expect(shapeOf(got.early)).toEqual(shapeOf(new BridgeError('internal', { reason: 'backup_missing' })));
    expect(got.sentEarly).toBe(0);
    expect(got.id).toBe(1);
    expect(got.late.etag).toBe(w.dav.getResource(CARD)?.etag);
  });

  it('a backup write that rejects leaves the snapshot unmarked: the delete is refused and nothing is sent', async () => {
    const s = new FakeState();
    s.failNext('putBackup', 1, () => new Error('zq-disk'));
    const w = world({ state: s });
    const got = await runContactsCall(w.deps, w.sctx, writeSpec(w, 'contacts_delete'), async (ctx, conn) => {
      const { etag } = await readCard(ctx, conn);
      const backup = await failure(ctx.backup('delete'));
      return { backup, del: await failure(conn.deleteCard!(CARD, etag)) };
    });
    expect(shapeOf(got.backup)).toEqual(shapeOf(new BridgeError('internal', { reason: 'backup_failed' })));
    expect(shapeOf(got.del)).toEqual(shapeOf(new BridgeError('internal', { reason: 'backup_missing' })));
    expect(w.dav.requestsFor('DELETE')).toEqual([]);
  });

  it('a snapshot recorded while the backup write is pending is never marked by that backup', async () => {
    const d = delayedBackups();
    const w = world({ state: d.state });
    const got = await runContactsCall(w.deps, w.sctx, writeSpec(w), async (ctx, conn) => {
      const { etag, text } = await readCard(ctx, conn);
      const pending = ctx.backup('update');
      await settle();
      await conn.snapshot(CARD);
      d.release();
      await pending;
      return failure(conn.putCard!(CARD, edited(text), etag));
    });
    expect(shapeOf(got)).toEqual(shapeOf(new BridgeError('internal', { reason: 'backup_missing' })));
    expect(w.dav.requestsFor('PUT')).toEqual([]);
  });
});

// =====================================================================================================================
// The card index

describe('ctx.indexGet / ctx.indexApply: the account-state helpers over the state stub, for the legacy account, in read and write calls', () => {
  it('apply then get, in a read call: cardIndex2Apply and cardIndex2Get with the legacy account and the collection, as the old card index made them', async () => {
    const w = world();
    const entry = { href: CARD, etag: '"e1"', summaryJson: '{"v":1}' };
    const got = await runContactsCall(w.deps, w.sctx, readSpec(w, 'contacts_search'), async (ctx) => {
      await ctx.indexApply(BOOK, [entry], []);
      const after = await ctx.indexGet(BOOK);
      await ctx.indexApply(BOOK, [], [CARD]);
      return { after, gone: await ctx.indexGet(BOOK) };
    });
    expect(got.after).toEqual([entry]);
    expect(got.gone).toEqual([]);
    expect(callsOf(w, 'cardIndex2Apply', 'cardIndex2Get').map((c) => c.method)).toEqual(['cardIndex2Apply', 'cardIndex2Get', 'cardIndex2Apply', 'cardIndex2Get']);
    expect(callsOf(w, 'cardIndex2Apply')[0]?.args).toEqual([LEGACY_ACCOUNT, BOOK, [entry], []]);
    expect(w.logs).toEqual([]);
  });

  it('a state without the index methods fails as stateCall fails (internal{state_method_missing}), and nothing is logged by the context', async () => {
    const w = world({ state: stateWithout('cardIndex2Get') });
    const e = await failure(runContactsCall(w.deps, w.sctx, readSpec(w), async (ctx) => ctx.indexGet(BOOK)));
    expect(e).toBeInstanceOf(BridgeError);
    expect((e as BridgeError).code).toBe('internal');
    expect(w.logs).toEqual([]);
  });

  it("now() is the deps' clock", async () => {
    const w = world();
    const at = await runContactsCall(w.deps, w.sctx, readSpec(w), async (ctx) => ctx.now());
    expect(Math.abs(at - w.deps.now())).toBeLessThan(5_000);
  });
});

// =====================================================================================================================
// The end of the call

describe('the context, the checked connector, the handle instance and the recorder are ended in finally, on success and on every failure', () => {
  const outcomes: [string, ContactsOperation<unknown>, WorldOptions][] = [
    ['success', async (_ctx, conn) => conn.book(), {}],
    ['the operation throws', async () => { throw new BridgeError('gate_refused', { reason: 'duplicate_contact_name' }); }, {}],
    ['an error raised below the connector', async (_ctx, conn) => conn.snapshot(CARD), { server: (dav) => dav.inject({ method: 'GET', path: CARD, status: 404 }) }],
    ['a refusal of the handle', async (ctx, conn) => {
      const { etag, text } = await readCard(ctx, conn);
      return conn.putCard!(CARD, edited(text), etag);
    }, {}],
  ];

  it.each(outcomes)('%s: afterwards every handle, connector method and context member refuses (internal{session_closed}); nothing is sent or stored', async (_label, fn, o) => {
    const w = world(o);
    let handles: ConnectorHandles<unknown> | null = null;
    const keep: { ctx: Ctx; conn: Conn }[] = [];
    const { icloudContactsConnector } = await import('../../../src/connectors/icloud-contacts/index');
    useManifest(defineConnector(icloudContacts, {
      capabilities: async () => [...icloudContacts.baseCapabilities],
      create: (h) => { handles = h; return icloudContactsConnector.create(h as never); },
    }));
    await runContactsCall(w.deps, w.sctx, writeSpec(w), async (ctx, conn) => { keep.push({ ctx, conn }); return fn(ctx, conn); }).catch(() => undefined);
    const h = handles as unknown as ConnectorHandles<unknown>;
    const k = keep[0]!;
    const closed = shapeOf(new BridgeError('internal', { reason: 'session_closed' }));
    const sent = w.dav.requests.length;
    const stored = w.state.calls.length;
    const late = await failure(h.http({ route: 'principal', method: 'PROPFIND', host: 'contacts.icloud.com', path: '/', headers: { depth: '0', 'content-type': 'application/xml; charset=utf-8' }, body: '<x/>' }));
    expect(shapeOf(late)).toEqual(closed);
    expect(Object.isFrozen(late)).toBe(false);
    expect(h.signal.aborted).toBe(true);
    expect(shapeOf(await failure(k.conn.book()))).toEqual(closed);
    expect(shapeOf(await failure(k.ctx.quota('contact-writes', null)))).toEqual(closed);
    expect(shapeOf(await failure(k.ctx.backup('update')))).toEqual(closed);
    expect(shapeOf(await failure(k.ctx.indexGet(BOOK)))).toEqual(closed);
    expect(shapeOf(await failure(k.ctx.indexApply(BOOK, [], [])))).toEqual(closed);
    for (const m of [() => k.ctx.snapshotOf(), () => k.ctx.snapshotText(), () => k.ctx.now()]) expect(shapeOf(await failure((async () => m())()))).toEqual(closed);
    expect(w.dav.requests.length).toBe(sent);
    expect(w.state.calls.length).toBe(stored);
  });
});

// =====================================================================================================================
// The operation, and the errors of the connector

describe("the operation's own errors propagate unchanged; the entry adds no I/O of its own; connector errors meet the closed contacts vocabulary", () => {
  it('a category error and a non-error value thrown by the operation reach the caller as the very value, with no line', async () => {
    for (const v of [new BridgeError('gate_refused', { reason: 'duplicate_contact_name', field: 'fullName' }), new BridgeError('conflict'), new TypeError('zq'), 'zq']) {
      const w = world();
      expect(await failure(runContactsCall(w.deps, w.sctx, writeSpec(w), async () => { throw v; }))).toBe(v);
      expect(w.logs).toEqual([]);
    }
  });

  it('no storage call, request or log line before the operation runs or after it returns', async () => {
    for (const make of [(w: World) => readSpec(w), (w: World) => writeSpec(w)]) {
      const w = world();
      const atEntry = await runContactsCall(w.deps, w.sctx, make(w), async () => ({ stored: w.state.calls.length, sent: w.dav.requests.length, logged: w.logs.length }));
      expect(atEntry).toEqual({ stored: 0, sent: 0, logged: 0 });
      expect(w.state.calls).toEqual([]);
      expect(w.logs).toEqual([]);
    }
  });

  it('an error the DAV client raises reaches the operation as the very object it threw, frozen when recorded', async () => {
    const w = world({ server: (dav) => dav.inject({ method: 'GET', path: CARD, status: 404 }) });
    const got = await runContactsCall(w.deps, w.sctx, readSpec(w), async (_ctx, conn) => failure(conn.snapshot(CARD)));
    expect(shapeOf(got)).toEqual(shapeOf(new BridgeError('not_found')));
    expect(Object.isFrozen(got)).toBe(true);
    expect(lines(w, 'internal_error')).toEqual([]);
  });

  /** Throws `thrown` from the connector's book, through the checked connector; answers what the operation got. */
  async function raisedByTheConnector(thrown: unknown, method: 'book' | 'snapshot' = 'book'): Promise<{ w: World; got: unknown }> {
    const w = world();
    const boom = async (): Promise<never> => { throw thrown; };
    useManifest(defineConnector(icloudContacts, {
      capabilities: async () => [],
      create: () => ({ book: boom, listCards: async () => null, multiget: async () => null, snapshot: boom }),
    }));
    const got = await runContactsCall(w.deps, w.sctx, readSpec(w), async (_ctx, conn) => failure(method === 'snapshot' ? conn.snapshot(CARD) : conn.book()));
    return { w, got };
  }

  it('a connector error outside the closed contacts vocabulary is the bare internal error and one connector_error line', async () => {
    for (const [thrown, code] of [
      [new BridgeError('upstream_unavailable', { reason: 'bye' }), 'upstream_unavailable'], [new BridgeError('internal', { reason: 'route_refused' }), 'internal'],
      [new BridgeError('invalid_input', { field: 'calendarId' }), 'invalid_input'], [new BridgeError('conflict'), 'conflict'],
    ] as const) {
      const { w, got } = await raisedByTheConnector(thrown);
      expect(shapeOf(got), JSON.stringify(thrown.detail)).toEqual(shapeOf(new BridgeError('internal')));
      expect(lines(w), code).toEqual([{
        level: 'error', event: 'internal_error', cid: CID, method: 'book', tool: 'contacts_get', code, reason: 'connector_error', errName: 'bridge_error', connector: 'icloud-contacts',
      }]);
    }
  });

  it('a connector error inside the vocabulary passes, rebuilt as a NEW error with exactly its allowed detail, and no line (every row, reason and field)', async () => {
    const table = CONTACTS_CONNECTOR_ERRORS as Readonly<Record<string, { reasons: readonly string[]; fields: readonly string[] }>>;
    // D6a: each field is thrown from a method whose errorFields entry lists it (icloud-contacts: snapshot names id); every
    // other error from book, which lists none.
    const variants: [BridgeError, 'book' | 'snapshot'][] = [];
    for (const [code, row] of Object.entries(table)) {
      variants.push([new BridgeError(code as 'internal'), 'book']);
      for (const reason of row.reasons) variants.push([new BridgeError(code as 'internal', { reason }), 'book']);
      for (const field of row.fields) variants.push([new BridgeError(code as 'internal', { field: field as 'id' }), 'snapshot']);
    }
    expect(variants.length).toBeGreaterThan(8);
    expect(variants.filter(([, m]) => m === 'snapshot').length).toBeGreaterThan(0);
    for (const [thrown, method] of variants) {
      const { w, got } = await raisedByTheConnector(thrown, method);
      const label = `${thrown.code} ${JSON.stringify(thrown.detail)}`;
      expect(got, label).not.toBe(thrown);
      expect(shapeOf(got), label).toEqual(shapeOf(thrown));
      expect(lines(w), label).toEqual([]);
    }
  });

  it('D6a: a field thrown from a method whose errorFields entry does not list it is the bare internal error and the one connector_error line', async () => {
    const thrown = new BridgeError('invalid_input', { field: 'id' });   // icloud-contacts: book lists no field
    const { w, got } = await raisedByTheConnector(thrown, 'book');
    expect(shapeOf(got)).toEqual(shapeOf(new BridgeError('internal')));
    expect(got).not.toBe(thrown);
    expect(lines(w)).toEqual([{
      level: 'error', event: 'internal_error', cid: CID, method: 'book', tool: 'contacts_get', code: 'invalid_input', reason: 'connector_error', errName: 'bridge_error', connector: 'icloud-contacts',
    }]);
  });

  it('the result is what the operation returned, and the seam restored to null serves the registry again', async () => {
    const w = world();
    const marker = { m: 1 };
    expect(await runContactsCall(w.deps, w.sctx, readSpec(w), async () => marker)).toBe(marker);
    useManifest(undefined);
    expect(shapeOf(await failure(runContactsCall(w.deps, w.sctx, readSpec(w), async () => marker)))).toEqual(shapeOf(new BridgeError('internal')));
    __setContactsConnectorsForTest(null);
    expect(await runContactsCall(w.deps, w.sctx, readSpec(w), async (_ctx, conn) => conn.book())).toBe(BOOK);
  });
});
