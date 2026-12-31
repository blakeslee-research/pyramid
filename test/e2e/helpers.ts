// End-to-end harness (DESIGN §10.2): drives the WHOLE Worker through its real entry (`src/index.ts` default export →
// app.ts handleFetch → edge guard → token guard → the real @cloudflare/workers-oauth-provider on the test KV binding →
// the real MCP handler → the REAL mail/calendar/contacts services → the real BridgeState Durable Object), replacing only
// the outermost I/O:
//
//  - DAV traffic is served by FakeDav and IMAP/SMTP by ScriptedConnector transcripts, both behind the REAL egress
//    (`createEgress(env, cfg, { fetch, connect })`, DESIGN §6.5 "Test injection"), so the host pin, header allowlist,
//    redirect re-validation and Basic-credential placement all run. They are injected through app.ts's documented
//    call-deps seam (`__setCallDepsForTest`, test mode only): the tool layer's REAL per-call deps view and service
//    groups run over the app's own deps, changing only `deps.egress` (and `deps.now`, a fixed clock so composed
//    messages are byte-for-byte predictable). No production code path is bypassed or added.
//  - Every World addresses its own BridgeState instance (a namespace wrapper maps the production object name to
//    `<name>#<world>`), so scenarios never share DO state. KV is shared by the tests of one file (vitest-plugin 1.7.0),
//    so every World wipes OAUTH_KV first.
//  - Rate limiters are the always-allowing fakes of test/fakes/test-deps.ts (the local RL_AUTH binding is 30/min).
//
// The owner flows reuse test/unit/auth/helpers.ts (Browser, enrollOwner, ownerAction, approveFlow, …): those helpers
// only call `h.send(req, { ip })`, which World implements on top of the real entry point.
import { env as workerEnv } from 'cloudflare:workers';
import { createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { expect, vi } from 'vitest';
import worker from '../../src/index';
import { __setCallDepsForTest } from '../../src/app';
import type { AppDeps } from '../../src/core/context';
import { createEgress, LINKED_HOSTS, type ConnectFn, type Egress } from '../../src/core/egress';
import type { Env } from '../../src/core/env';
import { encodeMessageId, encodePathId } from '../../src/core/ids';
import { STATE_OBJECT_NAME, type BridgeStateApi } from '../../src/core/state';
import { encodeFolderCache, type FolderEntry } from '../../src/protocols/imap/folders';
import { ENVELOPE_KEY } from '../../src/mcp/render';
import { FakeDav } from '../fakes/fake-dav';
import { FakeClock } from '../fakes/fake-state';
import { ScriptedConnector, type ScriptStep } from '../fakes/scripted-transport';
import { testEnv, TEST_PASSWORD } from '../fakes/test-deps';
import { APPLE_INVITATION, PLAIN, PLAIN_WITH_EMAIL_ALARM, WEEKLY_DST } from '../fixtures/ical/events';
import { APPLE_CARD, BRIDGE_CARD } from '../fixtures/vcard/cards';
import {
  actionTokenFrom, ANTHROPIC_IP, approveFlow, Browser, confirmChange, connectedOwner, csrfFrom, exchangeCode, formFieldsFor, OWNER_IP, ownerHtml,
  planChange, SETUP_TOKEN, unescapeHtml, type Harness as AuthHarness, type Owner, type PlanPage, type Tokens,
} from '../unit/auth/helpers';
import { GmailServer } from './providers/gmail-server';
import { GraphServer } from './providers/graph-server';
import {
  PERSONAL_TENANT, ProviderAuth, Violations, type AuthOptions, type Consent, type Recorded,
} from './providers/token-server';

export { TEST_PASSWORD, SETUP_TOKEN, ANTHROPIC_IP };
export const ORIGIN = 'https://bridge.test';
export const MCP_URL = `${ORIGIN}/mcp`;
export const MODERN = '2026-07-28';
export const LEGACY = '2025-06-18';
export const OWNER = 'owner@icloud.com';
export const FRIEND = 'friend@example.org';
export const STRANGER = 'stranger@evil.example';
/** The services' clock (Date headers, DTSTAMP, REV): fixed so composed bytes are predictable. */
export const FIXED_NOW = Date.UTC(2026, 10, 11, 12, 0, 0);
export const UV = 1_700_000_001;
export const DRAFTS_UV = 33;
export const SENT_UV = 55;

// ---------------------------------------------------------------------------------------------------------------------
// Fixture world: an iCloud account served by FakeDav (calendars + address book) and a primed IMAP folder cache.

export const CAL_HOME = '/123/calendars/';
export const CAL = {
  home: `${CAL_HOME}home/`,
  family: `${CAL_HOME}family/`,         // shared by the owner → writes refused (SEC-42)
  holidays: `${CAL_HOME}holidays/`,     // subscribed, read-only
} as const;
export const BOOK = '/123/carddavhome/card/';

/** The IMAP folders the DO cache is primed with (iCloud names, no SPECIAL-USE). */
export const FOLDERS: readonly FolderEntry[] = [
  { name: 'INBOX', delimiter: '/', flags: ['\\HasNoChildren'] },
  { name: 'Sent Messages', delimiter: '/', flags: ['\\HasNoChildren'] },
  { name: 'Drafts', delimiter: '/', flags: ['\\HasNoChildren'] },
  { name: 'Deleted Messages', delimiter: '/', flags: ['\\HasNoChildren'] },
  { name: 'Junk', delimiter: '/', flags: ['\\HasNoChildren'] },
  { name: 'Archive', delimiter: '/', flags: ['\\HasNoChildren'] },
];

/** base64url of a string's UTF-8 bytes (written out here: the expected ids below do not use the product's encoders). */
export const b64u = (s: string): string => {
  let bin = '';
  for (const b of new TextEncoder().encode(s)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};

// The SECOND-format ids the tools emit for the iCloud account, as the tests EXPECT them (written from the grammar
// `<m|f|k|e|c>2.<account>.<payload>`, not by the product's encoder). A test uses an id as INPUT only after the server gave it
// (a listing or a search, see discoverSeeds); these are what it compares that id with.
export const calId = (path: string): string => `k2.icloud.${b64u(path)}`;
export const eventId = (path: string): string => `e2.icloud.${b64u(path)}`;
export const contactId = (path: string): string => `c2.icloud.${b64u(path)}`;
export const msgId = (uid: number, mailbox = 'INBOX', uv = UV): string => `m2.icloud.${b64u(`${b64u(mailbox)}.${uv}.${uid}`)}`;

// The FIRST-format ids (what the tools emitted before D6b), for the tests that prove they are refused.
export const legacyCalId = (path: string): string => encodePathId('k1', path);
export const legacyEventId = (path: string): string => encodePathId('e1', path);
export const legacyContactId = (path: string): string => encodePathId('c1', path);
export const legacyMsgId = (uid: number, mailbox = 'INBOX', uv = UV): string => encodeMessageId(mailbox, uv, uid);

/** A seeded resource: its DAV path and etag, and its id as the tools emit it (expected form; discoverSeeds proves it). */
export interface SeededEvent { path: string; id: string; etag: string }

export interface Seeds {
  weekly: SeededEvent; invite: SeededEvent; gym: SeededEvent; dentist: SeededEvent;
  apple: SeededEvent; bridge: SeededEvent;
}

function seedDav(dav: FakeDav): Seeds {
  dav.addCalendar(CAL.home, { displayname: 'Home', order: 1, color: '#1BADF8' });
  dav.addCalendar(CAL.family, { displayname: 'Family', order: 0, sharing: { sharedOwner: true, inviteUsers: ['spouse@example.net'] } });
  dav.addCalendar(CAL.holidays, { displayname: 'Holidays', order: 6, readOnly: true, sharing: { source: 'https://example.net/holidays.ics' } });
  const ev = (cal: string, name: string, ics: string): SeededEvent => {
    const path = `${cal}${name}`;
    return { path, id: eventId(path), etag: dav.putResource(path, ics) };
  };
  const card = (name: string, vcf: string): SeededEvent => {
    const path = `${BOOK}${name}`;
    return { path, id: contactId(path), etag: dav.putResource(path, vcf) };
  };
  return {
    weekly: ev(CAL.home, 'WEEKLY-DST-1.ics', WEEKLY_DST),
    invite: ev(CAL.home, 'INVITE-1.ics', APPLE_INVITATION),
    gym: ev(CAL.home, 'PLAIN-2.ics', PLAIN),
    dentist: ev(CAL.home, 'PLAIN-1.ics', PLAIN_WITH_EMAIL_ALARM),
    apple: card('apple.vcf', APPLE_CARD),
    bridge: card('bridge.vcf', BRIDGE_CARD),
  };
}

// ---------------------------------------------------------------------------------------------------------------------
// The World

export interface Exchange { n: number; method: string; url: string; status: number; headers: [string, string][]; body: string }
export interface EgressCall { kind: 'tcp' | 'dav' | 'linked'; detail: string }

let current: World | null = null;
let worldSeq = 0;

/**
 * The call-deps seam: the tool layer's REAL view and service groups over the app's deps, only the egress (and the
 * clock) replaced. Called once per MCP request, when the tool layer builds the request's call state.
 */
const factory = (deps: AppDeps): AppDeps => {
  const w = current;
  if (w === null) throw new Error('e2e: no current World');
  w.servicesBuilt++;
  const cfg = w.breakCalendarConstruction
    ? new Proxy(deps.cfg, {
        // Only the calendar constructor reads cfg.timeZone while the tool layer builds the groups.
        get: (t, p, r) => { if (p === 'timeZone') throw new TypeError('e2e: calendar group construction failure'); return Reflect.get(t, p, r); },
      })
    : deps.cfg;
  return { ...deps, cfg, egress: w.egressFor(deps), now: w.clock.now };
};

/** Installs the seam (call in beforeAll) / removes it (afterAll). */
export function installSeam(): void {
  __setCallDepsForTest(factory);
}
export function removeSeam(): void {
  __setCallDepsForTest(null);
  current = null;
}

/** A DO namespace that maps the production object name to this world's own instance. */
function scopedNamespace(ns: Env['STATE'], suffix: string): Env['STATE'] {
  const scoped = {
    idFromName: (name: string) => ns.idFromName(`${name}#${suffix}`),
    idFromString: (id: string) => ns.idFromString(id),
    newUniqueId: (o?: DurableObjectNamespaceNewUniqueIdOptions) => ns.newUniqueId(o),
    get: (id: DurableObjectId, o?: DurableObjectNamespaceGetDurableObjectOptions) => ns.get(id, o),
    jurisdiction: (j: DurableObjectJurisdiction) => ns.jurisdiction(j),
  };
  return scoped as unknown as Env['STATE'];
}

export async function wipeKv(kv: KVNamespace): Promise<void> {
  let cursor: string | undefined;
  do {
    const page: KVNamespaceListResult<unknown> = await kv.list(cursor === undefined ? {} : { cursor });
    await Promise.all(page.keys.map((k) => kv.delete(k.name)));
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor !== undefined);
}

export interface WorldOptions { env?: Partial<Env>; seed?: boolean }

export class World {
  readonly name: string;
  readonly env: Env;
  readonly dav: FakeDav;
  readonly seeds: Seeds;
  readonly clock = new FakeClock(FIXED_NOW);
  readonly exchanges: Exchange[] = [];
  readonly egressCalls: EgressCall[] = [];
  /** Every ScriptedConnector used, in order (one per `script()` call). */
  readonly connectors: ScriptedConnector[] = [];
  connector: ScriptedConnector = new ScriptedConnector([]);
  /** How many times the services were built (0 for requests that never reached the MCP handler's factory). */
  servicesBuilt = 0;
  breakCalendarConstruction = false;
  /** When set, every socket connect throws this (e.g. an error whose message carries a secret). */
  connectError: Error | null = null;
  /**
   * When set, the linked work-account providers (Microsoft, Google) answer here; everything else goes to the fake iCloud.
   * Anything with a `fetch` serves (ProviderWorld below, or the older FakeLinked). It is reached two ways: the tool layer's
   * egress, built by the call-deps seam (egressFor), and the Worker's own egress (the owner pages' sign-in, token
   * refreshes at removal), whose `fetch` is the global one: `fetch()` below replaces globalThis.fetch for the length of a
   * request while `linked` is set, passing every host that is not one of the four provider hosts on to the real one.
   */
  linked: { readonly fetch: typeof fetch } | null = null;
  /**
   * S4: when set, the web tools' services (WEB_HOSTS) answer here (test/fakes/fake-web.ts). The Worker's own web egress
   * ends in the global `fetch`, so it is reached the way `linked` is: `fetch()` below replaces globalThis.fetch.
   */
  web: { readonly fetch: typeof fetch } | null = null;
  /**
   * S5a: the servers of password accounts. Sockets and requests for `hosts` go here: from the tool layer's egress (egressFor)
   * and, for requests, from the Worker's own egress (the owner's connection check) through the replaced global `fetch`. The
   * Worker's own SOCKETS are `cloudflare:sockets`, which a test file mocks itself (provider-accounts.test.ts).
   */
  providers: { readonly hosts: ReadonlySet<string>; readonly connect: ConnectFn; readonly fetch: typeof fetch } | null = null;
  private n = 0;

  private constructor(name: string, env: Env) {
    this.name = name;
    this.env = env;
    this.dav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD });
    this.seeds = seedDav(this.dav);
  }

  /** A fresh world: its own DO instance, an empty KV, the seeded fake iCloud, the folder cache primed. */
  static async create(o: WorldOptions = {}): Promise<World> {
    const name = `w${++worldSeq}-${crypto.randomUUID().slice(0, 8)}`;
    const env = testEnv({
      OAUTH_KV: workerEnv.OAUTH_KV,
      STATE: scopedNamespace(workerEnv.STATE, name),
      SETUP_TOKEN,
      ...o.env,
    });
    const w = new World(name, env);
    await wipeKv(workerEnv.OAUTH_KV);
    current = w;
    const value = encodeFolderCache(FOLDERS);
    if (value === null) throw new Error('folder cache too large');
    await w.state().cachePut('mail:folders', value, 3600);
    return w;
  }

  /** Makes this world the one the services seam serves (worlds are used one at a time). */
  activate(): this {
    current = this;
    return this;
  }

  /** The real BridgeState instance of this world, as its RPC stub. */
  state(): BridgeStateApi {
    return this.env.STATE.get(this.env.STATE.idFromName(STATE_OBJECT_NAME), { locationHint: 'enam' }) as unknown as BridgeStateApi;
  }

  /** The real egress over the fakes, recording every call. */
  egressFor(deps: AppDeps): Egress {
    const connect: ConnectFn = (addr, opts) => {
      if (this.connectError !== null) throw this.connectError;
      if (this.providers?.hosts.has(addr.hostname)) return this.providers.connect(addr, opts);
      return this.connector.connect(addr, opts);
    };
    const linkedHosts = new Set(Object.values(LINKED_HOSTS));
    const fetchImpl: typeof fetch = (input, init) => {
      const host = new URL(input instanceof Request ? input.url : String(input)).hostname;
      if (this.providers?.hosts.has(host)) return this.providers.fetch(input, init);
      return this.linked !== null && linkedHosts.has(host) ? this.linked.fetch(input, init) : this.dav.fetch(input, init);
    };
    const real = createEgress(deps.env, deps.cfg, { fetch: fetchImpl, connect });
    return {
      openTcp: (service, timeoutMs, login) => { this.egressCalls.push({ kind: 'tcp', detail: service }); return real.openTcp(service, timeoutMs, login); },
      davFetch: (req) => { this.egressCalls.push({ kind: 'dav', detail: `${req.method} ${req.url}` }); return real.davFetch(req); },
      linkedFetch: (req) => { this.egressCalls.push({ kind: 'linked', detail: `${req.target} ${req.path}` }); return real.linkedFetch(req); },
    };
  }

  /** Scripts the next IMAP/SMTP connections (one script per connection, in connect order). */
  script(...connections: ScriptStep[][]): ScriptedConnector {
    this.connector = new ScriptedConnector(connections);
    this.connectors.push(this.connector);
    return this.connector;
  }

  /** One request through the real Worker entry. `env` overrides bindings/vars for this request only. */
  async fetch(req: Request, env?: Partial<Env>): Promise<Response> {
    this.activate();
    const ctx = createExecutionContext();
    const handler = worker.fetch as unknown as (r: Request, e: Env, c: ExecutionContext) => Promise<Response>;
    const restoreFetch = this.linked === null && this.web === null && this.providers === null ? null
      : interceptProviderFetch(this.linked?.fetch ?? null, this.web?.fetch ?? null, this.providers);
    let res: Response;
    try {
      res = await handler(req, env === undefined ? this.env : { ...this.env, ...env }, ctx);
      await waitOnExecutionContext(ctx);
    } finally {
      restoreFetch?.();
    }
    const body = await res.clone().text();
    this.exchanges.push({ n: ++this.n, method: req.method, url: req.url, status: res.status, headers: [...res.headers], body });
    return res;
  }

  /** The auth helpers' transport: sets CF-Connecting-IP (default: an Anthropic address; null = absent). */
  async send(req: Request, opts: { ip?: string | null; env?: Partial<Env> } = {}): Promise<Response> {
    const ip = opts.ip === undefined ? ANTHROPIC_IP : opts.ip;
    const headers = new Headers(req.headers);
    if (ip === null) headers.delete('CF-Connecting-IP');
    else headers.set('CF-Connecting-IP', ip);
    return this.fetch(new Request(req, { headers }), opts.env);
  }

  /** This world as the auth helpers' Harness (they only use `send`). */
  get auth(): AuthHarness {
    return this as unknown as AuthHarness;
  }

  /** DAV writes (PUT/DELETE) the fake iCloud received. */
  davWrites(): { method: string; path: string; body: string }[] {
    return this.dav.requests.filter((r) => r.method === 'PUT' || r.method === 'DELETE').map((r) => ({ method: r.method, path: r.path, body: r.body }));
  }

  tcpCalls(service?: 'imap' | 'smtp'): EgressCall[] {
    return this.egressCalls.filter((c) => c.kind === 'tcp' && (service === undefined || c.detail === service));
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// The owner, the OAuth connection

export interface Connected { owner: Owner; tokens: Tokens }

/** Setup token + passkey enrollment, OAuth client creation, arming, consent with PKCE S256 + resource, code exchange. */
export async function connect(w: World): Promise<Connected> {
  const owner = await connectedOwner(w.auth);
  const approved = await approveFlow(owner);
  const res = await exchangeCode(w.auth, owner.client, approved);
  if (res.status !== 200) throw new Error(`token exchange ${res.status} ${await res.text()}`);
  return { owner, tokens: (await res.json()) as Tokens };
}

// ---------------------------------------------------------------------------------------------------------------------
// MCP client

export interface ToolResult { content: { type: string; text: string }[]; isError?: boolean; [k: string]: unknown }
export interface RpcReply { res: Response; status: number; msg: Record<string, unknown> | null; raw: string }

let rpcId = 1;

export function modernBody(method: string, params: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    jsonrpc: '2.0', id: rpcId++, method,
    params: {
      ...params,
      _meta: {
        'io.modelcontextprotocol/protocolVersion': MODERN,
        'io.modelcontextprotocol/clientCapabilities': {},
        'io.modelcontextprotocol/clientInfo': { name: 'claude-e2e', version: '1' },
      },
    },
  };
}

export function modernHeaders(method: string, params: Record<string, unknown> = {}): Record<string, string> {
  const h: Record<string, string> = { 'MCP-Protocol-Version': MODERN, 'Mcp-Method': method };
  if (method === 'tools/call' && typeof params.name === 'string') h['Mcp-Name'] = params.name;
  return h;
}

export function legacyBody(method: string, params: Record<string, unknown> = {}, id: number | null = rpcId++): Record<string, unknown> {
  return id === null ? { jsonrpc: '2.0', method, params } : { jsonrpc: '2.0', id, method, params };
}

export interface PostOptions { headers?: Record<string, string>; ip?: string | null; env?: Partial<Env>; method?: string; raw?: string; token?: string | null }

export class McpClient {
  constructor(readonly w: World, public token: string | null) {}

  async post(body: unknown, o: PostOptions = {}): Promise<RpcReply> {
    const method = o.method ?? 'POST';
    const headers: Record<string, string> = { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', ...o.headers };
    const token = o.token === undefined ? this.token : o.token;
    if (token !== null) headers.Authorization = `Bearer ${token}`;
    const init: RequestInit = { method, headers };
    if (method !== 'GET' && method !== 'HEAD') init.body = o.raw ?? JSON.stringify(body);
    const res = await this.w.send(new Request(MCP_URL, init), { ip: o.ip, env: o.env });
    const raw = await res.clone().text();
    let msg: Record<string, unknown> | null = null;
    try {
      const json = res.headers.get('content-type')?.includes('text/event-stream')
        ? raw.split('\n').filter((l) => l.startsWith('data:')).map((l) => l.slice(5)).pop() ?? ''
        : raw;
      msg = JSON.parse(json) as Record<string, unknown>;
    } catch {
      msg = null;
    }
    return { res, status: res.status, msg, raw };
  }

  /** A 2026-07-28 stateless request with the `_meta` envelope and the required headers. */
  modern(method: string, params: Record<string, unknown> = {}, o: PostOptions = {}): Promise<RpcReply> {
    return this.post(modernBody(method, params), { ...o, headers: { ...modernHeaders(method, params), ...o.headers } });
  }

  /** tools/call (modern form); fails the test on an HTTP or JSON-RPC error. */
  async call(name: string, args: unknown = {}, o: PostOptions = {}): Promise<ToolResult> {
    const r = await this.modern('tools/call', { name, arguments: args }, o);
    expect(r.status, r.raw).toBe(200);
    if (r.msg === null || r.msg.error !== undefined) throw new Error(`JSON-RPC error for ${name}: ${r.raw}`);
    return r.msg.result as ToolResult;
  }

  async listTools(o: PostOptions = {}): Promise<string[]> {
    const r = await this.modern('tools/list', {}, o);
    expect(r.status, r.raw).toBe(200);
    return ((r.msg?.result as { tools: { name: string }[] }).tools).map((t) => t.name);
  }

  /** The whole tools/list answer: every tool with its title, description, annotations and input schema. */
  async toolDefs(o: PostOptions = {}): Promise<ListedTool[]> {
    const r = await this.modern('tools/list', {}, o);
    expect(r.status, r.raw).toBe(200);
    return (r.msg?.result as { tools: ListedTool[] }).tools;
  }
}

export interface ListedTool {
  name: string; title?: string; description: string; annotations?: Record<string, boolean>;
  inputSchema: { properties: Record<string, { description?: string; pattern?: string; [k: string]: unknown }>; required?: string[]; [k: string]: unknown };
}

// ---------------------------------------------------------------------------------------------------------------------
// Result shapes

export const LBRACK = String.fromCharCode(0x27e6);   // ⟦
export const RBRACK = String.fromCharCode(0x27e7);   // ⟧
export const ZWSP = String.fromCharCode(0x200b);
export const RLO = String.fromCharCode(0x202e);

/** The single text block of a result. */
export function textOf(r: ToolResult): string {
  expect(r.content).toHaveLength(1);
  expect(r.content[0]!.type).toBe('text');
  expect(Object.keys(r).filter((k) => k === 'structuredContent')).toEqual([]);
  return r.content[0]!.text;
}

/**
 * An enveloped success: one JSON text block, the per-response marker first, the notice naming it, and no data string
 * carrying the marker characters (only the key and the notice do: sanitizeTree replaced every other ⟦ ⟧).
 */
export function enveloped(r: ToolResult): { nonce: string; result: any } {
  expect(r.isError, JSON.stringify(r)).not.toBe(true);
  const text = textOf(r);
  const doc = JSON.parse(text) as Record<string, unknown>;
  expect(Object.keys(doc)[0]).toBe(ENVELOPE_KEY);
  const nonce = doc[ENVELOPE_KEY] as string;
  expect(nonce).toMatch(/^[A-Za-z0-9_-]{8}$/);
  expect(String(doc.notice)).toContain(nonce);
  expect(text.split(LBRACK).length - 1, 'marker characters only in the key and the notice').toBe(2);
  expect(text.split(RBRACK).length - 1).toBe(2);
  expectSanitized(doc.result);
  return { nonce, result: doc.result };
}

/** A fan-out read tool's enveloped result: `{items, sources, partial, nextCursor}` in this order (calendar_list_events adds keys after). */
export interface Fanout { items: any[]; sources: any[]; partial: boolean; nextCursor: string | null; [k: string]: unknown }
export function fanout(r: ToolResult): Fanout {
  const { result } = enveloped(r);
  expect(Object.keys(result).slice(0, 4), JSON.stringify(result).slice(0, 300)).toEqual(['items', 'sources', 'partial', 'nextCursor']);
  return result as Fanout;
}

/** The ids of the seeded fake iCloud as the SERVER emits them (a calendar listing, an event listing and a contacts search). */
export interface Discovered extends Seeds { cal: { home: string; family: string; holidays: string } }

/**
 * What a real client does first: lists the calendars, the events of November 2026 and the contacts through the tools, and
 * reads every id from those answers. Each is compared with the second-format id the grammar gives for the seeded path, so
 * the tests below can pass these ids back as input knowing exactly what they are.
 */
export async function discoverSeeds(w: World, mcp: McpClient): Promise<Discovered> {
  w.activate();
  const cals = fanout(await mcp.call('calendar_list_calendars', {})).items as { id: string; name: string }[];
  const calOf = (name: string): string => cals.find((c) => c.name === name)!.id;
  const events = fanout(await mcp.call('calendar_list_events', { start: { date: '2026-11-01' }, end: { date: '2026-12-01' } })).items as { eventId: string; summary: { text: string } }[];
  const eventOf = (summary: string): string => events.find((e) => e.summary.text === summary)!.eventId;
  const contacts = fanout(await mcp.call('contacts_search', {})).items as { id: string; fullName: string }[];
  const contactOf = (pred: (n: string) => boolean): string => contacts.find((c) => pred(c.fullName))!.id;
  const found = (seed: SeededEvent, id: string): SeededEvent => {
    expect(id, seed.path).toBe(seed.id);
    return { ...seed, id };
  };
  const s = w.seeds;
  return {
    weekly: found(s.weekly, eventOf('Team sync')), invite: found(s.invite, eventOf('Dinner')), gym: found(s.gym, eventOf('Gym')),
    dentist: found(s.dentist, eventOf('Dentist')), apple: found(s.apple, contactOf((n) => n.startsWith('Dr. Zo'))),
    bridge: found(s.bridge, contactOf((n) => n === 'Bea Bridge')),
    cal: { home: calOf('Home'), family: calOf('Family'), holidays: calOf('Holidays') },
  };
}

/** account_info: `{ result }` without the envelope. */
export function plainResult(r: ToolResult): any {
  expect(r.isError).not.toBe(true);
  const doc = JSON.parse(textOf(r)) as Record<string, unknown>;
  expect(Object.keys(doc)).toEqual(['result']);
  return doc.result;
}

export function errorOf(r: ToolResult): { code: string; message: string; retryable: boolean; correlationId: string; [k: string]: unknown } {
  expect(r.isError, JSON.stringify(r)).toBe(true);
  const doc = JSON.parse(textOf(r)) as Record<string, unknown>;
  expect(Object.keys(doc)).toEqual(['error']);
  return doc.error as never;
}

/** Every string in a tree is sanitized: no C0/C1 controls (except \n, \t), no bidi/zero-width characters, no ⟦ ⟧. */
export function expectSanitized(v: unknown): void {
  // eslint-disable-next-line no-control-regex
  const bad = new RegExp('[\\u0000-\\u0008\\u000b-\\u001f\\u007f-\\u009f\\u200b-\\u200f\\u202a-\\u202e\\u2060-\\u2064\\u2066-\\u2069\\ufeff\\u27e6\\u27e7]');
  const walk = (x: unknown, path: string): void => {
    if (typeof x === 'string') {
      expect(bad.test(x), `unsanitized string at ${path}`).toBe(false);
    } else if (Array.isArray(x)) {
      x.forEach((y, i) => walk(y, `${path}[${i}]`));
    } else if (x !== null && typeof x === 'object') {
      for (const [k, y] of Object.entries(x)) walk(y, `${path}.${k}`);
    }
  };
  walk(v, 'result');
}

// ---------------------------------------------------------------------------------------------------------------------
// Console capture (provider, SDK and our logger all write to console.*)

export interface ConsoleCapture { lines: string[]; restore(): void }

export function captureConsole(): ConsoleCapture {
  const lines: string[] = [];
  const spies = (['log', 'info', 'warn', 'error', 'debug', 'trace'] as const).map((m) =>
    vi.spyOn(console, m).mockImplementation((...a: unknown[]) => {
      lines.push(`${m}: ${a.map((x) => (typeof x === 'string' ? x : x instanceof Error ? `${x.name}: ${x.message}\n${x.stack ?? ''}` : safeJson(x))).join(' ')}`);
    }));
  return { lines, restore: () => { for (const s of spies) s.mockRestore(); } };
}

function safeJson(x: unknown): string {
  try {
    return JSON.stringify(x) ?? String(x);
  } catch {
    return String(x);
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// The scripted providers: how the Worker under test reaches them
//
// The Worker's egress (src/core/egress.ts) is the only code that calls fetch() for provider traffic. Two egress instances run
// in a request: the one the call-deps seam builds for the tool layer (World.egressFor: its `fetch` is the world's `linked`
// directly), and the one the owner pages build with `makeDeps` (sign-in finish, remove-cleanup's Google revoke), whose final
// I/O call is the GLOBAL fetch. While `World.linked` is set, World.fetch replaces globalThis.fetch with a function that
// answers the four provider hosts from `linked` and passes everything else to the real fetch. No production seam is added.
// If workerd does not let a test replace globalThis.fetch, the equivalent is the pool's `fetchMock` from cloudflare:test.

const PROVIDER_HOSTS: ReadonlySet<string> = new Set(Object.values(LINKED_HOSTS));

/** S4: the hosts the web tool tests call (all example names); `elsewhere.example` is where a redirect points. */
export const WEB_HOSTS: ReadonlySet<string> = new Set(['api.example.com', 'tasks.example.org', 'elsewhere.example']);

/** Replaces globalThis.fetch (see above; S4: the web hosts too); returns the function that puts the real one back. */
function interceptProviderFetch(providers: typeof fetch | null, web: typeof fetch | null, password: World['providers']): () => void {
  const real = globalThis.fetch.bind(globalThis);
  const spy = vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
    const host = new URL(input instanceof Request ? input.url : String(input)).hostname;
    if (password?.hosts.has(host)) return password.fetch(input, init);
    if (providers !== null && PROVIDER_HOSTS.has(host)) return providers(input, init);
    return web !== null && WEB_HOSTS.has(host) ? web(input, init) : real(input, init);
  });
  return () => spy.mockRestore();
}

export const MS_APP_CLIENT = '11111111-aaaa-4aaa-8aaa-ffffffffffff';
export const MS_APP_SECRET = 'FAKE-ms-client-secret-e2e-canary-71Qz';
export const G_APP_CLIENT = '987654321-fakee2eclient.apps.googleusercontent.com';
export const G_APP_SECRET = 'FAKE-g-client-secret-e2e-canary-38Wx';
/** The strong sealing key the panel and the sign-in need (a fixture). */
export const E2E_LINK_KEY = 'e2e-link-key-Zx83-Qm1p-7Tv4-Hc2n-Rb9s-Wd6y-Kf5g';

/** The scripted identities of the end-to-end providers (all fixtures; the personal Microsoft one has Graph's 16-hex /me id). */
export const IDENTITIES = Object.freeze({
  msPersonal: { key: 'ms-personal', provider: 'microsoft', address: 'pat.personal@outlook.example', displayName: 'Pat Personal', tid: PERSONAL_TENANT,
    oid: '00000000-0000-0000-4a3b-2c1d0e9f8a7b', meId: '4a3b2c1d0e9f8a7b' },
  msWork: { key: 'ms-work', provider: 'microsoft', address: 'wanda.work@contoso.example', displayName: 'Wanda Work', tid: '22222222-3333-4444-5555-666666666666',
    oid: '77777777-8888-4999-8aaa-bbbbbbbbbbbb' },
  msOther: { key: 'ms-other', provider: 'microsoft', address: 'otto.other@contoso.example', displayName: 'Otto Other', tid: '22222222-3333-4444-5555-666666666666',
    oid: '88888888-9999-4aaa-8bbb-cccccccccccc' },
  gPersonal: { key: 'g-personal', provider: 'google', address: 'gina.personal@gmail.example', displayName: 'Gina Personal', sub: '101010101010101010101' },
  gWork: { key: 'g-work', provider: 'google', address: 'gus.work@corp.example', displayName: 'Gus Work', sub: '202020202020202020202', hd: 'corp.example' },
  gOther: { key: 'g-other', provider: 'google', address: 'olga.other@gmail.example', displayName: 'Olga Other', sub: '303030303030303030303' },
} as const);

/**
 * The scripted Microsoft and Google: sign-in side (token-server.ts), Graph and Gmail mailboxes, one `fetch` that dispatches
 * by host as the real hosts do, and the record of everything the product must never send. The apps are registered with
 * the redirect URI of this gateway.
 */
export class ProviderWorld {
  readonly violations = new Violations();
  readonly auth: ProviderAuth;
  readonly graph: GraphServer;
  readonly gmail: GmailServer;
  /** Every request of the four hosts, in order. */
  readonly requests: Recorded[] = [];

  constructor(o: { auth?: AuthOptions; graphPageSize?: number } = {}) {
    this.auth = new ProviderAuth(this.violations, o.auth);
    this.graph = new GraphServer(this.auth, this.violations, o.graphPageSize !== undefined ? { pageSize: o.graphPageSize } : {});
    this.gmail = new GmailServer(this.auth, this.violations);
    const redirectUri = `${ORIGIN}/owner/link/callback`;
    this.auth.registerApp({ provider: 'microsoft', clientId: MS_APP_CLIENT, secret: MS_APP_SECRET, redirectUri, audience: 'common' });
    this.auth.registerApp({ provider: 'google', clientId: G_APP_CLIENT, secret: G_APP_SECRET, redirectUri, audience: 'google' });
    for (const i of Object.values(IDENTITIES)) this.auth.addIdentity({ ...i });
  }

  readonly fetch: typeof fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    const raw = init?.body;
    const bytes = typeof raw === 'string' ? new TextEncoder().encode(raw) : raw instanceof Uint8Array ? raw : new Uint8Array(0);
    const r: Recorded = { method: init?.method ?? 'GET', url, headers: new Headers(init?.headers), body: new TextDecoder().decode(bytes), bytes };
    this.requests.push(r);
    if (url.protocol !== 'https:') this.violations.add('provider', `a request over ${url.protocol}`);
    if (url.hostname === 'graph.microsoft.com') return this.graph.fetch(r);
    if (url.hostname === 'gmail.googleapis.com') return this.gmail.fetch(r);
    if (this.auth.handles(url)) return this.auth.fetch(r);
    this.violations.add('provider', `a request to ${url.hostname}, which is no provider host`);
    return new Response('{}', { status: 404 });
  };

  /** Fails the test when any scripted server saw a request the product must never send. */
  assertClean(): void {
    this.violations.assertNone();
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// The panel and the sign-in, as the owner's browser drives them

export interface AppInput { provider: 'google' | 'microsoft'; label: string; clientId: string; secret: string; authority?: string }

/** Plans an edit on `page` and confirms it as the confirm page's form does: with the passkey when the plan asks for one. */
export async function applyEdit(owner: Owner, page: string, fields: Record<string, string>, o: { secret?: string } = {}): Promise<{ plan: PlanPage; res: Response }> {
  const plan = await planChange(owner.browser, page, fields);
  if (plan.res.status !== 200) throw new Error(`plan ${fields.edit ?? ''}: ${plan.res.status} ${plan.html.slice(0, 300)}`);
  const res = await confirmChange(owner.browser, plan, { auth: owner.auth, ...(o.secret !== undefined ? { secret: o.secret } : {}) });
  return { plan, res };
}

export const locationOf = (res: Response): string => (res.headers.get('Location') ?? '').replace(ORIGIN, '');

/** Enters a provider app on the panel (the secret typed twice, the passkey); returns its id. */
export async function enterApp(owner: Owner, a: AppInput): Promise<string> {
  const fields: Record<string, string> = {
    edit: 'app-put', app: '', provider: a.provider, label: a.label, clientId: a.clientId, secret: a.secret,
    ...(a.provider === 'microsoft' ? { authority: a.authority ?? 'common', tenant: '' } : {}),
  };
  const { plan, res } = await applyEdit(owner, '/owner/apps', fields, { secret: a.secret });
  if (res.status !== 303 || locationOf(res) !== '/owner/apps?notice=settings-applied') throw new Error(`app-put ${res.status} ${(await res.text()).slice(0, 300)}`);
  return plan.fields.app ?? '';
}

export interface AccountInput {
  label: string; app: string; loginHint?: string;
  /** Default: everything on. */
  read?: boolean; write?: boolean; send?: boolean; readOnly?: boolean; draftOnly?: boolean;
}
const b01 = (v: boolean | undefined, dflt: boolean): string => ((v ?? dflt) ? '1' : '0');

/** Adds an account on the panel (a widening change: the passkey); returns its id. */
export async function addPanelAccount(owner: Owner, a: AccountInput): Promise<string> {
  const { plan, res } = await applyEdit(owner, '/owner/account?new=1', {
    edit: 'account-add', label: a.label, app: a.app, loginHint: a.loginHint ?? '', enabled: '1', read: b01(a.read, true), write: b01(a.write, true),
    send: b01(a.send, true), readOnly: b01(a.readOnly, false), draftOnly: b01(a.draftOnly, false),
  });
  if (res.status !== 303 || locationOf(res) !== '/owner/accounts?notice=settings-applied') throw new Error(`account-add ${res.status} ${(await res.text()).slice(0, 300)}`);
  return plan.fields.account ?? '';
}

/** Sets an account's switches (a restricting change needs no passkey, a widening one the owner's). */
export async function setSwitches(owner: Owner, account: string, s: { enabled?: boolean; read?: boolean; write?: boolean; send?: boolean; readOnly?: boolean; draftOnly?: boolean }): Promise<Response> {
  const { res } = await applyEdit(owner, `/owner/account?id=${account}`, {
    edit: 'account-switches', account, enabled: b01(s.enabled, true), read: b01(s.read, true), write: b01(s.write, true), send: b01(s.send, true),
    readOnly: b01(s.readOnly, false), draftOnly: b01(s.draftOnly, false),
  });
  return res;
}

export interface SignInResult {
  /** The provider's redirect target the browser followed. */
  callback: string;
  /** The callback page (no session cookie: the session is SameSite=Strict). */
  page: Response;
  /** The finish answer (null when the callback already refused). */
  finish: Response | null;
}

/**
 * Signs `account` in: the owner's browser starts (303 to the provider), the scripted provider's consent answers, the browser
 * returns to the callback WITHOUT the session cookie (a fresh Browser), and the Finish form is posted WITH it. `consent` says
 * who signs in and what they tick; `mode` is the start route's (`full` | `readonly`).
 */
export async function signInAccount(w: World, owner: Owner, providers: ProviderWorld, account: string, consent: Consent, mode: 'full' | 'readonly' = 'full'): Promise<SignInResult> {
  const start = await owner.browser.get(`/owner/link/start?account=${account}&mode=${mode}`);
  if (start.status !== 303) throw new Error(`link/start ${start.status} ${(await start.text()).slice(0, 300)}`);
  const callback = await providers.auth.authorize(start.headers.get('Location') ?? '', consent);
  const page = await new Browser(w.auth).get(callback);
  const u = new URL(callback);
  const code = u.searchParams.get('code');
  const state = u.searchParams.get('state');
  if (page.status !== 200 || code === null || state === null) return { callback, page, finish: null };
  const html = await page.clone().text();
  const fields = formFieldsFor(html, '/owner/link/finish');
  if (fields.code !== code || fields.state !== state) throw new Error('the Finish form does not carry the code and state of the redirect');
  return { callback, page, finish: await owner.browser.postForm('/owner/link/finish', { code, state }) };
}

/** The notice query a successful sign-in lands with (`/owner/accounts?notice=signed-in&account=…&kind=…&grant=…`). */
export function signedInNotice(res: Response | null): { account: string; kind: string; grant: string } | null {
  if (res === null || res.status !== 303) return null;
  const u = new URL(res.headers.get('Location') ?? '', ORIGIN);
  if (u.pathname !== '/owner/accounts' || u.searchParams.get('notice') !== 'signed-in') return null;
  return { account: u.searchParams.get('account') ?? '', kind: u.searchParams.get('kind') ?? '', grant: u.searchParams.get('grant') ?? '' };
}

/** Removes an account on the panel and runs the clean-up (revoke at Google, then purge); returns the clean-up page's text. */
export async function removePanelAccount(owner: Owner, account: string): Promise<{ removed: Response; cleanup: Response; page: string }> {
  const { res: removed } = await applyEdit(owner, `/owner/account?id=${account}`, { edit: 'account-remove', account });
  if (removed.status !== 200) throw new Error(`account-remove ${removed.status}`);
  const html = await removed.text();
  const fields = formFieldsFor(html, '/owner/account/remove-cleanup');
  const cleanup = await owner.browser.postForm('/owner/account/remove-cleanup', fields);
  return { removed, cleanup, page: unescapeHtml(await cleanup.text()) };
}

/** Undoes revision `rev` of the settings change log (a restoring change that lets Claude do more needs the passkey). */
export async function undoRevision(owner: Owner, rev: number): Promise<Response> {
  const { res } = await applyEdit(owner, '/owner/changes', { edit: 'undo', rev: String(rev) });
  return res;
}

/** The text of an owner page (for assertions). */
export async function pageText(owner: Owner, path: string): Promise<string> {
  return unescapeHtml(await ownerHtml(owner.browser, path));
}

/** Pins crypto.randomUUID for one mail call (Message-ID); restore with the returned function. */
export function pinUuid(uuid: string): () => void {
  const spy = vi.spyOn(crypto, 'randomUUID').mockReturnValue(uuid as ReturnType<Crypto['randomUUID']>);
  return () => spy.mockRestore();
}

// ---------------------------------------------------------------------------------------------------------------------
// S4: web tools, defined on the panel as the owner's browser does

/**
 * Defines a web tool on the panel (the editor's form, the check page, the passkey; a key typed once on each). `fields` are
 * the form's fields that differ from an unkeyed GET tool switched on. Returns the new tool's id and the check page.
 */
export async function addWebTool(owner: Owner, fields: Record<string, string>, key?: string): Promise<{ id: string; plan: PlanPage }> {
  const page = '/owner/web-tool?new=1';
  const id = formFieldsFor(await ownerHtml(owner.browser, page), '/owner/settings/plan').id ?? '';
  const form: Record<string, string> = {
    edit: 'web-put', id, create: '1', method: 'GET', effect: '', body: '', auth: 'none', authUsername: '', authHeader: '', authQuery: '',
    dailyLimit: '100', perMinute: '', maxChars: '', enabled: '1', ...fields, ...(key !== undefined ? { secret: key } : {}),
  };
  const { plan, res } = await applyEdit(owner, page, form, key !== undefined ? { secret: key } : {});
  if (res.status !== 303 || !locationOf(res).startsWith('/owner/web-tools?notice=settings-applied')) {
    throw new Error(`web-put ${res.status} ${(await res.text()).slice(0, 600)}`);
  }
  return { id, plan };
}

/** The form fields of one text argument `key`. */
export function webTextArg(key: string, description: string, over: { required?: boolean; maxLength?: string } = {}): Record<string, string> {
  return {
    [`arg.${key}.type`]: 'text', [`arg.${key}.required`]: (over.required ?? true) ? '1' : '', [`arg.${key}.description`]: description,
    [`arg.${key}.maxLength`]: over.maxLength ?? '', [`arg.${key}.format`]: 'any',
  };
}

/** Switches a web tool on or off; switching off asks no passkey. */
export async function switchWebTool(owner: Owner, id: string, on: boolean): Promise<{ plan: PlanPage; res: Response }> {
  return applyEdit(owner, `/owner/web-tool?id=${id}`, { edit: 'web-switch', id, on: on ? '1' : '0' });
}

// ---------------------------------------------------------------------------------------------------------------------
// S5b: the settings file, downloaded and restored as the owner's browser does it

/** GET /owner/settings/download with the owner's cookie; `headers` adds what a browser would send with it. */
export async function downloadSettings(owner: Owner, headers: Record<string, string> = {}): Promise<Response> {
  return owner.browser.get('/owner/settings/download', headers);
}

/** A multipart form as a browser posts it: text fields, and optionally a chosen file. */
export async function postMultipart(w: World, owner: Owner, path: string, fields: Record<string, string>, file?: string): Promise<Response> {
  const form = new FormData();
  for (const [k, v] of Object.entries(fields)) form.append(k, v);
  if (file !== undefined) form.append('file', new Blob([file]), 'settings.json');
  const headers = new Headers({ Origin: ORIGIN });
  if (owner.browser.cookies.size > 0) headers.set('Cookie', owner.browser.cookieHeader());
  const res = await w.send(new Request(ORIGIN + path, { method: 'POST', headers, body: form }), { ip: OWNER_IP });
  owner.browser.absorb(res);
  return res;
}

export interface RestorePage {
  res: Response; html: string;
  /** The confirm form's hidden fields, the file among them. Empty when the answer is not a check page. */
  fields: Record<string, string>;
  stepUp: PlanPage['stepUp'];
}

export async function readRestorePage(res: Response): Promise<RestorePage> {
  const html = await res.text();
  const form = /<form method="post" action="\/owner\/settings\/restore\/apply" enctype="multipart\/form-data" id="confirm-change"([^>]*)>([\s\S]*?)<\/form>/.exec(html);
  const fields: Record<string, string> = {};
  for (const m of (form?.[2] ?? '').matchAll(/<input type="hidden" name="([^"]*)" value="([^"]*)">/g)) fields[unescapeHtml(m[1] ?? '')] = unescapeHtml(m[2] ?? '');
  const attr = /data-stepup="([^"]*)"/.exec(form?.[1] ?? '')?.[1];
  return { res, html, fields, stepUp: attr === undefined ? null : JSON.parse(unescapeHtml(attr)) as PlanPage['stepUp'] };
}

/** Uploads `file` on the Settings page ("Check this file"). */
export async function uploadSettings(w: World, owner: Owner, file: string): Promise<RestorePage> {
  const html = await ownerHtml(owner.browser, '/owner/settings');
  return readRestorePage(await postMultipart(w, owner, '/owner/settings/restore', { csrf: csrfFrom(html), at: actionTokenFrom(html) }, file));
}

/** "Confirm with passkey and restore". `passkey: false` posts the form without the answer; `file` swaps the carried file. */
export async function confirmRestore(w: World, owner: Owner, p: RestorePage, o: { passkey?: boolean; file?: string } = {}): Promise<Response> {
  const fields: Record<string, string> = { ...p.fields, ...(o.file !== undefined ? { file: o.file } : {}) };
  if (o.passkey !== false && p.stepUp !== null) {
    fields.stepup = JSON.stringify({ challenge: p.stepUp.challenge, assertion: await owner.auth.assert(p.stepUp) });
  }
  return postMultipart(w, owner, '/owner/settings/restore/apply', fields);
}
