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
import type { FakeLinked } from '../fakes/fake-linked';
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
  ANTHROPIC_IP, approveFlow, connectedOwner, exchangeCode, SETUP_TOKEN, type Harness as AuthHarness, type Owner, type Tokens,
} from '../unit/auth/helpers';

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
  /** When set, the linked work-account providers (Microsoft, Google) answer here; everything else goes to the fake iCloud. */
  linked: FakeLinked | null = null;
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
      return this.connector.connect(addr, opts);
    };
    const linkedHosts = new Set(Object.values(LINKED_HOSTS));
    const fetchImpl: typeof fetch = (input, init) => {
      const host = new URL(input instanceof Request ? input.url : String(input)).hostname;
      return this.linked !== null && linkedHosts.has(host) ? this.linked.fetch(input, init) : this.dav.fetch(input, init);
    };
    const real = createEgress(deps.env, deps.cfg, { fetch: fetchImpl, connect });
    return {
      openTcp: (service, timeoutMs) => { this.egressCalls.push({ kind: 'tcp', detail: service }); return real.openTcp(service, timeoutMs); },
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
    const res = await handler(req, env === undefined ? this.env : { ...this.env, ...env }, ctx);
    await waitOnExecutionContext(ctx);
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

/** Pins crypto.randomUUID for one mail call (Message-ID); restore with the returned function. */
export function pinUuid(uuid: string): () => void {
  const spy = vi.spyOn(crypto, 'randomUUID').mockReturnValue(uuid as ReturnType<Crypto['randomUUID']>);
  return () => spy.mockRestore();
}
