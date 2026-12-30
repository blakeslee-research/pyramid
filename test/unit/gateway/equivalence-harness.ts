// Recording harness for the D3 equivalence golden (GATEWAY-P4b plan §6; used only by equivalence.test.ts).
//
// A scenario drives the REAL tool path — createMcpApiHandler → SDK → buildServer → the tool → the real registry and the
// real mail / calendar / contacts / Graph / Gmail services → the REAL egress — over the existing fakes: FakeState
// behind a recording proxy, ScriptedConnector transcripts for IMAP and SMTP, FakeDav for CalDAV/CardDAV and FakeLinked
// for Microsoft and Google. It records ONE ordered event list that interleaves:
//   do <method> <JSON args>                      every Durable Object call, at call time (method name and arguments)
//   egress openTcp <service>                     every Egress call: the primitive and its target
//   egress davFetch <service> <METHOD> <url> <caller headers> body=…
//   egress linkedFetch <target> <path> bearer=… form=…
//   wire connect <host>:<port> <secureTransport> what reached the socket layer (the pinned target)
//   imap> / smtp> <line>                         every command line the client wrote on the connection, in order
//   imap+ / smtp+ …                               the rest of a command line after a literal
//   smtp starttls                                 the TLS upgrade
//   wire fetch <METHOD> <url> auth=… body=…       what reached the HTTP layer (after redirects, with the credential)
// and, per tool call, the tool-visible result (the rendered CallToolResult: isError and the parsed JSON text).
// Setup (seeding the fakes, priming caches, linking) happens before recording starts and is not part of the golden.
//
// NORMALISATION (the complete list; nothing else is rewritten). Every rule replaces a value that is random per run or
// is a credential; everything a later change could legitimately or accidentally alter — quota keys, lease kinds, cache
// keys, collection paths, method names, argument order, circuit arguments, URLs, headers, command lines — is kept
// verbatim.
//   N1 credentials → placeholders derived from the canaries, by EXACT value only (any other value stays raw and shows
//      up as a difference): the Apple app password; the SASL PLAIN / AUTH PLAIN blobs of the expected login names; the
//      DAV Basic header of the expected DAV user; the circuit fingerprint sha256('fp1:'+password)[0:16]; the two OAuth
//      client secrets; the link sealing key; the fake providers' refresh and access tokens (numbered as issued; `m365-…` /
//      `gmail-…`, and since S2 also `ms-…` / `g-…`, both written as the recorded `<m365 …>` / `<gmail …>`).
//   N2 lease holders `<cid>.<12 random chars>` → `<holder#n>`, numbered by first appearance in the scenario (so an
//      acquire and its release still have to name the same holder).
//   N3 the per-response envelope nonce (8 random chars) → `<nonce>` in tool results.
//   N4 sealed refresh tokens `s1.<iv>.<ciphertext>` (random IV) → `<sealed#n>`; link ids (random) → `<linkId:<provider>>`.
//   N5 message bodies are summarised, not hidden: an IMAP literal or SMTP DATA body over 96 bytes, and every HTTP body
//      but a token form, is written as `<N bytes sha256:<first 16 hex>>` (exact: one changed byte changes the digest).
// Determinism without normalisation: a fixed correlation id, a FakeClock for the services and the state, and a pinned
// crypto.randomUUID (Message-IDs, event UIDs, card names). Timeouts and deadlines are not recorded (time-dependent).
//
// RUN 2 S2. (a) The /mcp handler reads the stored settings once per request (loadSettings: `settingsGet`), above the tool.
// That read is NOT part of the golden: it is the declared, counted rule D-S2-SETTINGS, enforced HERE for every recording
// (record() throws otherwise) and reported in Recording.settingsReads: exactly one `do settingsGet [n]` per recorded tool
// call, the FIRST event of that call, with n = -1 on the first call of a scenario (the isolate's settings cache is reset at
// every record start) and the stored head's revision on every later call (0 for an empty document); the same with
// PANEL_SETTINGS=off, where the read stays because the mail filter survives that switch. It is removed from `events`; any other new event still shows as a difference. (b) env.STATE reaches
// the same recorded FakeState, so the secrets broker's `secretGet` of a panel app's client secret (called by the egress,
// through getState(env)) is recorded like every other Durable Object call.
import { vi } from 'vitest';
import { __setEntriesForTest } from '../../../src/gateway/tools';
import type { Config } from '../../../src/core/config';
import { parseConfig } from '../../../src/core/config';
import type { AppDeps, RequestScope } from '../../../src/core/context';
import { sha256Hex } from '../../../src/core/crypto';
import { createEgress, type ConnectFn, type Egress } from '../../../src/core/egress';
import type { Env } from '../../../src/core/env';
import type { BridgeStateApi } from '../../../src/core/state';
import { forgetAccessTokens } from '../../../src/gateway/oauth/access';
import { createMcpApiHandler } from '../../../src/mcp/handler';
import { ENVELOPE_KEY } from '../../../src/mcp/render';
import { resetSettingsCache } from '../../../src/settings/store';
import type { FakeDav } from '../../fakes/fake-dav';
import { GMAIL_SECRET, LINK_KEY, M365_SECRET, type FakeLinked } from '../../fakes/fake-linked';
import { FakeClock, FakeState } from '../../fakes/fake-state';
import { ScriptedConnector, ScriptedTransport, type ScriptStep } from '../../fakes/scripted-transport';
import { captureLogger, fakeRateLimit, TEST_PASSWORD } from '../../fakes/test-deps';
import { CLIENT_ID, goodCtx, modernRequest, readRpc } from '../mcp/helpers';

/** The correlation id of every recorded call (lease holders and audit rows carry it). */
export const EQ_CID = 'cid-equivalence-01';
/** Message-IDs, event UIDs and new card names draw this UUID. */
export const EQ_UUID = '0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d';

// ---------------------------------------------------------------------------------------------------------------------
// The recording

/** One recorded event before normalisation: a line, or a body to summarise (N5). */
type RawEvent = string | { prefix: string; body: Uint8Array | string; raw?: boolean };

export interface ToolOutcome { tool: string; isError: boolean; result: unknown }
export interface Recording {
  events: string[];
  results: ToolOutcome[];
  /** D-S2-SETTINGS: the settings reads removed from `events`, one per recorded tool call, in call order (see the header). */
  settingsReads: string[];
}

/** D-S2-SETTINGS: the one settings read the handler makes per call (`n`: -1 cold, else the known revision). */
export const settingsReadLine = (n: number): string => `do settingsGet ${JSON.stringify([n])}`;

const latin1 = (b: Uint8Array): string => { let s = ''; for (const x of b) s += String.fromCharCode(x); return s; };
const utf8 = new TextEncoder();

/** Splits one connection's client bytes into command lines, IMAP literals and SMTP DATA bodies, as they are written. */
class ClientStream {
  private buf = '';
  private literal = 0;
  private literalBuf = '';
  private continuation = false;
  private inData = false;

  constructor(private readonly proto: 'imap' | 'smtp', private readonly out: RawEvent[]) {}

  feed(chunk: Uint8Array): void {
    this.buf += latin1(chunk);
    for (;;) {
      if (this.literal > 0) {
        const take = this.buf.slice(0, this.literal);
        this.literalBuf += take;
        this.buf = this.buf.slice(take.length);
        this.literal -= take.length;
        if (this.literal > 0) return;
        this.out.push({ prefix: `${this.proto} literal`, body: Uint8Array.from(this.literalBuf, (c) => c.charCodeAt(0)) });
        this.literalBuf = '';
        this.continuation = true;
        continue;
      }
      if (this.inData) {
        const end = this.buf.indexOf('\r\n.\r\n');
        if (end < 0) return;
        this.out.push({ prefix: `${this.proto} data`, body: Uint8Array.from(this.buf.slice(0, end + 5), (c) => c.charCodeAt(0)) });
        this.buf = this.buf.slice(end + 5);
        this.inData = false;
        continue;
      }
      const nl = this.buf.indexOf('\r\n');
      if (nl < 0) return;
      const line = this.buf.slice(0, nl);
      this.buf = this.buf.slice(nl + 2);
      this.out.push(`${this.proto}${this.continuation ? '+' : '>'} ${line}`);
      this.continuation = false;
      const lit = /\{(\d+)\+?\}$/.exec(line);
      if (lit !== null) this.literal = Number(lit[1]);
      if (this.proto === 'smtp' && line.toUpperCase() === 'DATA') this.inData = true;
    }
  }

  /** Bytes the client wrote that never formed a complete line (recorded so a truncated write is visible). */
  flush(): void {
    if (this.buf.length > 0 || this.literalBuf.length > 0) this.out.push({ prefix: `${this.proto} partial`, body: this.literalBuf + this.buf, raw: true });
    this.buf = '';
    this.literalBuf = '';
  }
}

type TransportProto = { onClientWrite(seg: unknown, chunk: Uint8Array): void; onStartTls(seg: unknown): unknown };

/** The recorder of one scenario; `active` is false during setup. */
export class Recorder {
  active = false;
  readonly raw: RawEvent[] = [];
  readonly results: ToolOutcome[] = [];
  /** Index into `raw` where each recorded tool call starts (D-S2-SETTINGS). */
  readonly callStarts: number[] = [];
  private readonly streams = new Map<ScriptedTransport, ClientStream>();
  private readonly protoOf = new Map<ScriptedTransport, 'imap' | 'smtp'>();

  push(e: RawEvent): void { if (this.active) this.raw.push(e); }

  /** The Durable Object behind a recording proxy: every method call is recorded with its arguments, at call time. */
  state(fake: FakeState): BridgeStateApi {
    return new Proxy(fake, {
      get: (t, p) => {
        const v: unknown = Reflect.get(t, p, t);
        if (typeof v !== 'function' || typeof p !== 'string') return v;
        return (...args: unknown[]) => {
          this.push(`do ${p} ${JSON.stringify(args)}`);
          return (v as (...a: unknown[]) => unknown).apply(t, args);
        };
      },
    }) as unknown as BridgeStateApi;
  }

  /** The egress interface, recorded (the primitive and its target; timeouts are time-dependent and left out). */
  egress(real: Egress): Egress {
    return {
      openTcp: (service, timeoutMs) => { this.push(`egress openTcp ${service}`); return real.openTcp(service, timeoutMs); },
      davFetch: (req) => {
        this.push(`egress davFetch ${req.service} ${req.method} ${req.url} ${JSON.stringify(req.headers ?? {})} max=${req.maxResponseBytes}`);
        if (req.body !== undefined) this.push({ prefix: 'egress davFetch body', body: req.body });
        return real.davFetch(req);
      },
      linkedFetch: (req) => {
        const form = req.form === undefined ? '' : ` form=${JSON.stringify(req.form)}`;
        const bearer = req.bearer === undefined ? '' : ` bearer=${req.bearer}`;
        this.push(`egress linkedFetch ${req.target} ${req.path}${bearer}${form} max=${req.maxResponseBytes}`);
        return real.linkedFetch(req);
      },
    };
  }

  /** The socket layer: the pinned target of every connection, then (via the transport hooks) what the client wrote. */
  connect(connector: ScriptedConnector): ConnectFn {
    return (addr, opts) => {
      this.push(`wire connect ${addr.hostname}:${addr.port} ${opts.secureTransport}`);
      const t = connector.connect(addr, opts) as ScriptedTransport;
      this.protoOf.set(t, addr.hostname.startsWith('smtp') ? 'smtp' : 'imap');
      return t;
    };
  }

  /** The HTTP layer: method, final URL (each redirect hop is its own fetch), the credential and the body. */
  fetch(route: (url: URL) => typeof fetch): typeof fetch {
    return async (input, init) => {
      const url = new URL(input instanceof Request ? input.url : String(input));
      const headers = new Headers(init?.headers);
      const auth = headers.get('authorization');
      const ctype = headers.get('content-type');
      const extra = [...headers.entries()].filter(([k]) => k !== 'authorization').map(([k, v]) => `${k}: ${v}`).sort();
      this.push(`wire fetch ${init?.method ?? 'GET'} ${url.href} auth=${auth ?? '-'} ${JSON.stringify(extra)}`);
      const body = init?.body;
      if (typeof body === 'string' && body.length > 0) {
        this.push({ prefix: 'wire fetch body', body, raw: ctype === 'application/x-www-form-urlencoded' });
      }
      return route(url)(input, init);
    };
  }

  /** Installs the client-write and STARTTLS hooks on ScriptedTransport; returns the uninstaller. */
  hookTransports(): () => void {
    const proto = ScriptedTransport.prototype as unknown as TransportProto;
    const { onClientWrite, onStartTls } = proto;
    const self = this;
    proto.onClientWrite = function (this: ScriptedTransport, seg: unknown, chunk: Uint8Array): void {
      if (self.active) {
        let s = self.streams.get(this);
        if (s === undefined) {
          s = new ClientStream(self.protoOf.get(this) ?? 'imap', self.raw);
          self.streams.set(this, s);
        }
        s.feed(chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk as ArrayBuffer));
      }
      return onClientWrite.call(this, seg, chunk);
    };
    proto.onStartTls = function (this: ScriptedTransport, seg: unknown): unknown {
      self.push(`${self.protoOf.get(this) ?? 'imap'} starttls`);
      return onStartTls.call(this, seg);
    };
    return () => {
      proto.onClientWrite = onClientWrite;
      proto.onStartTls = onStartTls;
      for (const s of this.streams.values()) s.flush();
    };
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// Normalisation (see the list at the top)

function b64(s: string): string {
  const bytes = utf8.encode(s);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

/** N1: exact credential values → placeholders, longest first. */
export async function credentialTable(cfg: Config): Promise<[string, string][]> {
  const pw = TEST_PASSWORD;
  const t: [string, string][] = [];
  const users = new Set<string>();
  if (cfg.mail !== null) { users.add(cfg.mail.imapUser); users.add(cfg.mail.smtpUser); }
  for (const u of users) t.push([b64(`\u0000${u}\u0000${pw}`), `<PLAIN ${u}:APPLE_APP_PASSWORD>`]);
  if (cfg.dav !== null) t.push([b64(`${cfg.dav.user}:${pw}`), `<BASIC ${cfg.dav.user}:APPLE_APP_PASSWORD>`]);
  t.push([(await sha256Hex(`fp1:${pw}`)).slice(0, 16), '<FP fp1:APPLE_APP_PASSWORD>']);
  t.push([pw, '<APPLE_APP_PASSWORD>'], [M365_SECRET, '<M365_CLIENT_SECRET>'], [GMAIL_SECRET, '<GMAIL_CLIENT_SECRET>'], [LINK_KEY, '<LINKED_TOKEN_KEY>']);
  return t.sort((a, b) => b[0].length - a[0].length);
}

/** Every form of a canary that must never remain in a normalised recording. */
export function canaryForms(cfg: Config): string[] {
  const pw = TEST_PASSWORD;
  const out = [pw, b64(pw), M365_SECRET, GMAIL_SECRET, LINK_KEY, 'refresh-0', 'access-0'];
  if (cfg.mail !== null) out.push(b64(`\u0000${cfg.mail.imapUser}\u0000${pw}`), b64(`\u0000${cfg.mail.smtpUser}\u0000${pw}`));
  if (cfg.dav !== null) out.push(b64(`${cfg.dav.user}:${pw}`));
  return out;
}

class Normaliser {
  private readonly holders = new Map<string, string>();
  private readonly sealed = new Map<string, string>();

  constructor(private readonly creds: [string, string][], private readonly linkIds: Map<string, string>, private readonly cid: string) {}

  text(s: string): string {
    let out = s;
    for (const [value, placeholder] of this.creds) out = out.split(value).join(placeholder);
    // The fake providers' tokens, numbered as the fake issued them (N1).
    out = out.replace(/\b(m365|gmail)-(refresh|access)-0*(\d+)\b/g, (_m, p: string, k: string, n: string) => `<${p} ${k} token ${n}>`);
    // The same tokens under the provider names the S2 fakes may use (`ms-…` Microsoft, `g-…` Google), mapped to the recorded names.
    out = out.replace(/\b(ms|g)-(refresh|access)-0*(\d+)\b/g, (_m, p: string, k: string, n: string) => `<${p === 'ms' ? 'm365' : 'gmail'} ${k} token ${n}>`);
    for (const [id, placeholder] of this.linkIds) out = out.split(id).join(placeholder);
    const esc = this.cid.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    out = out.replace(new RegExp(`${esc}\\.[A-Za-z0-9_-]{12}`, 'g'), (h) => {
      if (!this.holders.has(h)) this.holders.set(h, `<holder#${this.holders.size + 1}>`);
      return this.holders.get(h)!;
    });
    out = out.replace(/\bs1\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]{24,}/g, (v) => {
      if (!this.sealed.has(v)) this.sealed.set(v, `<sealed#${this.sealed.size + 1}>`);
      return this.sealed.get(v)!;
    });
    return out;
  }

  async event(e: RawEvent): Promise<string> {
    if (typeof e === 'string') return this.text(e);
    const bytes = typeof e.body === 'string' ? utf8.encode(e.body) : e.body;
    if (e.raw === true || bytes.byteLength <= 96) {
      const shown = typeof e.body === 'string' ? e.body : new TextDecoder('utf-8').decode(e.body);
      return this.text(`${e.prefix} ${JSON.stringify(shown)}`);
    }
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    const hex = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('').slice(0, 16);
    return this.text(`${e.prefix} <${bytes.byteLength} bytes sha256:${hex}>`);
  }

  /** N3 plus N1/N2/N4 inside a tool result (walks the parsed JSON). */
  result(v: unknown, nonce: string | null): unknown {
    if (typeof v === 'string') {
      const s = nonce === null ? v : v.split(nonce).join('<nonce>');
      return this.text(s);
    }
    if (Array.isArray(v)) return v.map((x) => this.result(x, nonce));
    if (v !== null && typeof v === 'object') {
      return Object.fromEntries(Object.entries(v).map(([k, x]) => [this.text(k), this.result(x, nonce)]));
    }
    return v;
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// A world per scenario

export interface WorldOptions {
  env?: Partial<Env>;
  dav?: FakeDav;
  linked?: FakeLinked;
  scripts?: (ScriptStep[] | { openError: true })[];
}

export interface World {
  readonly env: Env; readonly cfg: Config; readonly deps: AppDeps;
  readonly fake: FakeState; readonly clock: FakeClock; readonly connector: ScriptedConnector;
  readonly dav: FakeDav | null; readonly linked: FakeLinked | null;
  /** One tools/call through the real MCP handler; its outcome is recorded when recording. */
  call(tool: string, args?: Record<string, unknown>): Promise<ToolOutcome>;
  /** Run 2 S2: one tools/list through the real MCP handler (not recorded): the listed tools as the client receives them. */
  list(): Promise<unknown>;
}

export interface Scenario {
  /** Stable name: the golden's key. */
  name: string;
  /** What it covers (kept in the golden for readers). */
  covers: string;
  world: () => WorldOptions | Promise<WorldOptions>;
  /** Seeding before recording (state, fakes, linking). */
  setup?: (w: World) => Promise<void> | void;
  /** The recorded tool calls. */
  run: (w: World) => Promise<void>;
}

function unusedBinding<T>(name: string): T {
  return new Proxy({}, { get: (_t, p) => { if (p === 'then') return undefined; throw new Error(`equivalence: binding ${name} unused (.${String(p)})`); } }) as T;
}

const noFetch = (url: URL): typeof fetch => async () => { throw new Error(`equivalence: unexpected fetch to ${url.href}`); };

/** Records one scenario from a fresh world. Throws if a script was not consumed exactly. */
export async function record(s: Scenario, testVars: Readonly<Partial<Env>>): Promise<Recording> {
  __setEntriesForTest(null);
  forgetAccessTokens();
  resetSettingsCache();
  const o = await s.world();
  const rec = new Recorder();
  const clock = new FakeClock();
  const fake = new FakeState({ now: clock.now });
  // Run 2 S2: getState(env) (the secrets broker) reaches the same FakeState, through the recording proxy.
  const recordedState = rec.state(fake);
  const stateNs = { idFromName: () => ({}), get: () => recordedState } as unknown as Env['STATE'];
  const env: Env = {
    OAUTH_KV: unusedBinding<KVNamespace>('OAUTH_KV'), STATE: stateNs,
    RL_MCP: fakeRateLimit(), RL_AUTH: fakeRateLimit(), ...testVars, ...o.env,
  } as Env;
  const cfg = parseConfig(env);
  const connector = new ScriptedConnector(o.scripts ?? []);
  const dav = o.dav ?? null;
  const linked = o.linked ?? null;
  const linkedHosts = new Set(['login.microsoftonline.com', 'oauth2.googleapis.com', 'graph.microsoft.com', 'gmail.googleapis.com']);
  const route = (url: URL): typeof fetch => (linkedHosts.has(url.hostname)
    ? linked?.fetch ?? noFetch(url)
    : dav?.fetch ?? noFetch(url));
  const real = createEgress(env, cfg, { fetch: rec.fetch(route), connect: rec.connect(connector) });
  const { log } = captureLogger();
  const deps: AppDeps = { env, cfg, log, state: recordedState, egress: rec.egress(real), now: clock.now };
  const uuid = vi.spyOn(crypto, 'randomUUID').mockReturnValue(EQ_UUID as ReturnType<Crypto['randomUUID']>);
  const unhook = rec.hookTransports();
  const scopeNow = (): RequestScope => ({
    correlationId: EQ_CID, startedAt: clock.now(), clientIp: '160.79.104.10',
    control: { killSwitch: false, circuit: { open: false, consecutiveFailures: 0, openedAt: null }, oauthClientId: CLIENT_ID, hasCredentials: true, connectArmedUntil: null },
  });
  const world: World = {
    env, cfg, deps, fake, clock, connector, dav, linked,
    async list() {
      const { body, headers } = modernRequest('tools/list', {});
      const req = new Request('https://bridge.test/mcp', {
        method: 'POST', body: JSON.stringify(body),
        headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', ...headers },
      });
      const handler = createMcpApiHandler(deps, scopeNow());
      const res = await handler.fetch(req as Parameters<typeof handler.fetch>[0], env, goodCtx() as unknown as ExecutionContext);
      const msg = await readRpc(null, res);
      if (msg.error !== undefined) throw new Error(`equivalence: JSON-RPC error for tools/list: ${JSON.stringify(msg.error)}`);
      return msg.result;
    },
    async call(tool, args = {}) {
      const scope = scopeNow();
      if (rec.active) rec.callStarts.push(rec.raw.length);
      const { body, headers } = modernRequest('tools/call', { name: tool, arguments: args });
      const req = new Request('https://bridge.test/mcp', {
        method: 'POST', body: JSON.stringify(body),
        headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', ...headers },
      });
      const handler = createMcpApiHandler(deps, scope);
      const res = await handler.fetch(req as Parameters<typeof handler.fetch>[0], env, goodCtx() as unknown as ExecutionContext);
      const msg = await readRpc(null, res);
      if (msg.error !== undefined) throw new Error(`equivalence: JSON-RPC error for ${tool}: ${JSON.stringify(msg.error)}`);
      const r = msg.result as { content: { type: string; text: string }[]; isError?: boolean };
      const text = r.content.map((c) => c.text).join('');
      let parsed: unknown;
      try { parsed = JSON.parse(text); } catch { parsed = text; }
      const outcome: ToolOutcome = { tool, isError: r.isError === true, result: parsed };
      if (rec.active) rec.results.push(outcome);
      return outcome;
    },
  };
  let headRev = 0;
  try {
    await s.setup?.(world);
    // The stored head's revision (D-S2-SETTINGS: the argument of every settings read after the first). Read directly, not recorded.
    headRev = (await fake.settingsGet(-1)).rev;
    resetSettingsCache();
    rec.active = true;
    await s.run(world);
    rec.active = false;
  } finally {
    unhook();
    uuid.mockRestore();
    forgetAccessTokens();
    resetSettingsCache();
  }
  connector.assertDone();

  // D-S2-SETTINGS (see the header): exactly one settings read per recorded call, its first event, with the expected argument.
  // The same with PANEL_SETTINGS=off: the mail filter survives that switch, so the handler has to read the stored document
  // to know whether there is one. Removed from the events; a read anywhere else is left in place (and shows as a difference).
  const drop = new Set<number>();
  const settingsReads: string[] = [];
  rec.callStarts.forEach((at, i) => {
    const want = settingsReadLine(i === 0 ? -1 : headRev);
    const got = rec.raw[at];
    if (got !== want) throw new Error(`equivalence: D-S2-SETTINGS: call ${i} of ${s.name} must start with ${want}, found ${typeof got === 'string' ? got : '(a body or nothing)'}`);
    drop.add(at);
    settingsReads.push(want);
  });
  const settingsLeft = rec.raw.filter((e, i) => !drop.has(i) && typeof e === 'string' && e.startsWith('do settingsGet ')).length;
  if (settingsLeft > 0) throw new Error(`equivalence: D-S2-SETTINGS: ${settingsLeft} settings read(s) outside the call boundaries in ${s.name}`);

  // Normalise.
  const linkIds = new Map<string, string>();
  for (const [p, r] of fake.linked) linkIds.set(r.linkId, `<linkId:${p}>`);
  for (const [a, r] of fake.links) linkIds.set(r.linkId, `<linkId:${a}>`);
  const n = new Normaliser(await credentialTable(cfg), linkIds, EQ_CID);
  const events: string[] = [];
  for (const [i, e] of rec.raw.entries()) if (!drop.has(i)) events.push(await n.event(e));
  const results = rec.results.map((r) => {
    const doc = r.result as Record<string, unknown> | null;
    const nonce = doc !== null && typeof doc === 'object' && typeof doc[ENVELOPE_KEY] === 'string' ? doc[ENVELOPE_KEY] as string : null;
    return { ...r, result: n.result(r.result, nonce) };
  });
  return { events, results, settingsReads };
}
