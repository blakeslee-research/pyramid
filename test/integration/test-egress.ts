// Test-only egress / dependency assembly for the protocol integration tests (DESIGN §10.4). Lives under test/ and is
// never importable from src/.
//
// The real egress (src/core/egress.ts) imports `cloudflare:sockets`, which Node cannot load, so — exactly like the
// design says — the integration tests use an `Egress` implemented over Node: `openTcp` goes through node-transport.ts
// to the local Dovecot / submission servers, `davFetch` goes over Node `fetch` to the local Radicale. The product
// code (ImapClient, SmtpClient, DavClient, discovery, the services) only sees the `Egress` interface and runs unmodified;
// src/ imports of the egress module are type-only. Nothing in src/ is touched and no production path gains a bypass.
//
// To keep the production pin visible to the tests, `davFetch` re-implements the egress's validation (https only, host
// must match the iCloud DAV pattern, header allowlist, redirect re-validation, response-size cap) and then
// TRANSLATES the pretend iCloud host (caldav.icloud.com / contacts.icloud.com, any pNN- prefix) to the local Radicale.
// The product therefore keeps talking to "https://caldav.icloud.com/…" URLs and `finalUrl`s, and a client that tried a
// different host would fail here just as it does in production.
//
// S5a: a request that carries a `login` (an account at another provider) is held to that login's own hosts instead, and the
// pretend provider host (dav.example.net, createProviderContext) is translated to the same local Radicale. That is the
// GENERIC caldav and carddav connectors against a server with its own path shapes.
import { existsSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseConfig, passwordLoginOf, withSettings, type Config } from '../../src/core/config';
import type { AppDeps, RequestScope, ServiceContext } from '../../src/core/context';
import type { ConnectFn, DavHttpRequest, DavHttpResponse, DavService, Egress, TcpService } from '../../src/core/egress';
import type { Env } from '../../src/core/env';
import { BridgeError } from '../../src/core/errors';
import { createLogger, type Logger } from '../../src/core/log';
import type { ByteTransport } from '../../src/core/transport';
import { DavClient } from '../../src/protocols/dav/client';
import { davHostAllowed, tcpTargetOf, type PasswordOwner } from '../../src/core/provider-endpoints';
import { accountFingerprint, accountPasswordRefOf, loginPassword, sealAccountPassword, secretFingerprint } from '../../src/core/secrets';
import { davCircuitPort, LEGACY_ACCOUNT } from '../../src/gateway/account-state';
import { accountDeps } from '../../src/gateway/accounts';
import type { SettingsView } from '../../src/settings/doc';
import { providerOwner, type ProviderAccountDef } from '../../src/settings/provider-doc';
import { FakeState } from '../fakes/fake-state';
import { createNodeConnect, isLoopbackHost, type NodeTransportOptions } from './node-transport';

// ---------------------------------------------------------------------------------------------------------------------
// endpoints.json (written by servers/start-local.sh or the docker-compose `init` service)
// ---------------------------------------------------------------------------------------------------------------------
export interface Account { address: string; imapUser: string; smtpUser: string; password: string }
export interface Endpoints {
  version: 1;
  stateDir: string;
  host: string;
  tls: { caPath: string; serverName: string };
  accounts: { owner: Account; friend: Account };
  imap: { host: string; port: number; tls: 'implicit'; advertisesMove: true };
  imapNoMove: { host: string; port: number; tls: 'implicit'; advertisesMove: false };
  smtp: { host: string; port: number; tls: 'starttls'; outboxDir: string; mailRoot: string };
  dav: {
    baseUrl: string; username: string; password: string;
    principalPath: string; calendarPath: string; scratchCalendarPath: string; addressbookPath: string;
  };
}

/** `$ITEST_ENDPOINTS`, else `<os tmpdir>/icloud-mcp-bridge-itest/endpoints.json` (what start-local.sh and compose write by default). */
export function defaultEndpointsPath(): string {
  return process.env.ITEST_ENDPOINTS ?? join(process.env.ITEST_STATE_DIR ?? join(tmpdir(), 'icloud-mcp-bridge-itest'), 'endpoints.json');
}

export function loadEndpoints(path: string = defaultEndpointsPath()): Endpoints {
  if (!existsSync(path)) {
    throw new Error(
      `Integration servers are not running: ${path} does not exist. Start them first — natively with ` +
      '`test/integration/servers/start-local.sh`, or with `docker compose -f test/integration/docker-compose.yml up -d --wait` ' +
      '(see test/integration/README.md).',
    );
  }
  const ep = JSON.parse(readFileSync(path, 'utf8')) as Endpoints;
  if (ep.version !== 1) throw new Error(`unsupported endpoints.json version ${String(ep.version)} in ${path}`);
  for (const h of [ep.host, ep.imap.host, ep.imapNoMove.host, ep.smtp.host, new URL(ep.dav.baseUrl).hostname]) {
    if (!isLoopbackHost(h)) throw new Error(`endpoints.json points at a non-loopback host (${h}); refusing — the harness is local-only`);
  }
  return ep;
}

// ---------------------------------------------------------------------------------------------------------------------
// The test egress
// ---------------------------------------------------------------------------------------------------------------------
export interface TestEgressOptions {
  /** Which Dovecot profile `openTcp('imap')` reaches: 'move' (MOVE + UIDPLUS, default) or 'nomove' (UIDPLUS only). */
  imap?: 'move' | 'nomove';
  /** TLS trust / timeouts for the Node sockets. Default: trust only the harness CA (`endpoints.tls.caPath`). */
  transport?: NodeTransportOptions;
  /** Replaces the socket layer (e.g. to wrap or fault-inject); default `createNodeConnect(transport)`. */
  connect?: ConnectFn;
  /** Replaces the HTTP layer; default Node's global `fetch`. */
  fetch?: typeof fetch;
  /** Basic-auth credentials used for DAV (default: the seeded Radicale user); override to test 401 handling. */
  dav?: { username: string; password: string };
}

export interface EgressCall { kind: 'tcp' | 'dav'; detail: string }
export type TestEgress = Egress & { readonly calls: EgressCall[] };

// Mirrors of the production pin (src/core/egress.ts). Copied, not imported: that module needs `cloudflare:sockets`.
const DAV_HOST_RE = /^(p\d{1,3}-)?(caldav|contacts)\.icloud\.com$/;
const DAV_REQUEST_HEADERS: readonly string[] = ['depth', 'if-match', 'if-none-match', 'content-type', 'prefer'];
const DAV_METHODS: ReadonlySet<string> = new Set(['PROPFIND', 'REPORT', 'GET', 'PUT', 'DELETE']);
const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 307, 308]);
const MAX_REDIRECTS = 3;
const USER_AGENT = 'icloud-mcp-bridge/1';
const CONNECT_ATTEMPTS = 3;

function validateDavUrl(raw: string, hostAllowed: (host: string) => boolean = (h) => DAV_HOST_RE.test(h)): URL | null {
  if (typeof raw !== 'string' || raw.length > 8192 || /[\u0000- \u007f]/.test(raw)) return null;
  let u: URL;
  try { u = new URL(raw); } catch { return null; }
  if (u.protocol !== 'https:') return null;
  if (u.port !== '' && u.port !== '443') return null;
  if (u.username !== '' || u.password !== '') return null;
  if (!hostAllowed(u.hostname)) return null;
  u.hash = '';
  return u;
}

function basicAuth(user: string, password: string): string {
  return `Basic ${Buffer.from(`${user}:${password}`, 'utf8').toString('base64')}`;
}

async function readBodyCapped(res: Response, maxBytes: number): Promise<string> {
  if (res.body === null) return '';
  const reader = res.body.getReader();
  const decoder = new TextDecoder('utf-8');
  let total = 0;
  let out = '';
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) { await reader.cancel().catch(() => undefined); throw new BridgeError('too_large', { reason: 'dav_response' }); }
    out += decoder.decode(value, { stream: true });
  }
  return out + decoder.decode();
}

const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

export function createTestEgress(ep: Endpoints, options: TestEgressOptions = {}): TestEgress {
  const connect: ConnectFn = options.connect ?? createNodeConnect({ caPath: ep.tls.caPath, servername: ep.tls.serverName, ...options.transport });
  const fetchImpl: typeof fetch = options.fetch ?? ((input, init) => fetch(input, init));
  const imapEp = options.imap === 'nomove' ? ep.imapNoMove : ep.imap;
  const davCreds = options.dav ?? { username: ep.dav.username, password: ep.dav.password };
  const davBase = new URL(ep.dav.baseUrl);
  const calls: EgressCall[] = [];

  async function openTcp(service: TcpService, timeoutMs: number, login?: PasswordOwner): Promise<ByteTransport> {
    calls.push({ kind: 'tcp', detail: service });
    if (service !== 'imap' && service !== 'smtp') throw new BridgeError('internal');
    // S5a: an account without a mail server of that kind gets no socket; its host names all mean the local servers.
    if (login !== undefined && tcpTargetOf(login, service) === null) throw new BridgeError('internal');
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) throw new BridgeError('internal');
    // Same shape as TCP_TARGETS: IMAP is implicit TLS, SMTP is plain TCP upgraded with STARTTLS.
    const target = service === 'imap'
      ? { hostname: imapEp.host, port: imapEp.port, secureTransport: 'on' as const }
      : { hostname: ep.smtp.host, port: ep.smtp.port, secureTransport: 'starttls' as const };
    const deadlineAt = Date.now() + timeoutMs;
    for (let attempt = 1; ; attempt++) {
      const remaining = deadlineAt - Date.now();
      if (remaining <= 0) throw new BridgeError('upstream_unavailable', { reason: 'connect_timeout' });
      let t: ByteTransport | null = null;
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        t = connect({ hostname: target.hostname, port: target.port }, { secureTransport: target.secureTransport, allowHalfOpen: false });
        const outcome = await Promise.race([
          t.opened.then(() => 'opened' as const),
          new Promise<'timeout'>((resolve) => { timer = setTimeout(() => resolve('timeout'), remaining); }),
        ]);
        if (outcome === 'timeout') throw new BridgeError('upstream_unavailable', { reason: 'connect_timeout' });
        return t;
      } catch (e) {
        await t?.close().catch(() => undefined);
        if (attempt >= CONNECT_ATTEMPTS) {
          throw e instanceof BridgeError ? e : new BridgeError('upstream_unavailable', { reason: 'connect_failed' });
        }
        await sleep(100 * attempt);
      } finally {
        if (timer !== undefined) clearTimeout(timer);
      }
    }
  }

  /** https://caldav.icloud.com/<path> → http://127.0.0.1:<port>/<path> (path and query unchanged). */
  const toLocal = (u: URL): URL => new URL(`${u.pathname}${u.search}`, davBase);

  async function davFetch(req: DavHttpRequest): Promise<DavHttpResponse> {
    calls.push({ kind: 'dav', detail: `${req.method} ${req.url}` });
    // 1. Validate everything first (same rules as the production egress).
    if (req.service !== 'caldav' && req.service !== 'carddav') throw new BridgeError('internal');
    if (!DAV_METHODS.has(req.method)) throw new BridgeError('internal');
    if (!Number.isFinite(req.timeoutMs) || req.timeoutMs <= 0 || !Number.isFinite(req.maxResponseBytes) || req.maxResponseBytes <= 0) throw new BridgeError('internal');
    if (req.body !== undefined && typeof req.body !== 'string') throw new BridgeError('internal');
    const login = req.login;
    const hostAllowed = (host: string): boolean => (login === undefined ? DAV_HOST_RE.test(host) : davHostAllowed(login, req.service, host));
    let url = validateDavUrl(req.url, hostAllowed);
    if (url === null) throw new BridgeError('internal');
    const headers = new Headers();
    for (const [name, value] of Object.entries(req.headers ?? {})) {
      const lower = name.toLowerCase();
      if (!DAV_REQUEST_HEADERS.includes(lower)) throw new BridgeError('internal');
      if (typeof value !== 'string' || /[\r\n\u0000]/.test(value)) throw new BridgeError('internal');
      headers.set(lower, value);
    }
    // 2. Credentials and the fixed User-Agent only after validation.
    // S5a: a login signs in under its own user name (the sealed password of the provider context is the server's).
    headers.set('Authorization', basicAuth(login === undefined ? davCreds.username : login.endpoints.user, davCreds.password));
    headers.set('User-Agent', USER_AGENT);

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), req.timeoutMs);
    try {
      for (let hop = 0; ; hop++) {
        const local = toLocal(url);
        let res: Response;
        try {
          res = await fetchImpl(local.href, {
            method: req.method, headers, ...(req.body !== undefined ? { body: req.body } : {}),
            redirect: 'manual', signal: controller.signal,
          });
        } catch {
          throw new BridgeError('upstream_unavailable', { reason: controller.signal.aborted ? 'timeout' : 'network' });
        }
        if (REDIRECT_STATUSES.has(res.status)) {
          await res.body?.cancel().catch(() => undefined);
          if (hop >= MAX_REDIRECTS) throw new BridgeError('upstream_unavailable', { reason: 'too_many_redirects' });
          const location = res.headers.get('location');
          let next: URL | null = null;
          if (location !== null) {
            try {
              const abs = new URL(location, local);
              // A Location pointing at the local server is mapped back to the pretend iCloud host it came from.
              if (abs.origin === davBase.origin) next = validateDavUrl(`${url.origin}${abs.pathname}${abs.search}`, hostAllowed);
            } catch { next = null; }
          }
          if (next === null) throw new BridgeError('upstream_unavailable', { reason: 'redirect_rejected' });
          url = next;
          continue;
        }
        let body: string;
        try {
          body = await readBodyCapped(res, req.maxResponseBytes);
        } catch (e) {
          if (e instanceof BridgeError) throw e;
          throw new BridgeError('upstream_unavailable', { reason: controller.signal.aborted ? 'timeout' : 'network' });
        }
        return { status: res.status, headers: res.headers, body, finalUrl: url.href };
      }
    } finally {
      clearTimeout(timer);
    }
  }

  // The protocol servers have no work-account counterpart: linked egress is never used by these tests.
  const linkedFetch = async (): Promise<never> => { throw new Error('test-egress: linkedFetch is not available in integration tests'); };
  return { openTcp, davFetch, linkedFetch, calls };
}

// ---------------------------------------------------------------------------------------------------------------------
// Dependency assembly: a real Config, logger, in-memory state, the test egress and a service context
// ---------------------------------------------------------------------------------------------------------------------
/** Env equivalent to the unit tests' (vitest.config.ts) but with the harness credentials and all seven families on. */
export function integrationEnv(ep: Endpoints, overrides: Partial<Env> = {}): Env {
  return {
    PUBLIC_HOSTNAME: 'bridge.test',
    MAIL_ADDRESS: ep.accounts.owner.address,
    IMAP_USERNAME: ep.accounts.owner.imapUser,
    DAV_USERNAME: ep.dav.username,
    APPLE_APP_PASSWORD: ep.accounts.owner.password,
    OUTBOUND_ALLOWLIST: `${ep.accounts.owner.address},${ep.accounts.friend.address}`,
    CAP_MAIL_READ: 'true', CAP_MAIL_WRITE: 'true', CAP_MAIL_SEND: 'true', CAP_CALENDAR_READ: 'true',
    CAP_CALENDAR_WRITE: 'true', CAP_CONTACTS_READ: 'true', CAP_CONTACTS_WRITE: 'true',
    ...overrides,
  } as unknown as Env;   // KV / DO / rate-limit bindings are not used by protocol clients
}

export interface IntegrationContext {
  endpoints: Endpoints;
  env: Env;
  cfg: Config;
  egress: TestEgress;
  log: Logger;
  /** JSON lines written by `log` (the allowlisted structured logger). */
  logs: string[];
  state: FakeState;
  scope: RequestScope;
  sctx: ServiceContext;
  /** AppDeps with the test egress — hand it to `createMailService`, `createCalendarService`, … */
  deps: AppDeps;
  /** The user/password the product sends for IMAP (`cfg.mail.imapUser`) and SMTP (`cfg.mail.smtpUser`); the password comes from the secrets broker. */
  credentials: { imap: { user: string; password: string }; smtp: { user: string; password: string } };
  /** A DavClient wired to the test egress for the given service. */
  davClient(service: DavService): DavClient;
}

export interface IntegrationContextOptions extends TestEgressOptions {
  endpoints?: Endpoints;
  env?: Partial<Env>;
  /** Service budget for `sctx` (default 60 s, the test timeout). */
  budgetMs?: number;
}

export function createIntegrationContext(o: IntegrationContextOptions = {}): IntegrationContext {
  const endpoints = o.endpoints ?? loadEndpoints();
  const env = integrationEnv(endpoints, o.env);
  const cfg = parseConfig(env);
  const lines: string[] = [];
  const log = createLogger((l) => lines.push(l));
  const state = new FakeState({ now: () => Date.now() });
  const egress = createTestEgress(endpoints, o);
  const budgetMs = o.budgetMs ?? 60_000;
  const scope: RequestScope = { correlationId: 'cid-itest-0001', startedAt: Date.now(), clientIp: '160.79.104.10' };
  const sctx: ServiceContext = { correlationId: scope.correlationId, deadlineAt: Date.now() + budgetMs, signal: AbortSignal.timeout(budgetMs), log };
  const deps: AppDeps = { env, cfg, log, state, egress, now: () => Date.now() };
  const password = loginPassword(env, 'APPLE_APP_PASSWORD');
  if (cfg.mail === null || password === null) throw new Error('integration env: mail address or app password missing');
  const credentials = { imap: { user: cfg.mail.imapUser, password }, smtp: { user: cfg.mail.smtpUser, password } };
  const davClient = (service: DavService): DavClient =>
    new DavClient({ egress, service, circuit: davCircuitPort(state, LEGACY_ACCOUNT, () => secretFingerprint(env, 'APPLE_APP_PASSWORD')), log, sctx });
  return { endpoints, env, cfg, egress, log, logs: lines, state, scope, sctx, deps, credentials, davClient };
}

// ---------------------------------------------------------------------------------------------------------------------
// S5a: an account at another provider whose servers are the local ones: calendar and contacts on Radicale, or mail
// ---------------------------------------------------------------------------------------------------------------------
/** The account's id, and the pretend host name of its server. */
export const PROVIDER_ACCOUNT = 'radicale';
export const PROVIDER_HOST = 'dav.example.net';
const PROVIDER_MAIL_HOST = 'mail.example.org';
/** A sealing key for this harness only. */
const ITEST_SEAL_KEY = 'Kx7q-Rm2p-W9vz-Ld4n-Hb8s-Tj3y-Fc6g-Qe5w';

/**
 * createIntegrationContext with a `providers` settings section holding one account for the local Radicale, its password
 * sealed in the in-memory state: `deps` and `cfg` are that account's own (accountDeps), so the entries are called with
 * PROVIDER_ACCOUNT and run the generic connectors; `davClient` signs in as that account. With `mail` the account is a mail
 * account on the local Dovecot and SMTP sink instead (its user is the seeded mail address; no calendar, no contacts).
 */
export async function createProviderContext(o: IntegrationContextOptions & { mail?: boolean } = {}): Promise<IntegrationContext> {
  const base = createIntegrationContext(o);
  const { endpoints: ep, state, log, sctx, egress } = base;
  const STATE = { idFromName: () => ({}), get: () => state } as unknown as Env['STATE'];
  const env = { ...base.env, LINKED_TOKEN_KEY: ITEST_SEAL_KEY, STATE } as Env;
  const server = { root: `https://${PROVIDER_HOST}/`, hosts: [] as string[] };
  const def: ProviderAccountDef = {
    label: 'Radicale', kind: 'standard', tag: 'personal', address: ep.accounts.owner.address.toLowerCase(), aliases: [],
    user: o.mail ? ep.accounts.owner.imapUser : ep.dav.username, smtpUser: null, enabled: true, readOnly: false, draftOnly: false,
    mail: o.mail
      ? {
          imapHost: PROVIDER_MAIL_HOST, smtpHost: PROVIDER_MAIL_HOST, smtpPort: 587,
          ops: { read: true, write: true, send: true }, folders: {}, serverSavesSent: false,
        }
      : null,
    calendar: o.mail ? null : { ...server, ops: { read: true, write: true }, shared: [] },
    contacts: o.mail ? null : { ...server, ops: { read: true, write: true }, book: null },
    passwordRef: `acct:${PROVIDER_ACCOUNT}:000000000000`,
  };
  const owner = providerOwner(PROVIDER_ACCOUNT, def);
  def.passwordRef = await accountPasswordRefOf(owner);
  await state.secretPut(def.passwordRef, await sealAccountPassword(env, o.mail ? ep.accounts.owner.password : ep.dav.password, owner));
  // The validated view as the store would give it, written out: the settings validator pulls in the tool catalogue, which
  // Node cannot load.
  const view: SettingsView = {
    apps: null, accounts: null, icloud: null, policy: null, tools: null, mailFilter: null, web: null, basics: null,
    providers: { accounts: [{ id: PROVIDER_ACCOUNT, ...def }], icloudPassword: false, failClosed: false },
  };
  const cfg = withSettings(parseConfig(env), { rev: 1, doc: null, problems: [], source: 'store', view, at: Date.now() });
  const deps = accountDeps({ ...base.deps, env, cfg }, PROVIDER_ACCOUNT);
  const login = passwordLoginOf(deps.cfg);
  if (login === undefined) throw new Error('integration: the provider account was not accepted by the settings validator');
  const davClient = (service: DavService): DavClient => new DavClient({
    egress, service, login, log, sctx,
    circuit: davCircuitPort(state, PROVIDER_ACCOUNT, async () => (await accountFingerprint(env, login)) ?? 'missing'),
  });
  return { ...base, env, cfg: deps.cfg, deps, davClient };
}
