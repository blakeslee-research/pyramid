// Accounts at other providers for the tests (S5a): one in-memory IMAP server, SMTP server and DAV server per host name, behind
// the REAL egress (createEgress), so the host, port and password rules always run. Nothing here opens a socket.
//
//   const w = await createProviderWorld({ accounts: [{ id: 'fastmail' }] });
//   w.deps (AppDeps, the request's Config overlaid with the stored settings) · w.sctx · w.state (FakeState)
//   w.at('fastmail').imap (ScriptedImapServer) · .smtp (FakeSmtp) · .def (ProviderAccountDef)
//   w.connects (every socket: host, port, TLS mode) · w.fetches (every HTTP request: host and Authorization)
//
// The password of every account is sealed with the product's own sealAccountPassword into the FakeState, and env.STATE reaches
// that state, so a call opens it exactly as in the Worker. The settings go through the product's parseStoredDoc.
// Example names and obviously fake passwords only.
import type { MailWorldBoxSeed, MailWorldMessageSeed, MailWorldSeed } from '../../src/categories/mail/conformance';
import { parseConfig, withSettings, type Config } from '../../src/core/config';
import type { AppDeps, RequestScope, ServiceContext } from '../../src/core/context';
import { createEgress, type ConnectFn } from '../../src/core/egress';
import type { Env } from '../../src/core/env';
import { ICLOUD_PANEL_LOGIN } from '../../src/core/provider-endpoints';
import { accountPasswordRefOf, sealAccountPassword } from '../../src/core/secrets';
import type { ByteTransport } from '../../src/core/transport';
import { createMailFilterRuntime } from '../../src/gateway/mail-filter/enforce';
import type { PanelDoc, SettingsSnapshot } from '../../src/settings/doc';
import type { MailFilterItems, MailFilterView } from '../../src/settings/mail-filter-doc';
import { mailFilterViewOf } from '../../src/settings/mail-filter-doc';
import { providerOwner, type ProviderAccountDef } from '../../src/settings/provider-doc';
import { parseStoredDoc } from '../../src/settings/validate';
import { PROVIDER_CAPABILITIES, PROVIDER_GREETING, ScriptedImapServer } from '../kit/scripted-imap-server';
import { linkedEnvFor } from './fake-linked';
import { FakeState } from './fake-state';
import { captureLogger, noNetworkFetch, testEnv, testScope, testServiceContext } from './test-deps';

export const PROVIDER_ID = 'fastmail';
export const PROVIDER_ADDRESS = 'alice@example.org';
export const PROVIDER_PASSWORD = 'fake-provider-pw-do-not-log-1';
export const PANEL_ICLOUD_PASSWORD = 'fake-panel-icloud-pw-do-not-log';
export const MAIL_HOST = 'mail.example.org';
export const SMTP_HOST = 'smtp.example.org';
export const DAV_HOST = 'dav.example.net';

// ---------------------------------------------------------------------------------------------------------------------
// The mailbox world of a provider account

export function providerMessage(uid: number, subject: string, o: { from?: string; to?: string; body?: string; flags?: string[]; messageId?: string } = {}): MailWorldMessageSeed {
  const day = String((uid - 1) % 28 + 1).padStart(2, '0');
  return {
    uid, flags: o.flags ?? [], internalDate: `${day}-Dec-2026 09:00:00 +0000`, size: null,
    raw: `From: ${o.from ?? 'Pal <pal@friends.example>'}\r\nTo: ${o.to ?? PROVIDER_ADDRESS}\r\nSubject: ${subject}\r\nDate: Tue, ${day} Dec 2026 09:00:00 +0000\r\n`
      + `Message-ID: ${o.messageId ?? `<m${uid}.${subject.replace(/[^A-Za-z0-9]/g, '')}@friends.example>`}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n${o.body ?? `Body of ${subject}`}\r\n`,
  };
}

export function providerBox(name: string, uidValidity: number, messages: readonly MailWorldMessageSeed[] = [], attributes: readonly string[] = ['\\HasNoChildren']): MailWorldBoxSeed {
  return { name, delimiter: '/', attributes, uidValidity, listed: true, messages };
}

/** An ordinary provider: special-use folders, MOVE, and a combined mailbox flagged \All that lists what the others hold. */
export function providerSeed(over: Partial<MailWorldSeed> = {}): MailWorldSeed {
  const lunch = providerMessage(1, 'Lunch');
  const news = providerMessage(2, 'News');
  return {
    capabilities: PROVIDER_CAPABILITIES,
    mailboxes: [
      providerBox('INBOX', 11, [lunch, news]),
      providerBox('Sent', 12, [], ['\\HasNoChildren', '\\Sent']),
      providerBox('Drafts', 13, [], ['\\HasNoChildren', '\\Drafts']),
      providerBox('Trash', 14, [], ['\\HasNoChildren', '\\Trash']),
      providerBox('Spam', 15, [], ['\\HasNoChildren', '\\Junk']),
      providerBox('Archive', 16, [], ['\\HasNoChildren', '\\Archive']),
      providerBox('Bank', 17, [providerMessage(1, 'Statement', { from: 'Bank <alerts@bank.example>' })]),
      providerBox('All Mail', 18, [lunch, news, { ...providerMessage(3, 'Statement', { from: 'Bank <alerts@bank.example>' }) }], ['\\HasNoChildren', '\\All']),
    ],
    canaries: [],
    ...over,
  };
}

// ---------------------------------------------------------------------------------------------------------------------
// An SMTP server that answers

export interface FakeSmtpMail { readonly user: string; readonly from: string; readonly recipients: readonly string[]; readonly data: string }

export interface FakeSmtpOptions {
  readonly user: string;
  readonly password: string;
  /** What EHLO offers for AUTH (over TLS); '' = nothing. Default PLAIN and LOGIN. */
  readonly auth?: string;
  /** Whether EHLO on a plaintext connection offers STARTTLS (default true). */
  readonly starttls?: boolean;
}

/** One submission server. Commands are recorded by verb only: no credential is kept. */
export class FakeSmtp {
  connections = 0;
  /** The verbs received, each with `tls` or `plain`; AUTH without its argument. */
  readonly verbs: string[] = [];
  readonly logins: { readonly user: string; readonly ok: boolean }[] = [];
  readonly mails: FakeSmtpMail[] = [];

  constructor(readonly o: FakeSmtpOptions) {}

  /** A connection: `tls` true = TLS from the start (no startTls member, as the runtime's socket has none then). */
  open(tls: boolean): ByteTransport {
    this.connections += 1;
    return this.line(tls, true);
  }

  private line(tls: boolean, greet: boolean): ByteTransport {
    const enc = new TextEncoder();
    let ctl!: ReadableStreamDefaultController<Uint8Array>;
    let ended = false;
    let resolveClosed!: () => void;
    const closed = new Promise<void>((r) => { resolveClosed = r; });
    const say = (s: string): void => { if (!ended) ctl.enqueue(enc.encode(`${s}\r\n`)); };
    const end = (): void => {
      if (ended) return;
      ended = true;
      try { ctl.close(); } catch { /* already closed */ }
      resolveClosed();
    };
    let buf = '';
    let user: string | null = null;
    let data: string | null = null;
    let env: { from: string; recipients: string[] } | null = null;
    const command = (l: string): void => {
      const verb = (/^[A-Za-z]+/.exec(l)?.[0] ?? '').toUpperCase();
      this.verbs.push(`${verb} ${tls ? 'tls' : 'plain'}`);
      switch (verb) {
        case 'EHLO': {
          const auth = this.o.auth ?? 'PLAIN LOGIN';
          const offers = ['SIZE 26214400', ...(tls ? (auth === '' ? [] : [`AUTH ${auth}`]) : (this.o.starttls === false ? [] : ['STARTTLS']))];
          say('250-hello');
          for (const [i, x] of offers.entries()) say(`250${i === offers.length - 1 ? ' ' : '-'}${x}`);
          return;
        }
        case 'STARTTLS': return say(tls ? '503 already' : '220 go ahead');
        case 'AUTH': {
          if (!tls) return say('538 encryption required');
          const parts = atob(/^AUTH PLAIN (\S+)$/i.exec(l)?.[1] ?? '').split('\0');
          const ok = parts.length === 3 && parts[1] === this.o.user && parts[2] === this.o.password;
          this.logins.push({ user: parts[1] ?? '', ok });
          if (ok) user = parts[1]!;
          return say(ok ? '235 ok' : '535 5.7.8 rejected');
        }
        case 'MAIL':
          if (user === null) return say('530 sign in first');
          env = { from: /<([^>]*)>/.exec(l)?.[1] ?? '', recipients: [] };
          return say('250 ok');
        case 'RCPT':
          env?.recipients.push(/<([^>]*)>/.exec(l)?.[1] ?? '');
          return say(env === null ? '503 no' : '250 ok');
        case 'DATA':
          data = '';
          return say('354 go');
        case 'RSET': return say('250 ok');
        case 'QUIT':
          say('221 bye');
          return end();
        default: return say('500 unknown');
      }
    };
    const readable = new ReadableStream<Uint8Array>({ start: (c) => { ctl = c; } });
    const writable = new WritableStream<Uint8Array>({
      write: (chunk) => {
        for (const b of chunk) buf += String.fromCharCode(b);
        for (;;) {
          const i = buf.indexOf('\r\n');
          if (i < 0) return;
          const l = buf.slice(0, i);
          buf = buf.slice(i + 2);
          if (data === null) command(l);
          else if (l === '.') {
            this.mails.push({ user: user ?? '', from: env?.from ?? '', recipients: [...(env?.recipients ?? [])], data });
            data = null;
            env = null;
            say('250 queued');
          } else {
            data += `${l.startsWith('.') ? l.slice(1) : l}\r\n`;
          }
        }
      },
    });
    if (greet) say('220 ready');
    const t: ByteTransport = { readable, writable, opened: Promise.resolve(), closed, close: async () => { end(); } };
    return tls ? t : { ...t, startTls: () => { end(); return this.line(true, false); } };
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// The world

/** A complete account definition with everything on: mail on 465, no calendar, no contacts (the password's name is filled in by
 *  createProviderWorld). */
export function providerDef(over: Partial<ProviderAccountDef> = {}): ProviderAccountDef {
  return {
    label: 'Fastmail', kind: 'standard', tag: 'personal', address: PROVIDER_ADDRESS, aliases: [], user: PROVIDER_ADDRESS, smtpUser: null,
    enabled: true, readOnly: false, draftOnly: false,
    mail: { imapHost: MAIL_HOST, smtpHost: SMTP_HOST, smtpPort: 465, ops: { read: true, write: true, send: true }, folders: {}, serverSavesSent: false },
    calendar: null, contacts: null, passwordRef: 'acct:fastmail:000000000000', ...over,
  };
}

/** Both DAV services on DAV_HOST, with everything on. */
export const PROVIDER_DAV: Pick<ProviderAccountDef, 'calendar' | 'contacts'> = Object.freeze({
  calendar: { root: `https://${DAV_HOST}/`, hosts: [], ops: { read: true, write: true }, shared: [] },
  contacts: { root: `https://${DAV_HOST}/`, hosts: [], ops: { read: true, write: true }, book: null },
});

export interface ProviderWorldAccount {
  readonly id: string;
  readonly def?: Partial<ProviderAccountDef>;
  /** The password sealed for the account; null: none is stored. */
  readonly password?: string | null;
  /** The password its servers accept (default: the sealed one, or PROVIDER_PASSWORD). */
  readonly serverPassword?: string;
  readonly seed?: MailWorldSeed;
  readonly smtp?: Partial<FakeSmtpOptions>;
}

export interface ProviderWorldOptions {
  readonly accounts: readonly ProviderWorldAccount[];
  readonly env?: Partial<Env>;
  /** Further stored sections (e.g. `policy`), as whole sections. */
  readonly sections?: Record<string, unknown>;
  /** The iCloud password stored on the panel (null: a reference without a sealed value). */
  readonly icloudPassword?: string | null;
  /** The stored mail filter's items, or a view; `undefined`: no filter is stored; 'absent': the deps lack the member. */
  readonly filter?: MailFilterItems | MailFilterView | 'absent';
  /** HTTP: the fake that answers for a host (FakeDav's `fetch`). */
  readonly dav?: Readonly<Record<string, typeof fetch>>;
  /** iCloud's own mailbox and the password its servers accept (default: iCloud mail is unreachable). */
  readonly icloud?: { readonly seed: MailWorldSeed; readonly password: string };
  readonly state?: FakeState;
}

export interface ProviderWorld {
  readonly deps: AppDeps;
  readonly env: Env;
  /** The request's Config: the deployment's, overlaid with the stored settings. */
  readonly cfg: Config;
  readonly state: FakeState;
  readonly scope: RequestScope;
  readonly sctx: ServiceContext;
  readonly snapshot: SettingsSnapshot;
  readonly logs: string[];
  records(): Record<string, string | number>[];
  readonly connects: { readonly hostname: string; readonly port: number; readonly secureTransport: string }[];
  readonly fetches: { readonly host: string; readonly method: string; readonly url: string; readonly authorization: string | null; readonly body: string }[];
  at(id: string): { readonly def: ProviderAccountDef; readonly imap: ScriptedImapServer; readonly smtp: FakeSmtp };
  readonly icloud: ScriptedImapServer | null;
  readonly icloudSmtp: FakeSmtp | null;
}

export async function createProviderWorld(o: ProviderWorldOptions): Promise<ProviderWorld> {
  const state = o.state ?? new FakeState();
  const env = testEnv({ ...linkedEnvFor(state), ...o.env });
  const connects: { hostname: string; port: number; secureTransport: string }[] = [];
  const fetches: { host: string; method: string; url: string; authorization: string | null; body: string }[] = [];
  const byId = new Map<string, { def: ProviderAccountDef; imap: ScriptedImapServer; smtp: FakeSmtp }>();
  const imapAt = new Map<string, ScriptedImapServer>();
  const smtpAt = new Map<string, FakeSmtp>();

  const accounts: Record<string, ProviderAccountDef> = {};
  for (const a of o.accounts) {
    const draft = providerDef(a.def);
    const owner = providerOwner(a.id, draft);
    const def: ProviderAccountDef = { ...draft, passwordRef: await accountPasswordRefOf(owner) };
    accounts[a.id] = def;
    const password = a.password === undefined ? PROVIDER_PASSWORD : a.password;
    if (password !== null) await state.secretPut(def.passwordRef, await sealAccountPassword(env, password, owner));
    const accepted = a.serverPassword ?? password ?? PROVIDER_PASSWORD;
    const imap = new ScriptedImapServer(a.seed ?? providerSeed());
    imap.setGreeting(PROVIDER_GREETING);
    imap.acceptOnly(def.user, accepted);
    const smtp = new FakeSmtp({ user: def.smtpUser ?? def.user, password: accepted, ...a.smtp });
    byId.set(a.id, { def, imap, smtp });
    if (def.mail !== null) {
      imapAt.set(def.mail.imapHost, imap);
      smtpAt.set(def.mail.smtpHost, smtp);
    }
  }

  let icloudPassword: { ref: string } | null = null;
  if (o.icloudPassword !== undefined) {
    icloudPassword = { ref: await accountPasswordRefOf(ICLOUD_PANEL_LOGIN) };
    if (o.icloudPassword !== null) await state.secretPut(icloudPassword.ref, await sealAccountPassword(env, o.icloudPassword, ICLOUD_PANEL_LOGIN));
  }
  let icloud: ScriptedImapServer | null = null;
  let icloudSmtp: FakeSmtp | null = null;
  if (o.icloud !== undefined) {
    icloud = new ScriptedImapServer(o.icloud.seed);
    icloud.acceptOnly('owner@icloud.com', o.icloud.password);
    icloudSmtp = new FakeSmtp({ user: 'owner@icloud.com', password: o.icloud.password });
    imapAt.set('imap.mail.me.com', icloud);
    smtpAt.set('smtp.mail.me.com', icloudSmtp);
  }

  const doc = { v: 1, sections: { ...o.sections, providers: { minReader: 1, items: { accounts, icloudPassword } } } } as unknown as PanelDoc;
  const parsed = parseStoredDoc(JSON.stringify(doc));
  const snapshot: SettingsSnapshot = { rev: 1, doc: parsed.doc, problems: parsed.problems, source: 'store', view: parsed.view, at: 1_000 };
  const base = parseConfig(env);
  const cfg = withSettings(base, snapshot);

  const connect: ConnectFn = (addr, opts) => {
    connects.push({ hostname: addr.hostname, port: addr.port, secureTransport: opts.secureTransport });
    const imap = addr.port === 993 ? imapAt.get(addr.hostname) : undefined;
    if (imap !== undefined) return imap.connect(addr, opts);
    const smtp = addr.port === 465 || addr.port === 587 ? smtpAt.get(addr.hostname) : undefined;
    if (smtp !== undefined) return smtp.open(opts.secureTransport === 'on');
    throw new Error(`fake-providers: unexpected socket to ${addr.hostname}:${addr.port}`);
  };
  const doFetch: typeof fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    fetches.push({ host: url.host, method: init?.method ?? 'GET', url: url.href, authorization: new Headers(init?.headers).get('authorization'),
      body: typeof init?.body === 'string' ? init.body : '' });
    const f = o.dav?.[url.hostname];
    return f === undefined ? noNetworkFetch(input, init) : f(input, init);
  };
  const { log, lines, records } = captureLogger();
  // As app.ts and handler.ts build them: the egress over the DEPLOYMENT's Config, the request's deps over the overlaid one.
  const egress = createEgress(env, base, { connect, fetch: doFetch });
  const now = (): number => Date.now();
  const view = o.filter === undefined || o.filter === 'absent' ? null : 'state' in o.filter ? o.filter as MailFilterView : mailFilterViewOf(o.filter as MailFilterItems);
  const deps: AppDeps = {
    env, cfg, log, state, egress, now,
    ...(o.filter === 'absent' ? {} : { mailFilter: createMailFilterRuntime(view, { env, state, now }) }),
  };
  const scope = testScope();
  state.calls.length = 0;   // sealing is set-up, not part of the behaviour under test
  return {
    deps, env, cfg, state, scope, sctx: testServiceContext(log, 120_000, scope.correlationId), snapshot, logs: lines, records, connects, fetches,
    at: (id) => {
      const hit = byId.get(id);
      if (hit === undefined) throw new Error(`fake-providers: no account ${id}`);
      return hit;
    },
    icloud, icloudSmtp,
  };
}
