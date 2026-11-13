// The replay corpus (GATEWAY-P4c plan §5(e) "Replay corpus", §7 W2/W4): today's real traffic against the REAL compiled
// and bound declarations, and through the observe-mode decorator itself.
//  A. Every DAV and linked API request of the 35 recorded equivalence scenarios (./recording.ts) through the real
//     checker (src/gateway/routes.ts) for its manifest: at least one route accepts (exactly one for a write); the string
//     the checker would send is byte-identical to the one sent; an accepting route's response limit equals the recorded
//     per-call limit; the host check passes for the request host and every host the HTTP layer fetched (redirect hops
//     and the final URL).
//  B. Negative variants of every recorded request (traversal, encoded traversal, foreign host, look-alike hosts, an
//     undeclared query key, a swapped method): every one refused.
//  C. The whole recording's egress traffic, token calls included, replayed through the DECORATOR with a capturing
//     logger: ZERO observations, and the wrapped egress receives the identical objects. This is what the owner's log
//     check after deploying relies on.
//  D. The live path: real tool calls through the real MCP handler → createServices (which installs the decorator) →
//     the real services and egress over FakeDav / FakeLinked (the e2e fixture world's iCloud and the linked fakes of
//     the equivalence suite): zero observations; and one deliberately odd href proves the decorator is on that path.
//  E. Live-shape risks: request strings today's code can send that the recording does not contain, each with the line
//     observe mode would log (findings for the owner; neither the checker nor the manifests are widened here).
import { describe, expect, it } from 'vitest';
import type { DavHttpRequest, DavHttpResponse, Egress, LinkedHttpRequest } from '../../../src/core/egress';
import { cleanLinkedPath } from '../../../src/core/egress';
import { encodeGmailMessageId, encodeM365MessageId, encodePathId } from '../../../src/core/ids';
import type { Logger } from '../../../src/core/log';
import { checkedEgress, observedChecker, OBSERVATION_CODES } from '../../../src/gateway/checked-egress';
import type { ConnectorManifestDecl, HttpMethod } from '../../../src/gateway/contract';
import { CONNECTOR_DECLS } from '../../../src/gateway/registry';
import { bindSettings, checkHost, checkRequest, compileManifest, type RouteMatch, type RouteRefusal } from '../../../src/gateway/routes';
import { isValidPath } from '../../../src/protocols/dav/href';
import { FakeDav } from '../../fakes/fake-dav';
import { FakeLinked, gmailB64, json, LINKED_ENV, linkDirect, M365_ADDRESS, GMAIL_ADDRESS, rawMessage } from '../../fakes/fake-linked';
import { captureLogger, TEST_PASSWORD, TEST_VARS } from '../../fakes/test-deps';
import { APPLE_INVITATION, PLAIN, PLAIN_WITH_EMAIL_ALARM, WEEKLY_DST } from '../../fixtures/ical/events';
import { APPLE_CARD, BRIDGE_CARD } from '../../fixtures/vcard/cards';
import { record, type Scenario, type World } from './equivalence-harness';
import { type Recorded, recordedRequests, recordedScenarios, recordedTokenCalls } from './recording';

const PUBLIC = 'bridge.test';
const METHODS: readonly HttpMethod[] = ['GET', 'POST', 'PATCH', 'PUT', 'DELETE', 'PROPFIND', 'REPORT'];
const WRITES: ReadonlySet<string> = new Set(['PUT', 'DELETE', 'PATCH', 'POST']);
const ENDPOINT: Readonly<Record<string, string>> = { 'icloud-calendar': 'caldav', 'icloud-contacts': 'carddav', 'graph-mail': 'graph', 'gmail-mail': 'gmail' };

const declOf = (id: string): ConnectorManifestDecl => (CONNECTOR_DECLS as unknown as Record<string, ConnectorManifestDecl>)[id]!;
const routesOf = (id: string, method: string): { name: string; cls: string }[] =>
  (declOf(id).egress.http ?? []).flatMap((e) => e.routes).filter((r) => r.method === method).map((r) => ({ name: r.name, cls: r.class }));
const lowerHeaders = (h: Record<string, string>): Record<string, string> => Object.fromEntries(Object.entries(h).map(([k, v]) => [k.toLowerCase(), v]));
const hostOf = (url: string): string => url.slice('https://'.length).split('/', 1)[0]!;

interface Variant { method?: string; path?: string; host?: string; headers?: Record<string, string>; body?: string | undefined }

/** Runs every route of the request's method (or `v.method`) through the real bound checker. */
function checkAll(q: Recorded, v: Variant = {}): { accepted: RouteMatch[]; refused: RouteRefusal[]; candidates: number } {
  const c = observedChecker(q.decl, PUBLIC);
  expect(c, q.decl).not.toBeNull();
  const method = v.method ?? q.method;
  const req: Record<string, unknown> = {
    method, path: v.path ?? q.target, host: v.host ?? q.rawHost,
    ...(q.kind === 'dav' ? { headers: v.headers ?? lowerHeaders(q.rawHeaders) } : {}),
    ...('body' in v ? (v.body === undefined ? {} : { body: v.body }) : q.bodyText !== null ? { body: q.bodyText } : {}),
  };
  const accepted: RouteMatch[] = [];
  const refused: RouteRefusal[] = [];
  const candidates = routesOf(q.decl, method);
  for (const r of candidates) {
    const res = checkRequest(c!.checker, ENDPOINT[q.decl]!, { ...req, route: r.name });
    if (res.ok) accepted.push(res);
    else refused.push(res);
  }
  return { accepted, refused, candidates: candidates.length };
}

const at = (q: Recorded): string => `${q.scenario}#${q.index} ${q.method} ${q.kind === 'dav' ? q.url : q.target}`;

// ---------------------------------------------------------------------------------------------------------------------
// A. The recording through the real checker

describe('A. every recorded request passes the real compiled and bound checker of its manifest', () => {
  const recorded = recordedRequests();

  it('the corpus is the whole recording: 35 scenarios, every DAV and linked API request (not vacuous)', () => {
    expect(recordedScenarios()).toHaveLength(35);
    const by = (k: string): number => recorded.filter((q) => q.decl === k).length;
    expect({ total: recorded.length, cal: by('icloud-calendar'), card: by('icloud-contacts'), graph: by('graph-mail'), gmail: by('gmail-mail') })
      .toEqual({ total: 81, cal: 33, card: 21, graph: 18, gmail: 9 });
    expect(recordedTokenCalls()).toHaveLength(7);
    const scenarios = new Set(recorded.map((q) => q.scenario));
    expect(scenarios.size).toBe(20);   // the 15 IMAP/SMTP scenarios send no HTTP request
    for (const q of recorded) expect(q.fetched.length, at(q)).toBeGreaterThanOrEqual(q.scenario.endsWith('circuit_open') ? 0 : 1);
  });

  it('accepted by at least one route (exactly one for a write), byte-identical output, equal response limit, hosts accepted', () => {
    const covered = new Set<string>();
    for (const q of recorded) {
      const { accepted } = checkAll(q);
      expect(accepted.map((m) => m.route), at(q)).not.toEqual([]);
      if (WRITES.has(q.method)) expect(accepted.map((m) => m.route), at(q)).toHaveLength(1);
      // The string the enforcing handle would send is the one sent today, byte for byte.
      for (const m of accepted) {
        if (q.kind === 'dav') expect(m.url, at(q)).toBe(q.url);
        else expect(m.target, at(q)).toBe(q.target);
      }
      const sameLimit = accepted.filter((m) => m.maxResponseBytes === q.max);
      expect(sameLimit.map((m) => m.route), `${at(q)} max=${q.max}`).not.toEqual([]);
      for (const m of sameLimit) covered.add(`${q.decl} ${m.route}`);
      // The host check: the request host and every host the HTTP layer fetched for it.
      const c = observedChecker(q.decl, PUBLIC)!;
      expect(checkHost(c.checker, ENDPOINT[q.decl]!, q.rawHost), at(q)).toBeNull();
      for (const u of q.fetched) expect(checkHost(c.checker, ENDPOINT[q.decl]!, hostOf(u)), `${at(q)} fetched ${u}`).toBeNull();
    }
    expect([...covered].sort()).toEqual([
      'gmail-mail label', 'gmail-mail labels', 'gmail-mail message', 'gmail-mail message-raw', 'gmail-mail messages-list',
      'graph-mail folder-children', 'graph-mail folder-get', 'graph-mail folders', 'graph-mail message-meta', 'graph-mail message-raw',
      'graph-mail messages-list', 'graph-mail well-known',
      'icloud-calendar calendar-probe', 'icloud-calendar event-create', 'icloud-calendar event-delete', 'icloud-calendar event-get', 'icloud-calendar event-put',
      'icloud-calendar events-query', 'icloud-calendar home-list', 'icloud-calendar home-set', 'icloud-calendar principal',
      'icloud-contacts book-list', 'icloud-contacts card-create', 'icloud-contacts card-delete', 'icloud-contacts card-get', 'icloud-contacts home-list',
      'icloud-contacts home-set', 'icloud-contacts multiget', 'icloud-contacts principal',
    ]);
  });

  it('the recording\'s redirect-free final URLs are on the request host or a declared partition', () => {
    const hosts = new Set(recorded.flatMap((q) => q.fetched.map(hostOf)));
    expect([...hosts].sort()).toEqual(['caldav.icloud.com', 'contacts.icloud.com', 'gmail.googleapis.com', 'graph.microsoft.com', 'p42-caldav.icloud.com', 'p42-contacts.icloud.com']);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// B. Negative variants

/** Inserts `seg` as a new segment after the first one of the pathname (or at the root), keeping the query. */
function insertSegment(target: string, seg: string): string {
  const q = target.indexOf('?');
  const pathname = q < 0 ? target : target.slice(0, q);
  const query = q < 0 ? '' : target.slice(q);
  const cut = pathname.indexOf('/', 1);
  const p = cut < 0 ? `/${seg}${pathname}` : `${pathname.slice(0, cut)}/${seg}${pathname.slice(cut)}`;
  return p + query;
}

function variantsOf(q: Recorded): [string, Variant][] {
  const out: [string, Variant][] = [
    ['traversal', { path: insertSegment(q.target, '..') }],
    ['dot segment', { path: insertSegment(q.target, '.') }],
    ['encoded traversal', { path: insertSegment(q.target, '%2e%2e') }],
    ['encoded traversal (upper)', { path: insertSegment(q.target, '%2E%2E') }],
    ['encoded slash', { path: insertSegment(q.target, 'a%2Fb') }],
    ['foreign host', { host: 'evil.example' }],
    ['look-alike host (suffix appended)', { host: `${q.rawHost}.evil.example` }],
    ['look-alike host (dot to hyphen)', { host: q.rawHost.replace(/\.([a-z]+)$/, '-$1.evil.example') }],
    ['look-alike host (other service)', { host: q.rawHost.replace('caldav', 'contacts-x').replace('contacts.', 'caldav-x.').replace('graph.', 'graph-').replace('gmail.', 'gmail-') }],
    ['undeclared query key', { path: `${q.target}${q.target.includes('?') ? '&' : '?'}evil=1` }],
    ['core query key', { path: `${q.target}${q.target.includes('?') ? '&' : '?'}sendUpdates=all` }],
  ];
  // A read swapped to a write method never finds a route (no precondition header, or a read-only connector).
  if (!WRITES.has(q.method)) out.push(['read swapped to DELETE', { method: 'DELETE', body: undefined }], ['read swapped to PUT', { method: 'PUT' }]);
  return out;
}

describe('B. negative variants of every recorded request are refused', () => {
  it('traversal, encoded traversal, foreign and look-alike hosts, undeclared and core query keys, swapped methods', () => {
    let n = 0;
    const perKind = new Map<string, number>();
    for (const q of recordedRequests()) {
      for (const [label, v] of variantsOf(q)) {
        const { accepted } = checkAll(q, v);
        expect(accepted.map((m) => m.route), `${label}: ${at(q)} ${JSON.stringify(v).slice(0, 200)}`).toEqual([]);
        n++;
        perKind.set(label, (perKind.get(label) ?? 0) + 1);
      }
      // Swapped method on the accepting route itself: every other method is method_mismatch.
      const c = observedChecker(q.decl, PUBLIC)!;
      for (const m of checkAll(q).accepted) {
        for (const other of METHODS.filter((x) => x !== q.method)) {
          const r = checkRequest(c.checker, ENDPOINT[q.decl]!, { route: m.route, method: other, path: q.target, host: q.rawHost });
          expect(r.ok, `${at(q)} as ${other}`).toBe(false);
          if (!r.ok) expect(r.rule).toBe('method_mismatch');
          n++;
          perKind.set('swapped method (same route)', (perKind.get('swapped method (same route)') ?? 0) + 1);
        }
      }
    }
    expect(n).toBeGreaterThan(1000);
  });

  it('host variants are refused as host_refused (not by luck of the path)', () => {
    for (const q of recordedRequests()) {
      for (const host of ['evil.example', `${q.rawHost}.evil.example`, `xn--${q.rawHost}`, q.rawHost.toUpperCase(), `${q.rawHost}.`, `${q.rawHost}:443`, '127.0.0.1']) {
        const { refused, accepted } = checkAll(q, { host });
        expect(accepted, `${at(q)} ${host}`).toEqual([]);
        expect(refused.some((r) => r.reason === 'host_refused'), `${at(q)} ${host}`).toBe(true);
      }
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// C. The recording through the decorator

function stubEgress(final: (req: DavHttpRequest) => string): { egress: Egress; seen: unknown[] } {
  const seen: unknown[] = [];
  const egress: Egress = {
    openTcp: () => { throw new Error('unused'); },
    davFetch: (req) => { seen.push(req); return Promise.resolve<DavHttpResponse>({ status: 207, headers: new Headers(), body: '', finalUrl: final(req) }); },
    linkedFetch: (req) => { seen.push(req); return Promise.resolve({ status: 200, headers: new Headers(), bytes: new Uint8Array() }); },
  };
  return { egress, seen };
}

describe('C. the whole recorded traffic through the decorator: zero observations', () => {
  it('every DAV, linked API and token call of the 35 scenarios, one decorator per scenario (as createServices builds one per call)', async () => {
    const cap = captureLogger();
    const recorded = recordedRequests();
    const tokens = recordedTokenCalls();
    let calls = 0;
    for (const scenario of recordedScenarios()) {
      const qs = recorded.filter((q) => q.scenario === scenario);
      const finals = new Map<object, string>();
      const { egress, seen } = stubEgress((req) => finals.get(req) ?? req.url);
      const e = checkedEgress(egress, { log: cap.log, publicHostname: PUBLIC });
      const sent: unknown[] = [];
      const pending: Promise<unknown>[] = [];
      for (const q of qs) {
        if (q.kind === 'dav') {
          // The object exactly as src/protocols/dav/client.ts builds it.
          const req: DavHttpRequest = {
            service: q.service as DavHttpRequest['service'], method: q.method as DavHttpRequest['method'], url: q.url!, headers: q.rawHeaders,
            ...(q.bodyText !== null ? { body: q.bodyText } : {}), timeoutMs: 20_000, maxResponseBytes: q.max,
          };
          finals.set(req, q.fetched.at(-1) ?? q.url!);
          sent.push(req);
          pending.push(e.davFetch(req));
        } else {
          const req: LinkedHttpRequest = { target: q.service as LinkedHttpRequest['target'], path: q.target, bearer: 'access-token-0123456789', timeoutMs: 20_000, maxResponseBytes: q.max };
          sent.push(req);
          pending.push(e.linkedFetch(req));
        }
        calls++;
      }
      for (const t of tokens.filter((x) => x.scenario === scenario)) {
        const req: LinkedHttpRequest = { target: t.target as LinkedHttpRequest['target'], path: t.path, form: t.form, timeoutMs: 20_000, maxResponseBytes: t.max };
        sent.push(req);
        pending.push(e.linkedFetch(req));
        calls++;
      }
      await Promise.all(pending);
      expect(seen, scenario).toHaveLength(sent.length);
      seen.forEach((s, i) => expect(s, scenario).toBe(sent[i]));
    }
    expect(calls).toBe(88);
    expect(cap.lines).toEqual([]);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// D. The live path: real tool calls through createServices (which installs the decorator)

const CAL_HOME = '/123/calendars/';
const CAL = { home: `${CAL_HOME}home/`, family: `${CAL_HOME}family/`, holidays: `${CAL_HOME}holidays/` } as const;
const BOOK = '/123/carddavhome/card/';
const FRIEND = 'friend@example.org';
const eventId = (path: string): string => encodePathId('e1', path);
const calId = (path: string): string => encodePathId('k1', path);
const contactId = (path: string): string => encodePathId('c1', path);

interface Seed { id: string; etag: string }
interface DavSeeds { dav: FakeDav; invite: Seed; gym: Seed; dentist: Seed; apple: Seed; bridge: Seed; odd: Seed }

/** The e2e fixture world's iCloud (as test/e2e/helpers.ts seedDav and the equivalence suite build it), plus one odd href. */
function davWorld(): DavSeeds {
  const dav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD });
  dav.addCalendar(CAL.home, { displayname: 'Home', order: 1, color: '#1BADF8' });
  dav.addCalendar(CAL.family, { displayname: 'Family', order: 0, sharing: { sharedOwner: true, inviteUsers: ['spouse@example.net'] } });
  dav.addCalendar(CAL.holidays, { displayname: 'Holidays', order: 6, readOnly: true, sharing: { source: 'https://example.net/holidays.ics' } });
  const res = (path: string, body: string, id: string): Seed => ({ id, etag: dav.putResource(path, body) });
  dav.putResource(`${CAL.home}WEEKLY-DST-1.ics`, WEEKLY_DST);
  return {
    dav,
    invite: res(`${CAL.home}INVITE-1.ics`, APPLE_INVITATION, eventId(`${CAL.home}INVITE-1.ics`)),
    gym: res(`${CAL.home}PLAIN-2.ics`, PLAIN, eventId(`${CAL.home}PLAIN-2.ics`)),
    dentist: res(`${CAL.home}PLAIN-1.ics`, PLAIN_WITH_EMAIL_ALARM, eventId(`${CAL.home}PLAIN-1.ics`)),
    apple: res(`${BOOK}apple.vcf`, APPLE_CARD, contactId(`${BOOK}apple.vcf`)),
    bridge: res(`${BOOK}bridge.vcf`, BRIDGE_CARD, contactId(`${BOOK}bridge.vcf`)),
    // A Google-synced UID whose '@' a server double-encoded: today's client sends the href back verbatim.
    odd: { id: eventId(`${CAL.family}abc%2540google.com.ics`), etag: '' },
  };
}

const GID = 'AAMkAGI2THVSAAA=';
const INBOX_ID = 'AQMkInboxFolderId';
const GMID = '18c2f0a1b2c3d4e5';
const LINKED_RAW = rawMessage({ subject: 'Board deck', body: 'Numbers attached.' });

function m365Fake(): FakeLinked {
  const wk: Record<string, [string, string]> = {
    inbox: [INBOX_ID, 'Inbox'], sentitems: ['AQMkSent', 'Sent Items'], drafts: ['AQMkDrafts', 'Drafts'],
    deleteditems: ['AQMkDeleted', 'Deleted Items'], junkemail: ['AQMkJunk', 'Junk Email'], archive: ['AQMkArchive', 'Archive'],
  };
  const message = {
    id: GID, receivedDateTime: '2026-11-10T09:30:00Z', subject: 'Quarterly numbers', from: { emailAddress: { name: 'Boss', address: 'boss@work.example' } },
    toRecipients: [{ emailAddress: { name: null, address: M365_ADDRESS } }], ccRecipients: [], bodyPreview: 'Please review.',
    isRead: false, isDraft: false, flag: { flagStatus: 'flagged' }, hasAttachments: false, singleValueExtendedProperties: [{ id: 'Integer 0xe08', value: '2048' }],
  };
  return new FakeLinked()
    .route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders\/(inbox|sentitems|drafts|deleteditems|junkemail|archive)$/, (r) => {
      const [id, displayName] = wk[r.url.pathname.split('/').pop()!]!;
      return json(200, { id, displayName });
    })
    .route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders$/, (r) => (r.url.searchParams.has('$skip')
      ? json(200, { value: [{ id: 'AQMkLater', displayName: 'Later', totalItemCount: 1, unreadItemCount: 0, childFolderCount: 0 }] })
      : json(200, {
        value: [{ id: INBOX_ID, displayName: 'Inbox', totalItemCount: 12, unreadItemCount: 3, childFolderCount: 1 }],
        // A paging link in the shape Graph returns (encoded `$` keys): sent back verbatim by today's code.
        '@odata.nextLink': 'https://graph.microsoft.com/v1.0/me/mailFolders?%24select=id%2CdisplayName%2CtotalItemCount%2CunreadItemCount%2CchildFolderCount&%24top=100&%24skip=100',
      })))
    .route('graph.microsoft.com', new RegExp(`^/v1\\.0/me/mailFolders/${INBOX_ID}/childFolders$`), () => json(200, { value: [] }))
    .route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders\/inbox\/messages$/, () => json(200, { value: [message] }))
    .route('graph.microsoft.com', new RegExp(`^/v1\\.0/me/messages/${encodeURIComponent(GID)}$`), () => json(200, {
      id: GID, parentFolderId: INBOX_ID, isRead: false, singleValueExtendedProperties: [{ id: 'Integer 0xe08', value: String(LINKED_RAW.length) }],
    }))
    .route('graph.microsoft.com', new RegExp(`^/v1\\.0/me/mailFolders/${INBOX_ID}$`), () => json(200, { displayName: 'Inbox' }))
    .route('graph.microsoft.com', /\/\$value$/, () => new Response(LINKED_RAW));
}

function gmailFake(): FakeLinked {
  return new FakeLinked()
    .route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/labels$/, () => json(200, { labels: [
      { id: 'INBOX', name: 'INBOX', type: 'system' }, { id: 'SENT', name: 'SENT', type: 'system' }, { id: 'Label_7', name: 'Clients/Acme', type: 'user' },
    ] }))
    .route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/labels\/[^/]+$/, (r) => json(200, { id: decodeURIComponent(r.url.pathname.split('/').pop()!), messagesTotal: 3, messagesUnread: 0 }))
    .route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/messages$/, () => json(200, { messages: [{ id: GMID }] }))
    .route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/messages\/[0-9a-f]+$/, (r) => {
      const format = r.url.searchParams.get('format');
      if (format === 'minimal') return json(200, { id: GMID, labelIds: ['INBOX'], sizeEstimate: LINKED_RAW.length });
      if (format === 'raw') return json(200, { raw: gmailB64(LINKED_RAW) });
      return json(200, {
        id: GMID, labelIds: ['INBOX'], snippet: 'Numbers attached.', sizeEstimate: 3000, internalDate: '1794400000000',
        payload: { mimeType: 'text/plain', headers: [{ name: 'From', value: 'Boss <boss@corp.example>' }, { name: 'To', value: GMAIL_ADDRESS }, { name: 'Subject', value: 'Board deck' }] },
      });
    });
}

interface Live { name: string; scenario: Scenario; expected: readonly Record<string, string | number>[] }

/** Builds a live scenario whose decorator lines land in `sink` (the World's logger is swapped before the first call). */
function live(name: string, world: () => { o: Awaited<ReturnType<Scenario['world']>>; seeds?: DavSeeds }, run: (w: World, s: DavSeeds | undefined) => Promise<void>,
  sink: { log: Logger }, setup?: (w: World) => Promise<void>, expected: readonly Record<string, string | number>[] = []): Live {
  let seeds: DavSeeds | undefined;
  return {
    name, expected,
    scenario: {
      name, covers: name,
      world: () => { const r = world(); seeds = r.seeds; return r.o; },
      setup: async (w) => { await setup?.(w); (w.deps as { log: Logger }).log = sink.log; },
      run: (w) => run(w, seeds),
    },
  };
}

describe('D. the live path through createServices: zero observations on today\'s tool calls', () => {
  it('calendar, contacts, Microsoft 365 and Gmail tool calls over the e2e fixture world, a partition redirect included', async () => {
    const dav = (): { o: { dav: FakeDav }; seeds: DavSeeds } => { const s = davWorld(); return { o: { dav: s.dav }, seeds: s }; };
    const redirected = (): { o: { dav: FakeDav }; seeds: DavSeeds } => {
      const s = davWorld();
      // iCloud moves an account to another partition: the home listing is redirected there (a declared host pattern).
      s.dav.redirect({ path: CAL_HOME, to: `https://p43-caldav.icloud.com${CAL_HOME}`, status: 301, times: 1 });
      return { o: { dav: s.dav }, seeds: s };
    };
    const m365 = (): { o: { env: typeof LINKED_ENV; linked: FakeLinked } } => ({ o: { env: { ...LINKED_ENV }, linked: m365Fake() } });
    const gmail = (): { o: { env: typeof LINKED_ENV; linked: FakeLinked } } => ({ o: { env: { ...LINKED_ENV }, linked: gmailFake() } });
    const sink = captureLogger();
    const link = (p: 'm365' | 'gmail') => (w: World): Promise<void> => linkDirect(w.env, w.fake, w.linked!, p);
    const scenarios: Live[] = [
      live('calendar.list_calendars', dav, async (w) => { await w.call('calendar_list_calendars'); }, sink),
      live('calendar.list_events', dav, async (w) => { await w.call('calendar_list_events', { start: { date: '2026-11-01' }, end: { date: '2026-12-01' } }); }, sink),
      live('calendar.get_event', dav, async (w, s) => { await w.call('calendar_get_event', { eventId: s!.gym.id }); }, sink),
      live('calendar.create_event', dav, async (w) => {
        await w.call('calendar_create_event', { calendarId: calId(CAL.home), summary: 'Coffee', start: { dateTime: '2026-11-20T10:00:00Z' }, end: { dateTime: '2026-11-20T11:00:00Z' }, attendees: [{ email: FRIEND, name: 'Friend' }] });
      }, sink),
      live('calendar.update_event', dav, async (w, s) => { await w.call('calendar_update_event', { eventId: s!.gym.id, etag: s!.gym.etag, scope: 'all', changes: { summary: 'Gym (evening)' } }); }, sink),
      live('calendar.delete_event', dav, async (w, s) => { await w.call('calendar_delete_event', { eventId: s!.dentist.id, etag: s!.dentist.etag, scope: 'all' }); }, sink),
      live('calendar.respond', dav, async (w, s) => { await w.call('calendar_respond', { eventId: s!.invite.id, etag: s!.invite.etag, response: 'accepted' }); }, sink),
      live('calendar.redirected_partition', redirected, async (w) => { await w.call('calendar_list_calendars'); }, sink),
      live('contacts.search', dav, async (w) => { await w.call('contacts_search', {}); }, sink),
      live('contacts.get', dav, async (w, s) => { await w.call('contacts_get', { id: s!.apple.id }); }, sink),
      live('contacts.upsert', dav, async (w) => { await w.call('contacts_upsert', { fields: { fullName: 'Nina Neu', emails: [{ value: 'nina@example.org', label: 'home' }] } }); }, sink),
      live('contacts.update', dav, async (w, s) => { await w.call('contacts_upsert', { id: s!.bridge.id, etag: s!.bridge.etag, fields: { emails: [{ value: 'bridge2@example.org', label: 'work' }] } }); }, sink),
      live('contacts.delete', dav, async (w, s) => { await w.call('contacts_delete', { id: s!.bridge.id, etag: s!.bridge.etag }); }, sink),
      live('m365.list_folders', m365, async (w) => { await w.call('mail_list_folders', { account: 'm365' }); }, sink, link('m365')),
      live('m365.search', m365, async (w) => { await w.call('mail_search', { account: 'm365', folder: 'inbox' }); }, sink, link('m365')),
      live('m365.get', m365, async (w) => { await w.call('mail_get', { id: encodeM365MessageId(GID) }); }, sink, link('m365')),
      live('gmail.list_folders', gmail, async (w) => { await w.call('mail_list_folders', { account: 'gmail' }); }, sink, link('gmail')),
      live('gmail.search', gmail, async (w) => { await w.call('mail_search', { account: 'gmail', folder: 'inbox' }); }, sink, link('gmail')),
      live('gmail.get', gmail, async (w) => { await w.call('mail_get', { id: encodeGmailMessageId(GMID) }); }, sink, link('gmail')),
    ];
    const counts: Record<string, number> = {};
    for (const s of scenarios) {
      const rec = await record(s.scenario, TEST_VARS);
      const sent = rec.events.filter((e) => /^egress (davFetch (caldav|carddav)|linkedFetch) /.test(e));
      counts[s.name] = sent.length;
      expect(sent.length, s.name).toBeGreaterThan(0);
      expect(rec.results.every((r) => !r.isError), `${s.name}: ${JSON.stringify(rec.results).slice(0, 400)}`).toBe(true);
      // The odd cases really happened: the partition redirect was followed, the Graph paging link was sent back verbatim.
      if (s.name === 'calendar.redirected_partition') expect(rec.events.some((e) => e.startsWith('wire fetch PROPFIND https://p43-caldav.icloud.com/123/calendars/'))).toBe(true);
      if (s.name === 'm365.list_folders') expect(rec.events.some((e) => e.startsWith('egress linkedFetch graph /v1.0/me/mailFolders?%24select=') && e.includes('%24skip=100'))).toBe(true);
    }
    expect(sink.records().filter((l) => OBSERVATION_CODES.includes(l.reason as never))).toEqual([]);
  });

  it('the decorator IS on that path: a double-encoded href the server handed out is logged (route_unmatched path_double_encoding), and the call still succeeds', async () => {
    const sink = captureLogger();
    const s = live('calendar.get_event_odd', () => {
      const seeds = davWorld();
      seeds.dav.putResource(`${CAL.family}abc%2540google.com.ics`, PLAIN);
      return { o: { dav: seeds.dav }, seeds };
    }, async (w, seeds) => { await w.call('calendar_get_event', { eventId: seeds!.odd.id }); }, sink);
    const rec = await record(s.scenario, TEST_VARS);
    expect(rec.results.map((r) => r.isError)).toEqual([false]);
    expect(rec.events.some((e) => e.includes('GET https://p42-caldav.icloud.com/123/calendars/family/abc%2540google.com.ics'))).toBe(true);
    expect(sink.records().filter((l) => OBSERVATION_CODES.includes(l.reason as never))).toEqual([
      { level: 'warn', event: 'upstream', reason: 'route_unmatched', connector: 'icloud-calendar', upstream: 'caldav', method: 'GET', route: 'event-get', code: 'path_double_encoding' },
    ]);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// E. Live-shape risks: strings today's code can send that the recording does not contain

describe('E. live-shape risks (findings: what observe mode would log; nothing is widened here)', () => {
  const observe = async (req: DavHttpRequest | LinkedHttpRequest): Promise<Record<string, string | number>[]> => {
    const cap = captureLogger();
    const { egress } = stubEgress((r) => r.url);
    // A fresh (real) checker source per case, so this file's own lines never use up the real source's per-isolate caps.
    const source = { decls: CONNECTOR_DECLS, compileManifest, bindSettings, checkRequest, checkHost };
    const e = checkedEgress(egress, { log: cap.log, publicHostname: PUBLIC, source });
    await ('service' in req ? e.davFetch(req) : e.linkedFetch(req));
    return cap.records();
  };
  const dav = (path: string, o: Partial<DavHttpRequest> = {}): DavHttpRequest => ({
    service: 'caldav', method: 'GET', url: `https://p42-caldav.icloud.com${path}`, headers: {}, timeoutMs: 20_000, maxResponseBytes: 8_388_608, ...o,
  });
  const graph = (path: string, max = 2_097_152): LinkedHttpRequest => ({ target: 'graph', path, bearer: 'access-token-0123456789', timeoutMs: 20_000, maxResponseBytes: max });
  const w = (f: Record<string, string>): Record<string, string | number> => ({ level: 'warn', event: 'upstream', ...f });

  it('R1 an encoded slash in a provider id: a Graph id with "/" (encodeURIComponent → %2F) is sent today and would be logged', async () => {
    const id = 'AAMkAGI2/THVSAAA+bc=';
    const path = `/v1.0/me/messages/${encodeURIComponent(id)}?$select=id,parentFolderId`;
    expect(cleanLinkedPath(path)).toBe(true);   // today's egress sends it
    expect(await observe(graph(path))).toEqual([w({ connector: 'graph-mail', upstream: 'graph', reason: 'route_unmatched', method: 'GET', code: 'path_encoded_separator' })]);
    // DAV never sends one: the href rules refuse %2F before egress.
    expect(isValidPath('/123/calendars/home/a%2Fb.ics')).toBe(false);
  });

  it('R2a lowercase escapes in a server href are accepted (no line)', async () => {
    const path = '/123/calendars/home/abc%3a1%40example.com.ics';
    expect(isValidPath(path)).toBe(true);
    expect(await observe(dav(path))).toEqual([]);
  });

  it('R2b an escape of an unreserved character in a server href (%7E, %2D) is sent verbatim today and would be logged', async () => {
    for (const path of ['/123/calendars/home/%7Euser-1.ics', '/123/calendars/home/a%2Db.ics', '/123/calendars/%41BC/']) {
      expect(isValidPath(path), path).toBe(true);
      const method = path.endsWith('/') ? 'PROPFIND' : 'GET';
      const req = method === 'GET' ? dav(path) : dav(path, { method, headers: { Depth: '0', 'Content-Type': 'application/xml; charset=utf-8' }, body: '<x/>' });
      expect(await observe(req), path).toEqual([w({ connector: 'icloud-calendar', upstream: 'caldav', reason: 'route_unmatched', method, ...(method === 'GET' ? { route: 'event-get' } : {}), code: 'path_noncanonical_escape' })]);
    }
  });

  it('R2c an escape that is not UTF-8 (a Latin-1 server name, %E9) passes the href rules and would be logged', async () => {
    const path = '/123/calendars/home/caf%E9.ics';
    expect(isValidPath(path)).toBe(true);
    expect(await observe(dav(path))).toEqual([w({ connector: 'icloud-calendar', upstream: 'caldav', reason: 'route_unmatched', method: 'GET', route: 'event-get', code: 'path_percent_invalid' })]);
  });

  it('R3 a raw ";" or a second "?" in a Graph paging link (sent back verbatim by graph.ts nextPath) would be logged', async () => {
    const semi = '/v1.0/me/mailFolders?%24select=id&%24top=100&%24skiptoken=abc;def';
    const second = '/v1.0/me/mailFolders?%24top=100&%24skiptoken=abc?def';
    for (const p of [semi, second]) {
      expect(cleanLinkedPath(p), p).toBe(true);
      // graph.ts nextPath keeps both through `new URL(link).pathname + search`.
      const u = new URL(`https://graph.microsoft.com${p}`);
      expect(u.pathname + u.search).toBe(p);
    }
    expect(await observe(graph(semi))).toEqual([w({ connector: 'graph-mail', upstream: 'graph', reason: 'route_unmatched', method: 'GET', code: 'query_char' })]);
    expect(await observe(graph(second))).toEqual([w({ connector: 'graph-mail', upstream: 'graph', reason: 'route_unmatched', method: 'GET', code: 'query_second_question' })]);
  });

  it('R3b a Graph child-folder paging link in OData key syntax, mailFolders(\'id\')/childFolders, would be logged', async () => {
    const p = "/v1.0/me/mailFolders('AQMkInboxFolderId')/childFolders?%24select=id%2CdisplayName&%24top=100&%24skip=100";
    expect(cleanLinkedPath(p)).toBe(true);
    expect(await observe(graph(p))).toEqual([w({ connector: 'graph-mail', upstream: 'graph', reason: 'route_unmatched', method: 'GET', code: 'path_unmatched' })]);
  });

  it('R4 an encoded percent sign in a DAV path (%25) passes the href rules and would be logged', async () => {
    const path = '/123/calendars/home/abc%2540google.com.ics';
    expect(isValidPath(path)).toBe(true);
    expect(await observe(dav(path, { method: 'DELETE', headers: { 'If-Match': '"e1"' } }))).toEqual([
      w({ connector: 'icloud-calendar', upstream: 'caldav', reason: 'route_unmatched', method: 'DELETE', route: 'event-delete', code: 'path_double_encoding' }),
    ]);
  });

  it('R5 a non-ASCII etag (Latin-1 bytes in the server\'s ETag header, echoed in If-Match) passes egress and would be logged', async () => {
    const etag = '"café-1"';
    expect(/[^\t -~\u0080-\u00ff]/.test(etag)).toBe(false);   // today's egress header rule admits it
    expect(await observe(dav('/123/calendars/home/PLAIN-2.ics', { method: 'PUT', headers: { 'Content-Type': 'text/calendar; charset=utf-8', 'If-Match': etag }, body: 'BEGIN:VCALENDAR' }))).toEqual([
      w({ connector: 'icloud-calendar', upstream: 'caldav', reason: 'route_unmatched', method: 'PUT', route: 'event-put', code: 'header_value_non_ascii' }),
    ]);
    expect(await observe(dav('/123/calendars/home/PLAIN-2.ics', { method: 'DELETE', headers: { 'If-Match': 'W/"abc"' } }))).toEqual([]);
  });
});
