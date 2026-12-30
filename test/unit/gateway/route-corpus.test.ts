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
//  D. The live path: real tool calls through the real MCP handler → the tool layer (which installs the decorator) →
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
    // S2: Gmail's message-thread route (format=minimal, the same 2 MiB limit) also accepts the recorded minimal reads.
    expect([...covered].sort()).toEqual([
      'gmail-mail label', 'gmail-mail labels', 'gmail-mail message', 'gmail-mail message-raw', 'gmail-mail message-thread', 'gmail-mail messages-list',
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
  it('every DAV, linked API and token call of the 35 scenarios, one decorator per scenario (as the tool layer builds one per call)', async () => {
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
        // The frozen recording predates S2, whose Microsoft token target is 'ms-token' (plan 3.8; declared entry
        // D-S2-TOKENPATH): the old name is mapped, the golden itself is never edited.
        const target = t.target === 'm365-token' ? 'ms-token' : t.target;
        const req: LinkedHttpRequest = { target: target as LinkedHttpRequest['target'], path: t.path, form: t.form, timeoutMs: 20_000, maxResponseBytes: t.max };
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
// D. The live path: real tool calls through the tool layer (which installs the decorator)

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
        // A paging link in the shape Graph returns (encoded `$` keys): the connector rebuilds the next page from it.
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

// D6b: the section-D calls are written in today's form and lifted to the new contract before they are sent (second-format
// ids per plan §1, written here independently of the product encoder; `account: 'icloud'` on writes; a read tool's
// `account` becomes `accounts: [..]`). Nothing else changes.
function b64u(s: string): string {
  let bin = '';
  for (const x of new TextEncoder().encode(s)) bin += String.fromCharCode(x);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function v2(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(v2);
  if (typeof v !== 'string') return v;
  let m: RegExpExecArray | null;
  if ((m = /^m1\.(.*)$/s.exec(v)) !== null) return `m2.icloud.${b64u(m[1]!)}`;
  if ((m = /^mo1\.(.*)$/s.exec(v)) !== null) return `m2.m365.${m[1]!}`;
  if ((m = /^mg1\.(.*)$/s.exec(v)) !== null) return `m2.gmail.${b64u(m[1]!)}`;
  if ((m = /^([kec])1\.(.*)$/s.exec(v)) !== null) return `${m[1]!}2.icloud.${m[2]!}`;
  return v;
}
const LIFT_WRITES = new Set(['calendar_create_event', 'calendar_update_event', 'calendar_delete_event', 'calendar_respond', 'contacts_upsert', 'contacts_delete']);
function lifted(w: World): World {
  return new Proxy(w, {
    get(t, p) {
      if (p !== 'call') return Reflect.get(t, p);
      return (tool: string, args: Record<string, unknown> = {}) => {
        const out: Record<string, unknown> = LIFT_WRITES.has(tool) ? { account: 'icloud' } : {};
        for (const [k, x] of Object.entries(args)) {
          if (k === 'account' && !LIFT_WRITES.has(tool)) out.accounts = [x];
          else out[k] = ['id', 'eventId', 'calendarId', 'calendarIds'].includes(k) ? v2(x) : x;
        }
        return t.call(tool, out);
      };
    },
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
      run: (w) => run(lifted(w), seeds),
    },
  };
}

describe('D. the live path through the tool layer: zero observations on today\'s tool calls', () => {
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
      // The odd cases really happened: the partition redirect was followed; the Graph paging link was followed, the next
      // page REBUILT by the connector on its own declared folders route from the link's $skip (never the link as given:
      // nothing with the link's encoded `%24` keys goes out).
      if (s.name === 'calendar.redirected_partition') expect(rec.events.some((e) => e.startsWith('wire fetch PROPFIND https://p43-caldav.icloud.com/123/calendars/'))).toBe(true);
      if (s.name === 'm365.list_folders') {
        expect(rec.events).toContain('egress linkedFetch graph /v1.0/me/mailFolders?$select=id,displayName,totalItemCount,unreadItemCount,childFolderCount&$top=100&$skip=100 bearer=<m365 access token 1> max=2097152');
        expect(rec.events.filter((e) => e.startsWith('egress linkedFetch graph /v1.0/me/mailFolders?') && e.includes('%24'))).toEqual([]);
      }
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

  it('R1 an encoded slash in a provider id: accepted inside a declared Graph id capture (no line), refused everywhere else', async () => {
    // D4c-mail-3 (amendment A-M15): the Graph id captures declare `encodedSlash`, so this request, which today's code
    // sends, is no longer an observation; every other position, route and declaration still refuses `%2F`.
    const id = 'AAMkAGI2/THVSAAA+bc=';
    const path = `/v1.0/me/messages/${encodeURIComponent(id)}?$select=id,parentFolderId`;
    expect(cleanLinkedPath(path)).toBe(true);   // today's egress sends it
    expect(await observe(graph(path))).toEqual([]);
    // The same escape outside an id capture, on the well-known route, lowercase, or on Gmail: logged as before.
    for (const [p, code] of [
      ['/v1.0/me/mail%2FFolders?$select=id', 'path_encoded_separator'],
      ['/v1.0/me/mailFolders/inbox%2F?$select=id,displayName', 'path_encoded_separator'],
      [`/v1.0/me/messages/${encodeURIComponent(id).replace('%2F', '%2f')}?$select=id`, 'path_encoded_separator'],
    ] as const) {
      expect(await observe(graph(p)), p).toEqual([w({ connector: 'graph-mail', upstream: 'graph', reason: 'route_unmatched', method: 'GET', code })]);
    }
    expect(await observe({ target: 'gmail', path: '/gmail/v1/users/me/labels/a%2Fb', bearer: 'access-token-0123456789', timeoutMs: 20_000, maxResponseBytes: 2_097_152 }))
      .toEqual([w({ connector: 'gmail-mail', upstream: 'gmail', reason: 'route_unmatched', method: 'GET', code: 'path_encoded_separator' })]);
    // DAV never sends one: the href rules refuse %2F before egress, and every DAV route of the checker refuses it.
    expect(isValidPath('/123/calendars/home/a%2Fb.ics')).toBe(false);
    for (const decl of ['icloud-calendar', 'icloud-contacts', 'caldav', 'carddav']) {
      const c = observedChecker(decl, PUBLIC);
      if (c === null) continue;   // the generic DAV declarations need settings to bind; the presets carry the same routes
      for (const r of (declOf(decl).egress.http ?? []).flatMap((e) => e.routes)) {
        const res = checkRequest(c.checker, ENDPOINT[decl]!, { route: r.name, method: r.method, path: '/123/calendars/home/a%2Fb.ics' });
        expect(res.ok ? 'accepted' : res.rule, `${decl} ${r.name}`).toBe('path_encoded_separator');
      }
    }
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

  it('R3 a raw ";" or a second "?" in a Graph paging link (the replaced code sent the link back verbatim; the connector rebuilds the page) would be logged', async () => {
    const semi = '/v1.0/me/mailFolders?%24select=id&%24top=100&%24skiptoken=abc;def';
    const second = '/v1.0/me/mailFolders?%24top=100&%24skiptoken=abc?def';
    for (const p of [semi, second]) {
      expect(cleanLinkedPath(p), p).toBe(true);
      // nextPath keeps both through `new URL(link).pathname + search` (the replaced code sent that back as the next request;
      // the connector now only reads the page token through it and rebuilds the next page on its own base, rebuiltPagePath).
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

  it('R1b a %2F in any segment of any recorded request is refused, except inside a declared Graph id capture of the route that accepted it', () => {
    let refusedN = 0;
    let acceptedN = 0;
    for (const q of recordedRequests()) {
      const qi = q.target.indexOf('?');
      const pathname = qi < 0 ? q.target : q.target.slice(0, qi);
      const query = qi < 0 ? '' : q.target.slice(qi);
      const segs = pathname.split('/');
      for (const m of checkAll(q).accepted) {
        const spec = (declOf(q.decl).egress.http ?? []).flatMap((e) => e.routes).find((r) => r.name === m.route)!;
        for (let i = 1; i < segs.length; i++) {
          const variant = [...segs.slice(0, i), `${segs[i]}%2Fz`, ...segs.slice(i + 1)].join('/') + query;
          const r = checkAll(q, { path: variant });
          const mine = [...r.accepted, ...r.refused].find((x) => x.route === m.route)!;
          const inCapture = segs[i] !== '' && (spec.encodedSlash ?? []).some((n) => m.captures[n]?.raw === segs[i]);
          if (inCapture) {
            expect(mine.ok ? (mine as RouteMatch).target : (mine as RouteRefusal).rule, `${at(q)} segment ${i}`).toBe(variant);
            acceptedN++;
          } else {
            expect(mine.ok ? 'accepted' : (mine as RouteRefusal).rule, `${at(q)} segment ${i}`).toBe('path_encoded_separator');
            refusedN++;
          }
        }
      }
    }
    // Every DAV position and every fixed Graph and Gmail segment refused; only the recorded Graph ids accepted.
    // S2: +12 refused: Gmail's message-thread route also accepts the recorded minimal and raw reads (2 requests × 6
    // segments), and refuses every %2F variant of them as the message route does.
    // S2 fix pass (C-4): folder-get no longer accepts a lowercase word, so the 8 recorded well-known reads (`inbox`, …)
    // match only the well-known route and are no longer counted under folder-get: -8 accepted (`inbox%2Fz` was a valid
    // folder id there) and -24 refused (their 3 fixed segments), from 327/17.
    expect({ refusedN, acceptedN }).toEqual({ refusedN: 303, acceptedN: 9 });
  });

  it('R1c a leading "." is allowed in Graph ids, so "." and ".." ids rest on the checker\'s target rule: refused on each of the six id routes', () => {
    const c = observedChecker('graph-mail', PUBLIC)!;
    const paths = (id: string): [string, string][] => [
      ['folder-children', `/v1.0/me/mailFolders/${id}/childFolders?$top=100`], ['folder-get', `/v1.0/me/mailFolders/${id}?$select=displayName`],
      ['messages-list', `/v1.0/me/mailFolders/${id}/messages?$top=20`], ['message-meta', `/v1.0/me/messages/${id}?$select=id`],
      ['message-raw', `/v1.0/me/messages/${id}/$value`], ['attachments', `/v1.0/me/messages/${id}/attachments?$top=100`],
    ];
    for (const id of ['.', '..']) {
      for (const [route, path] of paths(id)) {
        expect(checkRequest(c.checker, 'graph', { route, method: 'GET', path }), path).toEqual({ ok: false, reason: 'route_refused', rule: 'path_dot_segment', route });
      }
    }
    // A bare id that only LOOKS like a dot-segment to a normalizing server (dots, then spaces or a ';' parameter) is refused
    // on these six routes too (moved: '...' was accepted before the dot-like rule); ids that merely contain dots are not.
    for (const id of ['...', '..%3Bx', '..%20', '.%20']) {
      for (const [route, path] of paths(id)) {
        expect(checkRequest(c.checker, 'graph', { route, method: 'GET', path }), path).toEqual({ ok: false, reason: 'route_refused', rule: 'path_dot_segment', route });
      }
    }
    for (const id of ['.x', '..x', 'x.', '.AAMkAGI2', '...a', 'a...', '.hidden', 'a.b', '..a']) {
      for (const [route, path] of paths(id)) expect(checkRequest(c.checker, 'graph', { route, method: 'GET', path }).ok, path).toBe(true);
    }
  });

  it('O11 an apostrophe in a Graph $expand: the checker passes the raw "\'" through; the URL parser sends %27, old and new alike', () => {
    const withQuote = recordedRequests().filter((q) => q.kind === 'linked' && q.target.includes("'"));
    expect(withQuote.length).toBeGreaterThan(0);
    for (const q of withQuote) {
      const last = q.fetched[q.fetched.length - 1]!;
      expect(last, at(q)).toContain('%27');
      const accepted = checkAll(q).accepted;
      expect(accepted.length, at(q)).toBeGreaterThan(0);
      for (const m of accepted) {
        expect(m.target, at(q)).toBe(q.target);
        expect(new URL(m.url).href, at(q)).toBe(last);
      }
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// F. Linked requests through the REAL handle (D4c-mail-3: the checker ENFORCES for the linked connectors)
//  Every linked request of the recording, and every request the live connectors send over the linked unit tests' fixture
//  worlds (S2: driven through the connectors themselves, the frozen copies of the old services being retired; ids
//  containing '/', '+', '=' and a leading '.'),
//  goes through the real handles of test/kit/fake-bearer.ts (real createConnectorHandles, the real checker compiled
//  from the real declaration) under the route whose response limit equals the limit today's call passes: each reaches
//  the scripted transport byte-identical with that limit and today's timeout. Then the exhaustive id-alphabet table (what
//  an id may contain once encodeURIComponent has written it), the multi-character hazards, and the negatives of plan
//  §2.E.5 (nothing reaches the transport; the client sees internal{route_refused|host_refused}).

type Sent = { readonly decl: 'graph-mail' | 'gmail-mail'; readonly path: string; readonly max: number; readonly from: string };
type Bearer = import('../../kit/fake-bearer').FakeBearer;
/** Loaded on first use, so this section adds no import to the file's header. */
const bearerKit = async (): Promise<typeof import('../../kit/fake-bearer')> => import('../../kit/fake-bearer');

/** The declared route of `decl` that accepts `path` with response limit `max`: the route the connector must name. */
function routeFor(decl: string, path: string, max: number): string | null {
  const c = observedChecker(decl, PUBLIC)!;
  for (const r of routesOf(decl, 'GET')) {
    const res = checkRequest(c.checker, ENDPOINT[decl]!, { route: r.name, method: 'GET', path });
    if (res.ok && res.maxResponseBytes === max) return r.name;
  }
  return null;
}

/** Real handles over a transport that answers 200 to everything (one instance serves many requests). */
async function bearerFor(decl: string): Promise<Bearer> {
  const { bearerResponse, fakeBearer } = await bearerKit();
  return fakeBearer(declOf(decl), () => bearerResponse(200, { ok: true }));
}

/** One request through the handle: what reached the transport, and the error the connector saw (null when sent). */
async function viaHandle(f: Bearer, req: Record<string, unknown>): Promise<{ sent: readonly unknown[]; error: { code?: string; detail?: Record<string, unknown> } | null }> {
  const before = f.calls.length;
  let error: { code?: string; detail?: Record<string, unknown> } | null = null;
  try {
    const res = await f.handles.http(req as never);
    expect(res.status).toBe(200);
  } catch (e) {
    error = e as { code?: string; detail?: Record<string, unknown> };
  }
  return { sent: f.calls.slice(before), error };
}

/** The answer of a FakeLinked route table for one request (its routes, without the fake's token machinery). */
async function answerFrom(fake: FakeLinked, host: 'graph.microsoft.com' | 'gmail.googleapis.com', path: string): Promise<import('../../../src/core/egress').LinkedHttpResponse> {
  const url = new URL(`https://${host}${path}`);
  const rt = fake.routes.find((x) => x.method === 'GET' && x.host === host && x.path.test(url.pathname));
  const res = rt === undefined ? json(404, { error: { code: 'ErrorItemNotFound' } }) : await rt.fn({ method: 'GET', url, headers: new Headers(), body: '', bytes: new Uint8Array(0) });
  return { status: res.status, headers: res.headers, bytes: new Uint8Array(await res.arrayBuffer()) };
}

/**
 * Every Graph and Gmail API request the LIVE connectors send over the linked unit tests' fixture worlds (S2: the frozen
 * copies of the old services this table was first driven through are retired; the seven linked recordings above stay
 * the independent literals). Each tool call is one connector instance over the real handles (test/kit/fake-bearer.ts),
 * answered by the fixture world's route table; what reached the transport is collected.
 */
async function todaysLinkedTraffic(): Promise<Sent[]> {
  type Conn = import('../../../src/categories/mail/dto').MailConnector;
  const { fakeBearer } = await bearerKit();
  const { graphMailConnector } = await import('../../../src/connectors/graph-mail/index');
  const { gmailMailConnector } = await import('../../../src/connectors/gmail-mail/index');
  const { asLocal } = await import('../../../src/gateway/kit');
  const sent: Sent[] = [];
  let from = '';
  /** One tool call: a fresh connector instance over real handles answered by `fake`; its transport calls are collected. */
  const call = async <T>(decl: 'graph-mail' | 'gmail-mail', fake: FakeLinked, op: (c: Conn) => Promise<T>): Promise<T> => {
    const host = decl === 'graph-mail' ? 'graph.microsoft.com' : 'gmail.googleapis.com';
    const f = fakeBearer(declOf(decl), (path) => answerFrom(fake, host, path));
    try {
      const conn = (decl === 'graph-mail' ? graphMailConnector : gmailMailConnector).create(f.handles) as Conn;
      return await op(conn);
    } finally {
      for (const c of f.calls) sent.push({ decl, path: c.path, max: c.maxBytes, from });
      f.end();
    }
  };
  const seg = (u: URL, i: number): string => decodeURIComponent(u.pathname.split('/')[i]!);
  const raw = rawMessage({ attachment: { name: 'notes.csv', type: 'text/csv', text: 'a,b\n1,2' } });

  // Microsoft 365: graph.test.ts's mailbox, plus folder and message ids with '/', '+', '=' and a leading '.'.
  const SLASH_FOLDER = 'AQMk/Odd+Id=';
  const DOT_FOLDER = '.AQMkDotted';
  const SLASH_MSG = 'AAMk/Slash+Id=';
  const DOT_MSG = '.AAMkDotted';
  const BIG_MSG = 'AAMk/Big+Msg==';
  const folder = (id: string, displayName: string, children: number) => ({ id, displayName, totalItemCount: 2, unreadItemCount: 1, childFolderCount: children });
  const msg = (id: string) => ({
    id, receivedDateTime: '2026-11-10T09:30:00Z', subject: 'Quarterly numbers', from: { emailAddress: { name: 'Boss', address: 'boss@work.example' } },
    toRecipients: [], ccRecipients: [], bodyPreview: 'Please review.', isRead: false, isDraft: false, flag: { flagStatus: 'flagged' },
    hasAttachments: false, singleValueExtendedProperties: [{ id: 'Integer 0xe08', value: '2048' }],
  });
  const wk: Record<string, [string, string]> = {
    inbox: [INBOX_ID, 'Inbox'], sentitems: ['AQMkSent', 'Sent Items'], drafts: ['AQMkDrafts', 'Drafts'],
    deleteditems: ['AQMkDeleted', 'Deleted Items'], junkemail: ['AQMkJunk', 'Junk Email'], archive: ['AQMkArchive', 'Archive'],
  };
  const g = new FakeLinked()
    .route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders\/[^/]+$/, (r) => json(200, { id: seg(r.url, 4), displayName: `Folder ${seg(r.url, 4)}` }))
    .route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders\/(inbox|sentitems|drafts|deleteditems|junkemail|archive)$/, (r) => {
      const [id, displayName] = wk[seg(r.url, 4)]!;
      return json(200, { id, displayName });
    })
    .route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders$/, (r) => (r.url.searchParams.has('$skip')
      ? json(200, { value: [folder('AQMkLater', 'Later', 0)] })
      : json(200, {
        value: [folder(INBOX_ID, 'Inbox', 1), folder('AQMkSent', 'Sent Items', 0), folder(DOT_FOLDER, 'Dotted', 0)],
        '@odata.nextLink': 'https://graph.microsoft.com/v1.0/me/mailFolders?%24select=id%2CdisplayName%2CtotalItemCount%2CunreadItemCount%2CchildFolderCount&%24top=100&%24skip=100',
      })))
    .route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders\/[^/]+\/childFolders$/, (r) => {
      const id = seg(r.url, 4);
      return json(200, { value: id === INBOX_ID ? [folder('AQMkClients', 'Clients', 0), folder(SLASH_FOLDER, 'Odd', 1)] : id === SLASH_FOLDER ? [folder('AQMkDeep', 'Deep', 0)] : [] });
    })
    .route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders\/[^/]+\/messages$/, (r) => {
      const q = r.url.searchParams;
      const next = q.has('$skiptoken') || q.has('$skip') ? {}
        : { '@odata.nextLink': q.has('$search') ? 'https://graph.microsoft.com/v1.0/me/x?$skip=20' : 'https://graph.microsoft.com/v1.0/me/x?$skiptoken=Zm9v%2FYmFy%3D%3D' };
      return json(200, { value: [msg(SLASH_MSG), msg(DOT_MSG)], ...next });
    })
    .route('graph.microsoft.com', /^\/v1\.0\/me\/messages\/[^/]+$/, (r) => {
      const id = seg(r.url, 4);
      if (r.url.searchParams.get('$select')?.includes('body')) {
        return json(200, { subject: 'Big deck', internetMessageHeaders: [{ name: 'Subject', value: 'Big deck' }], body: { contentType: 'text', content: 'Deck attached' } });
      }
      return json(200, {
        id, parentFolderId: SLASH_FOLDER, receivedDateTime: '2026-11-10T09:30:00Z', isRead: true, isDraft: false, flag: { flagStatus: 'notFlagged' },
        singleValueExtendedProperties: [{ id: 'Integer 0xe08', value: String(id === BIG_MSG ? 4_194_305 : raw.length) }],
      });
    })
    .route('graph.microsoft.com', /^\/v1\.0\/me\/messages\/[^/]+\/\$value$/, () => new Response(raw))
    .route('graph.microsoft.com', /^\/v1\.0\/me\/messages\/[^/]+\/attachments$/, () => json(200, { value: [{ name: 'deck.pptx', contentType: 'application/vnd.ms-powerpoint', size: 4_194_305, isInline: false }] }));
  type Page = { readonly next: unknown };
  /** A search tool call: resolve the folder (as the category does), then one page at `position`. */
  const search = (decl: 'graph-mail' | 'gmail-mail', fake: FakeLinked, folder: string, q: Record<string, unknown>, limit: number,
    position: unknown = null): Promise<Page> => call(decl, fake, async (c) => {
    const container = await c.resolveContainer({ ref: folder, field: 'folder' });
    return c.search({ container: container.local, includeSnippets: false, ...q } as never, { limit, position } as never) as Promise<Page>;
  });
  from = 'graph listFolders (paging link, children, a child id with "/")';
  await call('graph-mail', g, (c) => c.listContainers());
  const filter = { since: '2026-11-01', unreadOnly: true, includeSnippets: true };
  from = 'graph search ($filter)';
  const p1 = await search('graph-mail', g, 'inbox', filter, 1);
  from = 'graph search ($filter, page 2: a $skiptoken with "/")';
  await search('graph-mail', g, 'inbox', filter, 1, p1.next);
  const kql = { from: 'boss@work.example', subject: 'Q4 "numbers"', text: 'budget', before: '2026-12-01', unreadOnly: true };
  from = 'graph search ($search)';
  const k1 = await search('graph-mail', g, 'inbox', kql, 10);
  from = 'graph search ($search, page 2: $skip)';
  await search('graph-mail', g, 'inbox', kql, 10, k1.next);
  from = 'graph search by path (a folder id with "/")';
  await search('graph-mail', g, 'Inbox/Odd', {}, 5);
  from = 'graph search by path (a folder id with a leading ".")';
  await search('graph-mail', g, 'Dotted', {}, 5);
  from = 'graph get (a message id with "/"; its parent folder id with "/")';
  await call('graph-mail', g, (c) => c.fetchMessage(asLocal(SLASH_MSG), { mode: 'get' }));
  from = 'graph attachment';
  await call('graph-mail', g, (c) => c.fetchMessage(asLocal(SLASH_MSG), { mode: 'attachment' }));
  from = 'graph get (a message id with a leading ".")';
  await call('graph-mail', g, (c) => c.fetchMessage(asLocal(DOT_MSG), { mode: 'get' }));
  from = 'graph get (a large message: structured form and attachment list)';
  await call('graph-mail', g, (c) => c.fetchMessage(asLocal(BIG_MSG), { mode: 'get' }));

  // Gmail: gmail.test.ts's labels, hits and messages (hex ids and label ids never need an escape).
  const ID1 = '18c2f0a1b2c3d4e5';
  const ID2 = '18c2f0a1b2c3d4e6';
  const ID3 = '18c2f0a1b2c3d4e7';
  const metadata = (id: string) => ({
    id, labelIds: ['INBOX', 'UNREAD', 'STARRED'], snippet: 'Lunch &amp; numbers', sizeEstimate: 3000, internalDate: '1794400000000',
    payload: { mimeType: 'multipart/mixed', headers: [{ name: 'From', value: 'boss@corp.example' }, { name: 'Subject', value: 'Plan' }] },
  });
  const gm = new FakeLinked()
    .route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/labels$/, () => json(200, { labels: [
      { id: 'INBOX', name: 'INBOX', type: 'system' }, { id: 'SENT', name: 'SENT', type: 'system' }, { id: 'UNREAD', name: 'UNREAD', type: 'system' },
      { id: 'SPAM', name: 'SPAM', type: 'system' }, { id: 'Label_7', name: 'Clients/Acme', type: 'user' }, { id: '../evil', name: 'bad id', type: 'user' },
    ] }))
    .route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/labels\/[^/]+$/, (r) => json(200, { id: seg(r.url, 6), messagesTotal: 3, messagesUnread: 0 }))
    .route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/messages$/, (r) => json(200, r.url.searchParams.has('pageToken') ? {}
      : { messages: [{ id: ID1 }, { id: ID2 }, { id: 'NOT-HEX' }], nextPageToken: '0987654321' }))
    .route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/messages\/[0-9a-f]+$/, (r) => {
      const id = seg(r.url, 6);
      const f = r.url.searchParams.get('format');
      if (f === 'metadata') return id === ID2 ? json(404, {}) : json(200, metadata(id));
      if (f === 'minimal') return json(200, { id, labelIds: ['INBOX'], sizeEstimate: id === ID3 ? 4_194_314 : raw.length, internalDate: '1794400000000' });
      if (f === 'raw') return json(200, { id, raw: gmailB64(raw) });
      return json(200, { payload: { mimeType: 'multipart/mixed', headers: [{ name: 'Subject', value: 'Big' }], parts: [
        { mimeType: 'text/plain', headers: [], body: { data: 'SGVsbG8' } },
        { mimeType: 'application/pdf', filename: 'report.pdf', headers: [], body: { attachmentId: 'ANGjdJ', size: 4_194_314 } },
      ] } });
    });
  from = 'gmail listFolders (labels and counts)';
  await call('gmail-mail', gm, (c) => c.listContainers({ counts: true }));
  const terms = { from: 'boss "x" (y)', subject: 'plan', text: 'q4 budget', since: '2026-11-01', before: '2026-11-15', unreadOnly: true, flaggedOnly: true, includeSnippets: true };
  from = 'gmail search (every term, metadata per hit)';
  const s1 = await search('gmail-mail', gm, 'Clients/Acme', terms, 3);
  from = 'gmail search (page 2: pageToken)';
  await search('gmail-mail', gm, 'Clients/Acme', terms, 3, s1.next);
  from = 'gmail search (a role label; All Mail)';
  await search('gmail-mail', gm, 'junk', {}, 5);
  await search('gmail-mail', gm, 'All Mail', {}, 5);
  from = 'gmail get (minimal, raw)';
  await call('gmail-mail', gm, (c) => c.fetchMessage(asLocal(ID1), { mode: 'get' }));
  from = 'gmail attachment';
  await call('gmail-mail', gm, (c) => c.fetchMessage(asLocal(ID1), { mode: 'attachment' }));
  from = 'gmail get (a large message: full)';
  await call('gmail-mail', gm, (c) => c.fetchMessage(asLocal(ID3), { mode: 'get' }));
  return sent;
}

const GRAPH_ID_ROUTES: readonly (readonly [string, (e: string) => string, number])[] = [
  ['folder-children', (e) => `/v1.0/me/mailFolders/${e}/childFolders?$select=id,displayName,totalItemCount,unreadItemCount,childFolderCount&$top=100`, 2_097_152],
  ['folder-get', (e) => `/v1.0/me/mailFolders/${e}?$select=displayName`, 2_097_152],
  ['messages-list', (e) => `/v1.0/me/mailFolders/${e}/messages?$select=id,receivedDateTime&$top=20&$filter=receivedDateTime%20ge%201900-01-01T00%3A00%3A00Z&$orderby=receivedDateTime%20desc`, 2_097_152],
  ['message-meta', (e) => `/v1.0/me/messages/${e}?$select=id,parentFolderId,receivedDateTime,isRead,isDraft,flag&$expand=singleValueExtendedProperties(%24filter%3Did%20eq%20'Integer%200x0E08')`, 2_097_152],
  ['message-raw', (e) => `/v1.0/me/messages/${e}/$value`, 4_194_304],
  ['attachments', (e) => `/v1.0/me/messages/${e}/attachments?$select=name,contentType,size,isInline&$top=100`, 2_097_152],
];

/** The verdict of the real handle on a Graph id, per id route: 'accepted' (sent byte-identical, the route's limit), or the
 *  checker rule that refused it (nothing sent; the connector saw internal{route_refused}). */
async function idVerdicts(f: Bearer, id: string): Promise<string[]> {
  const c = observedChecker('graph-mail', PUBLIC)!;
  const out: string[] = [];
  for (const [route, build, max] of GRAPH_ID_ROUTES) {
    const path = build(encodeURIComponent(id));
    const r = await viaHandle(f, { route, method: 'GET', path });
    if (r.error === null) {
      expect(r.sent, `${route} ${path}`).toEqual([{ path, maxBytes: max, timeoutMs: 20_000 }]);
      out.push('accepted');
      continue;
    }
    expect(r.sent, `${route} ${path}`).toEqual([]);
    expect([r.error.code, r.error.detail?.reason], `${route} ${path}`).toEqual(['internal', 'route_refused']);
    const res = checkRequest(c.checker, 'graph', { route, method: 'GET', path });
    out.push(res.ok ? 'accepted by the checker, refused by the handle' : res.rule);
  }
  return out;
}

describe('F. linked requests through the real handle: byte-identical, with the declaration\'s limit for the route', () => {
  it('every linked request of the recording (27) reaches the transport exactly as recorded, with the recorded limit and today\'s timeout', async () => {
    const rec = recordedRequests().filter((q) => q.kind === 'linked');
    expect(rec.length).toBe(27);
    for (const q of rec) {
      const route = routeFor(q.decl, q.target, q.max);
      expect(route, at(q)).not.toBeNull();
      const f = await bearerFor(q.decl);
      const r = await viaHandle(f, { route, method: 'GET', path: q.target });
      expect(r.error, at(q)).toBeNull();
      expect(r.sent, at(q)).toEqual([{ path: q.target, maxBytes: q.max, timeoutMs: 20_000 }]);
      expect(f.lines, at(q)).toEqual([]);
      f.end();
    }
  });

  it('every request today\'s code sends over the linked unit tests\' fixture worlds (ids with "/", "+", "=", a leading ".") passes the same way', async () => {
    const sent = await todaysLinkedTraffic();
    const covered = new Set<string>();
    const slashRoutes = new Set<string>();
    const f = { 'graph-mail': await bearerFor('graph-mail'), 'gmail-mail': await bearerFor('gmail-mail') };
    for (const s of sent) {
      const label = `${s.from}: ${s.path} max=${s.max}`;
      const route = routeFor(s.decl, s.path, s.max);
      expect(route, label).not.toBeNull();
      const r = await viaHandle(f[s.decl], { route, method: 'GET', path: s.path });
      expect(r.error, label).toBeNull();
      expect(r.sent, label).toEqual([{ path: s.path, maxBytes: s.max, timeoutMs: 20_000 }]);
      covered.add(`${s.decl} ${route}`);
      if (s.path.split('?')[0]!.includes('%2F')) slashRoutes.add(route!);
    }
    expect(f['graph-mail'].lines).toEqual([]);
    expect(f['gmail-mail'].lines).toEqual([]);
    expect(sent.length).toBeGreaterThan(40);
    expect([...covered].sort()).toEqual([
      'gmail-mail label', 'gmail-mail labels', 'gmail-mail message', 'gmail-mail message-raw', 'gmail-mail messages-list',
      'graph-mail attachments', 'graph-mail folder-children', 'graph-mail folder-get', 'graph-mail folders', 'graph-mail message-meta',
      'graph-mail message-raw', 'graph-mail messages-list', 'graph-mail well-known',
    ]);
    // Every one of the six id routes carried an id containing '/' (as %2F), and only those routes did.
    expect([...slashRoutes].sort()).toEqual(['attachments', 'folder-children', 'folder-get', 'message-meta', 'message-raw', 'messages-list']);
    // Gmail ids are lowercase hex and label ids [A-Za-z0-9_-]: no Gmail request carries an escape in its path.
    expect(sent.filter((s) => s.decl === 'gmail-mail' && s.path.split('?')[0]!.includes('%'))).toEqual([]);
  });

  // S2 (review finding C-4): the ids of this table are X<c>y and <c>Xy (they were x<c>y and <c>xy). folder-get no longer
  // accepts an id of lowercase letters only (the spelling of every Graph well-known name), so `xay` would now be refused
  // there and nowhere else; with an uppercase X every id holds a character outside [a-z] and the table tests what it always
  // tested, one character at a time. The lowercase-only rule has its own rows below and in the test after this one.
  it('the id alphabet, exhaustively: every character an id may hold, as X<c>y and <c>Xy, through encodeURIComponent into each id route', async () => {
    // Each id gets its OWN handle instance, as each tool call does: one instance accepts at most the declaration's
    // requestsPerCall (66), and this table sends far more than that in all, so a shared handle would refuse the rest.
    const verdicts = async (id: string): Promise<string[]> => {
      const one = await bearerFor('graph-mail');
      try {
        return await idVerdicts(one, id);
      } finally {
        one.end();
      }
    };
    const verdictOf: Record<string, string[]> = {};
    for (let cp = 0; cp < 128; cp++) {
      const ch = String.fromCharCode(cp);
      const v = new Set<string>();
      for (const id of [`X${ch}y`, `${ch}Xy`]) for (const x of await verdicts(id)) v.add(x);
      expect(v.size, `U+${cp.toString(16).padStart(4, '0')}`).toBe(1);
      const verdict = [...v][0]!;
      (verdictOf[verdict] ??= []).push(cp >= 0x21 && cp <= 0x7e ? ch : `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`);
    }
    // THE TABLE (ASCII): accepted exactly when the character is neither '%' (sent as %25: double encoding) nor '\'
    // (sent as %5C: an encoded separator) nor a control character (sent as %00-%1F, %7F). '/' is accepted (as %2F, inside
    // the id capture), '.' too (a leading dot included), and a space (as %20).
    const controls = [...Array.from({ length: 32 }, (_, i) => i), 0x7f].map((cp) => `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`);
    expect(verdictOf).toEqual({
      path_encoded_control: controls,
      accepted: ['U+0020', ...'!"#$&\'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_`abcdefghijklmnopqrstuvwxyz{|}~'],
      path_double_encoding: ['%'],
      path_encoded_separator: ['\\'],
    });
    // Beyond ASCII: UTF-8 escapes of valid characters are accepted (C1 controls included: the checker refuses only escapes
    // of ASCII controls); a lone surrogate cannot be encoded at all (encodeURIComponent throws before any request).
    for (const cp of [0x80, 0x9f, 0xa0, 0xe9, 0x20ac, 0xfffd, 0x1f600]) {
      const ch = String.fromCodePoint(cp);
      for (const id of [`X${ch}y`, `${ch}Xy`]) expect(await verdicts(id), `U+${cp.toString(16)}`).toEqual(Array(6).fill('accepted'));
    }
    expect(() => encodeURIComponent(`x${String.fromCharCode(0xd800)}y`)).toThrow(URIError);
  });

  it('the multi-character hazards: slashes only, dot segments, empty ids, ids that decode into a sibling route, and the length bound', async () => {
    // Each id gets its OWN handle instance, as each tool call does: one instance accepts at most the declaration's
    // requestsPerCall (66), and this table sends more than that in all, so a shared handle would refuse the rest.
    const verdicts = async (id: string): Promise<string[]> => {
      const one = await bearerFor('graph-mail');
      try {
        return await idVerdicts(one, id);
      } finally {
        one.end();
      }
    };
    const S = 'path_encoded_separator';
    const D = 'path_dot_segment';
    const FW = String.fromCharCode(0xff0e);   // FULLWIDTH FULL STOP
    const IDEO = String.fromCharCode(0x3002);   // IDEOGRAPHIC FULL STOP
    const ELLIPSIS = String.fromCharCode(0x2026);   // HORIZONTAL ELLIPSIS
    const all = (v: string): string[] => Array(6).fill(v);
    // Columns: folder-children, folder-get, messages-list, message-meta, message-raw, attachments.
    const TABLE: readonly (readonly [string, string, readonly string[]])[] = [
      ['only "/"', '/', all(S)],
      ['only slashes', '//', all(S)],
      ['512 slashes (1,536 encoded characters)', '/'.repeat(512), all(S)],
      ['a decoded traversal', '/../', all(S)],
      ['a decoded dot-dot first', '../x', all(S)],
      ['a decoded dot-dot last', 'x/..', all(S)],
      ['a decoded dot first', './x', all(S)],
      ['a decoded dot last', 'x/.', all(S)],
      ['a decoded dot-dot inside', 'x/../y', all(S)],
      ['"."', '.', all('path_dot_segment')],
      ['".."', '..', all('path_dot_segment')],
      ['empty', '', ['path_empty_segment', 'path_unmatched', 'path_empty_segment', 'path_unmatched', 'path_empty_segment', 'path_empty_segment']],
      ['a leading slash', '/x', all('accepted')],
      ['a trailing slash', 'x/', all('accepted')],
      ['a double slash inside', 'x//y', all('accepted')],
      ['two slashes', 'a/b/c', all('accepted')],
      // Moved by the dot-like rule: this row was '.x/..y/...' (all accepted); its last segment '...' is now refused.
      ['dots that are not a segment', '.x/..y/a.b', all('accepted')],
      ['a decoded segment of three dots', 'x/...', all(S)],
      // Dot-like decoded segments (the dot-like rule): dots, then spaces or a ';' parameter; fullwidth and ideographic dots.
      ['a decoded dot with a space', 'x/. ', all(S)],
      ['a decoded dot-dot with a space', 'x/.. ', all(S)],
      ['a decoded dot-dot with a parameter', 'x/..;', all(S)],
      ['a decoded dot-dot parameter first', '..;/x', all(S)],
      ['a decoded fullwidth dot-dot', `x/${FW}${FW}`, all(S)],
      ['a decoded ideographic dot', `x/${IDEO}`, all(S)],
      ['a decoded ellipsis', `x/${ELLIPSIS}`, all(S)],
      ['a decoded segment that merely contains dots', 'x/.config', all('accepted')],
      ['a decoded segment with dots and a letter', 'x/...a', all('accepted')],
      // Bare dot-like ids (no slash) on these routes: the same rule, with the target rule for dot-segments.
      ['a bare id of three dots', '...', all(D)],
      ['a bare dot-dot with a parameter', '..;x', all(D)],
      ['a bare dot-dot with a space', '.. ', all(D)],
      ['a bare fullwidth dot-dot', `${FW}${FW}`, all(D)],
      ['bare ids that merely contain dots', '.hidden', all('accepted')],
      ['bare ids with dots around a letter', '...a', all('accepted')],
      ['a base64 id', 'AAMkAGI2/THVSAAA+bc=', all('accepted')],
      ['reaching child folders', 'x/childFolders', ['accepted', S, 'accepted', 'accepted', 'accepted', 'accepted']],
      ['reaching the message list', 'x/messages', ['accepted', S, 'accepted', 'accepted', 'accepted', 'accepted']],
      ['reaching the attachment list', 'x/attachments', ['accepted', 'accepted', 'accepted', S, 'accepted', 'accepted']],
      ['reaching the raw message ($ escaped as %24)', 'x/$value', ['accepted', 'accepted', 'accepted', S, 'accepted', 'accepted']],
      ['reaching a well-known folder (trailing slash)', 'inbox/', ['accepted', S, 'accepted', 'accepted', 'accepted', 'accepted']],
      ['reaching a well-known folder (leading slash)', '/inbox', ['accepted', S, 'accepted', 'accepted', 'accepted', 'accepted']],
      // The sibling-route comparison up to letter case (Graph reads segment names case-insensitively): the same columns.
      ['reaching child folders (other case)', 'x/childfolders', ['accepted', S, 'accepted', 'accepted', 'accepted', 'accepted']],
      ['reaching the message list (other case)', 'x/Messages', ['accepted', S, 'accepted', 'accepted', 'accepted', 'accepted']],
      ['reaching the attachment list (other case)', 'x/Attachments', ['accepted', 'accepted', 'accepted', S, 'accepted', 'accepted']],
      ['reaching the raw message (other case)', 'x/$Value', ['accepted', 'accepted', 'accepted', S, 'accepted', 'accepted']],
      ['reaching a well-known folder (other case)', 'INBOX/', ['accepted', S, 'accepted', 'accepted', 'accepted', 'accepted']],
      ['near a sibling name, but not one', 'x/childFolderz', all('accepted')],
      // S2 (review finding C-4): an id of lowercase letters only is refused by folder-get (the spelling of every Graph
      // well-known name); this row was all accepted. The same length with one uppercase letter is accepted everywhere.
      ['512 lowercase letters', 'a'.repeat(512), ['accepted', 'path_unmatched', 'accepted', 'accepted', 'accepted', 'accepted']],
      ['512 characters, one uppercase', `A${'a'.repeat(511)}`, all('accepted')],
      ['a hidden well-known folder by name', 'recoverableitemsdeletions', ['accepted', 'path_unmatched', 'accepted', 'accepted', 'accepted', 'accepted']],
      ['Outbox by its well-known name', 'outbox', ['accepted', 'path_unmatched', 'accepted', 'accepted', 'accepted', 'accepted']],
      ['1,537 characters (a folder id over the bound)', 'a'.repeat(1537), all('path_unmatched')],
      ['512 non-ASCII characters (3,072 encoded)', String.fromCharCode(0xe9).repeat(512), all('path_too_long')],
    ];
    for (const [label, id, expected] of TABLE) expect(await verdicts(id), label).toEqual(expected);
  });

  it('a hostile id at the checker\'s limits stays cheap: the decoded-path checks are linear in the routes and the target', () => {
    const c = observedChecker('graph-mail', PUBLIC)!;
    // 384 × "a/" = 1,536 encoded characters (the class bound), and a query filling the target to MAX_TARGET (8,191).
    const base = `/v1.0/me/mailFolders/${'a%2F'.repeat(384)}/childFolders?$top=100&$skiptoken=`;
    const path = base + 'Q'.repeat(8191 - base.length);
    expect(path.length).toBe(8191);
    expect(checkRequest(c.checker, 'graph', { route: 'folder-children', method: 'GET', path }).ok).toBe(true);
    const t0 = performance.now();
    for (let i = 0; i < 50; i++) checkRequest(c.checker, 'graph', { route: 'folder-children', method: 'GET', path });
    expect((performance.now() - t0) / 50).toBeLessThan(100);
  });

  it('negatives (plan §2.E.5): undeclared paths and keys, other methods, absolute URLs and hosts, server links as given, headers, bodies', async () => {
    const graph = await bearerFor('graph-mail');
    const gmail = await bearerFor('gmail-mail');
    const N: readonly (readonly [Bearer, string, Record<string, unknown>, 'route_refused' | 'host_refused'])[] = [
      [graph, 'an undeclared path', { route: 'folders', method: 'GET', path: '/v1.0/me/contacts' }, 'route_refused'],
      [graph, 'another user\'s mailbox', { route: 'folders', method: 'GET', path: '/v1.0/users/victim/mailFolders' }, 'route_refused'],
      [graph, 'an undeclared query key', { route: 'folders', method: 'GET', path: '/v1.0/me/mailFolders?$expand=x' }, 'route_refused'],
      [graph, 'a core query key', { route: 'folders', method: 'GET', path: '/v1.0/me/mailFolders?sendUpdates=all' }, 'route_refused'],
      [graph, 'a method-override key', { route: 'folders', method: 'GET', path: '/v1.0/me/mailFolders?_method=DELETE' }, 'route_refused'],
      [graph, 'POST', { route: 'folders', method: 'POST', path: '/v1.0/me/mailFolders' }, 'route_refused'],
      [graph, 'DELETE', { route: 'message-meta', method: 'DELETE', path: '/v1.0/me/messages/AAMk' }, 'route_refused'],
      [graph, 'PATCH', { route: 'message-meta', method: 'PATCH', path: '/v1.0/me/messages/AAMk', body: '{}' }, 'route_refused'],
      [graph, 'an absolute URL as the path', { route: 'folders', method: 'GET', path: 'https://evil.example/v1.0/me/mailFolders' }, 'route_refused'],
      [graph, 'a scheme-relative path', { route: 'folders', method: 'GET', path: '//evil.example/v1.0/me/mailFolders' }, 'route_refused'],
      [graph, 'another host', { route: 'folders', method: 'GET', path: '/v1.0/me/mailFolders', host: 'evil.example' }, 'host_refused'],
      [graph, 'a look-alike host', { route: 'folders', method: 'GET', path: '/v1.0/me/mailFolders', host: 'graph.microsoft.com.evil.example' }, 'host_refused'],
      [graph, 'a userinfo in an id', { route: 'folder-get', method: 'GET', path: '/v1.0/me/mailFolders/a@evil.example' }, 'route_refused'],
      [graph, 'a server next link as given (absolute)', { route: 'folders', method: 'GET', path: 'https://graph.microsoft.com/v1.0/me/mailFolders?%24skiptoken=x' }, 'route_refused'],
      [graph, 'a server next link as given (key syntax)', { route: 'folder-children', method: 'GET', path: "/v1.0/me/mailFolders('AQMk')/childFolders?$skiptoken=t1" }, 'route_refused'],
      [graph, 'a server next link as given (";")', { route: 'folders', method: 'GET', path: '/v1.0/me/mailFolders?$skiptoken=a;b=c' }, 'route_refused'],
      [graph, 'a server next link as given (a second "?")', { route: 'folders', method: 'GET', path: '/v1.0/me/mailFolders?$skiptoken=a?b' }, 'route_refused'],
      [graph, 'an authorization header', { route: 'folders', method: 'GET', path: '/v1.0/me/mailFolders', headers: { authorization: 'Bearer stolen' } }, 'route_refused'],
      [graph, 'any caller header (none is listed on a bearer endpoint)', { route: 'folders', method: 'GET', path: '/v1.0/me/mailFolders', headers: { accept: 'text/html' } }, 'route_refused'],
      [graph, 'a header line smuggled in the path', { route: 'folders', method: 'GET', path: '/v1.0/me/mailFolders\r\nX-Evil: 1' }, 'route_refused'],
      [graph, 'a header line smuggled in a value', { route: 'folders', method: 'GET', path: '/v1.0/me/mailFolders?$skiptoken=a%0D%0AX-Evil:%201' }, 'route_refused'],
      [graph, 'a body on GET', { route: 'folders', method: 'GET', path: '/v1.0/me/mailFolders', body: 'x' }, 'route_refused'],
      [graph, 'a route of another connector', { route: 'labels', method: 'GET', path: '/gmail/v1/users/me/labels' }, 'route_refused'],
      [graph, '%2F in a fixed segment', { route: 'folders', method: 'GET', path: '/v1.0/me%2FmailFolders' }, 'route_refused'],
      [graph, '%2F in the well-known capture', { route: 'well-known', method: 'GET', path: '/v1.0/me/mailFolders/inbox%2F?$select=id' }, 'route_refused'],
      [graph, 'lowercase %2f in an id', { route: 'message-meta', method: 'GET', path: '/v1.0/me/messages/a%2fb' }, 'route_refused'],
      [gmail, '%2F in a Gmail label', { route: 'label', method: 'GET', path: '/gmail/v1/users/me/labels/a%2Fb' }, 'route_refused'],
      [gmail, '%2F in a Gmail message id', { route: 'message', method: 'GET', path: '/gmail/v1/users/me/messages/18c2f0a1%2Fb2c3?format=minimal' }, 'route_refused'],
      [gmail, 'another user (Gmail)', { route: 'labels', method: 'GET', path: '/gmail/v1/users/victim/labels' }, 'route_refused'],
    ];
    for (const [f, label, req, reason] of N) {
      const r = await viaHandle(f, req);
      expect(r.sent, label).toEqual([]);
      expect([r.error?.code, r.error?.detail?.reason], label).toEqual(['internal', reason]);
    }
    expect(graph.calls).toEqual([]);
    expect(gmail.calls).toEqual([]);
    graph.end();
    gmail.end();
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// G. S2 write routes through the REAL handle: every accepted write request (built by the connectors' own body builders in
//  src/protocols/mailrest) reaches the scripted transport byte-identical: the same path, the method, the exact body bytes,
//  the route's body kind (which alone fixes the content type below the handle), the route's response limit and the
//  request timeout. Only in a write call of a writable binding, with a call state holding the draft composed in the call.

describe('G. write requests through the real handle: byte-identical, with the route\'s body kind and limit', () => {
  const DRAFT = new TextEncoder().encode('From: owner@work.example\r\nTo: friend@example.com\r\nSubject: Hi\r\nMessage-ID: <d1@work.example>\r\n\r\nHello\r\n');
  const THREAD = '18c2f0a1b2c3d4e5';
  // S2 fix pass (finding C-4, supervisor ruling 1: fail closed): a REST write call's state records its write targets and
  // destinations the way the mail category does, so the flag, move, modify and trash inspectors have the inputs they need.
  const callState = (): import('../../../src/gateway/inspect').CallStateView => ({
    outbound: () => null, snapshot: () => null,
    resolved: () => ['wk:inbox', 'wk:archive', 'wk:deleteditems', 'wk:junkemail', 'id:AQMkOpaque/Folder+Id==', 'Label_7', 'TRASH'],
    composed: () => [], composedDrafts: () => [DRAFT], threadRefs: () => [THREAD], targets: () => ['AAMk/Slash+Id=', THREAD],
  });

  it('every write route of both declarations, with each body kind, is sent exactly as checked', async () => {
    const graphW = await import('../../../src/protocols/mailrest/graph');
    const gmailW = await import('../../../src/protocols/mailrest/gmail');
    const { bearerResponse, fakeBearer } = await bearerKit();
    type W = { decl: 'graph-mail' | 'gmail-mail'; route: string; method: 'POST' | 'PATCH' | 'GET'; path: string; body?: string; bodyType?: string; max: number };
    const SLASH = encodeURIComponent('AAMk/Slash+Id=');
    const CASES: readonly W[] = [
      { decl: 'graph-mail', route: 'draft-create', method: 'POST', path: graphW.GRAPH_DRAFT_CREATE_PATH, body: graphW.draftMimeBody(DRAFT), bodyType: 'mime-base64', max: 4_194_304 },
      ...['inbox', 'archive', 'deleteditems', 'junkemail', 'AQMkOpaque/Folder+Id=='].map((d): W => ({
        decl: 'graph-mail', route: 'message-move', method: 'POST', path: `/v1.0/me/messages/${SLASH}/move`, body: graphW.moveBody(d), bodyType: 'json', max: 4_194_304,
      })),
      ...[{ markRead: true }, { flagged: true }, { markRead: false, flagged: false }].map((c): W => ({
        decl: 'graph-mail', route: 'message-flags', method: 'PATCH', path: graphW.messageFlagsPath('AAMk/Slash+Id='), body: graphW.flagsBody(c)!, bodyType: 'json', max: 4_194_304,
      })),
      { decl: 'gmail-mail', route: 'message-modify', method: 'POST', path: gmailW.modifyPath(THREAD), body: gmailW.modifyBody(['Label_7'], ['INBOX'])!, bodyType: 'json', max: 2_097_152 },
      { decl: 'gmail-mail', route: 'message-modify', method: 'POST', path: gmailW.modifyPath(THREAD), body: gmailW.modifyBody(['UNREAD', 'STARRED'], [])!, bodyType: 'json', max: 2_097_152 },
      { decl: 'gmail-mail', route: 'message-trash', method: 'POST', path: gmailW.trashPath(THREAD), bodyType: 'empty', max: 2_097_152 },
      { decl: 'gmail-mail', route: 'draft-create', method: 'POST', path: gmailW.GMAIL_DRAFTS_PATH, body: gmailW.draftBody(DRAFT, null), bodyType: 'json', max: 2_097_152 },
      { decl: 'gmail-mail', route: 'draft-create', method: 'POST', path: gmailW.GMAIL_DRAFTS_PATH, body: gmailW.draftBody(DRAFT, THREAD), bodyType: 'json', max: 2_097_152 },
      { decl: 'gmail-mail', route: 'message-thread', method: 'GET', path: gmailW.threadPath(THREAD), max: 2_097_152 },
    ];
    for (const c of CASES) {
      const f = fakeBearer(declOf(c.decl), () => bearerResponse(200, { id: 'x' }), { callKind: 'write', writable: true, call: callState() });
      const res = await f.handles.http({ route: c.route, method: c.method, path: c.path, ...(c.body !== undefined ? { body: c.body } : {}) });
      expect(res.status, `${c.decl} ${c.route} ${c.body ?? ''}`).toBe(200);
      const expected = c.method === 'GET'
        ? { path: c.path, maxBytes: c.max, timeoutMs: 20_000 }
        : { path: c.path, maxBytes: c.max, timeoutMs: 20_000, method: c.method, body: new TextEncoder().encode(c.body ?? ''), bodyType: c.bodyType };
      expect(f.calls, `${c.decl} ${c.route}`).toEqual([expected]);
      expect(f.lines, `${c.decl} ${c.route}`).toEqual([]);
      f.end();
    }
  });

  it('the same write requests in a read call, or on a binding that is not writable, never reach the transport', async () => {
    const graphW = await import('../../../src/protocols/mailrest/graph');
    const { bearerResponse, fakeBearer } = await bearerKit();
    const req = { route: 'message-flags', method: 'PATCH', path: '/v1.0/me/messages/AAMk', body: graphW.flagsBody({ markRead: true })! } as const;
    for (const [o, code, reason] of [
      [{ callKind: 'read' as const, writable: true }, 'internal', 'route_refused'],
      [{ callKind: 'write' as const, writable: false }, 'disabled', 'read_only'],
      [{ callKind: 'read' as const, writable: false }, 'disabled', 'read_only'],
    ] as const) {
      const f = fakeBearer(declOf('graph-mail'), () => bearerResponse(200, {}), { ...o, call: callState() });
      await expect(f.handles.http(req)).rejects.toMatchObject({ code, detail: { reason } });
      expect(f.calls).toEqual([]);
      f.end();
    }
  });
});
