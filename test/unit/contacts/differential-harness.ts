// The randomized comparison of the live contacts facade (src/contacts/service.ts createContactsService: the facade, the
// contacts call entry, the category operations, the checked connector, the iCloud CardDAV connector, the connector handles
// with the enforcing request checker and the `vcard-contact` inspector, and DavClient.send) against the frozen old service
// (test/oracle/contacts-service-head.ts: src/contacts/service.ts at 60195b3, with its CardDAV module, card index, DAV client
// and DAV discovery frozen beside it). Test code, used by test/unit/contacts/facade-differential.test.ts. It copies the
// skeleton of test/unit/calendar/differential-harness.ts (whose header explains each part at length); only what differs
// for contacts is said here.
//
// One COMPARISON = one run of each side over identical inputs, each building its OWN world from the case's plain
// description: a FakeDav CardDAV server behind the real egress (the iCloud layout: principal, home on a partition host, the
// address book /123/carddavhome/card/, cards of every kind the old code reads, ETag styles, odd listing entries, cards
// without an ETag, discovery shapes, and ONE optional DAV fault at a wire position), a FakeState behind a recording proxy
// (the DAV home cache, the card index: empty, fresh, stale or partial, daily counters, a full backup store, the breaker,
// and ONE optional state fault at a call position), the same configuration, correlation id, clock and deadline. Time and
// randomness are driven per run exactly as the calendar harness drives them (patchGlobals).
//
// Recorded and compared EXACTLY (REC_FIELDS): state calls with arguments in order; egress calls (headers as an ordered
// list, body bytes); wire requests (headers as delivered); the outcome (canonical form, JSON, or the error with the tool
// payload and the rendered error); log lines; the after-state (stored cards, cache, counters, backups, breaker, card index,
// clock); random draws and retry waits; and the merged timeline.
//
// THE JUDGE (judgeOldSide) runs after both sides, on the OLD side's recorded requests, with the product's own code: the
// contacts call's compiled checker with the legacy-spellings option; each write through createConnectorHandles built as
// runContactsCall builds them, over a transport replaying the old side's snapshot GET, backed-up mark and redirect hops;
// and every card-put body through the real `vcard-contact` inspector (snapshot parsed by its own parser from the old GET
// answer) AND an INDEPENDENT DETECTOR (detectInspectorRule) written from the inspector's rule text, importing none of its
// code. They must agree on every body (a disagreement is a finding).
//
// DECLARED DIFFERENCES (DECLARED_CLASSES; each recognised from the inputs and the old side's record, never from the new
// side's result, and then the new side must end EXACTLY: the old side up to the cut, the one refusal line, the literal
// error, the after-state rule):
//  - D-CON-REFUSED-1: the cached home has another path shape: the old side listed it (404), dropped it and rediscovered;
//    the new side refuses that listing (book-list, path_unmatched).
//  - D-CON-REFUSED-2: a client id names a path the server does not list, in a shape the routes refuse or a guarded name.
//  - D-CON-REFUSED-3: a client id names a card the server DOES list under a refused name (what a search handed out).
//    Each REFUSED class also in the breaker and deadline sub-shapes of the calendar harness.
//  - D-CON-REDIRECT: a write redirected to another path, owner or account: followed by the old side, refused at the hop.
//  - D-CON-C1ETAG: a C1 control character in the If-Match of an update (the server's entity tag passed back).
//  - D-CON-INSPECTED: the inspector refuses a body the old code wrote (expected ZERO; a hit is a defect).
//  - D-CON-NOETAG: the snapshot GET answered without an ETag: the new side refuses upstream_unavailable{etag_missing}
//    right after that read.
//  - D-CON-CEILING: more than 1,000 requests in one call (a first sync of about 20,000 cards).
//  D6b stage 2 (stage2Class, compareCase's final pass after the control run; each recognised from the INPUT or the world, and
//  where a trigger holds only its own class may admit the comparison):
//  - D-ETAG512: an update or delete whose etag is 257 to 512 characters without a control character (the bound moved from
//    256 to 512): the old side exactly invalid_input{etag} with nothing before it; the new side sends no PUT or DELETE,
//    takes no backup, and equals, field for field, its own run with a short etag no server hands out.
//  - D-FIX-HOME: the cached home has another path shape ('stale-shape'): the new side drops it and discovers once (it was
//    D-CON-REFUSED-1); it never sends a request under that home. Sound by revert-and-count.
//  - D-SCOPES: a declared configuration caps a charged action at two or more scopes (scopeItems, an independent reading;
//    never in synthesized mode): one consumeQuotas over the scope keys instead of one consumeQuota on the bare key with
//    the smallest cap; strict (scopesClass). Tried before D-FIX-QUOTA.
//  - D-FIX-QUOTA: an update or delete (contacts_upsert with an id, contacts_delete): the quota is charged after the tag
//    comparison and a wildcard tag is refused before any quota (new side only), which moves every storage call of these
//    operations and which call an injected fault hits. Sound by revert-and-count: with the fix's hunks reverted nothing is
//    unclassified, and with them every difference lies in such a case.
//
// WHAT IT CANNOT SEE: shared code moves both sides alike (vCard mapping and parser, href/multistatus/xml, the core
// modules, account-state; pinned by checksum in test/unit/oracle/contacts-heads.test.ts); one call at a time; the result
// before the tool layer renders it.
import { createContactsService } from '../../../src/contacts/service';
import {
  etagWidened, idRefusal, resetToolSideCalls, SHORT_NONMATCHING_ETAG, schemaRefusal, toolContactsService, toolSideCalls, TOOL_SIDE, type ToolSideCall,
} from '../gateway/tool-sides';
import { __setGatewayConfigForTest } from '../../../src/config/load';
import { parseConfig } from '../../../src/core/config';
import type { AppDeps, ServiceContext } from '../../../src/core/context';
import { createEgress, type DavHttpRequest, type DavHttpResponse, type Egress } from '../../../src/core/egress';
import { BridgeError, toToolError } from '../../../src/core/errors';
import { decodePathId, encodeCursor, encodePathId, queryHash } from '../../../src/core/ids';
import { LIMITS } from '../../../src/core/limits';
import { createLogger, type Logger } from '../../../src/core/log';
import { secretFingerprint } from '../../../src/core/secrets';
import type { ContactsService } from '../../../src/core/services';
import type { BackupMeta } from '../../../src/core/state';
import { LEGACY_ACCOUNT } from '../../../src/gateway/account-state';
import { CONTACTS_CONNECTORS } from '../../../src/gateway/contacts-call';
import type { ConnectorManifestDecl, Counter } from '../../../src/gateway/contract';
import { createConnectorHandles } from '../../../src/gateway/handles';
import { createCallState, INSPECTORS, runInspector, runParser } from '../../../src/gateway/inspect';
import { connectorManifest } from '../../../src/gateway/registry';
import { bindSettings, type BoundChecker, checkRequest, type CheckOptions, compileManifest, REFUSAL_RULES } from '../../../src/gateway/routes';
import { renderError } from '../../../src/mcp/render';
import { DavClient as TreeDavClient } from '../../../src/protocols/dav/client';
import { FakeDav, type FakeEtagStyle } from '../../fakes/fake-dav';
import { FakeState } from '../../fakes/fake-state';
import { noNetworkConnect, TEST_PASSWORD, testEnv } from '../../fakes/test-deps';
import { summarize } from '../../oracle/contacts-card-index-head';
import { createContactsService as frozenContactsService } from '../../oracle/contacts-service-head';
import { DavClient as FrozenDavClient } from '../../oracle/dav-client-head';

// =====================================================================================================================
// Constants

/** The seeds (FULL runs all four, one per process; DEFAULT the first three). */
export const SEEDS: readonly number[] = [0xc0de0001, 0xc0de0002, 0xc0de0003, 0xc0de0004];
/** Random base cases per chunk and chunks per seed of the FULL budget. */
export const FULL_CASES_PER_CHUNK = 600;
export const FULL_CHUNKS_PER_SEED = 10;
/** The DEFAULT budget runs the first DEFAULT_CASES_PER_SEED random cases of each of its seeds. */
export const DEFAULT_CASES_PER_SEED = 300;
/** Monday 2026-11-16 09:30 UTC. */
export const T0 = Date.UTC(2026, 10, 16, 9, 30, 0);
const DSID = '123';
export const HOME = `/${DSID}/carddavhome/`;
export const BOOK = `${HOME}card/`;
const PRINCIPAL = `/${DSID}/principal/`;
const DAV_USER = 'owner@example.com';
const CID = 'cid-con-diff-0001';
const enc = new TextEncoder();
const ch = (...cps: number[]): string => String.fromCodePoint(...cps);
const WHOLE_MAX = 4096;
/** The per-call request ceiling the new path declares (limits.requestsPerCall). */
export const REQUESTS_PER_CALL = 1_000;

// =====================================================================================================================
// Seeded randomness and canonical forms (as the calendar harness)

export interface Rng {
  next(): number; int(lo: number, hi: number): number; pick<T>(a: readonly T[]): T; chance(p: number): boolean; fork(salt: number): Rng;
}
export function rng(seed: number): Rng {
  let s = seed >>> 0;
  const next = (): number => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  return {
    next,
    int: (lo, hi) => lo + Math.floor(next() * (hi - lo + 1)),
    pick: (a) => a[Math.floor(next() * a.length)]!,
    chance: (p) => next() < p,
    fork: (salt) => rng(Math.imul(s ^ salt, 0x9e3779b1) ^ (salt >>> 3)),
  };
}
export function uuidOf(x: Rng): string {
  const h = (n: number): string => Array.from({ length: n }, () => x.int(0, 15).toString(16)).join('');
  return `${h(8)}-${h(4)}-4${h(3)}-${x.pick(['8', '9', 'a', 'b'])}${h(3)}-${h(12)}`;
}
function hashUnits(n: number, at: (i: number) => number): string {
  let h1 = 0x811c9dc5;
  let h2 = 7;
  for (let i = 0; i < n; i++) {
    h1 = Math.imul(h1 ^ at(i), 0x01000193) >>> 0;
    h2 = (Math.imul(h2, 31) + at(i)) >>> 0;
  }
  return `${n}:${h1.toString(16)}:${h2.toString(16)}`;
}
export function hashBytes(b: Uint8Array): string { return hashUnits(b.length, (i) => b[i]!); }
export function hashString(s: string): string { return hashUnits(s.length, (i) => s.charCodeAt(i)); }
function shown(s: string): string { return s.length <= WHOLE_MAX ? JSON.stringify(s) : `s<${hashString(s)}>`; }
function shownBytes(b: Uint8Array): string {
  if (b.length > WHOLE_MAX) return `b<${hashBytes(b)}>`;
  let s = '';
  for (const x of b) s += String.fromCharCode(x);
  return `b${JSON.stringify(s)}`;
}
/** Bytes of a request body as the wire carries it (a string as UTF-8; bytes as they are). */
function bodyBytes(b: unknown): Uint8Array | null {
  if (b === undefined || b === null) return null;
  if (typeof b === 'string') return enc.encode(b);
  if (b instanceof Uint8Array) return b;
  if (b instanceof ArrayBuffer) return new Uint8Array(b);
  return enc.encode(String(b));
}
const bodyText = (b: unknown): string | undefined => {
  const x = bodyBytes(b);
  return x === null ? undefined : new TextDecoder('utf-8', { fatal: false, ignoreBOM: true }).decode(x);
};
export function canon(v: unknown, seen: Set<unknown> = new Set()): string {
  if (v === null) return 'null';
  if (v === undefined) return 'undefined';
  const t = typeof v;
  if (t === 'string') return shown(v as string);
  if (t === 'number') return Object.is(v, -0) ? '-0' : String(v);
  if (t === 'boolean' || t === 'bigint') return String(v);
  if (t === 'function') return 'fn';
  if (t === 'symbol') return String(v);
  if (v instanceof Uint8Array) return `u8<${Object.getPrototypeOf(v) === Uint8Array.prototype ? '' : 'sub'}${hashBytes(v)}>`;
  if (seen.has(v)) return '<cycle>';
  seen.add(v);
  let out: string;
  if (Array.isArray(v)) out = `[${v.map((x) => canon(x, seen)).join(',')}]`;
  else if (v instanceof Set) out = `Set{${[...v].map((x) => canon(x, seen)).join(',')}}`;
  else if (v instanceof Map) out = `Map{${[...v].map(([k, x]) => `${canon(k, seen)}=>${canon(x, seen)}`).join(',')}}`;
  else {
    const proto = Object.getPrototypeOf(v) as { constructor?: { name?: string } } | null;
    const tag = proto === Object.prototype ? '' : proto === null ? 'null:' : `${proto.constructor?.name ?? '?'}:`;
    const o = v as Record<string, unknown>;
    out = `${tag}{${Object.keys(o).map((k) => `${JSON.stringify(k)}:${canon(o[k], seen)}`).join(',')}}`;
  }
  seen.delete(v);
  return out;
}
// =====================================================================================================================
// vCards

const CRLF = '\r\n';
/** A vCard 3.0 from its content lines. */
export const vcard = (...lines: string[]): string => ['BEGIN:VCARD', 'VERSION:3.0', ...lines, 'END:VCARD'].join(CRLF) + CRLF;
/** What the generator knows of a card (to build inputs the old protection accepts or refuses on purpose). */
export interface CardMeta {
  readonly fn: string; readonly emails: readonly string[]; readonly phones: readonly string[];
  readonly marked: boolean; readonly group: boolean; readonly uid: string;
}
export interface PersonOptions {
  readonly given?: string; readonly family?: string; readonly fn?: string | null; readonly org?: string | null;
  readonly emails?: readonly (readonly [string, string | null])[]; readonly phones?: readonly (readonly [string, string | null])[];
  readonly adr?: boolean; readonly url?: boolean; readonly impp?: boolean; readonly bday?: 'full' | 'no-year' | null;
  readonly note?: string | null; readonly marker?: 'old' | 'new' | 'grouped' | null; readonly photo?: boolean; readonly nickname?: string | null;
  readonly folded?: boolean; readonly uid: string;
}
/** An Apple-style person card. A label null writes the line unlabelled (an imported card); 'custom:' + text an item group. */
export function person(o: PersonOptions): { vcf: string; meta: CardMeta } {
  const lines: string[] = ['PRODID:-//Apple Inc.//iOS 18.1//EN', `N:${o.family ?? ''};${o.given ?? ''};;;`];
  const fn = o.fn === undefined ? [o.given, o.family].filter((x) => x !== undefined && x !== '').join(' ') : o.fn;
  if (fn !== null) lines.push(`FN:${fn}`);
  if (o.nickname !== undefined && o.nickname !== null) lines.push(`NICKNAME:${o.nickname}`);
  if (o.org !== undefined && o.org !== null) lines.push(`ORG:${o.org};`);
  let item = 1;
  const labelled = (prop: string, base: string, v: string, label: string | null): void => {
    if (label === null) { lines.push(`${prop}:${v}`); return; }
    if (label.startsWith('custom:')) {
      lines.push(`item${item}.${prop}${base}:${v}`, `item${item}.X-ABLabel:${label.slice(7)}`);
      item++;
      return;
    }
    lines.push(`${prop}${base};type=${label.toUpperCase()}:${v}`);
  };
  for (const [v, l] of o.emails ?? []) labelled('EMAIL', ';type=INTERNET', v, l);
  for (const [v, l] of o.phones ?? []) labelled('TEL', '', v, l);
  if (o.adr === true) lines.push(`item${item}.ADR;type=HOME;type=pref:;;1 Infinite Loop;Cupertino;CA;95014;United States`, `item${item}.X-ABADR:us`);
  if (o.url === true) lines.push('URL;type=WORK:https://example.com/a-long-path-so-that-the-url-line-goes-past-seventy-five-octets/index.html');
  if (o.impp === true) lines.push('IMPP;X-SERVICE-TYPE=Jabber:xmpp:someone@example.com');
  if (o.bday === 'full') lines.push('BDAY;value=date:1980-04-01');
  if (o.bday === 'no-year') lines.push('BDAY;X-APPLE-OMIT-YEAR=1604;value=date:1604-04-01');
  if (o.note !== undefined && o.note !== null) lines.push(`NOTE:${o.note}`);
  if (o.photo === true) lines.push(`PHOTO;ENCODING=b;TYPE=JPEG:${'QUJD'.repeat(40)}`);
  if (o.marker === 'old') lines.push('X-ICLOUD-MCP-BRIDGE:1');
  if (o.marker === 'new') lines.push('X-PYRAMID-CREATED:1');
  if (o.marker === 'grouped') lines.push('item9.X-PYRAMID-CREATED:1');
  lines.push(`UID:${o.uid}`);
  const text = o.folded === true ? lines.map((l) => (l.length > 75 ? `${l.slice(0, 75)}${CRLF} ${l.slice(75)}` : l)) : lines;
  return {
    vcf: vcard(...text),
    meta: { fn: fn ?? [o.given, o.family].filter((x) => x).join(' '), emails: (o.emails ?? []).map(([v]) => v), phones: (o.phones ?? []).map(([v]) => v),
      marked: o.marker === 'old' || o.marker === 'new', group: false, uid: o.uid },
  };
}
/** An Apple group card. */
export function group(fn: string, uid: string, members: readonly string[]): { vcf: string; meta: CardMeta } {
  return {
    vcf: vcard('PRODID:-//Apple Inc.//iOS 18.1//EN', `N:${fn};;;;`, `FN:${fn}`, 'X-ADDRESSBOOKSERVER-KIND:group',
      ...members.map((m) => `X-ADDRESSBOOKSERVER-MEMBER:urn:uuid:${m}`), `UID:${uid}`),
    meta: { fn, emails: [], phones: [], marked: false, group: true, uid },
  };
}

// =====================================================================================================================
// The world: a plain description, one instance built per run

/** One card on the server: its file name as the server spells it, its text, whether the server omits its ETag. */
export interface CardSpec { readonly name: string; readonly vcf: string; readonly noEtag?: boolean }
export type DiscoveryShape = 'standard' | 'root-redirect' | 'relative-home' | 'principal-missing' | 'home-missing' | 'no-book' | 'two-books'
  | 'home-foreign';
export interface DavSpec {
  readonly host: string; readonly discovery: DiscoveryShape; readonly cards: readonly CardSpec[];
  readonly etagStyle: FakeEtagStyle; readonly omitPutEtag: boolean; readonly badPassword: boolean;
  /** The book listing carries odd entries the old code skips (foreign, nested, duplicate, non-card). */
  readonly odd: boolean;
}
/** 'stale': a home of the right shape that no longer exists (404, rediscovered); 'stale-shape': a home of another path
 *  shape (D-CON-REFUSED-1). */
export type CacheKind = 'absent' | 'valid' | 'other-partition' | 'stale' | 'stale-shape' | 'expired' | 'json' | 'no-collection';
export type IndexKind = 'empty' | 'fresh' | 'stale' | 'partial';
export interface StateSpec {
  readonly cache: CacheKind; readonly index: IndexKind;
  readonly quotas: readonly (readonly [string, number])[];
  readonly backups: 'empty' | 'full';
  readonly circuit: 'closed' | 'open' | 'open-other' | 'two-failures';
}
export const cardPath = (c: CardSpec | string): string => `${BOOK}${typeof c === 'string' ? c : c.name}`;
const xmlEsc = (s: string): string => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const MS_HEAD = '<?xml version="1.0" encoding="UTF-8"?>\n<d:multistatus xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">';
function oneResponse(href: string, okProps: string, missing = ''): string {
  const ok = okProps === '' ? '' : `<d:propstat><d:prop>${okProps}</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>`;
  const nf = missing === '' ? '' : `<d:propstat><d:prop>${missing}</d:prop><d:status>HTTP/1.1 404 Not Found</d:status></d:propstat>`;
  return `${MS_HEAD}<d:response><d:href>${xmlEsc(href)}</d:href>${ok}${nf}</d:response></d:multistatus>`;
}
const homeSetAnswer = (href: string): string => oneResponse(PRINCIPAL, `<card:addressbook-home-set><d:href>${xmlEsc(href)}</d:href></card:addressbook-home-set>`);

/** A FakeDav server holding the described cards (ETags "e1", "e2", ... in the order the cards are listed). */
export function buildDav(d: DavSpec): FakeDav {
  const dav = FakeDav.icloud({ user: DAV_USER, password: d.badPassword ? 'not-the-app-password' : TEST_PASSWORD, cardHost: d.host,
    etagStyle: d.etagStyle, omitPutEtag: d.omitPutEtag });
  for (const c of d.cards) dav.putResource(cardPath(c), c.vcf);
  switch (d.discovery) {
    case 'root-redirect': dav.redirect({ host: 'contacts.icloud.com', path: '/', to: `https://${d.host}/`, status: 301 }); break;
    case 'relative-home': dav.fixture('PROPFIND', PRINCIPAL, homeSetAnswer(HOME), { depth: '0' }); break;
    case 'principal-missing': dav.fixture('PROPFIND', '/', oneResponse('/', '', '<d:current-user-principal/>'), { depth: '0' }); break;
    case 'home-missing': dav.fixture('PROPFIND', PRINCIPAL, oneResponse(PRINCIPAL, '', '<card:addressbook-home-set/>'), { depth: '0' }); break;
    case 'home-foreign': dav.fixture('PROPFIND', PRINCIPAL, homeSetAnswer(`https://evil.example.com${HOME}`), { depth: '0' }); break;
    case 'no-book': dav.nodes.delete(BOOK); break;
    case 'two-books': dav.addCollection(`${HOME}aaa-shared/`, { displayname: 'Shared' }, 'addressbook'); break;
    default: break;
  }
  return dav;
}

let FINGERPRINT: string | null = null;
async function testFingerprint(): Promise<string> {
  if (FINGERPRINT === null) FINGERPRINT = await secretFingerprint(testEnv(), 'APPLE_APP_PASSWORD');
  return FINGERPRINT;
}

/** A FakeState primed as described (written directly before recording starts). The index reads the built server's ETags. */
export async function buildState(s: StateSpec, d: DavSpec, dav: FakeDav, clock: { t: number }): Promise<FakeState> {
  const fake = new FakeState({ now: () => clock.t });
  const home = { v: 1, origin: `https://${d.host}`, principalPath: PRINCIPAL, homePath: HOME, collectionPath: BOOK };
  let value: string | null = null;
  let expiresAt = clock.t + 3_600_000;
  switch (s.cache) {
    case 'valid': value = JSON.stringify(home); break;
    case 'other-partition': value = JSON.stringify({ ...home, origin: 'https://p7-contacts.icloud.com' }); break;
    case 'stale': value = JSON.stringify({ ...home, homePath: '/999/carddavhome/', collectionPath: '/999/carddavhome/card/' }); break;
    case 'stale-shape': value = JSON.stringify({ ...home, homePath: `/${DSID}/oldcarddavhome/`, collectionPath: `/${DSID}/oldcarddavhome/card/` }); break;
    case 'expired': value = JSON.stringify(home); expiresAt = clock.t - 1; break;
    case 'json': value = '{"v":1,"origin":"https://p42-'; break;
    case 'no-collection': value = JSON.stringify({ ...home, collectionPath: null }); break;
    default: break;
  }
  if (value !== null) fake.cache.set('dav:carddav', { value, expiresAt });
  if (s.index !== 'empty') {
    fake.cardIndexCollection = BOOK;
    d.cards.forEach((c, i) => {
      if (c.noEtag === true || (s.index === 'partial' && i >= d.cards.length / 2)) return;
      const etag = s.index === 'stale' && i % 2 === 1 ? '"old"' : dav.getResource(cardPath(c))?.etag ?? '"x"';
      fake.cardIndex.set(cardPath(c), { href: cardPath(c), etag, summaryJson: summarize(c.vcf) });
    });
    if (s.index === 'stale') fake.cardIndex.set(cardPath('gone.vcf'), { href: cardPath('gone.vcf'), etag: '"e999"', summaryJson: summarize(vcard('FN:Gone', 'UID:G')) });
  }
  for (const [k, used] of s.quotas) if (used > 0) await fake.countQuota(k as 'contact-writes', used);
  if (s.backups === 'full') {
    const meta: BackupMeta = { id: 0, at: clock.t, cid: 'cid-earlier', kind: 'contact', target: 'c1.earlier', op: 'update', bytes: LIMITS.backupMaxTotalBytes - 16 };
    fake.backups.push({ meta, body: '' });
  }
  if (s.circuit !== 'closed') {
    const fp = await testFingerprint();
    fake.circuit = s.circuit === 'two-failures' ? { open: false, consecutiveFailures: 2, openedAt: null } : { open: true, consecutiveFailures: 3, openedAt: clock.t - 60_000 };
    fake.circuitFingerprint = s.circuit === 'open-other' ? 'fp-of-an-older-pw' : fp;
  }
  fake.calls.length = 0;
  return fake;
}
// =====================================================================================================================
// Faults

/** A fault at one wire request (the n-th request the server receives in the run; attempts and redirect hops count). */
export type DavFaultKind = '401' | '403' | '404' | '409' | '412' | '413' | '429' | '429-ra' | '500' | '502' | '503' | '503-ra' | '504'
  | '503-always' | 'timeout' | 'network' | 'network-always' | 'network-after' | 'body-error' | 'redirect-partition' | 'redirect-path'
  | 'redirect-owner' | 'redirect-account' | 'redirect-respelled' | 'redirect-foreign' | 'redirect-entry' | 'redirect-calendar' | 'redirect-loop'
  | 'truncated' | 'malformed' | 'not-multistatus' | 'oversized' | 'weak-etag' | 'no-etag' | 'latin1-etag' | 'c1-etag' | 'deadline' | 'aborted';
/** An entity tag with a C1 control character (U+0085) (scenarios only). */
export const C1_ETAG = `"caf${ch(0x85)}-1"`;
/** Every DAV fault kind of the sweeps and the random variants ('latin1-etag' and 'c1-etag' are scenarios only). */
export const DAV_FAULTS: readonly DavFaultKind[] = ['401', '403', '404', '409', '412', '413', '429', '429-ra', '500', '502', '503', '503-ra', '504',
  '503-always', 'timeout', 'network', 'network-always', 'network-after', 'body-error', 'redirect-partition', 'redirect-path', 'redirect-owner',
  'redirect-account', 'redirect-respelled', 'redirect-foreign', 'redirect-entry', 'redirect-calendar', 'redirect-loop', 'truncated', 'malformed',
  'not-multistatus', 'oversized', 'weak-etag', 'no-etag', 'deadline', 'aborted'];
export type StateFaultKind = 'error' | 'missing' | 'type';
export const STATE_FAULTS: readonly StateFaultKind[] = ['error', 'missing', 'type'];
export interface Faults {
  readonly dav: { readonly at: number; readonly kind: DavFaultKind } | null;
  readonly state: { readonly at: number; readonly kind: StateFaultKind } | null;
}
export const NO_FAULTS: Faults = { dav: null, state: null };
export function faultLabel(f: Faults): string {
  const p: string[] = [];
  if (f.dav !== null) p.push(`dav@${f.dav.at}:${f.dav.kind}`);
  if (f.state !== null) p.push(`state@${f.state.at}:${f.state.kind}`);
  return p.join(',') || 'none';
}

// =====================================================================================================================
// One run's world and its recorders

interface PendingTimer { readonly fn: () => void; readonly ms: number }
export interface RecordedRequest {
  readonly index: number; readonly exchange: number; readonly service: string; readonly method: string; readonly url: string;
  readonly headers: readonly (readonly [string, string])[]; readonly body: string | undefined;
  readonly timeoutMs: number; readonly maxResponseBytes: number;
  readonly wireAt: number; readonly hops: string[]; readonly exchangeAt: number;
  answer: { readonly status: number; readonly finalUrl: string; readonly etag: string | null; readonly body: string } | null;
  verdict?: JudgeVerdict;
  inspection?: { readonly rule: string | null; readonly detected: string | null };
}
interface RunWorld {
  readonly dav: FakeDav; readonly fake: FakeState; readonly spec: DavSpec;
  readonly clock: { t: number }; readonly abort: AbortController; deadlineAt: number; readonly faults: Faults;
  readonly timeline: string[]; readonly stateLines: string[]; readonly egressLines: string[]; readonly wireLines: string[];
  readonly logLines: string[]; readonly waits: number[]; readonly requests: RecordedRequest[]; readonly timers: Map<object, PendingTimer>;
  draws: { uuid: number; random: number; bytes: number };
  wireN: number; stateN: number; exchangeN: number; currentExchange: number; inFlight: number; maxInFlight: number;
  fired: string | null; sticky: { kind: DavFaultKind; left: number } | null; deadlinePassedAt: number;
  readonly exchangeStarts: Map<number, number>; readonly stateWrites: string[][];
  /** Per exchange, the timeline position at which the DAV client's exchange returned (metadata, never compared). */
  readonly exchangeEnds: Map<number, number>;
}
function tableDigests(f: FakeState): Record<string, string> {
  return {
    cache: JSON.stringify([...f.cache]), quotas: JSON.stringify([...f.quotas]), backups: f.backups.map((b) => b.meta.id).join(','),
    circuit: `${JSON.stringify(f.circuit)} ${f.circuitFingerprint ?? '-'}`, circuits: JSON.stringify([...f.circuits]),
    index: `${f.cardIndexCollection ?? '-'} ${JSON.stringify([...f.cardIndex])}`, audit: String(f.audit.length),
  };
}
function tableOfLine(l: string): string {
  const p = l.slice(0, l.indexOf(' ') < 0 ? l.length : l.indexOf(' '));
  return ({ R: 'resource', C: 'cache', Q: 'quotas', B: 'backups', K: 'circuit', KA: 'circuits', IX: 'index', A: 'audit' } as Record<string, string>)[p]
    ?? (l.startsWith('clock=') ? 'clock' : `?${p}`);
}
const LONG_BODY = new Uint8Array(1 << 20).fill(0x61);
function oversizedBody(): ReadableStream<Uint8Array> {
  let sent = 0;
  return new ReadableStream<Uint8Array>({
    pull(c) {
      if (sent > LIMITS.davMaxResponseBytes) { c.close(); return; }
      sent += LONG_BODY.length;
      c.enqueue(LONG_BODY);
    },
  });
}
function breakingBody(): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({ start(c) { c.enqueue(enc.encode('<?xml version="1.0"?><d:multi')); c.error(new TypeError('connection reset')); } });
}
/** The route of an egress call, named as the CardDAV declaration names its routes. */
export function routeOf(method: string, url: string, headers: readonly (readonly [string, string])[], body: string | undefined): string {
  const h = (n: string): string | undefined => headers.find(([k]) => k.toLowerCase() === n)?.[1];
  if (method === 'GET') return 'card-get';
  if (method === 'DELETE') return 'card-delete';
  if (method === 'REPORT') return 'multiget';
  if (method === 'PUT') return h('if-none-match') !== undefined ? 'card-create' : 'card-put';
  const b = body ?? '';
  if (b.includes('current-user-principal')) return 'principal';
  if (b.includes('addressbook-home-set')) return 'home-set';
  if (b.includes('resourcetype')) return 'home-list';
  if (b.includes('getcontenttype')) return 'book-list';
  return 'card-etag';
}
const REAL_SET_TIMEOUT = globalThis.setTimeout;
const REAL_CLEAR_TIMEOUT = globalThis.clearTimeout;
const WIRE_DECODER = new TextDecoder('utf-8', { fatal: false, ignoreBOM: true });
const XML_HEADERS = { 'Content-Type': 'application/xml; charset=utf-8' } as const;
export function respelled(path: string): string {
  if (path.includes('@')) return path.replace(/@/g, '%40');
  const segs = path.split('/');
  let i = segs.length - 1;
  if (segs[i] === '' && i > 0) i--;
  const s = segs[i]!;
  const m = /[A-Za-z]/.exec(s);
  if (m === null) return path;
  segs[i] = `${s.slice(0, m.index)}%${s.charCodeAt(m.index).toString(16).toUpperCase()}${s.slice(m.index + 1)}`;
  return segs.join('/');
}
/** The same path in another address book (/123/carddavhome/other/...), or that book for any other path. */
export function ownerMoved(path: string): string {
  return path.startsWith(BOOK) ? `${HOME}other/${path.slice(BOOK.length)}` : `${HOME}other/`;
}
async function rewritten(res: Response, f: (h: Headers, body: string) => string): Promise<Response> {
  const h = new Headers(res.headers);
  const body = f(h, res.status === 204 || res.status === 304 ? '' : await res.text());
  return new Response(res.status === 204 ? null : body, { status: res.status, headers: h });
}
/** Removes the getetag of every listed response whose href ends with one of `names`. */
function stripEtags(xml: string, paths: readonly string[]): string {
  return xml.replace(/<d:response>[\s\S]*?<\/d:response>/g, (block) => {
    const href = /<d:href>([^<]*)<\/d:href>/.exec(block)?.[1] ?? '';
    return paths.some((p) => href === xmlEsc(p) || href.endsWith(xmlEsc(p))) ? block.replace(/<d:getetag>[^<]*<\/d:getetag>/g, '') : block;
  });
}
/** The odd entries of a book listing: a foreign host, a nested card, a duplicate, a non-card, a text/vcard without .vcf. */
function oddResponses(d: DavSpec): string {
  const r = (href: string, ct: string, etag = '"odd"'): string => `<d:response><d:href>${xmlEsc(href)}</d:href><d:propstat><d:prop>`
    + `<d:getetag>${xmlEsc(etag)}</d:getetag><d:getcontenttype>${ct}</d:getcontenttype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>`;
  const first = d.cards[0];
  return [
    r(`https://evil.example.com${BOOK}foreign.vcf`, 'text/vcard'), r(`${BOOK}sub/nested.vcf`, 'text/vcard'), r(`${BOOK}../escape.vcf`, 'text/vcard'),
    r(`${BOOK}notes.txt`, 'text/plain'), r(`${BOOK}typed-card`, 'text/vcard; charset=utf-8'),
    ...(first === undefined ? [] : [r(cardPath(first), 'text/vcard', '"dup"')]),
  ].join('');
}
/** The server as the egress reaches it: records each wire request, applies the run's DAV fault, the cards without ETags
 *  and the odd listing entries. */
function wireFetch(w: RunWorld): typeof fetch {
  const noEtag = w.spec.cards.filter((c) => c.noEtag === true).map(cardPath);
  return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const n = w.wireN++;
    const url = new URL(input instanceof Request ? input.url : String(input));
    const method = (init?.method ?? 'GET').toUpperCase();
    const hs: string[] = [];
    new Headers(init?.headers ?? undefined).forEach((v, k) => { hs.push(`${k}: ${k === 'authorization' ? `<${hashString(v)}>` : v}`); });
    const bytes = bodyBytes(init?.body ?? undefined);
    w.wireLines.push(`W#${n} ${method} ${url.href} {${hs.join(' | ')}} body=${bytes === null ? '-' : shownBytes(bytes)}`);
    w.timeline.push(`W#${n}`);
    w.requests[w.requests.length - 1]?.hops.push(url.href);
    let fault: DavFaultKind | null = null;
    if (w.sticky !== null && w.sticky.left > 0) {
      fault = w.sticky.kind;
      w.sticky.left--;
    } else if (w.faults.dav !== null && w.faults.dav.at === n) {
      fault = w.faults.dav.kind;
      w.fired = `dav:${fault}`;
      if (fault === 'redirect-loop') w.sticky = { kind: fault, left: 3 };
      if (fault.endsWith('-always')) {
        fault = fault.slice(0, -'-always'.length) as DavFaultKind;
        w.sticky = { kind: fault, left: 3 };
      }
    }
    const answered = (res: Response, note = ''): Response => {
      w.wireLines.push(`w#${n} <- ${res.status}${note}`);
      return res;
    };
    const delivered: RequestInit | undefined = bytes === null ? init : { ...init, body: WIRE_DECODER.decode(bytes) };
    const serve = async (): Promise<Response> => {
      const res = await w.dav.fetch(url.href, delivered);
      const isListing = method === 'PROPFIND' && url.pathname === BOOK && res.status === 207;
      if (method === 'GET' && noEtag.includes(url.pathname)) return rewritten(res, (h, t) => { h.delete('etag'); return t; });
      if (res.status !== 207 || (noEtag.length === 0 && !(isListing && w.spec.odd))) return res;
      return rewritten(res, (_h, t) => {
        let x = noEtag.length === 0 ? t : stripEtags(t, noEtag);
        if (isListing && w.spec.odd) x = x.replace('</d:multistatus>', `${oddResponses(w.spec)}</d:multistatus>`);
        return x;
      });
    };
    if (fault === null) return answered(await serve());
    if (/^\d{3}$/.test(fault)) return answered(new Response(null, { status: Number(fault) }), ` (${fault})`);
    const redirect = (status: number, to: string): Response => answered(new Response(null, { status, headers: { Location: to } }), ' (redirect)');
    switch (fault) {
      case '429-ra': return answered(new Response(null, { status: 429, headers: { 'Retry-After': '0' } }), ' (429-ra)');
      case '503-ra': return answered(new Response(null, { status: 503, headers: { 'Retry-After': '0' } }), ' (503-ra)');
      case 'timeout': {
        const pending = [...w.timers.values()];
        pending[pending.length - 1]?.fn();
        w.wireLines.push(`w#${n} <- timeout`);
        throw new TypeError('The operation was aborted');
      }
      case 'network':
        w.wireLines.push(`w#${n} <- network error`);
        throw new TypeError('Network connection lost');
      case 'network-after':
        await w.dav.fetch(url.href, delivered);
        w.wireLines.push(`w#${n} <- applied, then network error`);
        throw new TypeError('Network connection lost');
      case 'body-error': return answered(new Response(breakingBody(), { status: 207, headers: XML_HEADERS }), ' (body-error)');
      case 'redirect-partition': return redirect(307, `https://p7-contacts.icloud.com${url.pathname}`);
      case 'redirect-path': return redirect(307, `https://${url.host}${HOME}`);
      case 'redirect-owner': return redirect(307, `https://${url.host}${ownerMoved(url.pathname)}`);
      case 'redirect-account': return redirect(307, `https://${url.host}${url.pathname.replace(/^\/[0-9]+\//, '/999/')}`);
      case 'redirect-respelled': return redirect(307, `https://${url.host}${respelled(url.pathname)}`);
      case 'redirect-foreign': return redirect(302, `https://evil.example.com${url.pathname}`);
      case 'redirect-entry': return redirect(307, `https://contacts.icloud.com${url.pathname}`);
      case 'redirect-calendar': return redirect(301, `https://p42-caldav.icloud.com${url.pathname}`);
      case 'redirect-loop': return redirect(301, url.href);
      case 'truncated': return answered(await rewritten(await serve(), (_h, t) => t.slice(0, Math.floor(t.length / 2))), ' (truncated)');
      case 'malformed':
        return answered(new Response('<d:multistatus xmlns:d="DAV:"><d:response><d:href>/x</d:href></d:propstat></d:multistatus>', { status: 207, headers: XML_HEADERS }), ' (malformed)');
      case 'not-multistatus':
        return answered(new Response('<?xml version="1.0"?><d:error xmlns:d="DAV:"><d:valid-sync-token/></d:error>', { status: 207, headers: XML_HEADERS }), ' (not-multistatus)');
      case 'oversized': return answered(new Response(oversizedBody(), { status: 207, headers: XML_HEADERS }), ' (oversized)');
      case 'weak-etag':
        return answered(await rewritten(await serve(), (h, t) => {
          const e = h.get('etag');
          if (e !== null && !e.startsWith('W/')) h.set('ETag', `W/${e}`);
          return t.replace(/<d:getetag>&quot;/g, '<d:getetag>W/&quot;');
        }), ' (weak-etag)');
      case 'no-etag':
        return answered(await rewritten(await serve(), (h, t) => { h.delete('etag'); return t.replace(/<d:getetag>[^<]*<\/d:getetag>/g, ''); }), ' (no-etag)');
      case 'latin1-etag':
        return answered(await rewritten(await serve(), (h, t) => { if (h.get('etag') !== null) h.set('ETag', `"caf${ch(0xe9)}-1"`); return t; }), ' (latin1-etag)');
      case 'c1-etag':
        return answered(await rewritten(await serve(), (h, t) => { if (h.get('etag') !== null) h.set('ETag', C1_ETAG); return t; }), ' (c1-etag)');
      case 'deadline': {
        const res = await serve();
        w.clock.t = Math.max(w.clock.t, w.deadlineAt);
        if (w.deadlinePassedAt < 0) w.deadlinePassedAt = w.timeline.length;
        return answered(res, ' (deadline passes)');
      }
      default: {
        const res = await serve();
        w.abort.abort();
        if (w.deadlinePassedAt < 0) w.deadlinePassedAt = w.timeline.length;
        return answered(res, ' (aborted)');
      }
    }
  };
}

function recordingEgress(w: RunWorld, real: Egress): Egress {
  return {
    openTcp: (service, timeoutMs) => {
      w.egressLines.push(`openTcp ${service} ${timeoutMs}`);
      w.timeline.push('X openTcp');
      return real.openTcp(service, timeoutMs);
    },
    linkedFetch: (req) => {
      w.egressLines.push(`linkedFetch ${canon(req)}`);
      w.timeline.push('X linkedFetch');
      return real.linkedFetch(req);
    },
    davFetch: async (req: DavHttpRequest): Promise<DavHttpResponse> => {
      const i = w.requests.length;
      const headers = Object.entries(req.headers ?? {});
      const bytes = bodyBytes(req.body);
      const recorded: RecordedRequest = { index: i, exchange: w.currentExchange, service: req.service, method: req.method, url: req.url, headers,
        body: bodyText(req.body), timeoutMs: req.timeoutMs, maxResponseBytes: req.maxResponseBytes, wireAt: w.wireN, hops: [],
        exchangeAt: w.exchangeStarts.get(w.currentExchange) ?? -1, answer: null };
      w.requests.push(recorded);
      w.egressLines.push(`E#${i} ${req.service} ${req.method} ${req.url} [${headers.map(([k, v]) => `${JSON.stringify(k)}:${JSON.stringify(v)}`).join(',')}]`
        + ` body=${bytes === null ? '-' : shownBytes(bytes)} timeout=${req.timeoutMs} limit=${req.maxResponseBytes}`);
      w.timeline.push(`E#${i}`);
      w.inFlight++;
      w.maxInFlight = Math.max(w.maxInFlight, w.inFlight);
      try {
        const res = await real.davFetch(req);
        w.egressLines.push(`e#${i} -> ${res.status} ${res.finalUrl} etag=${res.headers.get('etag') ?? '-'} body=${hashString(res.body)}`);
        w.timeline.push(`e#${i}`);
        recorded.answer = { status: res.status, finalUrl: res.finalUrl, etag: res.headers.get('etag'), body: res.body };
        return res;
      } catch (e) {
        w.egressLines.push(`e#${i} -> throws ${canon(e)}`);
        w.timeline.push(`e#${i}!`);
        throw e;
      } finally {
        w.inFlight--;
      }
    },
  };
}
function recordingState(w: RunWorld): FakeState {
  return new Proxy(w.fake, {
    get(t, p) {
      const v: unknown = Reflect.get(t, p, t);
      if (typeof v !== 'function' || typeof p !== 'string' || p === 'constructor') return v;
      return (...args: unknown[]): unknown => {
        const i = w.stateN++;
        w.stateLines.push(`S#${i} ${p}(${canon(args)})`);
        w.timeline.push(`S#${i}`);
        const f = w.faults.state;
        w.stateWrites[i] = [];
        if (f !== null && f.at === i) {
          w.fired = `state:${f.kind}`;
          w.stateLines.push(`s#${i} <- ${f.kind}`);
          if (f.kind === 'error') return Promise.reject(new Error('fake-state: injected failure'));
          if (f.kind === 'missing') return Promise.reject(new BridgeError('internal', { reason: 'state_method_missing' }));
          return Promise.reject(new TypeError(`The RPC receiver does not implement "${p}".`));
        }
        const before = tableDigests(t);
        const out = (v as (...a: unknown[]) => unknown).apply(t, args);
        const after = tableDigests(t);
        w.stateWrites[i] = Object.keys(after).filter((k) => after[k] !== before[k]);
        return out;
      };
    },
  });
}
/** Replaces, for one run, Date, Math.random, crypto.randomUUID / getRandomValues and setTimeout / clearTimeout (as the
 *  calendar harness: a retry wait fires at once and advances the clock; the egress abort timer never fires by itself). */
function patchGlobals(w: RunWorld, seed: number): () => void {
  const rand = rng(seed);
  const uuids = rng(seed ^ 0x2545f491);
  const g = globalThis as unknown as Record<string, unknown>;
  const RealDate = globalThis.Date;
  const realRandom = Math.random;
  const ownUuid = Object.getOwnPropertyDescriptor(crypto, 'randomUUID');
  const ownValues = Object.getOwnPropertyDescriptor(crypto, 'getRandomValues');
  const clock = w.clock;
  class ClockDate extends RealDate {
    constructor(...a: unknown[]) {
      if (a.length === 0) super(clock.t);
      else super(...(a as [number]));
    }
    static override now(): number { return clock.t; }
  }
  g.Date = ClockDate;
  Math.random = (): number => {
    w.draws.random++;
    w.timeline.push('D random');
    return rand.next();
  };
  Object.defineProperty(crypto, 'randomUUID', {
    configurable: true, writable: true,
    value: (): string => {
      w.draws.uuid++;
      w.timeline.push('D uuid');
      return uuidOf(uuids);
    },
  });
  Object.defineProperty(crypto, 'getRandomValues', {
    configurable: true, writable: true,
    value: <T extends ArrayBufferView | null>(a: T): T => {
      if (a !== null) {
        const b = new Uint8Array(a.buffer, a.byteOffset, a.byteLength);
        for (let i = 0; i < b.length; i++) b[i] = rand.int(0, 255);
        w.draws.bytes += b.length;
        w.timeline.push(`D bytes ${b.length}`);
      }
      return a;
    },
  });
  g.setTimeout = (fn: unknown, ms?: unknown, ...rest: unknown[]): unknown => {
    const f = fn as (...x: unknown[]) => void;
    const delay = typeof ms === 'number' && Number.isFinite(ms) ? Math.max(0, ms) : 0;
    if (Function.prototype.toString.call(f).includes('[native code]')) {
      w.waits.push(delay);
      w.timeline.push(`T wait ${delay}`);
      clock.t += Math.ceil(delay);
      if (w.deadlinePassedAt < 0 && clock.t >= w.deadlineAt) w.deadlinePassedAt = w.timeline.length;
      return REAL_SET_TIMEOUT(f, 0, ...rest);
    }
    const handle = {};
    w.timers.set(handle, { fn: () => f(...rest), ms: delay });
    w.timeline.push(`T timer ${delay}`);
    return handle;
  };
  g.clearTimeout = (h: unknown): void => {
    if (h !== null && typeof h === 'object' && w.timers.has(h)) {
      w.timers.delete(h);
      return;
    }
    REAL_CLEAR_TIMEOUT(h as Parameters<typeof clearTimeout>[0]);
  };
  return () => {
    g.Date = RealDate;
    Math.random = realRandom;
    g.setTimeout = REAL_SET_TIMEOUT;
    g.clearTimeout = REAL_CLEAR_TIMEOUT;
    const c = crypto as unknown as Record<string, unknown>;
    if (ownUuid === undefined) delete c.randomUUID;
    else Object.defineProperty(crypto, 'randomUUID', ownUuid);
    if (ownValues === undefined) delete c.getRandomValues;
    else Object.defineProperty(crypto, 'getRandomValues', ownValues);
  };
}
const COUNTED_CLIENTS: readonly { prototype: unknown }[] = [FrozenDavClient, TreeDavClient];
function patchExchanges(w: RunWorld): () => void {
  const undo: (() => void)[] = [];
  for (const cls of COUNTED_CLIENTS) {
    const proto = cls.prototype as { exchange?: (...a: unknown[]) => Promise<unknown> };
    const real = proto.exchange;
    if (typeof real !== 'function') continue;
    proto.exchange = function exchange(this: unknown, ...a: unknown[]): Promise<unknown> {
      const outer = w.currentExchange;
      const id = ++w.exchangeN;
      w.currentExchange = id;
      w.exchangeStarts.set(id, w.timeline.length);
      return real.apply(this, a).finally(() => { w.exchangeEnds.set(id, w.timeline.length); w.currentExchange = outer; });
    };
    undo.push(() => { proto.exchange = real; });
  }
  return () => { for (const u of undo) u(); };
}
function afterState(w: RunWorld): string {
  const byKey = <T>(m: Iterable<[string, T]>): [string, T][] => [...m].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const f = w.fake;
  return [
    ...[...w.dav.resources.values()].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))
      .map((r) => `R ${r.path} ${r.etag} ${r.contentType} ${shown(r.body)}`),
    ...byKey(f.cache).map(([k, v]) => `C ${k}=${shown(v.value)}@${v.expiresAt}`),
    ...byKey(f.quotas).map(([k, v]) => `Q ${JSON.stringify(k)}=${v}`),
    ...f.backups.map((b) => `B ${canon(b.meta)} ${shown(b.body)}`),
    `K ${canon(f.circuit)} fp=${f.circuitFingerprint ?? '-'}`,
    ...byKey(f.circuits).map(([k, v]) => `KA ${k} ${canon(v)}`),
    `IX collection=${f.cardIndexCollection ?? '-'}`,
    ...byKey(f.cardIndex).map(([k, v]) => `IX ${f.cardIndexCollection ?? '-'} ${k} ${v.etag} ${shown(v.summaryJson)}`),
    ...f.audit.map((a) => `A ${canon(a)}`),
    `clock=${w.clock.t}`,
  ].join('\n');
}
// =====================================================================================================================
// Cases, the new side, adapters, one run

export type Tool = 'contacts_search' | 'contacts_get' | 'contacts_upsert' | 'contacts_delete';
export const TOOLS: readonly Tool[] = ['contacts_search', 'contacts_get', 'contacts_upsert', 'contacts_delete'];
export interface Variant { readonly target: 'dav' | 'state'; readonly kind: DavFaultKind | StateFaultKind; readonly raw: number }
export interface CaseSpec {
  readonly label: string; readonly tool: Tool; readonly sub: string;
  readonly env: Record<string, string>; readonly declared: unknown;
  readonly dav: DavSpec; readonly state: StateSpec;
  readonly clockOffsetMs: number; readonly budgetMs: number; readonly randSeed: number;
  readonly input: string; readonly variants: readonly Variant[];
}

/** Calls the service exactly as the tool layer does (src/mcp/tools/contacts.ts). */
export async function invoke(svc: ContactsService, tool: Tool, input: string): Promise<unknown> {
  const i = (input === '' ? {} : JSON.parse(input)) as Record<string, unknown>;
  switch (tool) {
    case 'contacts_search': return svc.search(i as never);
    case 'contacts_get': return svc.get(i.id as never);
    case 'contacts_upsert': return svc.upsert(i as never);
    default: return svc.delete(i as never);
  }
}
/** THE NEW SIDE: the live facade, constructed as the tool layer constructs it (one instance per call). */
export function newSideService(deps: AppDeps, sctx: ServiceContext): ContactsService {
  // VITE_DIFF_SIDE=tool: the same service driven through the tool core (test/unit/gateway/tool-sides.ts), over this run's deps and context.
  return TOOL_SIDE ? toolContactsService(deps, sctx, () => createContactsService(deps, sctx)) : createContactsService(deps, sctx);
}
export interface RunParts { readonly deps: AppDeps; readonly sctx: ServiceContext; readonly dav: FakeDav; readonly fake: FakeState }
export interface Adapter {
  readonly name: string;
  parts?(p: RunParts): { deps: AppDeps; sctx: ServiceContext };
  service?(svc: ContactsService, p: RunParts): ContactsService;
}
export interface Rec {
  outcome: string; state: string; egress: string; wire: string; logs: string; after: string; draws: string; timeline: string;
  wireN: number; stateN: number; exchanges: number; maxInFlight: number; fired: string | null;
  requests: readonly RecordedRequest[]; logLines: readonly string[]; events: readonly string[];
  context: JudgeContext; stateWrites: readonly (readonly string[])[];
  /** Where a path can come from: the decoded path of the client's id, the world's listed card paths, the URL of the
   *  book listing of the home the run's cache held. */
  origin: { readonly clientPath: string | null; readonly listed: readonly string[]; readonly cachedBookUrl: string | null };
  deadlinePassedAt: number;
  /** Per exchange, where on the timeline it returned (never compared). */
  exchangeEnds: ReadonlyMap<number, number>;
}
export const REC_FIELDS = ['outcome', 'state', 'egress', 'wire', 'logs', 'after', 'draws', 'timeline'] as const;
export type RecField = (typeof REC_FIELDS)[number];

export function errorOutcome(e: unknown): string {
  return `err ${canon(e)}\nmsg ${e instanceof Error ? `${e.name}:${e.message}` : typeof e}\nbridge ${e instanceof BridgeError}`
    + `\ntool ${JSON.stringify(toToolError(e, CID))}\nrender ${JSON.stringify(renderError(e, CID))}`;
}
function outcomeLiteral(code: string, reason: string | null, message: string, retryable: boolean): string {
  const tool = JSON.stringify({ error: { ...(reason === null ? {} : { reason }), code, message, retryable, correlationId: CID } });
  return `err BridgeError:{"code":"${code}","detail":{${reason === null ? '' : `"reason":"${reason}"`}},"name":"BridgeError"}\nmsg BridgeError:${code}\nbridge true`
    + `\ntool ${tool}\nrender ${JSON.stringify({ content: [{ type: 'text', text: tool }], isError: true })}`;
}
const UNAVAILABLE = 'iCloud is temporarily unavailable; retry later.';
/** The exact outcome text of every error a declared shape ends with, written out as LITERALS (no product function
 *  computes them; the test file checks each against what the recorder writes for a freshly built error). */
export const EXPECTED_OUTCOMES: Readonly<Record<string, string>> = Object.freeze({
  'internal{route_refused}': outcomeLiteral('internal', 'route_refused', 'Internal error.', false),
  'internal{host_refused}': outcomeLiteral('internal', 'host_refused', 'Internal error.', false),
  'internal{inspector_refused}': outcomeLiteral('internal', 'inspector_refused', 'Internal error.', false),
  'upstream_unavailable{redirect_rejected}': outcomeLiteral('upstream_unavailable', 'redirect_rejected', UNAVAILABLE, true),
  'upstream_unavailable{etag_missing}': outcomeLiteral('upstream_unavailable', 'etag_missing', UNAVAILABLE, true),
  circuit_open: outcomeLiteral('circuit_open', null, 'iCloud access is paused after repeated authentication failures. The owner must update the '
    + 'app-specific password and reset the breaker on the owner page.', false),
  internal: outcomeLiteral('internal', null, 'Internal error.', false),
  'internal{state_method_missing}': outcomeLiteral('internal', 'state_method_missing', 'Internal error.', false),
  'upstream_unavailable{deadline}': outcomeLiteral('upstream_unavailable', 'deadline', UNAVAILABLE, true),
});
export const EXPECTED_ERRORS: readonly (readonly [string, string | null])[] = Object.freeze([
  ['internal', 'route_refused'], ['internal', 'host_refused'], ['internal', 'inspector_refused'], ['upstream_unavailable', 'redirect_rejected'],
  ['upstream_unavailable', 'etag_missing'], ['circuit_open', null], ['internal', null], ['internal', 'state_method_missing'], ['upstream_unavailable', 'deadline'],
] as const);
export function expectedOutcome(code: string, reason: string | null): string {
  const o = EXPECTED_OUTCOMES[reason === null ? code : `${code}{${reason}}`];
  if (o === undefined) throw new Error(`no expected outcome for ${code}{${reason ?? ''}}`);
  return o;
}
/** The decoded path of the c1 id in a tool input, or null. */
export function clientPathOf(input: string): string | null {
  const i = (input === '' ? {} : JSON.parse(input)) as Record<string, unknown>;
  if (typeof i.id !== 'string') return null;
  try {
    return decodePathId('c1', i.id);
  } catch {
    return null;
  }
}

export async function runOnce(side: 'old' | 'new', c: CaseSpec, faults: Faults, adapter: Adapter | null = null): Promise<Rec> {
  const clock = { t: T0 + c.clockOffsetMs };
  const dav = buildDav(c.dav);
  const fake = await buildState(c.state, c.dav, dav, clock);
  const w: RunWorld = {
    dav, fake, spec: c.dav, clock, abort: new AbortController(), deadlineAt: clock.t + c.budgetMs, faults,
    timeline: [], stateLines: [], egressLines: [], wireLines: [], logLines: [], waits: [], requests: [], timers: new Map(),
    draws: { uuid: 0, random: 0, bytes: 0 }, wireN: 0, stateN: 0, exchangeN: 0, currentExchange: 0, inFlight: 0, maxInFlight: 0,
    fired: null, sticky: null, exchangeStarts: new Map(), exchangeEnds: new Map(), stateWrites: [], deadlinePassedAt: c.budgetMs <= 0 ? 0 : -1,
  };
  let cachedBookUrl: string | null = null;
  try {
    const v = JSON.parse(fake.cache.get('dav:carddav')?.value ?? 'null') as { origin?: unknown; collectionPath?: unknown } | null;
    if (v !== null && typeof v.origin === 'string' && typeof v.collectionPath === 'string') cachedBookUrl = `${v.origin}${v.collectionPath}`;
  } catch {
    // a corrupted entry names no home
  }
  __setGatewayConfigForTest(c.declared === null ? null : c.declared);
  const unpatchGlobals = patchGlobals(w, c.randSeed);
  const unpatchExchanges = patchExchanges(w);
  try {
    const env = testEnv(c.env);
    const cfg = parseConfig(env);
    const log: Logger = createLogger((line) => {
      w.logLines.push(line);
      w.timeline.push(`L#${w.logLines.length - 1}`);
    });
    const real = createEgress(env, cfg, { fetch: wireFetch(w), connect: noNetworkConnect });
    const now = (): number => {
      w.timeline.push(`N ${clock.t}`);
      return clock.t;
    };
    let deps: AppDeps = { env, cfg, log, state: recordingState(w), egress: recordingEgress(w, real), now };
    let sctx: ServiceContext = { correlationId: CID, deadlineAt: w.deadlineAt, signal: w.abort.signal, log };
    if (side === 'new' && adapter?.parts !== undefined) ({ deps, sctx } = adapter.parts({ deps, sctx, dav, fake }));
    let svc = side === 'old' ? frozenContactsService(deps, sctx) : newSideService(deps, sctx);
    if (side === 'new' && adapter?.service !== undefined) svc = adapter.service(svc, { deps, sctx, dav, fake });
    let outcome: string;
    try {
      const got = await invoke(svc, c.tool, c.input);
      outcome = `ok ${canon(got)}\njson ${JSON.stringify(got)}`;
    } catch (e) {
      outcome = errorOutcome(e);
    }
    w.timeline.push('END');
    await new Promise((res) => REAL_SET_TIMEOUT(res, 0));
    const exchanges = new Set(w.requests.map((q) => q.exchange).filter((x) => x > 0)).size;
    return {
      outcome, state: w.stateLines.join('\n'), egress: w.egressLines.join('\n'), wire: w.wireLines.join('\n'), logs: w.logLines.join('\n'),
      after: afterState(w), draws: drawsText(w.draws, w.waits), timeline: w.timeline.join(' '),
      wireN: w.wireN, stateN: w.stateN, exchanges, maxInFlight: w.maxInFlight, fired: w.fired,
      requests: w.requests, logLines: w.logLines, events: w.timeline,
      context: { hostname: cfg.hostname, self: [...cfg.selfAddresses], timeZone: cfg.timeZone, tool: c.tool },
      stateWrites: w.stateWrites, origin: { clientPath: clientPathOf(c.input), listed: c.dav.cards.map(cardPath), cachedBookUrl },
      deadlinePassedAt: w.deadlinePassedAt, exchangeEnds: w.exchangeEnds,
    };
  } finally {
    unpatchExchanges();
    unpatchGlobals();
    __setGatewayConfigForTest(null);
  }
}
// =====================================================================================================================
// The judge: the product's own checker, handles and inspector on the old side's recorded requests

export type JudgeVerdict = { readonly refused: false }
  | { readonly refused: true; readonly at: 'request' | 'hop' | 'handle'; readonly route: string | null; readonly code: string; readonly rule: string;
    readonly hop?: number };
export type RequestJudge = (req: RecordedRequest) => JudgeVerdict;
export interface JudgeContext { readonly hostname: string; readonly self: readonly string[]; readonly timeZone: string; readonly tool: Tool }
const NOT_REFUSED: JudgeVerdict = Object.freeze({ refused: false as const });
/** The checker option of the contacts call's handles (runContactsCall sets davLegacy). */
const DAV_LEGACY_OPTION: CheckOptions = Object.freeze({ davLegacySpellings: true });
const JUDGE_NOW = T0;

interface ContactsChecker { readonly decl: ConnectorManifestDecl; readonly checker: BoundChecker; readonly endpointOf: ReadonlyMap<string, string> }
const CHECKERS = new Map<string, ContactsChecker>();
/** The route checker of a contacts call, compiled and bound as the call entry does it, once per hostname. */
export function contactsChecker(hostname: string): ContactsChecker {
  const hit = CHECKERS.get(hostname);
  if (hit !== undefined) return hit;
  const manifest = connectorManifest(CONTACTS_CONNECTORS.icloud);
  if (manifest === undefined) throw new Error(`no manifest for ${CONTACTS_CONNECTORS.icloud}`);
  const decl = manifest.decl as ConnectorManifestDecl;
  const compiled = compileManifest(decl, hostname);
  if (!compiled.ok) throw new Error(`the contacts declaration does not compile: ${compiled.problems[0]?.code ?? '?'}`);
  const bound = bindSettings(compiled.manifest, {});
  if (!bound.ok) throw new Error(`the contacts checker does not bind: ${bound.problems[0]?.code ?? '?'}`);
  const endpointOf = new Map<string, string>();
  for (const ep of decl.egress.http ?? []) for (const r of ep.routes) endpointOf.set(r.name, ep.name);
  const out: ContactsChecker = Object.freeze({ decl, checker: bound.checker, endpointOf });
  CHECKERS.set(hostname, out);
  return out;
}
export interface ConnectorRequest {
  readonly route: string; readonly method: string; readonly host: string; readonly path: string;
  readonly headers?: Readonly<Record<string, string>>; readonly body?: string | Uint8Array;
}
/** What the connector hands h.http for the step the old client took: route, method, host, RAW path, lower-case header
 *  names, the body (an XML body as its string, a card body as its UTF-8 bytes). Null for any other URL form. */
export function connectorRequestOf(q: RecordedRequest): ConnectorRequest | null {
  const m = /^https:\/\/([^/]+)(\/.*)$/.exec(q.url);
  if (m === null) return null;
  const headers: Record<string, string> = {};
  for (const [k, v] of q.headers) headers[k.toLowerCase()] = v;
  const body = q.body === undefined ? undefined : q.method === 'PUT' ? enc.encode(q.body) : q.body;
  return Object.freeze({
    route: routeOf(q.method, q.url, q.headers, q.body), method: q.method, host: m[1]!, path: m[2]!,
    ...(q.headers.length > 0 ? { headers } : {}), ...(body === undefined ? {} : { body }),
  });
}
function checkerVerdict(chk: ContactsChecker, r: ConnectorRequest): JudgeVerdict {
  const v = checkRequest(chk.checker, chk.endpointOf.get(r.route) ?? '', r, {}, DAV_LEGACY_OPTION);
  return v.ok ? NOT_REFUSED : Object.freeze({ refused: true as const, at: 'request' as const, route: v.route, code: v.reason, rule: v.rule });
}
/** The last 2xx GET of the same URL before a write: the snapshot the handles recorded in that call. */
function snapshotGetOf(q: RecordedRequest, earlier: readonly RecordedRequest[]): RecordedRequest | null {
  for (let i = earlier.length - 1; i >= 0; i--) {
    const e = earlier[i]!;
    if (e.method === 'GET' && e.url === q.url && e.answer !== null && e.answer.status >= 200 && e.answer.status <= 299) return e;
  }
  return null;
}
/** The real `vcard-contact` inspector on a card-put body the old side sent, with the snapshot its own parser reads from the
 *  old side's GET answer (what the handle hands it). Null when it approves, else its rule. */
function inspectorVerdict(chk: ContactsChecker, r: ConnectorRequest, q: RecordedRequest, earlier: readonly RecordedRequest[], ctx: JudgeContext): string | null {
  const m = checkRequest(chk.checker, chk.endpointOf.get(r.route) ?? '', r, {}, DAV_LEGACY_OPTION);
  const get = snapshotGetOf(q, earlier);
  const snapshot = get?.answer ? runParser(INSPECTORS, 'vcard-contact', enc.encode(get.answer.body), () => JUDGE_NOW) : null;
  const o = runInspector(INSPECTORS, 'vcard-contact', {
    route: r.route, method: 'PUT', pathname: m.ok ? m.pathname : r.path.split('?')[0]!, query: m.ok ? m.query : {}, body: enc.encode(q.body ?? ''),
  }, { outbound: null, self: ctx.self, snapshot, resolved: [], composed: [] }, () => JUDGE_NOW);
  return o.ok ? null : o.rule;
}
function judgeBudget(): Counter {
  let left: number = LIMITS.expansionMaxIterations;
  return { take: (n: number) => (Number.isSafeInteger(n) && n >= 0 && n <= left ? ((left -= n), true) : false), get remaining() { return left; } };
}
/** A write the old side sent, through the PRODUCT'S OWN handles built as runContactsCall builds them, over a transport
 *  replaying the old side's snapshot GET (then marked backed up), then the write with every redirect hop the old side
 *  followed offered to the handle's hook. The verdict is the handle's. */
async function handleVerdict(chk: ContactsChecker, r: ConnectorRequest, q: RecordedRequest, earlier: readonly RecordedRequest[], ctx: JudgeContext): Promise<JudgeVerdict> {
  const lines: string[] = [];
  const state = createCallState();
  let answer: ((req: DavHttpRequest) => DavHttpResponse) | null = null;
  const instance = createConnectorHandles<unknown>({
    decl: chk.decl, checker: chk.checker,
    account: { id: LEGACY_ACCOUNT, address: null, selfAddresses: [...ctx.self], timeZone: ctx.timeZone },
    writable: true, callKind: 'write', settings: {},
    transports: { basic: { service: 'carddav', davFetch: async (req) => { if (answer === null) throw new Error('judge: unexpected request'); return answer(req); } } },
    cache: { get: async () => null, put: async () => undefined, delete: async () => undefined },
    log: createLogger((line) => { lines.push(line); }), correlationId: CID, now: () => JUDGE_NOW, deadlineAt: JUDGE_NOW + 3_600_000,
    signal: new AbortController().signal, budget: judgeBudget(), call: state, davLegacy: true,
  });
  let refusedHop: number | undefined;
  const refusal = (e: unknown, route: string): JudgeVerdict => {
    const line = [...lines].reverse().map((l) => JSON.parse(l) as Record<string, unknown>).find((f) => f.event === 'upstream' && typeof f.reason === 'string');
    if (line === undefined) return Object.freeze({ refused: true as const, at: 'handle' as const, route, code: e instanceof BridgeError ? e.code : 'thrown', rule: 'unlogged' });
    const rule = String(line.reason);
    const at = (REFUSAL_RULES as readonly string[]).includes(rule) ? 'request' : rule === 'redirect_refused' || rule === 'final_url' ? 'hop' : 'handle';
    return Object.freeze({
      refused: true as const, at, route: typeof line.route === 'string' ? line.route : null, code: String(line.code), rule,
      ...(at === 'hop' && refusedHop !== undefined ? { hop: refusedHop } : {}),
    });
  };
  try {
    if (r.route === 'card-put' || r.route === 'card-delete') {
      const get = snapshotGetOf(q, earlier);
      const g = get === null ? null : connectorRequestOf(get);
      if (get?.answer && g !== null) {
        const a = get.answer;
        answer = () => ({ status: a.status, headers: new Headers(a.etag === null ? {} : { etag: a.etag }), body: a.body, finalUrl: a.finalUrl });
        try {
          await instance.handles.http(g as never);
        } catch (e) {
          return refusal(e, 'card-get');
        }
        state.snapshotText();
        state.markBackedUp();
      }
    }
    answer = (req) => {
      for (let j = 1; j < q.hops.length; j++) {
        if (typeof req.onRedirect !== 'function' || req.onRedirect(q.hops[j]!) !== true) {
          refusedHop = j;
          throw new BridgeError('upstream_unavailable', { reason: 'redirect_rejected' });
        }
      }
      return { status: 204, headers: new Headers(), body: '', finalUrl: q.hops.length > 1 ? q.hops[q.hops.length - 1]! : req.url };
    };
    try {
      await instance.handles.http(r as never);
      return NOT_REFUSED;
    } catch (e) {
      return refusal(e, r.route);
    }
  } finally {
    instance.end();
  }
}
// =====================================================================================================================
// The independent detector of the inspector's rules
//
// Written from the rule text of src/categories/contacts/inspect.ts (its header, rules 1-3) and RFC 6350's line grammar; it
// imports, calls and copies nothing of that file or of src/protocols/vcard (no VCardDoc). Every helper is this file's own.

/** One logical line: its raw physical text (terminators and folds kept), its unfolded text, group, name, value; or a
 *  line that is not a content line (`name` null). */
interface DetLine { readonly raw: string; readonly text: string; readonly group: string | null; readonly name: string | null; readonly value: string }
const DET_NAME = /^(?:([A-Za-z0-9-]+)\.)?([A-Za-z0-9-]+)(?=[;:])/;
function detLines(t: string): DetLine[] {
  const phys: string[] = [];
  let start = 0;
  for (let i = 0; i < t.length; i++) {
    const c = t.charCodeAt(i);
    if (c === 13 || c === 10) {
      const end = c === 13 && t.charCodeAt(i + 1) === 10 ? i + 2 : i + 1;
      phys.push(t.slice(start, end));
      start = end;
      i = end - 1;
    }
  }
  if (start < t.length) phys.push(t.slice(start));
  const strip = (p: string): string => p.replace(/(?:\r\n|\r|\n)$/, '');
  const out: DetLine[] = [];
  let raw: string | null = null;
  let text = '';
  const flush = (): void => {
    if (raw === null) return;
    out.push(detContent(raw, text));
    raw = null;
  };
  for (const p of phys) {
    const s = strip(p);
    if (raw !== null && (s.startsWith(' ') || s.startsWith('\t'))) {
      raw += p;
      text += s.slice(1);
      continue;
    }
    flush();
    raw = p;
    text = s;
  }
  flush();
  return out;
}
/** The name, group and value of an unfolded line (parameters skipped, quoted text kept whole); not a content line when
 *  the prefix or a parameter is malformed or no ':' ends the parameters. */
function detContent(raw: string, text: string): DetLine {
  const none: DetLine = { raw, text, group: null, name: null, value: text };
  const m = DET_NAME.exec(text);
  if (m === null) return none;
  let i = m[0].length;
  while (text[i] === ';') {
    i++;
    const pn = /^[A-Za-z0-9-]+/.exec(text.slice(i));
    if (pn === null) return none;
    i += pn[0].length;
    if (text[i] !== '=') continue;
    i++;
    for (;;) {
      if (text[i] === '"') {
        const close = text.indexOf('"', i + 1);
        if (close < 0) return none;
        i = close + 1;
      } else {
        while (i < text.length && !';:,"'.includes(text[i]!)) i++;
      }
      if (text[i] === ',') { i++; continue; }
      break;
    }
  }
  if (text[i] !== ':') return none;
  return { raw, text, group: m[1] ?? null, name: m[2]!.toUpperCase(), value: text.slice(i + 1) };
}
const DET_MARKERS = new Set(['X-ICLOUD-MCP-BRIDGE', 'X-PYRAMID-CREATED']);
const DET_POINTS = new Set(['EMAIL', 'TEL', 'URL', 'ADR', 'IMPP']);
const detUnescape = (s: string): string => s.replace(/\\(.)/gs, (_m, c: string) => (c === 'n' || c === 'N' ? '\n' : c));
/** Rule 1's editable card: the first content line BEGIN:VCARD and the last END:VCARD (ungrouped), no other BEGIN or END,
 *  exactly one VERSION whose value is 3.0, and no non-blank line between them that is not a content line. */
function detEditable(ls: readonly DetLine[]): boolean {
  const content = ls.filter((l) => l.name !== null);
  const is = (l: DetLine | undefined, n: string): boolean => l !== undefined && l.group === null && l.name === n && l.value.trim().toUpperCase() === 'VCARD';
  if (content.length < 2 || !is(content[0], 'BEGIN') || !is(content[content.length - 1], 'END')) return false;
  if (content.filter((l) => l.name === 'BEGIN' || l.name === 'END').length !== 2) return false;
  const v = content.filter((l) => l.name === 'VERSION');
  if (v.length !== 1 || v[0]!.value.trim() !== '3.0') return false;
  const a = ls.indexOf(content[0]!);
  const b = ls.indexOf(content[content.length - 1]!);
  return ls.slice(a, b + 1).every((l) => l.name !== null || l.text.trim() === '');
}
/** The rule the inspector's text says a card-put body breaks against its snapshot body ('unparseable', 'forbidden_field',
 *  'body_mismatch'), or null. */
export function detectInspectorRule(body: string, snapshot: string | null): string | null {
  if (snapshot === null) return 'unparseable';
  const b = detLines(body);
  if (!detEditable(b)) return 'unparseable';
  const s = detLines(snapshot.charCodeAt(0) === 0xfeff ? snapshot.slice(1) : snapshot);
  const markers = (ls: readonly DetLine[]): string[] => ls.filter((l) => l.name !== null && DET_MARKERS.has(l.name)).map((l) => l.raw);
  if (markers(b).join('\u0000') !== markers(s).join('\u0000') || markers(b).length !== markers(s).length) return 'forbidden_field';
  const created = s.some((l) => l.name !== null && l.group === null && DET_MARKERS.has(l.name) && detUnescape(l.value).trim() === '1');
  if (created) return null;
  const have = new Map<string, number>();
  for (const l of b) if (l.name !== null) have.set(l.text, (have.get(l.text) ?? 0) + 1);
  for (const l of s) {
    if (l.name === null || !(l.name === 'UID' || (DET_POINTS.has(l.name) && l.value.trim() !== ''))) continue;
    const n = have.get(l.text) ?? 0;
    if (n === 0) return 'body_mismatch';
    have.set(l.text, n - 1);
  }
  return null;
}
export type Detector = (body: string, snapshot: string | null) => string | null;

export interface JudgeSummary {
  readonly judged: number; readonly refused: readonly string[]; readonly inspected: number;
  readonly unexplained: readonly string[]; readonly unrefused: readonly string[]; readonly inspectorRefusals: readonly string[];
}
/** Judges every request the old side sent (stores each verdict on it, what REQUEST_JUDGE answers) and reads every card-put
 *  body twice: the real inspector and the independent detector, which must agree. Run after BOTH sides ran. */
export async function judgeOldSide(old: Rec, detector: Detector = detectInspectorRule): Promise<JudgeSummary> {
  const chk = contactsChecker(old.context.hostname);
  const refused: string[] = [];
  const unexplained: string[] = [];
  const unrefused: string[] = [];
  const inspectorRefusals: string[] = [];
  let inspected = 0;
  for (const q of old.requests) {
    const r = connectorRequestOf(q);
    let v: JudgeVerdict = r === null ? Object.freeze({ refused: true as const, at: 'request' as const, route: null, code: 'route_refused', rule: 'request_malformed' })
      : checkerVerdict(chk, r);
    const earlier = old.requests.slice(0, q.index);
    if (r !== null && !v.refused && (r.route === 'card-create' || r.route === 'card-put' || r.route === 'card-delete')) v = await handleVerdict(chk, r, q, earlier, old.context);
    if (r !== null && r.route === 'card-put' && q.body !== undefined) {
      inspected++;
      const rule = inspectorVerdict(chk, r, q, earlier, old.context);
      const snap = snapshotGetOf(q, earlier);
      const detected = detector(q.body, snap?.answer?.body ?? null);
      q.inspection = Object.freeze({ rule, detected });
      if (rule !== null) inspectorRefusals.push(`E#${q.index} card-put refused by the inspector (${rule})`);
      if (rule !== null && detected !== rule) unexplained.push(`E#${q.index} card-put refused by the inspector (${rule}); the detector finds ${detected ?? 'nothing'}`);
      else if (rule === null && detected !== null) unrefused.push(`E#${q.index} card-put: the detector finds ${detected}; the inspector approves`);
    }
    q.verdict = v;
    if (v.refused) refused.push(`${v.at}:${v.route ?? '-'}:${v.code}:${v.rule}`);
  }
  return { judged: old.requests.length, refused, inspected, unexplained, unrefused, inspectorRefusals };
}
/** THE SEAM for the real request checker: the verdict judgeOldSide stored (unjudged: not refused). */
export const REQUEST_JUDGE: RequestJudge = (req) => req.verdict ?? NOT_REFUSED;
// =====================================================================================================================
// The classifier: none, a declared class with its shape, or unclassified

export type DeclaredId = 'D-CON-REFUSED-1' | 'D-CON-REFUSED-2' | 'D-CON-REFUSED-3' | 'D-CON-REDIRECT' | 'D-CON-C1ETAG' | 'D-CON-INSPECTED'
  | 'D-CON-NOETAG' | 'D-CON-CEILING' | 'D-ETAG512' | 'D-FIX-HOME' | 'D-SCOPES' | 'D-FIX-QUOTA';
export interface DeclaredClass { readonly id: DeclaredId; readonly reason: string }
export type Verdict = { readonly kind: 'equal' } | { readonly kind: 'declared'; readonly id: DeclaredId; readonly shape: string }
  /** D6b stage 2, the TOOL side only (VITE_DIFF_SIDE=tool): a class of the tool layer's own (toolStage2Class), counted apart. */
  | { readonly kind: 'tool'; readonly id: ToolClassId; readonly shape: string }
  | { readonly kind: 'unclassified'; readonly fields: readonly RecField[] };
/** The tool side's declared classes (toolStage2Class). */
export type ToolClassId = 'D-SCHEMA' | 'D-SCHEMA(id)' | 'D-SCHEMA(order)' | 'D-UNLISTED';
export type Classifier = (c: CaseSpec, old: Rec, neu: Rec, control?: Rec | null, evidence?: FixEvidence | null) => Verdict;
/** D6b stage 2: what compareCase ran for a stage-2 class whose trigger the input shows: the new side once more with a short,
 *  mismatching etag (D-ETAG512). */
export interface FixEvidence { readonly shortEtag: Rec | null; readonly toolCalls: readonly ToolSideCall[] }

const lines = (s: string): string[] => (s === '' ? [] : s.split('\n'));
const sameRequest = (a: RecordedRequest, b: RecordedRequest): boolean => a.method === b.method && a.url === b.url && a.body === b.body
  && a.timeoutMs === b.timeoutMs && a.maxResponseBytes === b.maxResponseBytes && JSON.stringify(a.headers) === JSON.stringify(b.headers)
  && JSON.stringify(a.hops) === JSON.stringify(b.hops);
function drawsText(d: { readonly uuid: number; readonly random: number; readonly bytes: number }, waits: readonly number[]): string {
  return `uuid=${d.uuid} random=${d.random} bytes=${d.bytes} waits=${waits.join(',')}`;
}
function drawsBefore(old: Rec, cut: number): string {
  const d = { uuid: 0, random: 0, bytes: 0 };
  const waits: number[] = [];
  for (const e of old.events.slice(0, cut)) {
    if (e === 'D uuid') d.uuid++;
    else if (e === 'D random') d.random++;
    else if (e.startsWith('D bytes ')) d.bytes += Number(e.slice('D bytes '.length));
    else if (e.startsWith('T wait ')) waits.push(Number(e.slice('T wait '.length)));
  }
  return drawsText(d, waits);
}
/** THE AFTER-STATE RULE (as the calendar's): every after-state line equal except the tables the old side's storage calls
 *  from the cut on changed, the cards its PUT/DELETE wire requests from the cut on addressed, and the clock if it waited. */
export function afterStateExplained(old: Rec, neu: Rec, cut: number): boolean {
  const tables = new Set<string>();
  const paths = new Set<string>();
  let waited = false;
  const wireLine = new Map<string, string>();
  for (const l of lines(old.wire)) if (l.startsWith('W#')) wireLine.set(l.slice(0, l.indexOf(' ')), l);
  for (const e of old.events.slice(Math.max(0, cut))) {
    if (/^S#\d+$/.test(e)) for (const t of old.stateWrites[Number(e.slice(2))] ?? []) tables.add(t);
    else if (e.startsWith('T wait ')) waited = true;
    else if (/^W#\d+$/.test(e)) {
      const m = /^W#\d+ (PUT|DELETE) (\S+) /.exec(wireLine.get(e) ?? '');
      if (m !== null) paths.add(new URL(m[2]!).pathname);
    }
  }
  const kept = (l: string): boolean => {
    const t = tableOfLine(l);
    if (t === 'resource') return !paths.has(l.slice(2, l.indexOf(' ', 2)));
    if (t === 'clock') return !waited;
    return !tables.has(t);
  };
  return lines(old.after).filter(kept).join('\n') === lines(neu.after).filter(kept).join('\n');
}
function linesBefore(s: string, stop: string): string[] {
  const ls = lines(s);
  const i = ls.findIndex((l) => l.startsWith(stop));
  return i < 0 ? ls : ls.slice(0, i);
}
function firstUnsent(old: Rec, neu: Rec): number {
  let k = 0;
  while (k < old.requests.length && k < neu.requests.length && sameRequest(old.requests[k]!, neu.requests[k]!)) k++;
  return k;
}
/** Where the old side's request `k` begins: its exchange's start when the only event between is that exchange's
 *  breaker check (checkCircuitFor), else its egress entry (as the calendar's). */
function requestStart(old: Rec, k: number): number {
  const q = old.requests[k]!;
  const entry = old.events.indexOf(`E#${k}`);
  if (entry < 0 || q.exchangeAt < 0 || q.exchangeAt >= entry || old.requests.findIndex((x) => x.exchange === q.exchange) !== k) return entry;
  const window = old.events.slice(q.exchangeAt, entry);
  if (window.length !== 1 || !/^S#\d+$/.test(window[0]!)) return entry;
  return lines(old.state).some((l) => l.startsWith(`${window[0]!} checkCircuitFor(`)) ? q.exchangeAt : entry;
}
/** The new side is exactly the old side before `cut`, then exactly `e` (events, outcome literal, storage calls, egress,
 *  wire, log lines, draws, after-state rule). */
function endsExactly(old: Rec, neu: Rec, cut: number, e: {
  readonly tail: readonly string[]; readonly outcome: string; readonly egress: readonly string[]; readonly wire: readonly string[]; readonly logs: readonly string[];
}): boolean {
  if (cut < 0 || neu.events.join(' ') !== [...old.events.slice(0, cut), ...e.tail].join(' ')) return false;
  if (neu.outcome !== e.outcome) return false;
  const firstState = old.events.slice(cut).find((x) => x.startsWith('S#'));
  if (neu.state !== (firstState === undefined ? old.state : linesBefore(old.state, `${firstState} `).join('\n'))) return false;
  if (neu.egress !== e.egress.join('\n') || neu.wire !== e.wire.join('\n') || neu.logLines.join('\n') !== e.logs.join('\n')) return false;
  return neu.draws === drawsBefore(old, cut) && afterStateExplained(old, neu, cut);
}
/** The refusal line the connector handles write (logRefusal in src/gateway/handles.ts), byte for byte. */
const refusalLine = (v: { readonly route: string | null; readonly code: string; readonly rule: string }): string => JSON.stringify({
  level: 'warn', event: 'upstream', cid: CID, ...(v.route !== null ? { route: v.route } : {}), code: v.code, reason: v.rule,
});
function admissibleRefusal(v: JudgeVerdict): v is Extract<JudgeVerdict, { refused: true }> {
  return v.refused && v.at === 'request' && (v.code === 'route_refused' || v.code === 'host_refused') && v.rule !== 'requests_capped';
}
const linesBeforeCut = (old: Rec, cut: number): number => old.events.slice(0, Math.max(0, cut)).filter((x) => x.startsWith('L#')).length;
const stateCallsIn = (events: readonly string[]): number[] => events.filter((e) => /^S#\d+$/.test(e)).map((e) => Number(e.slice(2)));
// ---------------------------------------------------------------------------------------------------------------------
// The independent reading of a refused request's FORM. guardRuleOf is the calendar harness's reading of legacyPathRule's
// documented guards (R2 a-e, R4 a-e), copied unchanged: the rules are per segment and per capture, not per extension.

export type GuardRule = 'R2a' | 'R2b' | 'R2c' | 'R2d' | 'R2e' | 'R4a' | 'R4b' | 'R4c' | 'R4d' | 'R4e';
const GUARD_RULE_OF: Readonly<Record<string, readonly string[]>> = Object.freeze({
  path_percent_invalid: ['R2a', 'R2b', 'R2c', 'R2d', 'R2e'], path_double_encoding: ['R4a', 'R4b', 'R4c', 'R4d', 'R4e'],
});
const GUARD_DOTS: ReadonlySet<number> = new Set([0x2e, 0xff0e, 0xfe52, 0x2024, 0x2025, 0x2026, 0x3002, 0xff61]);
function guardDotLike(s: string): boolean {
  let dots = 0;
  for (const c of s) {
    const v = c.codePointAt(0)!;
    if (v === 0x3b) break;
    if (GUARD_DOTS.has(v)) dots++;
    else if (v !== 0x20) return false;
  }
  return dots > 0;
}
function guardSeq(b: readonly number[], i: number): number {
  const b0 = b[i]!;
  if (b0 < 0x80) return 1;
  const n = b0 >= 0xc2 && b0 <= 0xdf ? 2 : b0 >= 0xe0 && b0 <= 0xef ? 3 : b0 >= 0xf0 && b0 <= 0xf4 ? 4 : 0;
  if (n === 0 || i + n > b.length) return 0;
  const lo = b0 === 0xe0 ? 0xa0 : b0 === 0xf0 ? 0x90 : 0x80;
  const hi = b0 === 0xed ? 0x9f : b0 === 0xf4 ? 0x8f : 0xbf;
  for (let k = 1; k < n; k++) if (b[i + k]! < (k === 1 ? lo : 0x80) || b[i + k]! > (k === 1 ? hi : 0xbf)) return 0;
  return n;
}
const guardAnnounced = (x: number): number => (x >= 0xf0 && x <= 0xf4 ? 4 : x >= 0xe0 && x <= 0xef ? 3 : x >= 0xc2 && x <= 0xdf ? 2 : 1);
function guardRead(b: readonly number[], announced: boolean): string {
  const valid: number[] = [];
  for (let i = 0; i < b.length;) {
    const n = guardSeq(b, i);
    if (n === 0) {
      i += announced ? guardAnnounced(b[i]!) : 1;
      continue;
    }
    for (let k = 0; k < n; k++) valid.push(b[i + k]!);
    i += n;
  }
  return new TextDecoder().decode(new Uint8Array(valid));
}
const guardHex = (x: number | undefined): number => (x === undefined ? -1 : x >= 0x30 && x <= 0x39 ? x - 0x30 : x >= 0x41 && x <= 0x46 ? x - 0x37
  : x >= 0x61 && x <= 0x66 ? x - 0x57 : -1);
const guardBlankHead = (s: string): boolean => s.split(';')[0]!.split(' ').join('') === '';
/** The documented guard of the legacy path spellings that refuses `pathname`, or null (see the calendar harness). */
export function guardRuleOf(pathname: string): GuardRule | null {
  const b: number[] = [];
  for (let i = 0; i < pathname.length; i++) {
    if (pathname[i] === '%') {
      b.push(parseInt(pathname.slice(i + 1, i + 3), 16));
      i += 2;
    } else b.push(pathname.charCodeAt(i));
  }
  let segStart = 0;
  let strayInSegment = false;
  let stray = false;
  for (let i = 0; i <= b.length;) {
    if (i === b.length || b[i] === 0x2f) {
      if (strayInSegment) {
        const seg = b.slice(segStart, i);
        const stripped = guardRead(seg, false);
        if (guardBlankHead(stripped) || guardDotLike(stripped)) return 'R2d';
        if (guardDotLike(guardRead(seg, true))) return 'R2e';
      }
      segStart = i + 1;
      strayInSegment = false;
      i++;
      continue;
    }
    const len = guardSeq(b, i);
    if (len > 0) {
      i += len;
      continue;
    }
    const x = b[i]!;
    const next = b[i + 1];
    if (x === 0xc0 || x === 0xc1 || x >= 0xf5) return 'R2a';
    if ((x === 0xe0 && next !== undefined && next >= 0x80 && next <= 0x9f) || (x === 0xf0 && next !== undefined && next >= 0x80 && next <= 0x8f)) return 'R2b';
    const n = guardAnnounced(x);
    if (n > 1 && i + n <= b.length) {
      let cp = n === 2 ? x & 0x1f : n === 3 ? x & 0x0f : x & 0x07;
      for (let k = 1; k < n; k++) cp = cp * 64 + (b[i + k]! & 0x3f);
      if (cp === 0x2e || cp === 0x2f || cp === 0x5c) return 'R2c';
    }
    strayInSegment = true;
    stray = true;
    i++;
  }
  if (stray && guardRead(b, true).split('/').some(guardDotLike)) return 'R2e';
  const again = (j: number): readonly [number, number] => {
    const hi = b[j] === 0x25 ? guardHex(b[j + 1]) : -1;
    const lo = hi >= 0 ? guardHex(b[j + 2]) : -1;
    return lo >= 0 ? [hi * 16 + lo, j + 3] : [b[j]!, j + 1];
  };
  for (let i = 0; i < b.length; i++) {
    if (b[i] !== 0x25) continue;
    const c1 = b[i + 1];
    if (c1 === 0x75 || c1 === 0x55) return 'R4b';
    const hi = guardHex(c1);
    const lo = guardHex(b[i + 2]);
    if (hi >= 0 && lo >= 0) {
      const v = hi * 16 + lo;
      if (v < 0x20 || v > 0x7e || v === 0x2f || v === 0x2e || v === 0x5c || v === 0x25) return 'R4a';
    } else if ((c1 !== undefined && guardSeq(b, i + 1) === 0) || (hi >= 0 && b[i + 2] !== undefined && guardSeq(b, i + 2) === 0)) {
      return 'R4c';
    } else if (i + 1 < b.length) {
      const [first, next] = again(i + 1);
      if (first === 0x75 || first === 0x55) return 'R4d';
      if (guardHex(first) >= 0 && next < b.length && guardHex(again(next)[0]) >= 0) return 'R4d';
    }
  }
  for (let s = 0; s < b.length;) {
    let e = s;
    while (e < b.length && b[e] !== 0x2f) e++;
    if (b.slice(s, e).includes(0x25)) {
      const twice: number[] = [];
      for (let j = s; j < e;) {
        const [c, next] = again(j);
        twice.push(c);
        j = next;
      }
      const stripped = guardRead(twice, false);
      if (guardBlankHead(stripped) || guardDotLike(stripped) || guardDotLike(guardRead(twice, true))) return 'R4e';
    }
    s = e + 1;
  }
  if (stray && b.includes(0x25)) {
    const twice: number[] = [];
    for (let j = 0; j < b.length;) {
      const [c, next] = again(j);
      twice.push(c);
      j = next;
    }
    if (guardRead(twice, true).split('/').some(guardDotLike)) return 'R4e';
  }
  return null;
}
/** The characters a CardDAV route admits in a book or card name (src/connectors/carddav/manifest.ts, read here as text). */
const ROUTE_NAME_CHAR = /^[A-Za-z0-9._~%@+=,:-]$/;
/** The FORM of a refused request, read from the request alone: 'c1-etag' (a C1 control in If-Match), a guard, an
 *  'encoded-control' escape, or for path_unmatched 'other-home' (not under /<n>/carddavhome/), 'dot-item' (the card name
 *  starts with '.'), 'bad-char' (a character the route does not admit in the card name), 'bad-book' (in the book name). */
export function formOf(q: RecordedRequest, rule: string): string | null {
  const path = /^https:\/\/[^/]+(\/[^?]*)/.exec(q.url)?.[1] ?? '';
  if (rule.startsWith('header_')) {
    const v = q.headers.find(([k]) => k.toLowerCase() === 'if-match')?.[1] ?? '';
    return rule === 'header_value_control' && /[\x80-\x9f]/.test(v) && !/[\x00-\x08\x0a-\x1f\x7f]/.test(v) ? 'c1-etag' : null;
  }
  const guards = GUARD_RULE_OF[rule];
  if (guards !== undefined) {
    const g = guardRuleOf(path);
    return g !== null && guards.includes(g) ? g : null;
  }
  if (rule === 'path_encoded_control') return /%(?:[01][0-9A-Fa-f]|7[Ff])/.test(path) ? 'encoded-control' : null;
  if (rule !== 'path_unmatched') return null;
  const m = /^\/[0-9]{1,20}\/carddavhome\/([^/]*)\/([^/]*)$/.exec(path) ?? /^\/[0-9]{1,20}\/carddavhome\/([^/]*)\/$/.exec(path);
  if (m === null) return 'other-home';
  const book = m[1]!;
  const item = m[2];
  if (book.startsWith('.') || [...book].some((c) => !ROUTE_NAME_CHAR.test(c))) return 'bad-book';
  if (item === undefined) return null;
  if (item.startsWith('.')) return 'dot-item';
  if ([...item].some((c) => !ROUTE_NAME_CHAR.test(c))) return 'bad-char';
  return null;
}
export type PathSource = 'cached-home' | 'client-id' | 'redirect-hop' | 'server-etag';
export type BreakerSub = 'none' | 'breaker-open' | 'breaker-check-failed' | 'breaker-reset-deferred' | 'deadline-passed';
export const BREAKER_SUBS: readonly BreakerSub[] = ['none', 'breaker-open', 'breaker-check-failed', 'breaker-reset-deferred', 'deadline-passed'];
/** Where the old side's request `k` took its path (or header value) from; null for any other source. */
function pathSource(old: Rec, k: number, v: JudgeVerdict): PathSource | null {
  if (v.refused && v.at === 'hop') return 'redirect-hop';
  const q = old.requests[k]!;
  if (v.refused && v.rule.startsWith('header_')) {
    const ifMatch = q.headers.find(([h]) => h.toLowerCase() === 'if-match')?.[1];
    const get = snapshotGetOf(q, old.requests.slice(0, k));
    return ifMatch !== undefined && get?.answer?.etag === ifMatch ? 'server-etag' : null;
  }
  const path = /^https:\/\/[^/]+(\/.*)$/.exec(q.url)?.[1] ?? '';
  if (k === 0 && old.origin.cachedBookUrl !== null && q.url === old.origin.cachedBookUrl) return 'cached-home';
  if (old.origin.clientPath !== null && path === old.origin.clientPath) return 'client-id';
  return null;
}
/** The (rule, form) pairs a client id's refused read may be declared under (REFUSED-2 and -3). */
export const CLIENT_ID_FORMS: readonly (readonly [string, string])[] = [
  ['path_unmatched', 'dot-item'], ['path_unmatched', 'bad-char'], ['path_encoded_control', 'encoded-control'],
  ...(['R2a', 'R2b', 'R2c', 'R2d', 'R2e'] as const).map((g) => ['path_percent_invalid', g] as const),
  ...(['R4a', 'R4b', 'R4c', 'R4d', 'R4e'] as const).map((g) => ['path_double_encoding', g] as const),
];
/** The declared class and shape of a refused request, from its source, route, rule, form and breaker sub-shape alone. */
function refusalClass(old: Rec, source: PathSource, route: string | null, rule: string, form: string | null, breaker: BreakerSub): { id: DeclaredId; shape: string } | null {
  if (source === 'cached-home' && route === 'book-list' && rule === 'path_unmatched' && form === 'other-home') {
    return { id: 'D-CON-REFUSED-1', shape: `book-list:path_unmatched:other-home:${breaker}` };
  }
  if (source === 'client-id' && route === 'card-get' && CLIENT_ID_FORMS.some(([r, f]) => r === rule && f === form)) {
    const listed = old.origin.clientPath !== null && old.origin.listed.includes(old.origin.clientPath);
    return { id: listed ? 'D-CON-REFUSED-3' : 'D-CON-REFUSED-2', shape: `card-get:${rule}:${form}:${breaker}` };
  }
  if (source === 'server-etag' && route === 'card-put' && rule === 'header_value_control' && form === 'c1-etag' && breaker === 'none') {
    return { id: 'D-CON-C1ETAG', shape: 'card-put:header_value_control:c1-etag' };
  }
  return null;
}
type Declared = { readonly id: DeclaredId; readonly shape: string };
/** A refused REQUEST (REFUSED-1/2/3, C1ETAG): the judge refuses the first old request `k` the new side did not send, the
 *  new side sent everything before it and nothing after, and ends exactly at that request's start with the one refusal
 *  line and the literal error. A breaker check that changed only the breaker row is the 'breaker-reset-deferred' shape. */
export function refusedRequest(old: Rec, neu: Rec, judge: RequestJudge): Declared | null {
  const k = firstUnsent(old, neu);
  if (k >= old.requests.length || neu.requests.length !== k) return null;
  const q = old.requests[k]!;
  const v = judge(q);
  if (!admissibleRefusal(v)) return null;
  const source = pathSource(old, k, v);
  if (source === null) return null;
  const cut = requestStart(old, k);
  const entry = old.events.indexOf(`E#${k}`);
  const written = stateCallsIn(old.events.slice(Math.max(0, cut), entry)).flatMap((i) => old.stateWrites[i] ?? []);
  if (written.some((t) => t !== 'circuit')) return null;
  const cls = refusalClass(old, source, v.route, v.rule, formOf(q, v.rule), written.length > 0 ? 'breaker-reset-deferred' : 'none');
  if (cls === null) return null;
  const nL = linesBeforeCut(old, cut);
  return endsExactly(old, neu, cut, {
    tail: [`L#${nL}`, 'END'], outcome: expectedOutcome('internal', v.code),
    egress: linesBefore(old.egress, `E#${k} `), wire: linesBefore(old.wire, `W#${q.wireAt} `), logs: [...old.logLines.slice(0, nL), refusalLine(v)],
  }) ? cls : null;
}
const REDIRECT_REJECTED = canon(new BridgeError('upstream_unavailable', { reason: 'redirect_rejected' }));
/** D-CON-REDIRECT: the judge's own hop re-check refuses hop `j` of old write `k`; the new side sent `k` with the hops
 *  before `j` and ends there exactly (redirect_rejected answer, refusal line, literal error). */
export function refusedHop(old: Rec, neu: Rec, judge: RequestJudge): Declared | null {
  const k = firstUnsent(old, neu);
  if (k >= old.requests.length || neu.requests.length !== k + 1) return null;
  const a = old.requests[k]!;
  const v = judge(a);
  if (!v.refused || v.at !== 'hop' || v.code !== 'upstream_unavailable' || v.rule !== 'redirect_refused' || v.hop === undefined) return null;
  if (v.route !== 'card-create' && v.route !== 'card-put' && v.route !== 'card-delete') return null;
  const j = v.hop;
  if (j < 1 || j >= a.hops.length || !sameRequest({ ...a, hops: a.hops.slice(0, j) }, neu.requests[k]!)) return null;
  const cut = old.events.indexOf(`W#${a.wireAt + j}`);
  const nL = linesBeforeCut(old, cut);
  return endsExactly(old, neu, cut, {
    tail: [`e#${k}!`, `L#${nL}`, 'END'], outcome: expectedOutcome('upstream_unavailable', 'redirect_rejected'),
    egress: [...linesBefore(old.egress, `e#${k} `), `e#${k} -> throws ${REDIRECT_REJECTED}`], wire: linesBefore(old.wire, `W#${a.wireAt + j} `),
    logs: [...old.logLines.slice(0, nL), refusalLine(v)],
  }) ? { id: 'D-CON-REDIRECT', shape: `${v.route}:redirect_refused` } : null;
}
/** REFUSED-1/2/3 before a BREAKER that answered first (open: circuit_open; failing: the storage error), judged on the
 *  CONTROL run (same world, breaker closed or the failing call gone), as the calendar's. */
export function refusedBeforeBreaker(old: Rec, neu: Rec, control: Rec | null, judge: RequestJudge): Declared | null {
  if (control === null) return null;
  const k = old.requests.length;
  if (firstUnsent(old, neu) !== k || neu.requests.length !== k || control.requests.length <= k) return null;
  for (let i = 0; i < k; i++) if (!sameRequest(old.requests[i]!, control.requests[i]!)) return null;
  const x = control.requests[k]!;
  const cut = x.exchangeAt;
  if (cut < 0 || control.requests.findIndex((q) => q.exchange === x.exchange) !== k) return null;
  if (old.events.slice(0, cut).join(' ') !== control.events.slice(0, cut).join(' ')) return null;
  const tail = old.events.slice(cut);
  if (tail.length !== 2 || !/^S#\d+$/.test(tail[0]!) || tail[1] !== 'END') return null;
  const n = Number(tail[0]!.slice(2));
  if (!lines(old.state).some((l) => l.startsWith(`S#${n} checkCircuitFor(`)) || (old.stateWrites[n] ?? []).length > 0) return null;
  const failed = lines(old.state).some((l) => l.startsWith(`s#${n} <- `));
  const breaker: BreakerSub | null = !failed && old.outcome === expectedOutcome('circuit_open', null) ? 'breaker-open'
    : failed && (old.outcome === expectedOutcome('internal', null) || old.outcome === expectedOutcome('internal', 'state_method_missing')) ? 'breaker-check-failed' : null;
  if (breaker === null) return null;
  const v = judge(x);
  if (!admissibleRefusal(v)) return null;
  const source = pathSource(control, k, v);
  const cls = source === null ? null : refusalClass(control, source, v.route, v.rule, formOf(x, v.rule), breaker);
  if (cls === null) return null;
  const nL = linesBeforeCut(old, cut);
  return endsExactly(old, neu, cut, {
    tail: [`L#${nL}`, 'END'], outcome: expectedOutcome('internal', v.code), egress: lines(old.egress), wire: lines(old.wire),
    logs: [...old.logLines.slice(0, nL), refusalLine(v)],
  }) ? cls : null;
}
/** REFUSED-1/2/3 after the call's DEADLINE passed: the old client's deadline test came first (as the calendar's). */
export function refusedAfterDeadline(old: Rec, neu: Rec, control: Rec | null, judge: RequestJudge): Declared | null {
  if (control === null || old.deadlinePassedAt < 0) return null;
  const k = old.requests.length;
  if (firstUnsent(old, neu) !== k || neu.requests.length !== k || control.requests.length <= k) return null;
  for (let i = 0; i < k; i++) if (!sameRequest(old.requests[i]!, control.requests[i]!)) return null;
  const x = control.requests[k]!;
  const cut = x.exchangeAt;
  if (cut < 0 || old.deadlinePassedAt > cut || control.requests.findIndex((q) => q.exchange === x.exchange) !== k) return null;
  if (old.events.slice(0, cut).join(' ') !== control.events.slice(0, cut).join(' ') || old.events.slice(cut).join(' ') !== 'END') return null;
  if (old.outcome !== expectedOutcome('upstream_unavailable', 'deadline')) return null;
  const v = judge(x);
  if (!admissibleRefusal(v)) return null;
  const source = pathSource(control, k, v);
  const cls = source === null ? null : refusalClass(control, source, v.route, v.rule, formOf(x, v.rule), 'deadline-passed');
  if (cls === null) return null;
  const nL = linesBeforeCut(old, cut);
  return endsExactly(old, neu, cut, {
    tail: [`L#${nL}`, 'END'], outcome: expectedOutcome('internal', v.code), egress: lines(old.egress), wire: lines(old.wire),
    logs: [...old.logLines.slice(0, nL), refusalLine(v)],
  }) ? cls : null;
}
/** D-CON-INSPECTED: the old write completed (or the server refused it non-2xx: sub-shape old-write-refused); the judge's
 *  handles refuse it at the inspector; the real inspector and the detector agree on the rule; the new side ends exactly
 *  before the write. Expected ZERO on old-path bodies. */
export function inspectedRefusal(old: Rec, neu: Rec, judge: RequestJudge): Declared | null {
  const k = firstUnsent(old, neu);
  if (k >= old.requests.length || neu.requests.length !== k) return null;
  const q = old.requests[k]!;
  if (q.method !== 'PUT' || q.answer === null) return null;
  const ins = q.inspection;
  if (ins === undefined || ins.rule === null || ins.detected !== ins.rule) return null;
  const v = judge(q);
  if (!v.refused || v.at !== 'handle' || v.rule !== ins.rule || v.code !== 'inspector_refused') return null;
  const cut = requestStart(old, k);
  const nL = linesBeforeCut(old, cut);
  return endsExactly(old, neu, cut, {
    tail: [`L#${nL}`, 'END'], outcome: expectedOutcome('internal', 'inspector_refused'),
    egress: linesBefore(old.egress, `E#${k} `), wire: linesBefore(old.wire, `W#${q.wireAt} `), logs: [...old.logLines.slice(0, nL), refusalLine(v)],
  }) ? { id: 'D-CON-INSPECTED', shape: ins.rule } : null;
}
/** D-CON-NOETAG: an update or delete whose snapshot GET the OLD side saw answered 2xx without an ETag; the new side sent
 *  exactly the old side's requests up to that GET and ends exactly when that GET's exchange returned, with no further
 *  line and the literal upstream_unavailable{etag_missing}. */
export function noEtagRefusal(old: Rec, neu: Rec): Declared | null {
  const tool = old.context.tool;
  if (tool !== 'contacts_upsert' && tool !== 'contacts_delete') return null;
  const n = neu.requests.length;
  if (n < 1 || firstUnsent(old, neu) < n) return null;
  const q = old.requests[n - 1]!;
  if (q.method !== 'GET' || q.answer === null || q.answer.status < 200 || q.answer.status > 299 || q.answer.etag !== null) return null;
  const cut = old.exchangeEnds.get(q.exchange);
  if (cut === undefined) return null;
  const nL = linesBeforeCut(old, cut);
  return endsExactly(old, neu, cut, {
    tail: ['END'], outcome: expectedOutcome('upstream_unavailable', 'etag_missing'),
    egress: linesBefore(old.egress, `E#${n} `), wire: linesBefore(old.wire, `W#${q.wireAt + q.hops.length} `), logs: old.logLines.slice(0, nL),
  }) ? { id: 'D-CON-NOETAG', shape: `${tool}:etag_missing` } : null;
}
/** D-CON-CEILING: the old side made more logical requests than REQUESTS_PER_CALL; the new side sent every request before
 *  the first one over it and not that one; with two multigets in flight the other batch may still complete, so: its storage
 *  calls are a prefix of the old side's, its egress and wire lines are the old side's for the requests before the cut,
 *  its log lines are the old side's before the cut and exactly the one refusal line, the outcome internal{route_refused},
 *  and the after-state rule from the cut. */
export function overCeiling(old: Rec, neu: Rec): Declared | null {
  // Logical requests: every egress call, except a retry (the same method, URL and body as an earlier call of the same DAV
  // client exchange; two multigets in flight may share an exchange label, but never a body).
  const starts = old.requests.filter((q, i) => q.exchange === 0 || !old.requests.slice(0, i).some((x) => x.exchange === q.exchange
    && x.method === q.method && x.url === q.url && x.body === q.body)).map((q) => q.index);
  if (starts.length <= REQUESTS_PER_CALL) return null;
  const k = starts[REQUESTS_PER_CALL]!;
  if (neu.requests.length !== k || firstUnsent(old, neu) !== k) return null;
  const q = old.requests[k]!;
  const route = routeOf(q.method, q.url, q.headers, q.body);
  if (neu.outcome !== expectedOutcome('internal', 'route_refused')) return null;
  const entry = old.events.indexOf(`E#${k}`);
  const nL = linesBeforeCut(old, entry);
  if (neu.logLines.join('\n') !== [...old.logLines.slice(0, nL), refusalLine({ route, code: 'route_refused', rule: 'requests_capped' })].join('\n')) return null;
  const os = lines(old.state);
  const ns = lines(neu.state);
  if (ns.length > os.length || ns.some((l, i) => l !== os[i])) return null;
  const numbered = (s: string, below: number): string => lines(s).filter((l) => {
    const m = /^[EeWw]#(\d+)/.exec(l);
    return m === null || Number(m[1]) < below;
  }).join('\n');
  if (neu.egress !== numbered(old.egress, k) || neu.wire !== numbered(old.wire, q.wireAt)) return null;
  return afterStateExplained(old, neu, entry) ? { id: 'D-CON-CEILING', shape: `${route}:requests_capped` } : null;
}
/** The real classifier. */
export function classify(old: Rec, neu: Rec, judge: RequestJudge | null = REQUEST_JUDGE, control: Rec | null = null): Verdict {
  const fields = REC_FIELDS.filter((f) => old[f] !== neu[f]);
  if (fields.length === 0) return { kind: 'equal' };
  if (judge !== null) {
    const r = refusedRequest(old, neu, judge) ?? refusedHop(old, neu, judge) ?? refusedBeforeBreaker(old, neu, control, judge)
      ?? refusedAfterDeadline(old, neu, control, judge) ?? inspectedRefusal(old, neu, judge);
    if (r !== null) return { kind: 'declared', ...r };
  }
  const t = noEtagRefusal(old, neu) ?? overCeiling(old, neu);
  if (t !== null) return { kind: 'declared', ...t };
  return { kind: 'unclassified', fields };
}
/** The real classifier. The stage-2 classes are tried only in compareCase's final pass (`evidence` given), after the
 *  control run. */
export const realClassifier: Classifier = (c, old, neu, control, evidence) => {
  const v = classify(old, neu, REQUEST_JUDGE, control ?? null);
  return v.kind === 'unclassified' && evidence !== undefined && evidence !== null ? stage2Class(c, old, neu, evidence) ?? v : v;
};

/** D-ETAG512's trigger, from the input alone. */
export const etagTrigger = (c: CaseSpec): boolean => (c.tool === 'contacts_upsert' || c.tool === 'contacts_delete') && etagWidened(inputOf(c).etag);
/** D-FIX-QUOTA's trigger, from the input alone: an update or a delete. */
export const quotaTrigger = (c: CaseSpec): boolean => opOf(c) === 'contacts_upsert:update' || opOf(c) === 'contacts_delete';
/** The input of the D-ETAG512 control run: the case with a short etag no server hands out. */
export const shortEtagCase = (c: CaseSpec): CaseSpec => ({ ...c, input: JSON.stringify({ ...inputOf(c), etag: SHORT_NONMATCHING_ETAG }) });
const INVALID_ETAG = `err ${canon(new BridgeError('invalid_input', { field: 'etag' }))}`;

/** D6b stage 2's classes (header). Where a trigger holds, only its own class may admit the comparison. Null: none. */
export function stage2Class(c: CaseSpec, old: Rec, neu: Rec, evidence: FixEvidence): Verdict | null {
  if (etagTrigger(c)) {
    if (!old.outcome.startsWith(`${INVALID_ETAG}\n`) || old.state !== '' || old.egress !== '' || old.wire !== '') return null;
    if (neu.requests.some((q) => q.method === 'PUT' || q.method === 'DELETE')) return null;
    if (lines(neu.state).some((l) => /^S#\d+ putBackup\(/.test(l))) return null;
    const ctl = evidence.shortEtag;
    if (ctl === null || REC_FIELDS.some((f) => neu[f] !== ctl[f])) return null;
    return { kind: 'declared', id: 'D-ETAG512', shape: `${c.tool}:etag_widened` };
  }
  if (c.state.cache === 'stale-shape' && old.origin.cachedBookUrl !== null) {
    const book = old.origin.cachedBookUrl;
    if (neu.requests.some((q) => q.url.startsWith(book) || q.hops.some((h) => h.startsWith(book)))) return null;
    return { kind: 'declared', id: 'D-FIX-HOME', shape: `${c.tool}:cached-home-rediscovered` };
  }
  const scopes = scopesClass(c, old, neu);
  if (scopes !== null) return scopes;
  // The tool side's own classes (recognised from the input or the world, strictly) before D-FIX-QUOTA's catch-all for updates and
  // deletes, so that a refusal the tool layer makes earlier is never counted as the quota fix.
  if (TOOL_SIDE) {
    const t = toolStage2Class(c, old, neu, evidence.toolCalls);
    if (t !== null) return t;
  }
  if (quotaTrigger(c)) return { kind: 'declared', id: 'D-FIX-QUOTA', shape: `${opOf(c)}:quota-after-compare` };
  return null;
}

/** A record with no storage call, request, wire byte or log line. */
const noEffectRec = (r: Rec): boolean => r.state === '' && r.egress === '' && r.wire === '' && r.logs === '' && r.requests.length === 0;
/** The old side did nothing but find the home (and read the card index): read-only requests, and of storage only the discovery
 *  cache, the circuit breaker's check and note, and the index read (no quota, backup, audit or idempotency row). */
const READ_METHODS: ReadonlySet<string> = new Set(['PROPFIND', 'REPORT', 'GET', 'HEAD', 'OPTIONS']);
// (a storage fault the old side met shows as its own line, `s#N <- kind`)
const DISCOVERY_STATE = /^S#\d+ (?:cacheGet|checkCircuitFor|noteAuthFor|cardIndex2Get)\(|^S#\d+ (?:cachePut|cacheDelete)\(\["dav:carddav"|^s#\d+ <- [a-z-]+$/;
const discoveryOnly = (r: Rec): boolean => r.requests.every((q) => READ_METHODS.has(q.method)) && lines(r.state).every((l) => DISCOVERY_STATE.test(l));
/** The after-state without what finding the home changes: the discovery cache, the breaker and account-health rows
 *  (checkCircuitFor, noteAuthFor) and the clock (the retries' waits). The card rows and everything else stay. */
const sansDiscovery = (after: string): string => lines(after)
  .filter((l) => !l.startsWith('C dav:carddav=') && !l.startsWith('K ') && !l.startsWith('KA ') && !l.startsWith('clock=')).join('\n');
/** The declared config of the world is the generator's invalid model (version 2: no binding is visible). */
const brokenDeclared = (c: CaseSpec): boolean => JSON.stringify(c.declared) === JSON.stringify(DECLARED_VARIANTS.find(([l]) => l === 'broken')![1]);
const BARE_DISABLED = `err ${canon(new BridgeError('disabled'))}`;
/**
 * D6b stage 2, the tool side's classes, each recognised from the INPUT (the lifted call the tool side recorded) or the world and
 * checked strictly; the new side must have no effect at all (no storage call, request, wire byte or log line) and read no clock
 * (its timeline is END alone):
 *  - D-UNLISTED: a broken declared config shows no binding, so no tool is listed and the core's step 1 answers bare disabled
 *    (the old services read, or refused a write at their policy).
 *  - D-SCHEMA: ONE tool-side call whose lifted input the tool's schema refused (route 'schema'); the new error is invalid_input
 *    naming a field of that input (the old service took the input as it was, or refused it by the field's root).
 *  - D-SCHEMA(order): a write in a read-only binding with a schema-refused input answers disabled{reason} (step 1 before the
 *    schema) where the old service validated the input first.
 *  - D-SCHEMA(id): ONE call through the core ('core') whose declared id field the id decoding refused, malformed (the error names
 *    the field alone); the old side did nothing but find the home and its after-state is the new side's but for that.
 */
export function toolStage2Class(c: CaseSpec, old: Rec, neu: Rec, calls: readonly ToolSideCall[]): Verdict | null {
  const first = neu.outcome.split('\n')[0]!;
  if (!first.startsWith('err ') || !noEffectRec(neu) || neu.timeline !== 'END') return null;
  if (first === BARE_DISABLED && calls.length === 1 && brokenDeclared(c)) return { kind: 'tool', id: 'D-UNLISTED', shape: opOf(c) };
  if (schemaRefusal(calls, first) !== null) return { kind: 'tool', id: 'D-SCHEMA', shape: opOf(c) };
  if (/^err BridgeError:\{"code":"disabled","detail":\{"reason":"(?:read_only|op_disabled)"\}/.test(first) && calls.length === 1 && calls[0]!.route === 'schema'
    && old.outcome.startsWith('err BridgeError:{"code":"invalid_input"')) return { kind: 'tool', id: 'D-SCHEMA(order)', shape: opOf(c) };
  if (idRefusal(calls, first) !== null && /"detail":\{"field":"[^"]+"\}/.test(first) && discoveryOnly(old) && sansDiscovery(old.after) === sansDiscovery(neu.after)) {
    return { kind: 'tool', id: 'D-SCHEMA(id)', shape: opOf(c) };
  }
  return null;
}

// ----- D-SCOPES: per-scope daily caps (an independent reading of the case's configuration) -----

/** The env variable of each action's account-scope cap (src/core/config.ts names, read here independently). */
const SCOPE_ENV: Readonly<Record<string, { readonly variable: string; readonly max: number }>> = Object.freeze({
  'contact-writes': { variable: 'LIMIT_CONTACT_WRITES_PER_DAY', max: 1000 }, deletes: { variable: 'LIMIT_DELETES_PER_DAY', max: 100 },
});
/** The account-scope cap: absent or blank → none; a whole number up to the variable's maximum → that; anything else → 0. */
function envCapOf(c: CaseSpec, action: string): number | null {
  const e = SCOPE_ENV[action];
  const v = e === undefined ? undefined : c.env[e.variable];
  if (e === undefined || v === undefined || v.trim() === '') return null;
  return /^\d+$/.test(v.trim()) && Number(v.trim()) <= e.max ? Number(v.trim()) : 0;
}
/** A tag cap of the declared configuration on the tag the synthesized iCloud account carries (`personal`); null when the
 *  world runs in synthesized mode (no declared configuration) or the tag caps nothing. */
function tagCapOf(c: CaseSpec, action: string): number | null {
  const d = c.declared as { version?: unknown; tags?: Record<string, { policy?: { dailyCaps?: Record<string, unknown> } }> } | null;
  if (d === null || typeof d !== 'object' || d.version !== 1) return null;
  const v = d.tags?.personal?.policy?.dailyCaps?.[action];
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : null;
}
/**
 * D-SCOPES's trigger, from the WORLD: the items the charge of `action` must name when two or more scopes cap it (the tag's
 * key with its cap, then the account's own key with its cap), or null (one scope or none: today's single call). Never
 * anything but null in synthesized mode (c.declared === null; asserted by the test file).
 */
export function scopeItems(c: CaseSpec, action: string): { readonly key: string; readonly limit: number }[] | null {
  if (c.declared === null) return null;
  const t = tagCapOf(c, action);
  const a = envCapOf(c, action);
  return t === null || a === null ? null : [{ key: `${action}@t:personal`, limit: t }, { key: action, limit: a }];
}
/** The actions an operation charges, in order. */
const chargedActions = (c: CaseSpec): readonly string[] => (c.tool === 'contacts_delete' ? ['contact-writes', 'deletes']
  : c.tool === 'contacts_upsert' ? ['contact-writes'] : []);
/** `"limit":<n>` in the outcome text, also JSON-escaped once (the rendered error holds the tool payload as a string). */
const LIMIT_RE = /("limit":|\\"limit\\":)\d+/g;

/**
 * D-SCOPES (strict): every recorded field equal except (a) each multi-scope charge, where the old consumeQuota(bare key, n,
 * min cap) is exactly one consumeQuotas over scopeItems in that order with amount n; (b) the after-state rows of exactly
 * those quota keys; (c) the outcome in one of two forms decided by a replay of the per-key counts from the world's starting
 * rows (a tag key starts at zero): both refuse with daily_cap_reached and differ only in `limit`, the cap of the first item
 * the replay refuses; or the old side refuses and the new side proceeds where the replay refuses no item (sub-shape
 * old-refused-new-allowed: the new side's records then extend the old side's, listed apart). Null: not this class.
 */
export function scopesClass(c: CaseSpec, old: Rec, neu: Rec): Verdict | null {
  const multi = chargedActions(c).filter((a) => scopeItems(c, a) !== null);
  if (multi.length === 0) return null;
  const startUsed = (key: string): number => c.state.quotas.find(([k]) => k === key)?.[1] ?? 0;
  const ol = lines(old.state);
  const nl = lines(neu.state);
  let replaced = 0;
  let firstNewRefusal: number | null = null;
  let oldRefused = false;
  for (let i = 0; i < ol.length; i++) {
    const o = ol[i]!;
    const n = nl[i];
    const m = /^S#(\d+) consumeQuota\(\["([a-z-]+)",(\d+),(\d+),"utc-day"\]\)$/.exec(o);
    if (m !== null && multi.includes(m[2]!)) {
      const items = scopeItems(c, m[2]!)!;
      const amount = Number(m[3]);
      const want = `S#${m[1]} consumeQuotas(${JSON.stringify([items.map((x) => ({ key: x.key, amount, limit: x.limit }))])})`;
      if (n !== want || Number(m[4]) !== Math.min(...items.map((x) => x.limit))) return null;
      replaced++;
      const used = (k: string): number => (k === m[2] ? startUsed(k) : 0);
      const refusing = items.find((x) => used(x.key) + amount > x.limit);
      if (refusing !== undefined && firstNewRefusal === null) firstNewRefusal = refusing.limit;
      if (startUsed(m[2]!) + amount > Number(m[4])) oldRefused = true;
      continue;
    }
    if (o !== n) return null;
  }
  if (replaced === 0) return null;
  const sameBut = (f: RecField): boolean => old[f] === neu[f];
  if (old.outcome === neu.outcome || (oldRefused && firstNewRefusal !== null)) {
    if (nl.length !== ol.length || !(['egress', 'wire', 'logs', 'draws', 'timeline'] as const).every(sameBut)) return null;
    const keys = new Set(multi.flatMap((a) => scopeItems(c, a)!.map((x) => x.key)));
    const quotaRow = (l: string): boolean => { const k = /^Q "([^"]*)"/.exec(l)?.[1]; return k !== undefined && [...keys].some((x) => k === x || k.startsWith(`${x}\\u0000`)); };
    const oa = lines(old.after).filter((l) => !quotaRow(l));
    const na = lines(neu.after).filter((l) => !quotaRow(l));
    if (oa.join('\n') !== na.join('\n')) return null;
    if (old.outcome === neu.outcome) return { kind: 'declared', id: 'D-SCOPES', shape: `${multi.join('+')}:per-scope` };
    if (!old.outcome.includes('"code":"daily_cap_reached"') || old.outcome.replace(LIMIT_RE, `$1${firstNewRefusal}`) !== neu.outcome) return null;
    return { kind: 'declared', id: 'D-SCOPES', shape: `${multi.join('+')}:refusal-limit` };
  }
  // The old side refused, the new side proceeds: the replay must refuse no item, and the new records extend the old ones.
  if (!oldRefused || firstNewRefusal !== null || !old.outcome.includes('"code":"daily_cap_reached"')) return null;
  if (!neu.egress.startsWith(old.egress) || !neu.wire.startsWith(old.wire)) return null;
  return { kind: 'declared', id: 'D-SCOPES', shape: `${multi.join('+')}:old-refused-new-allowed` };
}

/** Every shape each class admits. */
export const DECLARED_SHAPES: Readonly<Record<DeclaredId, readonly string[]>> = Object.freeze({
  'D-CON-REFUSED-1': BREAKER_SUBS.map((b) => `book-list:path_unmatched:other-home:${b}`),
  'D-CON-REFUSED-2': CLIENT_ID_FORMS.flatMap(([r, f]) => BREAKER_SUBS.map((b) => `card-get:${r}:${f}:${b}`)),
  'D-CON-REFUSED-3': CLIENT_ID_FORMS.flatMap(([r, f]) => BREAKER_SUBS.map((b) => `card-get:${r}:${f}:${b}`)),
  'D-CON-REDIRECT': ['card-create:redirect_refused', 'card-put:redirect_refused', 'card-delete:redirect_refused'],
  'D-CON-C1ETAG': ['card-put:header_value_control:c1-etag'],
  'D-CON-INSPECTED': ['unparseable', 'forbidden_field', 'body_mismatch'],
  'D-CON-NOETAG': ['contacts_upsert:etag_missing', 'contacts_delete:etag_missing'],
  'D-CON-CEILING': ['multiget:requests_capped'],
  'D-ETAG512': ['contacts_upsert:etag_widened', 'contacts_delete:etag_widened'],
  'D-FIX-HOME': TOOLS.map((t) => `${t}:cached-home-rediscovered`),
  'D-SCOPES': ['contact-writes', 'deletes', 'contact-writes+deletes'].flatMap((a) => ['per-scope', 'refusal-limit', 'old-refused-new-allowed'].map((f) => `${a}:${f}`)),
  'D-FIX-QUOTA': ['contacts_upsert:update:quota-after-compare', 'contacts_delete:quota-after-compare'],
});
const BREAKER_TEXT = 'Each also in the breaker and deadline sub-shapes (the calendar harness\'s): the breaker open (old circuit_open), its '
  + 'check failing (old: that storage error), opened under an older credential (old: reset by its check; new: left for the next call that '
  + 'reaches the transport), or the deadline already passed (old: upstream_unavailable{deadline}); judged on a CONTROL run of the old side.';
export const DECLARED_CLASSES: readonly DeclaredClass[] = Object.freeze([
  { id: 'D-CON-REFUSED-1' as const, reason: 'The home cached from an earlier call has another path shape (/<n>/oldcarddavhome/): the old code listed '
    + 'its book, got 404, dropped the entry and discovered again; the new path refuses that listing (book-list, path_unmatched), '
    + `internal{route_refused}, and keeps the entry until it expires. ${BREAKER_TEXT}` },
  { id: 'D-CON-REFUSED-2' as const, reason: 'A client id names a card the server does not list, whose name the card routes refuse (a leading dot, a '
    + 'character outside [A-Za-z0-9._~%@+=,:-], an encoded control character) or a guard of the legacy spellings refuses (R2 a-e, R4 a-e): the old '
    + `code read it (after the quota, for a write); the new path refuses that read, internal{route_refused}. ${BREAKER_TEXT}` },
  { id: 'D-CON-REFUSED-3' as const, reason: 'The same for a card the server DOES list under such a name (an id a search handed out): its read and '
    + 'its writes fail with internal{route_refused}; the search itself (book listing and multiget, whose target is the book) is unchanged. '
    + BREAKER_TEXT },
  { id: 'D-CON-REDIRECT' as const, reason: 'The server redirected a create, update or delete to another path, address book or account: the old code '
    + 'followed and wrote there; the new path refuses the hop before sending it, upstream_unavailable{redirect_rejected}.' },
  { id: 'D-CON-C1ETAG' as const, reason: 'A C1 control character in the If-Match of an update (the server\'s entity tag passed back): the new path '
    + 'would refuse the PUT after the quota and the backup (header_value_control), internal{route_refused}. Unreachable for contacts and pinned '
    + 'at zero: the client\'s etag argument refuses C1 characters, and a server tag holding one is dropped by the DAV client on both sides, so '
    + 'the update writes with the client\'s tag (scenario update-c1-etag is EQUAL).' },
  { id: 'D-CON-INSPECTED' as const, reason: 'The vcard-contact inspector refuses a card body the old code wrote (rule unparseable, forbidden_field or '
    + 'body_mismatch), internal{inspector_refused}. Expected ZERO on every old-path body: a hit is a defect, not a difference.' },
  { id: 'D-CON-NOETAG' as const, reason: 'The card read before an update or delete came without an ETag: the old code wrote with the client\'s tag; '
    + 'the new path refuses right after that read, before any backup or quota that follows it, upstream_unavailable{etag_missing}.' },
  { id: 'D-CON-CEILING' as const, reason: 'More than 1,000 requests in one call (a first sync of about 20,000 changed cards): the old code went on; '
    + 'the new path refuses the first request over the ceiling (requests_capped), internal{route_refused}; batches already applied stay indexed.' },
  { id: 'D-ETAG512' as const, reason: 'D6b widened the etag argument from 256 to 512 characters (plan section 2, contacts_upsert and '
    + 'contacts_delete). Recognised from the INPUT alone: an etag of 257 to 512 characters without a control character. The old side '
    + 'answers exactly invalid_input{etag} with no storage call, egress or wire request; the new side proceeds as for any etag that '
    + 'names no version: no PUT or DELETE, no backup, and records equal, field for field, to the new side\'s in the same world with a '
    + 'short etag no server hands out. A write in such a case is a defect, not a member of the class.' },
  { id: 'D-FIX-HOME' as const, reason: 'D6b D-FIX-HOME (src/protocols/dav/connector-io.ts withHomeVia): a cached home the route '
    + 'checker refuses (another path shape, \'stale-shape\') is dropped and discovered once, as the old code did after its 404 (it '
    + 'was D-CON-REFUSED-1). Recognised from the world; the new side never sends a request under that home. Sound by the '
    + 'revert-and-count method: with the hunk reverted these comparisons are D-CON-REFUSED-1 and nothing is unclassified.' },
  { id: 'D-SCOPES' as const, reason: 'D6b multi-scope daily caps (plan section 1 stage 2, section 8 item 7; src/gateway/quotas.ts): where '
    + 'a declared configuration caps a charged action at two or more scopes (the tag `personal` and the account\'s env cap), one '
    + 'counter per scope, each with its own cap, in ONE consumeQuotas, where the old code charged the bare key once with the '
    + 'smallest cap. Recognised from the WORLD by an independent reading of the configuration (scopeItems; never in synthesized '
    + 'mode). Strict: every field equal but that one storage call (exactly the expected items, in order), the rows of those quota '
    + 'keys, and the outcome only as a replay of the per-key counts allows: both refuse with daily_cap_reached and only `limit` '
    + 'differs (the cap of the first refusing item), or (old-refused-new-allowed, listed apart) the old side refused and no '
    + 'scope\'s own counter is at its cap, the new side\'s records extending the old side\'s. A new scope counter starts at zero.' },
  { id: 'D-FIX-QUOTA' as const, reason: 'D6b D-FIX-QUOTA (src/categories/contacts/ops/write.ts, entry.ts etagArg): an update or delete '
    + 'charges contact-writes after the tag comparison (was before the book and the snapshot), and a wildcard tag is refused before '
    + 'any quota; this moves every storage call of these operations and which call an injected fault hits. Recognised from the '
    + 'INPUT (contacts_upsert with an id, contacts_delete). Sound by the revert-and-count method: with the fix\'s hunks reverted no '
    + 'comparison is unclassified; with them every new difference lies in such a case (counts in the test file).' },
]);
// =====================================================================================================================
// Statistics and the comparison

export class Stats {
  comparisons = 0;
  readonly perTool = new Map<string, number>();
  readonly perSub = new Map<string, number>();
  readonly outcomes = new Map<string, number>();
  readonly successes = new Map<string, number>();
  readonly errors = new Map<string, number>();
  readonly logEvents = new Map<string, number>();
  readonly fired = new Map<string, number>();
  readonly declared = new Map<string, number>();
  readonly declaredShapes = new Map<string, number>();
  /** The tool side's classes (toolStage2Class) by `class:op`; empty on the facade side. */
  readonly toolClasses = new Map<string, number>();
  readonly declaredCases: string[] = [];
  readonly unclassified: string[] = [];
  controlRuns = 0;
  maxInFlight = 0;
  judged = 0;
  readonly judgedRefusals = new Map<string, number>();
  /** card-put bodies of the old side read by the real inspector and the detector. */
  inspected = 0;
  readonly inspectorRefusals: string[] = [];
  readonly inspectorUnexplained: string[] = [];
  readonly detectorUnrefused: string[] = [];
  readonly judgeContradictions: string[] = [];
  readonly scenarioVerdicts = new Map<string, { readonly verdict: string; readonly oldOk: boolean; readonly oldError: string | null }>();
  digests: string[] | null = null;

  add(m: Map<string, number>, k: string, n = 1): void { m.set(k, (m.get(k) ?? 0) + n); }
  mergeFrom(o: Stats): void {
    this.comparisons += o.comparisons;
    for (const [mine, theirs] of [[this.perTool, o.perTool], [this.perSub, o.perSub], [this.outcomes, o.outcomes], [this.successes, o.successes],
      [this.errors, o.errors], [this.logEvents, o.logEvents], [this.fired, o.fired], [this.declared, o.declared], [this.declaredShapes, o.declaredShapes],
      [this.toolClasses, o.toolClasses], [this.judgedRefusals, o.judgedRefusals]] as const) {
      for (const [k, v] of theirs) this.add(mine, k, v);
    }
    this.unclassified.push(...o.unclassified);
    this.declaredCases.push(...o.declaredCases);
    this.controlRuns += o.controlRuns;
    this.judged += o.judged;
    this.inspected += o.inspected;
    this.inspectorRefusals.push(...o.inspectorRefusals);
    this.inspectorUnexplained.push(...o.inspectorUnexplained);
    this.detectorUnrefused.push(...o.detectorUnrefused);
    this.judgeContradictions.push(...o.judgeContradictions);
    this.maxInFlight = Math.max(this.maxInFlight, o.maxInFlight);
  }
  count(m: ReadonlyMap<string, number>, prefix: string): number {
    let n = 0;
    for (const [k, v] of m) if (k.startsWith(prefix)) n += v;
    return n;
  }
}
const inputOf = (c: CaseSpec): Record<string, unknown> => (c.input === '' ? {} : JSON.parse(c.input) as Record<string, unknown>);
/** The tool with the create / update split. */
export function opOf(c: CaseSpec): string {
  return c.tool === 'contacts_upsert' ? (inputOf(c).id === undefined ? 'contacts_upsert:create' : 'contacts_upsert:update') : c.tool;
}
/** A coarse class of the old side's outcome: `<op>:ok:<shape>` or `<op>:<code>{reason}`. */
export function outcomeClass(c: CaseSpec, a: Rec): string {
  const json = /^json (.*)$/m.exec(a.outcome)?.[1];
  const op = opOf(c);
  if (!a.outcome.startsWith('ok ') || json === undefined) {
    const tool = /^tool (.*)$/m.exec(a.outcome)?.[1];
    if (tool === undefined) return `${op}:err`;
    const e = (JSON.parse(tool) as { error: { code: string; reason?: string } }).error;
    return `${op}:${e.code}${e.reason === undefined ? '' : `{${e.reason}}`}`;
  }
  const v = JSON.parse(json) as Record<string, unknown>;
  if (c.tool === 'contacts_search') return `${op}:ok:${(v.items as unknown[]).length === 0 ? 'empty' : 'items'}:${v.nextCursor === null ? 'end' : 'next'}`;
  if (c.tool === 'contacts_get') return `${op}:ok:${v.createdByBridge === true ? 'own' : 'foreign'}`;
  if (c.tool === 'contacts_upsert') return `${op}:ok:etag=${v.etag === null ? 'null' : 'set'}`;
  return `${op}:ok`;
}
function firstDiff(a: string, b: string): string {
  let i = 0;
  while (i < a.length && i < b.length && a[i] === b[i]) i++;
  return `@${i}: old ...${JSON.stringify(a.slice(Math.max(0, i - 160), i + 240))} | new ...${JSON.stringify(b.slice(Math.max(0, i - 160), i + 240))}`;
}
export function describeDiff(c: CaseSpec, faults: Faults, old: Rec, neu: Rec, fields: readonly RecField[]): string {
  return `${c.label} faults=${faultLabel(faults)} differs in ${fields.join(',')}; ${fields[0]!}: ${firstDiff(old[fields[0]!], neu[fields[0]!]).slice(0, 1200)}`;
}
export function recordText(r: Rec): string {
  return [...REC_FIELDS.map((f) => `${f}=${r[f]}`), `meta=${r.wireN} ${r.stateN} ${r.exchanges} ${r.maxInFlight} ${r.fired ?? '-'}`].join('\n');
}
export interface CompareOptions { readonly classifier?: Classifier; readonly adapter?: Adapter | null; readonly detector?: Detector }
/** The control run (the old side without the open breaker, the failing breaker check or the passed deadline), made
 *  only when the old side stopped before its first request in a way those explain (as the calendar's). */
async function controlRun(c: CaseSpec, faults: Faults, old: Rec, neu: Rec): Promise<Rec | null> {
  const n = old.requests.length;
  if (firstUnsent(old, neu) !== n || neu.requests.length !== n) return null;
  if (old.deadlinePassedAt >= 0 && old.outcome === expectedOutcome('upstream_unavailable', 'deadline')) {
    const timeFault = faults.dav !== null && (faults.dav.kind === 'deadline' || faults.dav.kind === 'aborted');
    if (c.budgetMs > 0 && !timeFault) return null;
    const control = await runOnce('old', c.budgetMs > 0 ? c : { ...c, budgetMs: 120_007 }, timeFault ? { dav: null, state: faults.state } : faults);
    await judgeOldSide(control);
    return control;
  }
  const failing = faults.state !== null && lines(old.state).some((l) => l.startsWith(`S#${faults.state!.at} checkCircuitFor(`));
  if (c.state.circuit !== 'open' && !failing) return null;
  const control = await runOnce('old', c.state.circuit === 'open' ? { ...c, state: { ...c.state, circuit: 'closed' } } : c,
    failing ? { dav: faults.dav, state: null } : faults);
  await judgeOldSide(control);
  return control;
}
/** One comparison: both runs, the judge, the verdict, the statistics. */
export async function compareCase(c: CaseSpec, faults: Faults, stats: Stats, o: CompareOptions = {}): Promise<{ old: Rec; neu: Rec; verdict: Verdict }> {
  const old = await runOnce('old', c, faults);
  if (TOOL_SIDE) resetToolSideCalls();
  const neu = await runOnce('new', c, faults, o.adapter ?? null);
  const toolCalls = TOOL_SIDE ? toolSideCalls() : [];
  const judged = await judgeOldSide(old, o.detector);
  const tag = `${c.label} faults=${faultLabel(faults)}`;
  stats.judged += judged.judged;
  for (const x of judged.refused) stats.add(stats.judgedRefusals, x);
  stats.inspected += judged.inspected;
  for (const x of judged.inspectorRefusals) stats.inspectorRefusals.push(`${tag} ${x}`);
  for (const x of judged.unexplained) stats.inspectorUnexplained.push(`${tag} ${x}`);
  for (const x of judged.unrefused) stats.detectorUnrefused.push(`${tag} ${x}`);
  for (let k = 0; k < old.requests.length && k < neu.requests.length && sameRequest(old.requests[k]!, neu.requests[k]!); k++) {
    const v = old.requests[k]!.verdict;
    if (v !== undefined && v.refused) stats.judgeContradictions.push(`${tag} E#${k} sent unchanged by the new side, judged ${v.at}:${v.route ?? '-'}:${v.code}:${v.rule}`);
  }
  const classifier = o.classifier ?? realClassifier;
  let verdict = classifier(c, old, neu, null);
  let control: Rec | null = null;
  if (verdict.kind === 'unclassified') {
    control = await controlRun(c, faults, old, neu);
    if (control !== null) {
      stats.controlRuns++;
      verdict = classifier(c, old, neu, control);
    }
  }
  // D6b stage 2, the final pass: the stage-2 classes, with D-ETAG512's evidence (made only where the input shows the trigger).
  if (verdict.kind === 'unclassified') {
    const shortEtag = etagTrigger(c) ? await runOnce('new', shortEtagCase(c), faults, o.adapter ?? null) : null;
    verdict = classifier(c, old, neu, control, { shortEtag, toolCalls });
  }
  stats.comparisons++;
  stats.add(stats.perTool, opOf(c));
  stats.add(stats.perSub, `${opOf(c)}/${c.sub}`);
  const cls = outcomeClass(c, old);
  stats.add(stats.outcomes, cls);
  if (cls.startsWith(`${opOf(c)}:ok`)) stats.add(stats.successes, `ok:${opOf(c)}`);
  const code = /^tool \{"error":\{.*?"code":"([a-z_]+)"/m.exec(old.outcome)?.[1];
  if (code !== undefined) stats.add(stats.errors, `err:${code}`);
  const evs = new Set<string>();
  for (const line of old.logLines) {
    const m = /^\{"level":"(\w+)","event":"(\w+)"/.exec(line);
    if (m !== null) evs.add(`${m[1]}:${m[2]}:${/"reason":"([^"]+)"/.exec(line)?.[1] ?? '-'}`);
  }
  for (const ev of evs) stats.add(stats.logEvents, ev);
  if (old.fired !== null) stats.add(stats.fired, old.fired);
  stats.maxInFlight = Math.max(stats.maxInFlight, old.maxInFlight, neu.maxInFlight);
  stats.digests?.push(`${recordText(old)}\u0000${recordText(neu)}`);
  if (verdict.kind === 'declared') {
    stats.add(stats.declared, verdict.id);
    stats.add(stats.declaredShapes, `${verdict.id}/${verdict.shape}`);
    stats.declaredCases.push(`${tag} -> ${verdict.id}/${verdict.shape}`);
  } else if (verdict.kind === 'tool') {
    stats.add(stats.toolClasses, `${verdict.id}:${verdict.shape}`);
    stats.declaredCases.push(`${tag} -> ${verdict.id}/${verdict.shape}`);
  } else if (verdict.kind === 'unclassified') {
    stats.unclassified.push(describeDiff(c, faults, old, neu, verdict.fields));
  }
  return { old, neu, verdict };
}
export async function runCase(c: CaseSpec, stats: Stats, o: CompareOptions = {}): Promise<void> {
  const { old } = await compareCase(c, NO_FAULTS, stats, o);
  for (const v of c.variants) {
    const n = v.target === 'dav' ? old.wireN : old.stateN;
    const at = n === 0 ? 0 : v.raw % n;
    await compareCase(c, v.target === 'dav' ? { dav: { at, kind: v.kind as DavFaultKind }, state: null }
      : { dav: null, state: { at, kind: v.kind as StateFaultKind } }, stats, o);
  }
}
export async function runRandomChunk(seed: number, chunk: number, cases: number, stats: Stats, o: CompareOptions = {}): Promise<void> {
  const r = rng(seed * 7919 + chunk);
  for (let i = 0; i < cases; i++) await runCase(await genCase(r, chunk * FULL_CASES_PER_CHUNK + i), stats, o);
}
export async function runDefaultSeed(seed: number, stats: Stats): Promise<void> {
  for (let chunk = 0, left = DEFAULT_CASES_PER_SEED; left > 0; chunk++, left -= FULL_CASES_PER_CHUNK) {
    await runRandomChunk(seed, chunk, Math.min(left, FULL_CASES_PER_CHUNK), stats);
  }
}
/** The size of a run of random cases, from the generator alone (no service runs). */
export async function plannedSize(seed: number, chunks: number, casesPerChunkLast: number): Promise<{ comparisons: number; perTool: Record<string, number> }> {
  const perTool: Record<string, number> = {};
  let comparisons = 0;
  for (let chunk = 0; chunk < chunks; chunk++) {
    const r = rng(seed * 7919 + chunk);
    const n = chunk === chunks - 1 ? casesPerChunkLast : FULL_CASES_PER_CHUNK;
    for (let i = 0; i < n; i++) {
      const c = await genCase(r, chunk * FULL_CASES_PER_CHUNK + i);
      comparisons += 1 + c.variants.length;
      perTool[opOf(c)] = (perTool[opOf(c)] ?? 0) + 1 + c.variants.length;
    }
  }
  return { comparisons, perTool };
}
// =====================================================================================================================
// The generator: books, configurations, state, inputs and fault variants from one seeded stream

const GIVEN = ['Ann', 'Bob', 'Chloé', 'Dev', 'Eve', 'Fatima', 'Göran', 'Hiro', 'Ines', 'Jamal', 'Kai', 'Léa'];
const FAMILY = ['Smith', 'Okafor', 'Müller', 'Tanaka', 'García', 'Nguyen', 'Kowalski', 'Rossi', 'Haddad', 'Silva'];
const LABELS: readonly (string | null)[] = [null, null, 'home', 'work', 'other', 'custom:Boat', 'custom:École'];
const PHONE_LABELS: readonly (string | null)[] = [null, 'cell', 'iphone', 'home', 'work', 'main', 'custom:Lake house'];
/** A card file name as servers spell them: mostly upper-case UUIDs, then lower-case, an upper-case extension, '@'-style
 *  names (as such and %40-escaped), names with + ~ = , : _, and literal percent signs. */
export function realisticName(x: Rng, uid: string, i: number): string {
  const p = x.next();
  if (p < 0.7) return `${uid.toUpperCase()}.vcf`;
  if (p < 0.82) return `${uid}.vcf`;
  if (p < 0.86) return `${uid.toUpperCase()}.VCF`;
  if (p < 0.9) return `contact${i}@google.com.vcf`;
  if (p < 0.93) return `contact${i}%40google.com.vcf`;
  if (p < 0.97) return `${x.pick(['a+b', 'a~b', 'a=b', 'a,b', 'a:b', 'a_b'])}${i}.vcf`;
  return x.pick([`pct%25-${i}.vcf`, `${i}%25off.vcf`]);
}
export interface GenBook { readonly cards: CardSpec[]; readonly metas: CardMeta[] }
export function genBook(r: Rng, n: number): GenBook {
  const cards: CardSpec[] = [];
  const metas: CardMeta[] = [];
  const names = r.fork(0x4e414d45);
  for (let i = 0; i < n; i++) {
    const uid = uuidOf(r);
    let built: { vcf: string; meta: CardMeta };
    if (i > 1 && r.chance(0.06)) {
      built = group(`${r.pick(['Family', 'Work', 'Book club'])} ${i}`, uid.toUpperCase(), metas.filter((m) => !m.group).slice(0, 3).map((m) => m.uid));
    } else {
      const given = r.pick(GIVEN);
      const family = r.pick(FAMILY);
      const dupOf = i > 0 && r.chance(0.08) ? metas.find((m) => !m.group) : undefined;
      const mk = r.next();
      built = person({
        given, family, fn: dupOf !== undefined ? dupOf.fn : r.chance(0.06) ? null : undefined,
        org: r.chance(0.3) ? r.pick(['Acme', 'Initech', 'Ümlaut GmbH']) : null,
        emails: Array.from({ length: r.int(0, 3) }, (_v, k) => [`p${i}.${k}@example.com`, r.pick(LABELS)] as const),
        phones: Array.from({ length: r.int(0, 2) }, (_v, k) => [`+1 555 0${i % 10}${k}${i}`, r.pick(PHONE_LABELS)] as const),
        adr: r.chance(0.25), url: r.chance(0.15), impp: r.chance(0.05),
        bday: r.chance(0.3) ? r.pick(['full', 'no-year'] as const) : null, note: r.chance(0.2) ? 'Met at the conference\\, 2024' : null,
        marker: mk < 0.2 ? 'old' : mk < 0.3 ? 'new' : mk < 0.33 ? 'grouped' : null, photo: r.chance(0.05),
        nickname: r.chance(0.1) ? 'Nick' : null, folded: r.chance(0.15), uid: uid.toUpperCase(),
      });
    }
    cards.push({ name: realisticName(names, uid, i), vcf: built.vcf, ...(r.chance(0.03) ? { noEtag: true } : {}) });
    metas.push(built.meta);
  }
  return { cards, metas };
}
export const DECLARED_VARIANTS: readonly (readonly [string, unknown])[] = [
  ['readonly', { version: 1, tags: { personal: { policy: { readOnly: true } }, work: {} }, accounts: [] }],
  ['tagcaps', { version: 1, tags: { personal: { policy: { dailyCaps: { 'contact-writes': 1, deletes: 1 } } }, work: {} }, accounts: [] }],
  ['broken', { version: 2 }],
];
function genEnv(r: Rng): { env: Record<string, string>; declared: unknown } {
  const env: Record<string, string> = {};
  if (r.chance(0.03)) env.CAP_CONTACTS_READ = 'false';
  if (r.chance(0.04)) env.CAP_CONTACTS_WRITE = 'false';
  const w = r.next();
  if (w < 0.25) env.LIMIT_CONTACT_WRITES_PER_DAY = String(r.int(0, 3));
  else if (w < 0.28) env.LIMIT_CONTACT_WRITES_PER_DAY = 'lots';
  const d = r.next();
  if (d < 0.25) env.LIMIT_DELETES_PER_DAY = String(r.int(0, 2));
  return { env, declared: r.chance(0.06) ? r.pick(DECLARED_VARIANTS)[1] : null };
}
function genState(r: Rng, env: Record<string, string>): StateSpec {
  const x = r.next();
  const cache: CacheKind = x < 0.3 ? 'absent' : x < 0.75 ? 'valid' : x < 0.8 ? 'other-partition' : x < 0.88 ? 'stale' : x < 0.93 ? 'expired'
    : r.pick(['json', 'no-collection'] as const);
  const y = r.next();
  const index: IndexKind = y < 0.3 ? 'empty' : y < 0.6 ? 'fresh' : y < 0.85 ? 'stale' : 'partial';
  const quotas: [string, number][] = [];
  for (const [v, key] of [['LIMIT_CONTACT_WRITES_PER_DAY', 'contact-writes'], ['LIMIT_DELETES_PER_DAY', 'deletes']] as const) {
    const cap = Number(env[v]);
    if (env[v] !== undefined && Number.isInteger(cap) && r.chance(0.6)) quotas.push([key, Math.max(0, cap - r.int(0, 2))]);
    else if (r.chance(0.1)) quotas.push([key, r.int(1, 5)]);
  }
  const k = r.next();
  return { cache, index, quotas, backups: r.chance(0.03) ? 'full' : 'empty', circuit: k < 0.94 ? 'closed' : k < 0.97 ? 'open' : k < 0.985 ? 'open-other' : 'two-failures' };
}
const idOf = (path: string): string => encodePathId('c1', path);
/** The ETag the server holds for card `i` (FakeDav numbers them in the order the cards are put). */
export const etagOfCard = (i: number): string => `"e${i + 1}"`;
function genEtag(r: Rng, i: number): string {
  const p = r.next();
  return p < 0.78 ? etagOfCard(i) : p < 0.88 ? `W/${etagOfCard(i)}` : '"e999"';
}
/** Fields an update sends: on a foreign card mostly what the old protection accepts, sometimes what it refuses. */
function genUpdateFields(r: Rng, m: CardMeta | undefined): Record<string, unknown> {
  const p = r.next();
  const existing = (m?.emails ?? []).map((value) => ({ value, label: null }));
  if (m !== undefined && !m.marked) {
    if (p < 0.3) return { emails: [...existing, { value: 'added@example.org', label: r.pick(['work', null, 'Boat']) }] };
    if (p < 0.5) return { note: 'Updated note' };
    if (p < 0.6) return { nickname: 'Buddy', title: 'Engineer' };
    if (p < 0.68) return { birthday: r.pick(['--05-06', '1990-02-28', null]) };
    if (p < 0.76) return { fullName: 'Someone Else' };
    if (p < 0.84) return { emails: existing.slice(1) };
    if (p < 0.9) return { phones: null };
    return { phones: [...(m.phones).map((value) => ({ value, label: null })), { value: '+44 20 7946 0000', label: 'mobile' }] };
  }
  if (p < 0.3) return { fullName: r.chance(0.3) ? `${r.pick(GIVEN)} ${r.pick(FAMILY)}` : `Renamed ${r.int(1, 99)}` };
  if (p < 0.55) return { emails: [{ value: 'new@example.org', label: 'home' }] };
  if (p < 0.7) return { phones: null, urls: [{ value: 'https://example.org', label: null }] };
  if (p < 0.85) return { addresses: [{ label: 'work', street: '2 Main St', city: 'Springfield', region: '', postalCode: '', country: '' }] };
  return { note: null, birthday: '--12-24' };
}
async function genInput(r: Rng, tool: Tool, book: GenBook): Promise<{ input: unknown; sub: string }> {
  const pickCard = (): number => (book.cards.length === 0 ? -1 : r.int(0, book.cards.length - 1));
  const forged = (): string => idOf(cardPath(`${uuidOf(r).toUpperCase()}.vcf`));
  if (tool === 'contacts_search') {
    const q = r.next();
    const m = book.metas.length === 0 ? undefined : r.pick(book.metas);
    const query = q < 0.4 || m === undefined ? undefined : q < 0.55 ? m.fn.split(' ')[0] : q < 0.65 ? (m.emails[0] ?? 'zzz') : q < 0.75
      ? (m.phones[0]?.replace(/\D/g, '').slice(-4) ?? '555') : r.pick(['zzz', 'müller', 'MULLER', ' ann ', 'acme', '+1 555']);
    const limit = r.pick([1, 2, 5, 10, 25, 50]);
    const input: Record<string, unknown> = { limit };
    if (query !== undefined) input.query = query;
    const c = r.next();
    if (c < 0.1) input.cursor = encodeCursor({ k: 'card', q: await queryHash({ query: (query ?? '').trim() }), o: limit });
    else if (c < 0.13) input.cursor = 'garbage';
    return { input, sub: `${query === undefined ? 'all' : 'query'}${input.cursor === undefined ? '' : ':cursor'}` };
  }
  if (tool === 'contacts_get') {
    const p = r.next();
    const i = pickCard();
    if (i < 0 || p < 0.08) return { input: { id: forged() }, sub: 'missing' };
    if (p < 0.11) return { input: { id: 'c1.%%' }, sub: 'bad-id' };
    if (p < 0.14) return { input: { id: idOf(`${HOME}other/x.vcf`) }, sub: 'other-book' };
    return { input: { id: idOf(cardPath(book.cards[i]!)) }, sub: book.metas[i]!.group ? 'group' : book.metas[i]!.marked ? 'own' : 'foreign' };
  }
  if (tool === 'contacts_upsert' && r.chance(0.4)) {
    const dup = book.metas.filter((m) => !m.group);
    const p = r.next();
    const fields: Record<string, unknown> = p < 0.2 && dup.length > 0 ? { fullName: r.pick(dup).fn } : p < 0.25 ? { note: 'no name' }
      : p < 0.6 ? { fullName: `${r.pick(GIVEN)} ${r.pick(FAMILY)} ${r.int(1, 999)}` } : { given: r.pick(GIVEN), family: `${r.pick(FAMILY)}-${r.int(1, 99)}` };
    if (r.chance(0.5)) fields.emails = [{ value: `new${r.int(1, 99)}@example.org`, label: r.pick(['home', 'work', null, 'Gym']) }];
    if (r.chance(0.3)) fields.phones = [{ value: '+1 555 0100', label: 'mobile' }];
    if (r.chance(0.2)) fields.birthday = r.pick(['--02-29', '1985-07-04']);
    return { input: { fields }, sub: 'create' };
  }
  const i = pickCard();
  const id = i < 0 ? forged() : idOf(cardPath(book.cards[i]!));
  const etag = i < 0 ? '"e1"' : genEtag(r, i);
  const kind = i < 0 ? 'missing' : book.metas[i]!.group ? 'group' : book.metas[i]!.marked ? 'own' : 'foreign';
  if (tool === 'contacts_upsert') return { input: { id, etag, fields: genUpdateFields(r, i < 0 ? undefined : book.metas[i]) }, sub: `update:${kind}` };
  return { input: { id, etag }, sub: `delete:${kind}` };
}
const HOSTS = ['p42-contacts.icloud.com', 'p42-contacts.icloud.com', 'p7-contacts.icloud.com', 'p123-contacts.icloud.com'];
const DISCOVERY: readonly DiscoveryShape[] = ['root-redirect', 'relative-home', 'principal-missing', 'home-missing', 'no-book', 'two-books', 'home-foreign'];
const BOOK_SIZES = [0, 0, 1, 2, 3, 4, 6, 8, 12, 20, 25, 30, 45, 60];
/** One random case (deterministic in the stream). */
export async function genCase(r: Rng, index: number): Promise<CaseSpec> {
  const tp = r.next();
  const tool: Tool = tp < 0.3 ? 'contacts_search' : tp < 0.5 ? 'contacts_get' : tp < 0.8 ? 'contacts_upsert' : 'contacts_delete';
  const book = genBook(r, r.pick(BOOK_SIZES));
  const dav: DavSpec = {
    host: r.pick(HOSTS), discovery: r.chance(0.9) ? 'standard' : r.pick(DISCOVERY), cards: book.cards,
    etagStyle: r.chance(0.85) ? 'strong' : r.pick(['weak-get', 'weak-all'] as const), omitPutEtag: r.chance(0.08), badPassword: r.chance(0.015), odd: r.chance(0.1),
  };
  const { env, declared } = genEnv(r);
  const state = genState(r, env);
  const { input, sub } = await genInput(r, tool, book);
  const variants: Variant[] = Array.from({ length: r.pick([0, 0, 0, 1, 1, 2]) }, () => (r.chance(0.7)
    ? { target: 'dav' as const, kind: r.pick(DAV_FAULTS), raw: r.int(0, 1000) }
    : { target: 'state' as const, kind: r.pick(STATE_FAULTS), raw: r.int(0, 1000) }));
  return {
    label: `random #${index} ${tool}/${sub}`, tool, sub, env, declared, dav, state, clockOffsetMs: r.int(0, 172_800_000),
    budgetMs: r.chance(0.02) ? 0 : 120_007, randSeed: r.int(1, 0x7fffffff), input: JSON.stringify(input), variants,
  };
}
// =====================================================================================================================
// The deterministic scenarios

const JOHNNY = person({ given: 'Johnny', family: 'Appleseed', org: 'Apple', emails: [['johnny@example.com', 'custom:Other'], ['j@home.example', 'home']],
  phones: [['+1 (555) 010-0000', 'cell'], ['5550101', null]], adr: true, url: true, impp: true, bday: 'full', note: 'An imported card', folded: true,
  uid: '4F1D2E3C-0000-4000-8000-000000000001' });
const JANE = person({ given: 'Jane', family: 'Doe', emails: [['jane@example.com', 'home']], phones: [['+15550102', 'cell']], marker: 'old',
  uid: '0B5E5A5E-0000-4000-8000-000000000002' });
const OMAR = person({ given: 'Omar', family: 'Haddad', emails: [['omar@example.com', 'work']], marker: 'new', uid: '0B5E5A5E-0000-4000-8000-000000000003' });
const SAM_A = person({ given: 'Sam', family: 'Lee', emails: [['sam.a@example.com', null]], uid: '0B5E5A5E-0000-4000-8000-000000000004' });
const SAM_B = person({ given: 'Sam', family: 'Lee', emails: [['sam.b@example.com', 'work']], uid: '0B5E5A5E-0000-4000-8000-000000000005' });
const NOYEAR = person({ given: 'Léa', family: 'Rossi', emails: [['lea@example.com', null]], phones: [['+39 06 1234 5678', null]], bday: 'no-year',
  uid: '0B5E5A5E-0000-4000-8000-000000000006' });
const GROUPED = person({ given: 'Gus', family: 'Grouped', emails: [['gus@example.com', 'home']], marker: 'grouped', uid: '0B5E5A5E-0000-4000-8000-000000000007' });
const FAMILY_GROUP = group('Family', '0B5E5A5E-0000-4000-8000-000000000008', [JOHNNY.meta.uid, JANE.meta.uid]);
/** The scenario book: [file name, card] (ETags "e1".. in this order). */
export const SC_CARDS: readonly CardSpec[] = [
  { name: '4F1D2E3C-0000-4000-8000-000000000001.vcf', vcf: JOHNNY.vcf }, { name: 'jane.vcf', vcf: JANE.vcf }, { name: 'omar.vcf', vcf: OMAR.vcf },
  { name: 'sam-a.vcf', vcf: SAM_A.vcf }, { name: 'sam-b.vcf', vcf: SAM_B.vcf }, { name: 'noyear.vcf', vcf: NOYEAR.vcf },
  { name: 'grouped.vcf', vcf: GROUPED.vcf }, { name: 'family.vcf', vcf: FAMILY_GROUP.vcf },
];
export const JOHNNY_NAME = SC_CARDS[0]!.name;
export interface ScWorld {
  readonly add?: readonly CardSpec[]; readonly only?: readonly CardSpec[]; readonly noEtag?: readonly string[]; readonly many?: number;
  readonly odd?: boolean; readonly discovery?: DiscoveryShape; readonly etagStyle?: FakeEtagStyle; readonly omitPutEtag?: boolean;
}
const MANY = new Map<number, CardSpec[]>();
/** `n` small cards named C0.vcf ... (built once per size). */
function manyCards(n: number): CardSpec[] {
  let hit = MANY.get(n);
  if (hit === undefined) {
    hit = Array.from({ length: n }, (_v, i) => ({ name: `C${i}.vcf`, vcf: vcard(`FN:Person ${i}`, `EMAIL:p${i}@example.com`, `UID:U-${i}`) }));
    MANY.set(n, hit);
  }
  return hit;
}
export function scCards(o: ScWorld = {}): CardSpec[] {
  const base = o.many !== undefined ? manyCards(o.many) : [...(o.only ?? SC_CARDS), ...(o.add ?? [])];
  return o.noEtag === undefined ? base : base.map((c) => (o.noEtag!.includes(c.name) ? { ...c, noEtag: true } : c));
}
export function scDav(o: ScWorld = {}): DavSpec {
  return { host: 'p42-contacts.icloud.com', discovery: o.discovery ?? 'standard', cards: scCards(o), etagStyle: o.etagStyle ?? 'strong',
    omitPutEtag: o.omitPutEtag ?? false, badPassword: false, odd: o.odd ?? false };
}
/** A scenario card id, and its ETag in world `o`. */
export const sid = (name: string): string => idOf(cardPath(name));
export function scEtag(o: ScWorld, name: string): string {
  const i = scCards(o).findIndex((c) => c.name === name);
  if (i < 0) throw new Error(`no scenario card ${name}`);
  return etagOfCard(i);
}
export interface Scenario { readonly c: CaseSpec; readonly faults: (base: Rec) => Faults[] }
export interface ScenarioOptions {
  readonly world?: ScWorld; readonly env?: Record<string, string>; readonly declared?: unknown; readonly state?: Partial<StateSpec>;
  readonly budgetMs?: number; readonly faults?: (base: Rec) => Faults[];
}
export function scenario(name: string, tool: Tool, input: unknown, o: ScenarioOptions = {}): Scenario {
  return {
    c: {
      label: `scenario ${name}`, tool, sub: `scenario:${name}`, env: o.env ?? {}, declared: o.declared ?? null, dav: scDav(o.world),
      state: { cache: 'absent', index: 'empty', quotas: [], backups: 'empty', circuit: 'closed', ...o.state }, clockOffsetMs: 0,
      budgetMs: o.budgetMs ?? 120_007, randSeed: 0x5ca1ab1e, input: JSON.stringify(input), variants: [],
    },
    faults: o.faults ?? (() => []),
  };
}
const SWEEP_KINDS: readonly DavFaultKind[] = ['503', 'network', 'deadline'];
/** Every DAV fault kind at the last request, three kinds at every earlier request, every state fault at every state call. */
export function sweep(base: Rec): Faults[] {
  const out: Faults[] = [];
  const last = base.wireN - 1;
  if (last >= 0) for (const kind of DAV_FAULTS) out.push({ dav: { at: last, kind }, state: null });
  for (let at = 0; at < last; at++) for (const kind of SWEEP_KINDS) out.push({ dav: { at, kind }, state: null });
  for (let at = 0; at < base.stateN; at++) for (const kind of STATE_FAULTS) out.push({ dav: null, state: { at, kind } });
  return out;
}
export const atRoute = (route: string, ...kinds: DavFaultKind[]) => (base: Rec): Faults[] => {
  const q = base.requests.find((x) => routeOf(x.method, x.url, x.headers, x.body) === route);
  return q === undefined ? [] : kinds.map((kind) => ({ dav: { at: q.wireAt, kind }, state: null }));
};
export const atState = (method: string, ...kinds: StateFaultKind[]) => (base: Rec): Faults[] => {
  const i = lines(base.state).filter((l) => l.startsWith('S#')).findIndex((l) => l.slice(l.indexOf(' ') + 1).startsWith(`${method}(`));
  return i < 0 ? [] : kinds.map((kind) => ({ dav: null, state: { at: i, kind } }));
};
const both = (...fs: ((base: Rec) => Faults[])[]) => (base: Rec): Faults[] => fs.flatMap((f) => f(base));
const HOT: Partial<StateSpec> = { cache: 'valid' };
const REDIRECTS: readonly DavFaultKind[] = ['redirect-path', 'redirect-owner', 'redirect-account', 'redirect-respelled', 'redirect-partition',
  'redirect-entry', 'redirect-foreign', 'redirect-calendar', 'redirect-loop'];
const JOHNNY_EMAILS = [{ value: 'johnny@example.com', label: null }, { value: 'j@home.example', label: null }];
/** The coverage scenarios of the DEFAULT budget: every path of the old service, a fault sweep of every operation, the
 *  redirects, the breaker and deadline sub-shapes, the guards and the request ceiling (the realistic matrix is apart). */
export async function coverageScenarios(): Promise<Scenario[]> {
  const W: ScWorld = {};
  const J = JOHNNY_NAME;
  const search = (o: Record<string, unknown> = {}): Record<string, unknown> => ({ limit: 50, ...o });
  const page2 = encodeCursor({ k: 'card', q: await queryHash({ query: '' }), o: 2 });
  const otherQuery = encodeCursor({ k: 'card', q: await queryHash({ query: 'sam' }), o: 2 });
  const upd = (name: string, fields: unknown, o: ScWorld = W): Record<string, unknown> => ({ id: sid(name), etag: scEtag(o, name), fields });
  const del = (name: string, o: ScWorld = W): Record<string, unknown> => ({ id: sid(name), etag: scEtag(o, name) });
  const out: Scenario[] = [];
  // Search: caches, index states, queries, paging, discovery, listings.
  for (const cache of ['absent', 'valid', 'other-partition', 'stale', 'stale-shape', 'expired', 'json', 'no-collection'] as const) {
    out.push(scenario(`search-cache-${cache}`, 'contacts_search', search(), { state: { cache } }));
  }
  for (const index of ['fresh', 'stale', 'partial'] as const) out.push(scenario(`search-index-${index}`, 'contacts_search', search(), { state: { cache: 'valid', index } }));
  for (const [label, query] of [['name', 'johnny'], ['email', 'jane@example'], ['phone', '555 0102'], ['accent', 'lea'], ['org', 'apple'], ['none', 'zzz'],
    ['group', 'family'], ['dup', 'sam lee']] as const) {
    out.push(scenario(`search-query-${label}`, 'contacts_search', search({ query }), { state: HOT }));
  }
  out.push(scenario('search-page2', 'contacts_search', { limit: 2, cursor: page2 }, { state: HOT }),
    scenario('search-limit-1', 'contacts_search', { limit: 1 }, { state: HOT }),
    scenario('search-cursor-other-query', 'contacts_search', { limit: 2, cursor: otherQuery }, { state: HOT }),
    scenario('search-bad-cursor', 'contacts_search', { limit: 2, cursor: 'garbage' }, { state: HOT }),
    scenario('search-bad-limit', 'contacts_search', { limit: 0 }, { state: HOT }),
    scenario('search-odd-listing', 'contacts_search', search(), { world: { odd: true }, state: HOT }),
    scenario('search-read-disabled', 'contacts_search', search(), { env: { CAP_CONTACTS_READ: 'false' } }),
    scenario('search-empty-book', 'contacts_search', search(), { world: { only: [] } }),
    scenario('search-noetag-card', 'contacts_search', search(), { world: { noEtag: ['jane.vcf'] }, state: { cache: 'valid', index: 'fresh' } }),
    scenario('search-25-cards', 'contacts_search', search(), { world: { many: 45 }, state: HOT }),
    scenario('search-oversized-batch', 'contacts_search', search(), { world: { many: 45 }, state: HOT, faults: atRoute('multiget', 'oversized', '503', 'network') }),
    scenario('search-sweep', 'contacts_search', search({ query: 'a' }), { state: { cache: 'valid', index: 'stale' }, faults: sweep }),
    scenario('search-cold-sweep', 'contacts_search', search(), { faults: sweep }));
  for (const discovery of ['root-redirect', 'relative-home', 'principal-missing', 'home-missing', 'no-book', 'two-books', 'home-foreign'] as const) {
    out.push(scenario(`search-discovery-${discovery}`, 'contacts_search', search(), { world: { discovery } }));
  }
  // Get.
  for (const [label, name] of [['foreign', J], ['own-old', 'jane.vcf'], ['own-new', 'omar.vcf'], ['group', 'family.vcf'], ['no-year', 'noyear.vcf'],
    ['grouped-marker', 'grouped.vcf']] as const) {
    out.push(scenario(`get-${label}`, 'contacts_get', { id: sid(name) }, { state: HOT }));
  }
  out.push(scenario('get-cold', 'contacts_get', { id: sid(J) }),
    scenario('get-missing', 'contacts_get', { id: sid('NOPE.vcf') }, { state: HOT }),
    scenario('get-other-book', 'contacts_get', { id: idOf(`${HOME}other/x.vcf`) }, { state: HOT }),
    scenario('get-bad-id', 'contacts_get', { id: 'c1.%%' }, { state: HOT }),
    scenario('get-noetag', 'contacts_get', { id: sid('jane.vcf') }, { world: { noEtag: ['jane.vcf'] }, state: HOT }),
    scenario('get-groups-indexed', 'contacts_get', { id: sid(J) }, { state: { cache: 'valid', index: 'fresh' } }),
    scenario('get-index-fails', 'contacts_get', { id: sid(J) }, { state: { cache: 'valid', index: 'fresh' }, faults: atState('cardIndexGet', 'error', 'missing') }),
    scenario('get-sweep', 'contacts_get', { id: sid(J) }, { state: HOT, faults: sweep }));
  // Create.
  const create = (fields: Record<string, unknown>): Record<string, unknown> => ({ fields });
  out.push(scenario('create-new', 'contacts_upsert', create({ fullName: 'New Person', emails: [{ value: 'np@example.org', label: 'Gym' }] }), { state: HOT }),
    scenario('create-given-family', 'contacts_upsert', create({ given: 'Ada', family: 'Lovelace', birthday: '--12-10' }), { state: HOT }),
    scenario('create-dup', 'contacts_upsert', create({ fullName: 'Jane Doe' }), { state: HOT }),
    scenario('create-dup-indexed', 'contacts_upsert', create({ fullName: 'johnny  APPLESEED' }), { state: { cache: 'valid', index: 'fresh' } }),
    scenario('create-no-name', 'contacts_upsert', create({ note: 'x' }), { state: HOT }),
    scenario('create-bad-field', 'contacts_upsert', create({ fullName: 'X', emails: [{ value: 'not-an-email', label: null }] }), { state: HOT }),
    scenario('create-cap', 'contacts_upsert', create({ fullName: 'Capped' }), { env: { LIMIT_CONTACT_WRITES_PER_DAY: '0' }, state: HOT }),
    scenario('create-cap-tag', 'contacts_upsert', create({ fullName: 'Capped' }), { declared: DECLARED_VARIANTS[1]![1], state: { ...HOT, quotas: [['contact-writes', 1]] } }),
    scenario('create-readonly', 'contacts_upsert', create({ fullName: 'Ro' }), { declared: DECLARED_VARIANTS[0]![1], state: HOT }),
    scenario('create-broken-config', 'contacts_upsert', create({ fullName: 'Br' }), { declared: DECLARED_VARIANTS[2]![1], state: HOT }),
    scenario('create-write-disabled', 'contacts_upsert', create({ fullName: 'Wd' }), { env: { CAP_CONTACTS_WRITE: 'false' } }),
    scenario('create-omit-etag', 'contacts_upsert', create({ fullName: 'No Tag' }), { world: { omitPutEtag: true }, state: HOT,
      faults: atRoute('card-etag', '503', 'network', '404', 'malformed') }),
    scenario('create-cold', 'contacts_upsert', create({ fullName: 'Cold Start' })),
    scenario('create-sweep', 'contacts_upsert', create({ fullName: 'Swept' }), { state: HOT, faults: sweep }),
    scenario('create-redirects', 'contacts_upsert', create({ fullName: 'Redirected' }), { state: HOT, faults: atRoute('card-create', ...REDIRECTS) }));
  // Update.
  out.push(scenario('update-foreign-add-email', 'contacts_upsert', upd(J, { emails: [...JOHNNY_EMAILS, { value: 'new@example.org', label: 'work' }] }), { state: HOT }),
    scenario('update-foreign-same-points', 'contacts_upsert', upd(J, { emails: JOHNNY_EMAILS }), { state: HOT }),
    scenario('update-foreign-remove-email', 'contacts_upsert', upd(J, { emails: JOHNNY_EMAILS.slice(1) }), { state: HOT }),
    scenario('update-foreign-clear-phones', 'contacts_upsert', upd(J, { phones: null }), { state: HOT }),
    scenario('update-foreign-rename', 'contacts_upsert', upd(J, { fullName: 'Someone Else' }), { state: HOT }),
    scenario('update-foreign-fill', 'contacts_upsert', upd(J, { nickname: 'Jo', middle: 'Q', department: 'Sales', note: 'New\nnote' }), { state: HOT }),
    scenario('update-foreign-no-year', 'contacts_upsert', upd('noyear.vcf', { emails: [{ value: 'lea@example.com', label: null }, { value: 'l2@example.com', label: null }] }), { state: HOT }),
    scenario('update-grouped-marker', 'contacts_upsert', upd('grouped.vcf', { emails: [{ value: 'gus2@example.com', label: 'home' }] }), { state: HOT }),
    scenario('update-own-replace', 'contacts_upsert', upd('jane.vcf', { emails: [{ value: 'jd@example.org', label: 'home' }], phones: null }), { state: HOT }),
    scenario('update-own-new-marker', 'contacts_upsert', upd('omar.vcf', { fullName: 'Omar H', addresses: null }), { state: HOT }),
    scenario('update-own-rename-dup', 'contacts_upsert', upd('jane.vcf', { fullName: 'Sam Lee' }), { state: HOT }),
    scenario('update-own-rename', 'contacts_upsert', upd('jane.vcf', { fullName: 'Jane Smith' }), { state: { cache: 'valid', index: 'stale' } }),
    scenario('update-stale-etag', 'contacts_upsert', { id: sid(J), etag: '"e999"', fields: { note: 'x' } }, { state: HOT }),
    scenario('update-weak-etag', 'contacts_upsert', { id: sid(J), etag: `W/${scEtag(W, J)}`, fields: { note: 'x' } }, { state: HOT }),
    scenario('update-weak-server', 'contacts_upsert', upd(J, { note: 'x' }), { world: { etagStyle: 'weak-all' }, state: HOT }),
    scenario('update-no-etag-arg', 'contacts_upsert', { id: sid(J), fields: { note: 'x' } }, { state: HOT }),
    scenario('update-group', 'contacts_upsert', upd('family.vcf', { note: 'x' }), { state: HOT }),
    scenario('update-missing', 'contacts_upsert', { id: sid('NOPE.vcf'), etag: '"e1"', fields: { note: 'x' } }, { state: HOT }),
    scenario('update-noetag', 'contacts_upsert', upd('jane.vcf', { note: 'x' }, { noEtag: ['jane.vcf'] }), { world: { noEtag: ['jane.vcf'] }, state: HOT }),
    scenario('update-noetag-foreign-refused', 'contacts_upsert', upd(J, { phones: null }, { noEtag: [J] }), { world: { noEtag: [J] }, state: HOT }),
    scenario('update-backup-full', 'contacts_upsert', upd('jane.vcf', { note: 'x' }), { state: { ...HOT, backups: 'full' } }),
    scenario('update-backup-fails', 'contacts_upsert', upd('jane.vcf', { note: 'x' }), { state: HOT, faults: atState('putBackup', 'error', 'missing', 'type') }),
    scenario('update-cap', 'contacts_upsert', upd('jane.vcf', { note: 'x' }), { env: { LIMIT_CONTACT_WRITES_PER_DAY: '1' }, state: { ...HOT, quotas: [['contact-writes', 1]] } }),
    scenario('update-omit-etag', 'contacts_upsert', upd('jane.vcf', { note: 'x' }), { world: { omitPutEtag: true }, state: HOT, faults: atRoute('card-etag', '503') }),
    scenario('update-c1-etag', 'contacts_upsert', upd('jane.vcf', { note: 'x' }), { state: HOT, faults: atRoute('card-get', 'c1-etag') }),
    scenario('update-latin1-etag', 'contacts_upsert', { id: sid('jane.vcf'), etag: `"caf${ch(0xe9)}-1"`, fields: { note: 'x' } }, { state: HOT, faults: atRoute('card-get', 'latin1-etag') }),
    scenario('update-sweep', 'contacts_upsert', upd('jane.vcf', { fullName: 'Jane Q Doe' }), { state: HOT, faults: sweep }),
    scenario('update-foreign-sweep', 'contacts_upsert', upd(J, { emails: [...JOHNNY_EMAILS, { value: 'x@example.org', label: null }] }), { state: HOT, faults: sweep }),
    scenario('update-redirects', 'contacts_upsert', upd('jane.vcf', { note: 'x' }), { state: HOT, faults: atRoute('card-put', ...REDIRECTS) }));
  // Delete.
  out.push(scenario('delete-own', 'contacts_delete', del('jane.vcf'), { state: HOT }),
    scenario('delete-foreign', 'contacts_delete', del(J), { state: { cache: 'valid', index: 'fresh' } }),
    scenario('delete-stale-etag', 'contacts_delete', { id: sid(J), etag: '"e999"' }, { state: HOT }),
    scenario('delete-group', 'contacts_delete', del('family.vcf'), { state: HOT }),
    scenario('delete-missing', 'contacts_delete', { id: sid('NOPE.vcf'), etag: '"e1"' }, { state: HOT }),
    scenario('delete-noetag', 'contacts_delete', del('jane.vcf'), { world: { noEtag: ['jane.vcf'] }, state: HOT }),
    scenario('delete-cap', 'contacts_delete', del('jane.vcf'), { env: { LIMIT_DELETES_PER_DAY: '0' }, state: HOT }),
    scenario('delete-cold', 'contacts_delete', del('jane.vcf')),
    scenario('delete-sweep', 'contacts_delete', del('omar.vcf'), { state: HOT, faults: sweep }),
    scenario('delete-redirects', 'contacts_delete', del('omar.vcf'), { state: HOT, faults: atRoute('card-delete', ...REDIRECTS) }));
  out.push(...refusalScenarios(), ...guardScenarios());
  // D6b: the etag bound at its edges, update and delete: 256 (both read the card, then conflict; D-FIX-QUOTA: the old side
  // charged the quota first), 257 and 512 (D-ETAG512: the old code refuses the argument), 513 (equal: both refuse it).
  for (const n of [256, 257, 512, 513]) {
    out.push(scenario(`etag-len-${n}-update`, 'contacts_upsert', { id: sid(J), etag: 'x'.repeat(n), fields: { note: 'x' } }, { state: HOT }),
      scenario(`etag-len-${n}-delete`, 'contacts_delete', { id: sid(J), etag: 'x'.repeat(n) }, { state: HOT }));
  }
  return out;
}
/** A small foreign card to give a refused or realistic name. */
const plainCard = (name: string, i: number): CardSpec => ({ name, vcf: person({ given: 'Pat', family: `Form${i}`, emails: [[`pat${i}@example.com`, 'home']],
  uid: `0B5E5A5E-0000-4000-8000-${String(100 + i).padStart(12, '0')}` }).vcf });
/** The REFUSED shapes with their breaker and deadline sub-shapes, and the request ceiling. */
export function refusalScenarios(): Scenario[] {
  const shape: Partial<StateSpec> = { cache: 'stale-shape' };
  const dot: ScWorld = { add: [plainCard('.hidden.vcf', 0)] };
  const out: Scenario[] = [
    scenario('refused1-search', 'contacts_search', { limit: 50 }, { state: shape }),
    scenario('refused1-create', 'contacts_upsert', { fields: { fullName: 'Via Stale Home' } }, { state: shape }),
    scenario('refused1-breaker-open', 'contacts_search', { limit: 50 }, { state: { ...shape, circuit: 'open' } }),
    scenario('refused1-breaker-older-credential', 'contacts_search', { limit: 50 }, { state: { ...shape, circuit: 'open-other' } }),
    scenario('refused1-breaker-check-fails', 'contacts_search', { limit: 50 }, { state: shape, faults: atState('checkCircuitFor', 'error', 'missing') }),
    scenario('refused1-deadline-passed', 'contacts_search', { limit: 50 }, { state: shape, budgetMs: 0 }),
    scenario('refused2-get-dot', 'contacts_get', { id: sid('.hidden.vcf') }, { state: HOT }),
    scenario('refused2-breaker-open', 'contacts_get', { id: sid('.hidden.vcf') }, { state: { ...HOT, circuit: 'open' } }),
    scenario('refused2-breaker-older-credential', 'contacts_get', { id: sid('.hidden.vcf') }, { state: { ...HOT, circuit: 'open-other' } }),
    scenario('refused2-breaker-check-fails', 'contacts_get', { id: sid('.hidden.vcf') }, { state: HOT, faults: atState('checkCircuitFor', 'error') }),
    scenario('refused2-deadline-passed', 'contacts_get', { id: sid('.hidden.vcf') }, { state: HOT, budgetMs: 0 }),
    scenario('refused2-update-dot', 'contacts_upsert', { id: sid('.hidden.vcf'), etag: '"e1"', fields: { note: 'x' } }, { state: HOT }),
    scenario('refused3-search', 'contacts_search', { limit: 50 }, { world: dot, state: HOT }),
    scenario('refused3-get-dot', 'contacts_get', { id: sid('.hidden.vcf') }, { world: dot, state: HOT }),
    scenario('refused3-update-dot', 'contacts_upsert', { id: sid('.hidden.vcf'), etag: scEtag(dot, '.hidden.vcf'), fields: { note: 'x' } }, { world: dot, state: HOT }),
    scenario('refused3-delete-dot', 'contacts_delete', { id: sid('.hidden.vcf'), etag: scEtag(dot, '.hidden.vcf') }, { world: dot, state: HOT }),
    scenario('refused3-create-beside', 'contacts_upsert', { fields: { fullName: 'Pat Form0' } }, { world: dot, state: HOT }),
    scenario('ceiling-first-sync', 'contacts_search', { limit: 5 }, { world: { many: 20_000 }, state: HOT }),
  ];
  return out;
}
/** Card names one guard of the legacy spellings refuses, and names the card routes refuse: [form, name]. */
export const GUARD_ITEMS: readonly (readonly [string, string])[] = [
  ['R2a', 'x%C0y.vcf'], ['R2b', 'x%E0%80y.vcf'], ['R2c', 'a%E0@.vcf'], ['R4a', 'x%252Fy.vcf'], ['R4b', 'x%25u002e.vcf'], ['R4c', 'x%25%E9.vcf'],
  ['R4d', 'x%25%2541B.vcf'], ['dot-item', '.dot.vcf'], ['bad-char', 'x!y.vcf'], ['bad-char-paren', 'x(1).vcf'], ['encoded-control', 'a%09b.vcf'],
];
/** Literal-percent names the guards accept. */
export const PERCENT_ITEMS: readonly string[] = ['100%25.vcf', '50%25off.vcf', 'pct%25-3.vcf', 'abc%2540google.com.vcf', 'a%2541.vcf', 'a%257E.vcf', 'a%2520b.vcf'];
export const GUARD_WORLD: ScWorld = { add: GUARD_ITEMS.map(([, n], i) => plainCard(n, 10 + i)) };
export const PERCENT_WORLD: ScWorld = { add: PERCENT_ITEMS.map((n, i) => plainCard(n, 40 + i)) };
/** Every guard name listed and searched, read as a listed card (REFUSED-3) and as an unlisted one (REFUSED-2), one
 *  updated and deleted; every literal-percent name read, updated and deleted (all equal). */
export function guardScenarios(): Scenario[] {
  const o = { world: GUARD_WORLD, state: HOT };
  const out: Scenario[] = [scenario('guard-search', 'contacts_search', { limit: 50 }, o), scenario('guard-search-pat', 'contacts_search', { limit: 50, query: 'pat' }, o)];
  for (const [f, n] of GUARD_ITEMS) {
    out.push(scenario(`guard-get-listed-${f}`, 'contacts_get', { id: sid(n) }, o),
      scenario(`guard-get-unlisted-${f}`, 'contacts_get', { id: sid(n) }, { state: HOT }));
  }
  for (const n of ['x%252Fy.vcf', 'x!y.vcf']) {
    out.push(scenario(`guard-update-${n}`, 'contacts_upsert', { id: sid(n), etag: scEtag(GUARD_WORLD, n), fields: { note: 'x' } }, o),
      scenario(`guard-delete-${n}`, 'contacts_delete', { id: sid(n), etag: scEtag(GUARD_WORLD, n) }, o));
  }
  const p = { world: PERCENT_WORLD, state: HOT };
  out.push(scenario('percent-search', 'contacts_search', { limit: 50 }, p));
  for (const n of PERCENT_ITEMS) {
    out.push(scenario(`percent-get-${n}`, 'contacts_get', { id: sid(n) }, p),
      scenario(`percent-update-${n}`, 'contacts_upsert', { id: sid(n), etag: scEtag(PERCENT_WORLD, n), fields: { note: 'x' } }, p),
      scenario(`percent-delete-${n}`, 'contacts_delete', { id: sid(n), etag: scEtag(PERCENT_WORLD, n) }, p));
  }
  return out;
}
/** The PATH FORMS of realistic card names: [form, file name]. CORE_FORMS are what iCloud and common clients produce. */
export const REALISTIC_FORMS: readonly (readonly [string, string])[] = [
  ['uuid-upper', '5F1B0C3E-7A2D-4E8F-B6C1-9D0E3F2A1B47.vcf'], ['uuid-lower', 'b4c5d6e7-f809-4a1b-9c2d-3e4f5a6b7c8d.vcf'],
  ['uuid-upper-ext', 'C0FFEE00-1111-4222-8333-444455556666.VCF'], ['hyphenated', 'john-appleseed.vcf'], ['upper-case', 'JohnAppleseed.vcf'],
  ['plain', 'john.vcf'], ['at', 'john@example.com.vcf'], ['at-escaped', 'john%40example.com.vcf'],
  ...(['_', '~', '+', '=', ',', ':', '-'] as const).map((c) => [`char-${c}`, `a${c}b.vcf`] as const),
  ...(['%5F', '%7E', '%2B', '%3D', '%2C', '%3A', '%2D'] as const).map((e) => [`escape-${e}`, `a${e}b.vcf`] as const),
  ['escape-lower-hex', 'a%2bb.vcf'], ['percent-100%25', '100%25.vcf'], ['percent-%2540', 'abc%2540google.com.vcf'],
];
export const CORE_FORMS: readonly string[] = ['uuid-upper', 'uuid-lower', 'uuid-upper-ext', 'hyphenated', 'upper-case', 'plain', 'at', 'at-escaped'];
export const REALISTIC_OPS: readonly string[] = ['contacts_search', 'contacts_get', 'contacts_upsert:create', 'contacts_upsert:update', 'contacts_delete'];
export const realisticCell = (op: string, form: string): string => `realistic-${op}-${form}`;
/** One scenario per operation and path form, each in a world holding just that form's foreign card: all must be equal,
 *  and the CORE_FORMS must succeed. */
export function realisticFormScenarios(): Scenario[] {
  const out: Scenario[] = [];
  REALISTIC_FORMS.forEach(([form, name], i) => {
    const c = person({ given: 'Robin', family: `Real${i}`, emails: [[`robin${i}@example.com`, 'home']], phones: [['+1 555 0199', null]],
      uid: `0B5E5A5E-0000-4000-8000-${String(200 + i).padStart(12, '0')}` });
    const w: ScWorld = { only: [{ name, vcf: c.vcf }] };
    const o = { world: w, state: HOT };
    out.push(scenario(realisticCell('contacts_search', form), 'contacts_search', { limit: 10, query: 'robin' }, o),
      scenario(realisticCell('contacts_get', form), 'contacts_get', { id: sid(name) }, o),
      scenario(realisticCell('contacts_upsert:create', form), 'contacts_upsert', { fields: { fullName: `Alex Real${i}` } }, o),
      scenario(realisticCell('contacts_upsert:update', form), 'contacts_upsert', { id: sid(name), etag: etagOfCard(0),
        fields: { emails: [{ value: `robin${i}@example.com`, label: null }, { value: 'second@example.org', label: 'work' }] } }, o),
      scenario(realisticCell('contacts_delete', form), 'contacts_delete', { id: sid(name), etag: etagOfCard(0) }, o));
  });
  return out;
}
/** A scenario: its fault-free comparison (verdict kept by name), then its fault variants. */
export async function runScenario(s: Scenario, stats: Stats, o: CompareOptions = {}): Promise<void> {
  const { old, verdict } = await compareCase(s.c, NO_FAULTS, stats, o);
  stats.scenarioVerdicts.set(s.c.sub.slice('scenario:'.length), {
    verdict: verdict.kind === 'declared' || verdict.kind === 'tool' ? `${verdict.id}/${verdict.shape}` : verdict.kind, oldOk: old.outcome.startsWith('ok '),
    oldError: /^tool (.*)$/m.exec(old.outcome)?.[1] ?? null,
  });
  for (const f of s.faults(old)) await compareCase(s.c, f, stats, o);
}
export function describeStats(name: string, s: Stats, ms: number): string {
  const sorted = (m: ReadonlyMap<string, number>): string => [...m].sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, v]) => `${k}=${v}`).join(' ');
  return [
    `CONDIFF ${name}: comparisons=${s.comparisons} in ${(ms / 1000).toFixed(1)} s; declared=${sorted(s.declared) || 'none'}; unclassified=${s.unclassified.length}; `
      + `control runs=${s.controlRuns}; max in flight=${s.maxInFlight}`,
    `CONDIFF ${name} declared by shape: ${sorted(s.declaredShapes) || 'none'}`,
    `CONDIFF ${name} per op: ${sorted(s.perTool)}`,
    `CONDIFF ${name} faults fired: ${sorted(s.fired)}`,
    `CONDIFF ${name} errors (old side): ${sorted(s.errors)}`,
    `CONDIFF ${name} successes (old side): ${sorted(s.successes)}`,
    `CONDIFF ${name} outcomes: ${sorted(s.outcomes)}`,
    `CONDIFF ${name} log events: ${sorted(s.logEvents)}`,
    `CONDIFF ${name} judge: judged=${s.judged}; refused: ${sorted(s.judgedRefusals) || 'none'}; card-put bodies inspected=${s.inspected}; inspector refusals=`
      + `${s.inspectorRefusals.length}; unexplained=${s.inspectorUnexplained.length}; detector-only=${s.detectorUnrefused.length}; contradictions=${s.judgeContradictions.length}`,
  ].join('\n');
}
