// The randomized comparison of the two linked work-mail services (Microsoft 365 through Microsoft Graph, Gmail through
// the Gmail API): the provider worlds, the generators, the fault placement, one run, the comparison, the declared classes
// of difference and the statistics. Test code, used by test/unit/linked/linked-differential.test.ts, whose header says
// how to run each budget, what is pinned, and why each class occurs.
//
// WHAT IS COMPARED. One COMPARISON is one run of side A and one run of side B over identical inputs. A side is a pair of
// factories with the signature of createGraphMailService / createGmailMailService (`(deps, sctx) => ReadMailService`):
//  - ORACLE_SIDE (A, the old code): test/oracle/linked-graph-head.ts and linked-gmail-head.ts, byte copies of
//    src/linked/graph.ts and gmail.ts as they were at commit 20dd784, before they became facades;
//  - LIVE_SIDE (B, the new code): src/linked/graph.ts and gmail.ts, the facades over runLinkedMailCall, the category
//    operations and the graph-mail and gmail-mail connectors, every API request of which leaves through handles that
//    enforce the connector's declaration (the route checker of src/gateway/routes.ts) and its per-call request ceiling.
// Each run gets, built afresh from the case alone: a provider WORLD plugged in as the egress `fetch`, so the real egress,
// the real token vault and the real observe decorator run (a token endpoint with refresh, rotation on or off and a short
// or a normal access-token lifetime, and a scripted Graph or Gmail API answering from seeded folder or label trees and
// messages, with paging links of many spellings, hostile ones too); a FakeState behind a recording proxy holding the link,
// sealed with the test key; one fake clock behind Date.now, deps.now and the state; seeded crypto.getRandomValues,
// crypto.randomUUID and Math.random (so sealed bytes are equal on both sides); the vault's 300 ms retry sleep firing at
// once and advancing the clock, and a timeout fault advancing the clock by the egress timer and firing it; the same env,
// correlation id, deadline and call signal; the module-global access-token cache reset first (forgetLinkedAccessTokens)
// and, for a warm token, primed by one unrecorded request.
// Compared exactly, with no normalization (the fields of REC_FIELDS): the ordered storage calls with their arguments;
// every egress linkedFetch (target, path with query byte for byte, the token as an ordinal of the tokens the world issued,
// the grant form, timeoutMs, maxResponseBytes, and the answer's status and body hash); every request that reached the
// world (method, URL byte for byte, every header with the token replaced by its ordinal, the body); the result or the
// thrown error in canonical form (key order, prototypes, every detail field), its message, toToolError and the rendered
// client JSON; every log line, the observe decorator's included; the link rows, the token endpoint's state and an
// unrecorded token check (the probe) afterwards; the clock; the number of random draws. Strings over 4,000 characters
// inside the canonical form are compared by length and two hashes.
//
// FAULTS. At most one request fault or one storage fault per comparison (Faults), placed on side A's fault-free run: a
// request fault at a POSITION of A's run (counted over every request that reached A's world, token requests included), a
// storage fault at a storage-call position. On side B the request fault fires on the SAME LOGICAL REQUEST: a request's
// identity is its token target (a token request) or its target and path (an API request, where a rebuilt folder page is
// read as the server link it rebuilds), and the fault fires on the occurrence of that identity A's fault fired on
// (FaultKey, taken from A's run). So a request B legitimately leaves out, reorders or spells otherwise never moves the
// fault onto another request, and a fault on a request B never sends never fires on B. A storage fault fires at the same
// call position on both sides. The world keys every arbitrary choice (a Retry-After form; a fault's second answer, given
// to the faulted request's own resend) on the fault's position in A's run or on the faulted request itself, never on path
// text or query order; everything else it answers is decided by the request's meaning (route, decoded ids, decoded page
// token, format), which both sides share. A's records, and with them the size of each budget, therefore depend only on the
// seeds, the generators and the frozen code with the modules it shares, never on the code under test.
//
// WHAT THE COMPARISON CANNOT SEE. Changes inside the modules both sides share: the frozen copies value-import the same 14
// modules as the live code (src/core/{address,config,content,crypto,errors,ids,limits,secrets}.ts,
// src/gateway/oauth/{access,providers,seal}.ts, src/protocols/mailrest/common.ts, src/protocols/mime/{headers,parse}.ts)
// and reach the egress (src/core/egress.ts) through their deps, so a change in any of them changes both sides alike.
// Through content.ts and parse.ts they also run src/core/{list-unsubscribe,link-render,body-text}.ts, and the shared
// result builder (messageFromParsed), rebuild (synthesizeAndParse) and provider-snippet function (plainSnippet) of
// mailrest/common.ts. Those shared modules are NOT as they were at 20dd784: the unsubscribe step changed the HTML-to-text
// conversion, the MIME parser and mailrest/common.ts under BOTH sides (the frozen copies themselves are still byte
// copies). So this comparison checks the old ORCHESTRATION over the CURRENT rendering, not the rendering of the frozen
// commit; the new `unsubscribe` field, the body choice, the link markers, head and tail, and the guillemets in provider
// snippets appear on both sides alike and are invisible to it (the newsletter scenarios and the body edge scenarios make
// each occur, and the test file asserts what each shows; the `render` part of a compared outcome is the shared renderer's
// output, so the result-size cap's cut is compared there, while never-rendered flags such as a body's wholeText are
// compared in the canonical and JSON parts). Its
// worlds are constructed, not real provider behaviour: they generate no real oversized Graph body, no header value near
// 2 MiB, no concurrent tool calls on one isolate and not the tool layer's choice of account, and what real Graph ids and
// paging links look like is unknown (no live account may be used). Two references are restated here independently of the
// connector (expectedRebuild, indexForm); the route checker that refusals are judged by is the REAL one (realChecker),
// compiled and bound exactly as a linked call does it.
import { vi } from 'vitest';
import { parseConfig } from '../../../src/core/config';
import type { AppDeps, ServiceContext } from '../../../src/core/context';
import { createEgress, type Egress, type LinkedHttpRequest } from '../../../src/core/egress';
import { BridgeError, toToolError } from '../../../src/core/errors';
import { decodeM365MessageId, encodeCursor, encodeGmailMessageId, encodeM365MessageId, queryHash } from '../../../src/core/ids';
import type { MailSearchQuery, ReadMailService } from '../../../src/core/services';
import { checkedEgress, OBSERVATION_CODES, type CheckerSource } from '../../../src/gateway/checked-egress';
import { linkedAccountFor, openVault, statusError } from '../../../src/gateway/oauth/access';
import { LINK_PROVIDER_OF } from '../../../src/gateway/oauth/providers';
import { openToken, sealToken } from '../../../src/gateway/oauth/seal';
import type { ConnectorManifestDecl } from '../../../src/gateway/contract';
import { CONNECTOR_DECLS } from '../../../src/gateway/registry';
import { bindSettings, checkHost, checkRequest, compileManifest, type BoundChecker, type CheckResult } from '../../../src/gateway/routes';
import { forgetLinkedAccessTokens } from '../../../src/linked/access';
import * as liveGmail from '../../../src/linked/gmail';
import * as liveGraph from '../../../src/linked/graph';
import { renderError, renderSuccess } from '../../../src/mcp/render';
import { idRefusal, longCursorRefusal, resetToolSideCalls, schemaRefusal, toolLinkedService, toolSideCalls, TOOL_SIDE, type ToolSideCall } from '../gateway/tool-sides';
import { searchArgs, searchHashInput } from '../../../src/protocols/mailrest/common';
import {
  attachmentsPath, childFoldersBase, folderGetPath, folderPagePath, folderUrlPart, messageFullPath, messageMetaPath, messageRawPath, searchPath,
} from '../../../src/protocols/mailrest/graph';
import { FakeState } from '../../fakes/fake-state';
import { GMAIL_ADDRESS, GMAIL_CLIENT, GMAIL_SECRET, LINKED_ENV, M365_ADDRESS, M365_CLIENT, M365_SECRET, rawMessage } from '../../fakes/fake-linked';
import { captureLogger, noNetworkConnect, testEnv } from '../../fakes/test-deps';
import { HOSTILE_ORIGINAL, LATIN1, MULTIPART_ALTERNATIVE, NESTED_MIXED } from '../../fixtures/mail/mime/messages';
import * as NL from '../../fixtures/mail/mime/newsletters';
import { manyAttachments } from '../../fixtures/mail/service/originals';
import * as oracleGmail from '../../oracle/linked-gmail-head';
import * as oracleGraph from '../../oracle/linked-graph-head';

// =====================================================================================================================
// Constants, randomness, canonical forms

/** The seeds of the random generator (the FULL budget runs each in a process of its own; the default the first two). */
export const SEEDS: readonly number[] = [0x11ced001, 0x11ced002, 0x11ced003, 0x11ced004, 0x11ced005, 0x11ced006];
/** Base cases per chunk and chunks per seed of the FULL budget (each base case then runs its fault variants). */
export const FULL_CASES_PER_CHUNK = 300;
export const FULL_CHUNKS_PER_SEED = 10;
const T0 = Date.UTC(2026, 10, 14, 12, 0, 0);
export const CID = 'cid-linked-diff-01';
const NONCE = 'nonce-linked-diff-0001';
const enc = encodeURIComponent;
const ch = (...cps: number[]): string => String.fromCodePoint(...cps);
const te = new TextEncoder();

export interface Rng { next(): number; int(lo: number, hi: number): number; pick<T>(a: readonly T[]): T; chance(p: number): boolean }
export function rng(seed: number): Rng {
  let s = seed >>> 0;
  const next = (): number => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  return { next, int: (lo, hi) => lo + Math.floor(next() * (hi - lo + 1)), pick: (a) => a[Math.floor(next() * a.length)]!, chance: (p) => next() < p };
}

function hashBytes(b: Uint8Array): string {
  let h1 = 0x811c9dc5;
  let h2 = 7;
  for (let i = 0; i < b.length; i++) { h1 = Math.imul(h1 ^ b[i]!, 0x01000193) >>> 0; h2 = (Math.imul(h2, 31) + b[i]!) >>> 0; }
  return `${b.length}:${h1.toString(16)}:${h2.toString(16)}`;
}
function hashStr(s: string): string { return s.length <= 4000 ? JSON.stringify(s) : `str<${hashBytes(te.encode(s))}>`; }

export function canon(v: unknown, seen: Set<unknown> = new Set()): string {
  if (v === null) return 'null';
  if (v === undefined) return 'undefined';
  const t = typeof v;
  if (t === 'string') return hashStr(v as string);
  if (t === 'number') return Object.is(v, -0) ? '-0' : String(v);
  if (t === 'boolean' || t === 'bigint') return String(v);
  if (t === 'function') return 'fn';
  if (t === 'symbol') return String(v);
  if (v instanceof Uint8Array) return `u8<${hashBytes(v)}>`;
  if (seen.has(v)) return '<cycle>';
  seen.add(v);
  let out: string;
  if (Array.isArray(v)) out = `[${v.map((x) => canon(x, seen)).join(',')}]`;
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
// Sides

export type Provider = 'm365' | 'gmail';
export type Tool = 'list' | 'search' | 'get' | 'attachment';
export const TOOLS: readonly Tool[] = ['list', 'search', 'get', 'attachment'];
export const PROVIDERS: readonly Provider[] = ['m365', 'gmail'];
export type ServiceFactory = (deps: AppDeps, sctx: ServiceContext) => ReadMailService;
export interface Side { readonly name: string; readonly m365: ServiceFactory; readonly gmail: ServiceFactory }
export const ORACLE_SIDE: Side = { name: 'oracle', m365: oracleGraph.createGraphMailService, gmail: oracleGmail.createGmailMailService };
export const LIVE_SIDE: Side = { name: 'live', m365: liveGraph.createGraphMailService, gmail: liveGmail.createGmailMailService };
/** The same new code driven through the tool core (test/unit/gateway/tool-sides.ts: mail_list_folders, mail_search, mail_get and
 *  mail_get_attachment with `account` set, over each run's own deps and context). */
export const TOOL_LIVE_SIDE: Side = {
  name: 'live-tool',
  m365: (deps, sctx) => toolLinkedService('m365', deps, sctx, () => liveGraph.createGraphMailService(deps, sctx)),
  gmail: (deps, sctx) => toolLinkedService('gmail', deps, sctx, () => liveGmail.createGmailMailService(deps, sctx)),
};
/** The new side a comparison runs: LIVE_SIDE (the default), or TOOL_LIVE_SIDE with VITE_DIFF_SIDE=tool. */
export const NEW_SIDE: Side = TOOL_SIDE ? TOOL_LIVE_SIDE : LIVE_SIDE;
const TOOL_NAME: Readonly<Record<Tool, string>> = { list: 'mail_list_folders', search: 'mail_search', get: 'mail_get', attachment: 'mail_get_attachment' };

// =====================================================================================================================
// Faults

export type ReqFaultKind = 's400' | 's401' | 's403' | 's404' | 's410' | 's413' | 's429' | 's429ra' | 's500' | 's503' | 's503ra' | 's503x2'
  | 'a401x2' | 'revoke' | 'grant-other' | 'malformed' | 'array' | 'badutf8' | 'empty' | 'oversize' | 'redirect' | 'network' | 'timeout'
  | 'slow' | 'slowdeadline' | 'deadline';
export const REQ_FAULTS: readonly ReqFaultKind[] = ['s400', 's401', 's403', 's404', 's410', 's413', 's429', 's429ra', 's500', 's503', 's503ra',
  's503x2', 'a401x2', 'revoke', 'grant-other', 'malformed', 'array', 'badutf8', 'empty', 'oversize', 'redirect', 'network', 'timeout', 'slow',
  'slowdeadline', 'deadline'];
export type StateFaultKind = 'error' | 'missing' | 'type' | 'null';
export const STATE_FAULTS: readonly StateFaultKind[] = ['error', 'missing', 'type', 'null'];
/**
 * At most one request fault and one storage fault. A request fault is placed by its position in side A's run (`at`); on
 * side B it fires on the SAME LOGICAL REQUEST (`key`, taken from side A's run: the request's identity and which
 * occurrence of that identity it was), so a request B legitimately leaves out or reorders does not move the fault onto
 * another request. Without `key` (side A, and the teeth) it fires at `at`; `key` 'none' never fires.
 */
export interface Faults {
  req: { at: number; kind: ReqFaultKind; key?: FaultKey | 'none' } | null;
  state: { at: number; kind: StateFaultKind } | null;
}
/** A request's identity (token requests: the token target; API requests: target and path, a D-R3 rebuild read as the
 *  link it rebuilds) and its occurrence among the run's requests of that identity (1 = the first). */
export interface FaultKey { readonly id: string; readonly occurrence: number }
export const NO_FAULTS: Faults = { req: null, state: null };
export function faultLabel(f: Faults): string {
  const p: string[] = [];
  if (f.req !== null) p.push(`req@${f.req.at}:${f.req.kind}`);
  if (f.state !== null) p.push(`state@${f.state.at}:${f.state.kind}`);
  return p.join(',') || 'none';
}

// =====================================================================================================================
// World specifications (plain data; a case holds one, each run builds its runtime afresh)

export type LinkStyle = 'skiptoken' | 'pct24' | 'dollar' | 'skip' | 'paren' | 'semicolon' | 'both' | 'notoken' | 'offhost' | 'http' | 'garbage'
  | 'otheruser' | 'port' | 'upper' | 'nonstring' | 'emptytoken' | 'badskip';
export const LINK_STYLES: readonly LinkStyle[] = ['skiptoken', 'pct24', 'dollar', 'skip', 'paren', 'semicolon', 'both', 'notoken', 'offhost', 'http',
  'garbage', 'otheruser', 'port', 'upper', 'nonstring', 'emptytoken', 'badskip'];
type SearchNext = 'none' | 'skiptoken' | 'skip' | 'long' | 'weird' | 'offhost';
type WkSpec = { id: string; displayName: unknown } | 'absent' | 'malformed' | 's500';

export interface GFolder { id: string; name: unknown; total: unknown; unread: unknown; childClaim: unknown; kids: GFolder[] }
export interface GMsg {
  id: string; folder: string; item: Record<string, unknown>; parent: unknown; size: unknown; raw: string | null;
  full: Record<string, unknown>; atts: unknown[]; parentMode: 'ok' | 's404' | 'malformed';
}
export interface GraphWorld {
  kind: 'graph'; roots: GFolder[]; pageSize: number; linkStyles: LinkStyle[]; wk: Record<string, WkSpec>; msgs: GMsg[]; searchNext: SearchNext;
}
export interface GLabel { id: unknown; name: unknown; type: unknown; total: unknown; unread: unknown; countMode: 'ok' | 'absent' | 'malformed' | 's500' }
export interface GmMsg {
  id: string; present: boolean; labelIds: unknown; internalDate: unknown; sizeEstimate: unknown; snippet: unknown; mimeType: unknown;
  headers: unknown; raw: unknown; full: unknown;
}
export interface GmailWorld { kind: 'gmail'; labels: GLabel[]; msgs: GmMsg[]; junkIds: unknown[]; nextStyle: 'ok' | 'bad' | 'long' | 'none' }
export type WorldSpec = GraphWorld | GmailWorld;

export type LinkKind = 'ok' | 'none' | 'otheraddress' | 'excess' | 'otherkey' | 'otherprovider';
export type TokenKind = 'cold' | 'warm' | 'short';

export interface CaseSpec {
  readonly label: string;
  readonly provider: Provider;
  readonly tool: Tool;
  readonly sub: string;
  readonly world: WorldSpec;
  readonly link: LinkKind;
  readonly token: TokenKind;
  readonly rotate: boolean;
  readonly env: Record<string, string>;
  readonly budgetMs: number;
  readonly randSeed: number;
  /** The search folder argument (class D-PROTO-NAME), or null. */
  readonly folderArg: unknown;
  /** The world holds a value the mail data model refuses (class D-OUTPUT-INVALID). */
  readonly overCap: boolean;
  /** The message id argument of a get or attachment case (D-REFUSED before the token proves its target from it). */
  readonly idArg?: unknown;
  /** The cursor argument of a search case's first page (likewise: its page token can make the target refusable). */
  readonly cursorArg?: unknown;
  /** A search case's query (its first page): D-REFUSED before the token builds the page request from it. */
  readonly searchQuery?: Readonly<Record<string, unknown>>;
  readonly call: (svc: ReadMailService) => Promise<[Tool, unknown][]>;
}

const WK_NAMES = ['inbox', 'sentitems', 'drafts', 'deleteditems', 'junkemail', 'archive'] as const;
const FOLDER_SELECT = '$select=id,displayName,totalItemCount,unreadItemCount,childFolderCount';
const GRAPH = 'https://graph.microsoft.com';

/** A Graph id as the old code and the `id:` container local accept one: 1 to 512 printable ASCII characters. */
export const GRAPH_ID_FORM = /^[!-~]{1,512}$/;
/** The `ix:` container local of a Graph folder id outside GRAPH_ID_FORM (docs/GATEWAY-CONTRACTS.md C§21.3, A-M12),
 *  restated here independently of the connector: `ix:` and the base64url (no padding) of the id's UTF-8, when the id has
 *  a faithful UTF-8 form (no lone surrogate); null otherwise. It is a container local only when at most 1,000 characters
 *  long (indexable), so ids of 748 UTF-8 bytes and more have none. */
export function indexForm(id: string): string | null {
  try {
    encodeURIComponent(id);
  } catch {
    return null;
  }
  return `ix:${b64u(id)}`;
}
/** True when a Graph folder id can form the `ix:` container local (at most 1,000 characters). */
function indexable(id: string): boolean {
  const ix = indexForm(id);
  return ix !== null && ix.length <= 1000;
}

/** The level base the old and the new code list a level under (root, or one folder's children). */
export function levelBase(parentId: string | null): string {
  return parentId === null ? '/v1.0/me/mailFolders' : `/v1.0/me/mailFolders/${enc(parentId)}/childFolders`;
}
/** Today's nextPath: the link's pathname+search when it is https on graph.microsoft.com, else null. */
export function verbatimPath(link: unknown): string | null {
  if (typeof link !== 'string') return null;
  try {
    const u = new URL(link);
    return u.protocol === 'https:' && u.hostname === 'graph.microsoft.com' ? u.pathname + u.search : null;
  } catch {
    return null;
  }
}
/** The next page of a folder level as the new code builds it (docs/GATEWAY-CONTRACTS.md C§21.9, class D-R3; restated here, independently
 *  of the connector's rebuiltPagePath): on OUR base, from the link's first $skiptoken, else from a $skip of 1 to 6 digits
 *  without a leading zero; null when the link is not https on graph.microsoft.com or yields neither. */
export function expectedRebuild(base: string, link: unknown): string | null {
  if (verbatimPath(link) === null) return null;
  const q = new URL(link as string).searchParams;
  const st = q.get('$skiptoken');
  if (st !== null) return `${base}?${FOLDER_SELECT}&$top=100&$skiptoken=${enc(st)}`;
  const sk = q.get('$skip');
  return sk !== null && /^[1-9]\d{0,5}$/.test(sk) ? `${base}?${FOLDER_SELECT}&$top=100&$skip=${sk}` : null;
}

/**
 * A folder-listing link as the new code reads it: the one transformation behind D-R3's rebuilt run. Its exact rebuild on
 * the level's base, as a link (`https://graph.microsoft.com` + expectedRebuild), or null (no link: the level ends there)
 * when it yields no token. So a link on another path or with another spelling of the host becomes its rebuild, a link
 * off graph.microsoft.com, over http, unparsable or with neither token becomes no link, and a link already in the
 * rebuilt form is unchanged.
 */
export function linkAsNewCodeReadsIt(base: string, link: unknown): string | null {
  const rebuilt = expectedRebuild(base, link);
  return rebuilt === null ? null : `${GRAPH}${rebuilt}`;
}

function pageLink(style: LinkStyle, base: string, parentId: string | null, lvl: string, offset: number): unknown {
  const tok = `L${lvl}o${offset}`;
  switch (style) {
    case 'skiptoken': return `${GRAPH}${base}?%24select=id&%24top=100&%24skiptoken=${enc(`${tok}+x=`)}`;
    case 'pct24': return `${GRAPH}${base}?%24skiptoken=${tok}`;
    case 'dollar': return `${GRAPH}${base}?$top=100&$skiptoken=${tok}`;
    case 'skip': return `${GRAPH}${base}?$skip=${offset}`;
    case 'paren': return parentId === null ? `${GRAPH}${base}?$skiptoken=${tok}` : `${GRAPH}/v1.0/me/mailFolders('${parentId}')/childFolders?$skiptoken=${tok}`;
    case 'semicolon': return `${GRAPH}${base}?$skiptoken=${tok};b=c`;
    case 'both': return `${GRAPH}${base}?$skiptoken=${tok}&$skip=5`;
    case 'notoken': return `${GRAPH}${base}?$top=100`;
    case 'offhost': return `https://evil.example${base}?$skiptoken=${tok}`;
    case 'http': return `http://graph.microsoft.com${base}?$skiptoken=${tok}`;
    case 'garbage': return 'not a url';
    case 'otheruser': return `${GRAPH}/v1.0/users/victim/mailFolders?$skiptoken=${tok}`;
    case 'port': return `https://graph.microsoft.com:444${base}?$skiptoken=${tok}`;
    case 'upper': return `https://GRAPH.microsoft.com${base}?$skiptoken=${tok}`;
    case 'nonstring': return 7;
    case 'emptytoken': return `${GRAPH}${base}?$skiptoken=`;
    default: return `${GRAPH}${base}?$skip=0${offset}`;
  }
}

// =====================================================================================================================
// The world runtime

interface Clock { t: number }
/** A folder a listing leaves out, as today's listing shows it. */
export interface SkippedFolder { readonly name: string; readonly messages: number | null; readonly unseen: number | null }
/** A count as today's listing shows it (folderOf: a non-negative integer, else null). */
const countOf = (x: unknown): number | null => (typeof x === 'number' && Number.isInteger(x) && x >= 0 ? x : null);
interface TokenState { refresh: string; issued: Set<string>; counter: number; refreshes: number; rotate: boolean; ttl: number }
export interface ServedLink { base: string; link: unknown }
const CHUNK = new Uint8Array(65_536);

function jsonRes(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...headers } });
}
function bytesRes(status: number, b: Uint8Array | string, type = 'application/json'): Response {
  return new Response(b, { status, headers: { 'Content-Type': type } });
}
function errBody(status: number): Response {
  return jsonRes(status, { error: { code: `E${status}`, message: 'upstream-canary-text 7Hq' } });
}
function oversize(limit: number): Response {
  let sent = 0;
  return new Response(new ReadableStream<Uint8Array>({
    pull(c) { if (sent > limit) { c.close(); return; } c.enqueue(CHUNK.slice()); sent += CHUNK.byteLength; },
  }), { status: 200, headers: { 'Content-Type': 'application/json' } });
}

class World {
  readonly p: Provider;
  readonly tokens: TokenState;
  n = 0;
  recording = true;
  faultsOn = true;
  readonly wire: string[] = [];
  fired: string | null = null;
  readonly served: ServedLink[] = [];
  readonly odd: string[] = [];
  /** The paths of the odd folders whose ids cannot form an `ix:` container id (the ones a listing leaves out). */
  readonly skipped: string[] = [];
  /** Those folders as today's listing shows them (path and counts), one entry per folder. */
  readonly skippedFolders: SkippedFolder[] = [];
  lastTimer: { fn: () => void; ms: number } | null = null;
  deadlineAt = 0;
  abort: () => void = () => undefined;
  private readonly folders = new Map<string, GFolder>();
  private readonly levels: { parent: string | null; kids: GFolder[] }[] = [];
  /** A fault that also answers the faulted request's NEXT attempt (its resend: the same URL), whatever its position: keyed
   *  on position+1 it would answer whichever request came next, which a declared difference can change. */
  private stuck: { url: string; kind: ReqFaultKind } | null = null;
  /** Requests seen per identity (FaultKey.id), and the key of the request the fault fired on. */
  private readonly seen = new Map<string, number>();
  faultKey: FaultKey | null = null;

  /** A request's identity for fault placement: the token target, or target and path with a D-R3 rebuild of a link this
   *  world served read as that link's own path (the spelling side A sends). */
  private identity(urlStr: string, url: URL, isToken: boolean): string {
    if (isToken) return `token ${url.hostname}`;
    const path = urlStr.slice(`${url.protocol}//${url.host}`.length);
    const link = this.served.find((l) => typeof l.link === 'string' && expectedRebuild(l.base, l.link) === path);
    const vp = link === undefined ? null : verbatimPath(link.link);
    return `${url.hostname} ${vp ?? path}`;
  }

  /**
   * `normalized`: every folder-listing link is served the way the new code reads it: its exact rebuild on the level's
   * base (expectedRebuild), or no link at all where it yields no token (the level ends). Served links are still recorded
   * as styled, so a request keeps its logical identity (a rebuild is read as the link it rebuilds). The old code over
   * such a world is the counterfactual run of class D-R3: what the old code does when it reads links as the new code does.
   */
  constructor(readonly c: CaseSpec, readonly clock: Clock, readonly faults: Faults, readonly normalized = false) {
    this.p = c.provider;
    this.tokens = { refresh: `${c.provider}-refresh-0001`, issued: new Set(), counter: 0, refreshes: 0, rotate: c.rotate, ttl: c.token === 'short' ? 100 : 3599 };
    if (c.world.kind === 'graph') {
      this.levels.push({ parent: null, kids: c.world.roots });
      // A listed folder's path as today's allFolders spells it: `prefix === '' ? name : prefix/name` (a child of an
      // empty-named folder is its own name); a folder whose name is not a string is not listed and nothing under it is
      // walked (no path below it).
      const walk = (fs: GFolder[], prefix: string | null): void => {
        for (const f of fs) {
          const path = prefix === null || typeof f.name !== 'string' ? null : prefix === '' ? f.name : `${prefix}/${f.name}`;
          this.folders.set(f.id, f);
          this.levels.push({ parent: f.id, kids: f.kids });
          if (!/^[!-~]{1,512}$/.test(f.id) && path !== null) {
            this.odd.push(path);
            if (!indexable(f.id)) {
              this.skipped.push(path);
              this.skippedFolders.push({ name: path, messages: countOf(f.total), unseen: countOf(f.unread) });
            }
          }
          walk(f.kids, path);
        }
      };
      walk(c.world.roots, '');
    }
  }

  tokenOrdinal(tok: string): string {
    const m = /^(?:m365|gmail)-access-(\d{6})$/.exec(tok);
    return m === null ? `?${hashBytes(te.encode(tok))}` : `#${Number(m[1])}`;
  }

  private issue(): string {
    const t = this.tokens;
    t.counter++;
    const tok = `${this.p}-access-${String(t.counter).padStart(6, '0')}`;
    t.issued.add(tok);
    return tok;
  }

  readonly fetch: typeof fetch = async (input, init) => {
    const timer = this.lastTimer;
    const urlStr = input instanceof Request ? input.url : String(input);
    const method = init?.method ?? 'GET';
    const headers = new Headers(init?.headers);
    const body = typeof init?.body === 'string' ? init.body : '';
    const index = this.n;
    if (this.recording) {
      this.n++;
      const hs = [...headers].map(([k, v]) => (k === 'authorization' ? `${k}=Bearer ${this.tokenOrdinal(v.replace(/^Bearer /, ''))}` : `${k}=${v}`)).join(' ');
      this.wire.push(`${method} ${urlStr} [${hs}] body=${body}`);
    }
    const url = new URL(urlStr);
    const isToken = url.hostname === 'login.microsoftonline.com' || url.hostname === 'oauth2.googleapis.com';
    let kind: ReqFaultKind | null = null;
    if (this.faultsOn && this.recording) {
      const id = this.identity(urlStr, url, isToken);
      const occurrence = (this.seen.get(id) ?? 0) + 1;
      this.seen.set(id, occurrence);
      const f = this.faults.req;
      const fires = f !== null && this.faultKey === null && (f.key === undefined ? f.at === index
        : f.key !== 'none' && f.key.id === id && f.key.occurrence === occurrence);
      if (fires) {
        kind = f.kind;
        this.faultKey = { id, occurrence };
        this.fired = `${kind}:${isToken ? 'token' : 'api'}`;
        if (kind === 's503x2' || kind === 'a401x2') this.stuck = { url: urlStr, kind };
      } else if (this.stuck !== null && this.stuck.url === urlStr) {
        kind = this.stuck.kind;
        this.stuck = null;
      }
    }
    switch (kind) {
      case 'network': throw new TypeError('fetch failed');
      case 'timeout':
        if (timer !== null) { this.clock.t += timer.ms; timer.fn(); }
        throw new DOMException('The operation was aborted.', 'AbortError');
      case 'redirect': return new Response(null, { status: 302, headers: { Location: 'https://evil.example/x' } });
      case 'slow': this.clock.t += 6_000; kind = null; break;
      case 'slowdeadline': this.clock.t = Math.max(this.clock.t, this.deadlineAt - 400); kind = null; break;
      case 'deadline': this.clock.t = Math.max(this.clock.t, this.deadlineAt + 1); this.abort(); kind = null; break;
      case 'revoke': this.tokens.issued.clear(); kind = null; break;
      default: break;
    }
    if (isToken) return this.tokenEndpoint(new URLSearchParams(body), kind);
    if (kind !== null) {
      const r = this.faultResponse(kind, url, this.faults.req?.at ?? index);
      if (r !== null) return r;
    }
    const bearer = /^Bearer (.+)$/.exec(headers.get('Authorization') ?? '')?.[1];
    if (bearer === undefined || !this.tokens.issued.has(bearer)) {
      return jsonRes(401, { error: { code: 'InvalidAuthenticationToken' } }, { 'WWW-Authenticate': 'Bearer error="invalid_token"', 'Set-Cookie': 'x=1' });
    }
    return this.c.world.kind === 'graph' ? this.graph(url, this.c.world) : this.gmail(url, this.c.world);
  };

  private faultResponse(kind: ReqFaultKind, url: URL, at: number): Response | null {
    const m = /^s(\d{3})/.exec(kind);
    if (m !== null) {
      const st = Number(m[1]);
      if (kind === 's429ra' || kind === 's503ra') {
        // Keyed on the fault's own position in side A's run (Faults.req.at), never on its path text or side B's position:
        // a declared difference (D-R3) spells the same logical request differently, and the world must answer it the
        // same way on both sides.
        const ra = ['7', ' 30 ', '99999999', 'Wed, 21 Oct 2015 07:28:00 GMT', '0'][at % 5]!;
        return jsonRes(st, { error: { code: 'Throttled' } }, { 'Retry-After': ra });
      }
      return errBody(st);
    }
    switch (kind) {
      case 'a401x2': return jsonRes(401, { error: { code: 'InvalidAuthenticationToken' } });
      case 'grant-other': return errBody(400);
      case 'malformed': return bytesRes(200, '{"value": [');
      case 'array': return bytesRes(200, '[]');
      case 'badutf8': return bytesRes(200, Uint8Array.from([0x7b, 0x22, 0x76, 0x22, 0x3a, 0x22, 0xff, 0xfe, 0x22, 0x7d]));
      case 'empty': return bytesRes(200, '{}');
      case 'oversize': return oversize(this.limitFor(url));
      default: return null;
    }
  }

  private limitFor(url: URL): number {
    if (url.pathname.endsWith('/$value')) return 4_194_304;
    const f = url.searchParams.get('format');
    if (f === 'raw' || f === 'full') return 6_291_456;
    return 2_097_152;
  }

  private tokenEndpoint(form: URLSearchParams, kind: ReqFaultKind | null): Response {
    const t = this.tokens;
    const creds = this.p === 'm365' ? [M365_CLIENT, M365_SECRET] : [GMAIL_CLIENT, GMAIL_SECRET];
    if (form.get('client_id') !== creds[0] || form.get('client_secret') !== creds[1]) return jsonRes(401, { error: 'invalid_client' });
    switch (kind) {
      case 's400': return jsonRes(400, { error: 'invalid_grant', error_description: 'AADSTS70008 canary' });
      case 's401': case 'a401x2': return jsonRes(401, { error: 'invalid_client' });
      case 'grant-other': return jsonRes(400, { error: 'temporarily_weird' });
      case 'malformed': return bytesRes(200, 'not json');
      case 'empty': case 'array': return jsonRes(200, {});
      case 'badutf8': return jsonRes(200, { access_token: 'short', expires_in: 3599 });
      case 'oversize': return oversize(65_536);
      case 's503ra': case 's429ra': return jsonRes(kind === 's429ra' ? 429 : 503, { error: 'busy' }, { 'Retry-After': '5' });
      default:
        if (kind !== null && /^s\d{3}/.test(kind)) return jsonRes(Number(kind.slice(1, 4)), { error: 'server_error' });
    }
    if (form.get('grant_type') !== 'refresh_token' || form.get('refresh_token') !== t.refresh) return jsonRes(400, { error: 'invalid_grant' });
    t.refreshes++;
    const out: Record<string, unknown> = { access_token: this.issue(), expires_in: t.ttl, scope: 'x', token_type: 'Bearer' };
    if (t.rotate) { t.refresh = `${this.p}-refresh-${String(t.refreshes + 1).padStart(4, '0')}`; out.refresh_token = t.refresh; }
    return jsonRes(200, out);
  }

  // ----- Graph -----

  private segs(url: URL): string[] | null {
    try { return url.pathname.split('/').slice(1).map((s) => decodeURIComponent(s)); } catch { return null; }
  }

  private graph(url: URL, w: GraphWorld): Response {
    let decoded: string;
    try { decoded = decodeURIComponent(url.pathname); } catch { decoded = ''; }
    const paren = /^\/v1\.0\/me\/mailFolders\('([^']*)'\)\/childFolders$/.exec(decoded);
    if (paren !== null) return this.listing(url, w, paren[1]!);
    const s = this.segs(url);
    if (s === null || s[0] !== 'v1.0' || s[1] !== 'me') return errBody(400);
    if (s[2] === 'mailFolders') {
      if (s.length === 3) return this.listing(url, w, null);
      const id = s[3]!;
      if (s.length === 5 && s[4] === 'childFolders') return this.listing(url, w, id);
      if (s.length === 5 && s[4] === 'messages') return this.messageList(url, w, id);
      if (s.length !== 4) return errBody(404);
      if ((WK_NAMES as readonly string[]).includes(id) && !this.folders.has(id)) {
        const wk = w.wk[id] ?? 'absent';
        if (wk === 'absent') return errBody(404);
        if (wk === 'malformed') return bytesRes(200, '{"id":');
        if (wk === 's500') return errBody(500);
        return jsonRes(200, { id: wk.id, displayName: wk.displayName });
      }
      const f = this.folders.get(id);
      if (f === undefined) return errBody(404);
      const pm = w.msgs.find((m) => m.parent === id)?.parentMode ?? 'ok';
      if (pm === 's404') return errBody(404);
      if (pm === 'malformed') return bytesRes(200, 'x');
      return jsonRes(200, { id, displayName: f.name });
    }
    if (s[2] === 'messages' && s.length >= 4) {
      const m = w.msgs.find((x) => x.id === s[3]);
      if (m === undefined) return errBody(404);
      if (s.length === 5 && s[4] === '$value') return m.raw === null ? errBody(404) : bytesRes(200, m.raw, 'message/rfc822');
      if (s.length === 5 && s[4] === 'attachments') return jsonRes(200, { value: m.atts });
      if (s.length !== 4) return errBody(404);
      if ((url.searchParams.get('$select') ?? '').includes('internetMessageHeaders')) return jsonRes(200, m.full);
      const meta: Record<string, unknown> = { id: m.id, parentFolderId: m.parent, receivedDateTime: m.item.receivedDateTime, isRead: m.item.isRead, isDraft: m.item.isDraft, flag: m.item.flag };
      if (m.size !== undefined) meta.singleValueExtendedProperties = m.size;
      return jsonRes(200, meta);
    }
    return errBody(404);
  }

  private listing(url: URL, w: GraphWorld, parentId: string | null): Response {
    const lvlIdx = parentId === null ? 0 : this.levels.findIndex((l) => l.parent === parentId);
    if (lvlIdx < 0) return errBody(404);
    const level = this.levels[lvlIdx]!;
    const q = url.searchParams;
    let offset = 0;
    const st = q.get('$skiptoken');
    const tm = st === null ? null : /^L(\d+)o(\d+)/.exec(st);
    if (tm !== null) offset = Number(tm[2]);
    else if (st === null && q.get('$skip') !== null) offset = Number(q.get('$skip')) || 0;
    const page = level.kids.slice(offset, offset + w.pageSize);
    const body: Record<string, unknown> = {
      value: page.map((f) => ({ id: f.id, displayName: f.name, totalItemCount: f.total, unreadItemCount: f.unread, childFolderCount: f.childClaim })),
    };
    if (offset + w.pageSize < level.kids.length) {
      const pageNo = Math.floor(offset / w.pageSize);
      const style = w.linkStyles[pageNo % w.linkStyles.length] ?? 'skiptoken';
      const base = levelBase(level.parent);
      const link = pageLink(style, base, level.parent, String(lvlIdx), offset + w.pageSize);
      if (!this.normalized) body['@odata.nextLink'] = link;
      else {
        const read = linkAsNewCodeReadsIt(base, link);
        if (read !== null) body['@odata.nextLink'] = read;
      }
      if (this.recording) this.served.push({ base, link });
    }
    return jsonRes(200, body);
  }

  private messageList(url: URL, w: GraphWorld, ref: string): Response {
    const wk = w.wk[ref];
    const id = (WK_NAMES as readonly string[]).includes(ref) ? (typeof wk === 'object' ? wk.id : null) : ref;
    if (id === null || (!this.folders.has(id) && !Object.values(w.wk).some((x) => typeof x === 'object' && x.id === id))) return errBody(404);
    const q = url.searchParams;
    const top = Number(q.get('$top') ?? '10') || 10;
    let offset = 0;
    const st = /^S(\d+)/.exec(q.get('$skiptoken') ?? '');
    if (st !== null) offset = Number(st[1]);
    else if (q.get('$skip') !== null) offset = Number(q.get('$skip')) || 0;
    const all = w.msgs.filter((m) => m.folder === id);
    const page = all.slice(offset, offset + top);
    const body: Record<string, unknown> = { value: page.map((m) => ({ id: m.id, ...m.item, ...(m.size === undefined ? {} : { singleValueExtendedProperties: m.size }) })) };
    const nx = offset + top;
    if (nx < all.length) {
      const b = `${GRAPH}/v1.0/me/mailFolders/${enc(ref)}/messages`;
      switch (w.searchNext) {
        case 'skiptoken': body['@odata.nextLink'] = `${b}?%24skiptoken=S${nx}`; break;
        case 'skip': body['@odata.nextLink'] = `${b}?$skip=${nx}`; break;
        case 'long': body['@odata.nextLink'] = `${b}?$skiptoken=S${nx}${'a'.repeat(4001)}`; break;
        case 'weird': body['@odata.nextLink'] = `${b}?$skiptoken=S${nx}%3C%3E`; break;
        case 'offhost': body['@odata.nextLink'] = `https://evil.example/x?$skiptoken=S${nx}`; break;
        default: break;
      }
    }
    return jsonRes(200, body);
  }

  // ----- Gmail -----

  private gmail(url: URL, w: GmailWorld): Response {
    const s = this.segs(url);
    if (s === null || s.slice(0, 4).join('/') !== 'gmail/v1/users/me') return errBody(400);
    const q = url.searchParams;
    if (s[4] === 'labels' && s.length === 5) {
      return jsonRes(200, { labels: w.labels.map((l) => ({ id: l.id, name: l.name, ...(l.type === undefined ? {} : { type: l.type }) })) });
    }
    if (s[4] === 'labels' && s.length === 6) {
      const l = w.labels.find((x) => x.id === s[5]);
      if (l === undefined || l.countMode === 'absent') return errBody(404);
      if (l.countMode === 'malformed') return bytesRes(200, '[1]');
      if (l.countMode === 's500') return errBody(500);
      return jsonRes(200, { id: l.id, messagesTotal: l.total, messagesUnread: l.unread });
    }
    if (s[4] === 'messages' && s.length === 5) {
      const label = q.get('labelIds');
      const max = Number(q.get('maxResults') ?? '10') || 10;
      const off = Number(/^pg(\d+)$/.exec(q.get('pageToken') ?? '')?.[1] ?? '0');
      const hits = w.msgs.filter((m) => label === null || (Array.isArray(m.labelIds) && m.labelIds.includes(label)));
      const page = hits.slice(off, off + max);
      const body: Record<string, unknown> = { messages: [...page.map((m) => ({ id: m.id, threadId: m.id })), ...w.junkIds.map((id) => ({ id }))], resultSizeEstimate: hits.length };
      if (off + max < hits.length) {
        if (w.nextStyle === 'ok') body.nextPageToken = `pg${off + max}`;
        else if (w.nextStyle === 'bad') body.nextPageToken = `pg.${off + max}`;
        else if (w.nextStyle === 'long') body.nextPageToken = 'x'.repeat(600);
      }
      return jsonRes(200, body);
    }
    if (s[4] === 'messages' && s.length === 6) {
      const m = w.msgs.find((x) => x.id === s[5]);
      if (m === undefined || !m.present) return errBody(404);
      const fmt = q.get('format');
      const base: Record<string, unknown> = { id: m.id, threadId: m.id, labelIds: m.labelIds, internalDate: m.internalDate, sizeEstimate: m.sizeEstimate };
      if (fmt === 'metadata') return jsonRes(200, { ...base, snippet: m.snippet, payload: { mimeType: m.mimeType, headers: m.headers } });
      if (fmt === 'minimal') return jsonRes(200, base);
      if (fmt === 'raw') return jsonRes(200, { ...base, raw: m.raw });
      if (fmt === 'full') return jsonRes(200, { ...base, payload: m.full });
      return errBody(400);
    }
    return errBody(404);
  }
}

// =====================================================================================================================
// The recording state and egress

function recordingState(fake: FakeState, calls: string[], fault: Faults['state'], onFire: (k: StateFaultKind) => void): FakeState {
  let n = 0;
  return new Proxy(fake, {
    get(t, p) {
      const v: unknown = Reflect.get(t, p, t);
      if (typeof v !== 'function' || typeof p !== 'string' || p === 'constructor') return v;
      return (...args: unknown[]) => {
        const i = n++;
        calls.push(`${p}(${canon(args)})`);
        if (fault !== null && fault.at === i) {
          onFire(fault.kind);
          if (fault.kind === 'error') return Promise.reject(new Error('fake-state: injected failure'));
          if (fault.kind === 'missing') return Promise.reject(new BridgeError('internal', { reason: 'state_method_missing' }));
          if (fault.kind === 'type') return Promise.reject(new TypeError(`The RPC receiver does not implement "${p}".`));
          return Promise.resolve(p === 'linkRotate' ? false : null);
        }
        return (v as (...a: unknown[]) => unknown).apply(t, args);
      };
    },
  });
}

interface EgressRec { line: string; result: string }
/** Requests in flight (now, at most), the first failed one (by completion), and the order in which requests settled. */
interface Flight { now: number; max: number; firstFailure: number; done: number[] }

function recordingEgress(real: Egress, out: EgressRec[], world: World, flight: Flight): Egress {
  return {
    openTcp: real.openTcp,
    davFetch: real.davFetch,
    linkedFetch: (req: LinkedHttpRequest) => {
      const i = out.length;
      const form = req.form === undefined ? '' : ` form=${Object.entries(req.form).map(([k, v]) => `${k}:${v}`).join('&')}`;
      const e: EgressRec = {
        line: `${req.target} ${req.path}${req.bearer === undefined ? '' : ` bearer=${world.tokenOrdinal(req.bearer)}`}${form} t=${req.timeoutMs} max=${req.maxResponseBytes}`,
        result: 'pending',
      };
      out.push(e);
      flight.now++;
      flight.max = Math.max(flight.max, flight.now);
      const fail = (): void => { if (flight.firstFailure < 0) flight.firstFailure = i; };
      return real.linkedFetch(req).then((res) => {
        flight.now--;
        flight.done.push(i);
        e.result = `${res.status}:${hashBytes(res.bytes)}`;
        if (res.status < 200 || res.status > 299) fail();
        return res;
      }, (err: unknown) => {
        flight.now--;
        flight.done.push(i);
        e.result = `err ${canon(err)}`;
        fail();
        throw err;
      });
    },
  };
}

/** A fresh checker source per run: the observe decorator compiles once per source and caps its lines per source, so a
 *  shared one would make a run's lines depend on the runs before it. */
function freshSource(): CheckerSource {
  return { decls: CONNECTOR_DECLS, compileManifest, bindSettings, checkRequest, checkHost };
}

async function seedLink(env: ReturnType<typeof testEnv>, fake: FakeState, c: CaseSpec, w: World): Promise<void> {
  if (c.link === 'none') return;
  const p = c.provider;
  const address = p === 'm365' ? M365_ADDRESS : GMAIL_ADDRESS;
  const provider = c.link === 'otherprovider' ? LINK_PROVIDER_OF[p === 'm365' ? 'gmail' : 'm365'] : LINK_PROVIDER_OF[p];
  const keyEnv = c.link === 'otherkey' ? { ...env, LINKED_TOKEN_KEY: 'another-key-0a1b2c3d4e5f60718293a4b5c6d7e8f9' } : env;
  const sealed = await sealToken(keyEnv, { account: p, provider: LINK_PROVIDER_OF[p], address }, w.tokens.refresh);
  const scopes = p === 'm365' ? ['https://graph.microsoft.com/Mail.Read', 'https://graph.microsoft.com/User.Read'] : ['https://www.googleapis.com/auth/gmail.readonly'];
  if (c.link === 'excess') scopes.push(p === 'm365' ? 'https://graph.microsoft.com/Mail.Send' : 'https://mail.google.com/');
  await fake.linkPut(p, provider, c.link === 'otheraddress' ? 'someone@else.example' : address, sealed, scopes);
}

const PROBE: Readonly<Record<Provider, string>> = { m365: '/v1.0/me/mailFolders/inbox?$select=id,displayName', gmail: '/gmail/v1/users/me/labels/INBOX' };

// =====================================================================================================================
// One run

export interface Rec {
  outcome: string; state: string; egress: string; wire: string; logs: string;
  afterLinks: string; afterTokens: string; afterProbe: string; afterClock: string; draws: string;
  /** Metadata, never compared. */
  egressList: string[]; wireList: string[]; logList: string[]; stateList: string[];
  requests: number; stateCalls: number; fired: string | null; maxInFlight: number; firstFailure: number;
  /** The egress indices in the order their answers (or errors) arrived. */
  completion: number[];
  links: ServedLink[]; odd: string[]; skipped: string[]; skippedFolders: SkippedFolder[];
  /** The logical request the request fault fired on (Faults.key for side B), or null. */
  faultKey: FaultKey | null;
  /** How many requests had settled (Rec.completion) when the call's result was decided: later ones were dangling. */
  settled: number;
  /** How many requests had been issued (Rec.egressList) when the call's result was decided: the requests at these
   *  indices were sent before the call was decided, the later ones after it. */
  issued: number;
  /** The refresh token the stored link row held right after the call (before the probe), opened with the test key; null
   *  when there is no row or it cannot be opened. */
  storedRefresh: string | null;
  /** The refresh token the scripted token endpoint accepted right after the call: the last one it issued (a rotation
   *  supersedes every earlier one). */
  endpointRefresh: string;
  /** Successful refreshes the token endpoint made during the call (the probe's not counted). */
  callRefreshes: number;
  /** The random draws of the call, bytes/uuid/Math.random (the probe's not counted). */
  callDraws: string;
  /** The link rows after the probe without the sealed refresh token and its write time. */
  linkRowsBare: string;
  /** The storage fault that fired in this run (position and kind), or null. */
  stateFault: { readonly at: number; readonly kind: StateFaultKind } | null;
}
export const REC_FIELDS = ['outcome', 'state', 'egress', 'wire', 'logs', 'afterLinks', 'afterTokens', 'afterProbe', 'afterClock', 'draws'] as const;
export type RecField = (typeof REC_FIELDS)[number];

function uuidOf(x: Rng): string {
  const h = (n: number): string => Array.from({ length: n }, () => x.int(0, 15).toString(16)).join('');
  return `${h(8)}-${h(4)}-4${h(3)}-${x.pick(['8', '9', 'a', 'b'])}${h(3)}-${h(12)}`;
}

/** One run of `side` over the case's world, with at most one request fault and one storage fault; `normalizedLinks`:
 *  folder-listing links served as the new code reads them (World `normalized`: the counterfactual run of D-R3). */
export async function runOnce(side: Side, c: CaseSpec, faults: Faults, o: { readonly normalizedLinks?: boolean } = {}): Promise<Rec> {
  forgetLinkedAccessTokens();
  const clock: Clock = { t: T0 };
  const rand = rng(c.randSeed);
  const uuids = rng(c.randSeed ^ 0x2545f491);
  const draws = { bytes: 0, uuid: 0, random: 0 };
  const realSetTimeout = globalThis.setTimeout;
  let world: World | null = null;
  vi.spyOn(Date, 'now').mockImplementation(() => clock.t);
  vi.spyOn(Math, 'random').mockImplementation(() => { draws.random++; return rand.next(); });
  vi.spyOn(crypto, 'getRandomValues').mockImplementation(<T extends ArrayBufferView | null>(a: T): T => {
    if (a !== null) {
      const b = new Uint8Array(a.buffer, a.byteOffset, a.byteLength);
      for (let i = 0; i < b.length; i++) b[i] = rand.int(0, 255);
      draws.bytes += b.length;
    }
    return a;
  });
  vi.spyOn(crypto, 'randomUUID').mockImplementation(() => { draws.uuid++; return uuidOf(uuids) as ReturnType<Crypto['randomUUID']>; });
  vi.spyOn(globalThis, 'setTimeout').mockImplementation(((fn: (...a: unknown[]) => void, ms?: number, ...a: unknown[]) => {
    if (ms === 300) { clock.t += 300; return realSetTimeout(fn, 0, ...a); }
    if (world !== null) world.lastTimer = { fn: () => fn(...a), ms: ms ?? 0 };
    return realSetTimeout(fn, ms, ...a);
  }) as unknown as typeof setTimeout);
  try {
    const env = testEnv({ ...LINKED_ENV, ...c.env });
    const cfg = parseConfig(env);
    const w = new World(c, clock, faults, o.normalizedLinks === true);
    world = w;
    const fake = new FakeState({ now: () => clock.t });
    await seedLink(env, fake, c, w);
    const p = c.provider;
    const quiet = captureLogger();
    const plain = createEgress(env, cfg, { fetch: w.fetch, connect: noNetworkConnect });
    const quietCtx = (): ServiceContext => ({ correlationId: CID, deadlineAt: clock.t + 120_000, signal: new AbortController().signal, log: quiet.log });
    w.recording = false;
    if (c.token !== 'cold' && c.link === 'ok' && cfg.linked[p] !== null) {
      try {
        const api = await openVault({ env, cfg, log: quiet.log, state: fake, egress: plain, now: () => clock.t }, quietCtx(), linkedAccountFor(cfg, p));
        await api.request(PROBE[p]);
      } catch { /* a world that cannot warm stays cold */ }
    }
    w.recording = true;
    fake.calls.length = 0;
    const calls: string[] = [];
    const state = recordingState(fake, calls, faults.state, (k) => { w.fired = `state:${k}`; });
    const { log, lines } = captureLogger();
    const eg: EgressRec[] = [];
    const flight: Flight = { now: 0, max: 0, firstFailure: -1, done: [] };
    const egress = checkedEgress(recordingEgress(plain, eg, w, flight), { log, publicHostname: cfg.hostname, source: freshSource() });
    const ctl = new AbortController();
    w.abort = () => ctl.abort();
    const sctx: ServiceContext = { correlationId: CID, deadlineAt: clock.t + c.budgetMs, signal: ctl.signal, log };
    w.deadlineAt = sctx.deadlineAt;
    const deps: AppDeps = { env, cfg, log, state, egress, now: () => clock.t };
    let outcome: string;
    let settled = 0;
    let issued = 0;
    try {
      const svc = side[p](deps, sctx);
      const results = await c.call(svc);
      settled = flight.done.length;
      issued = eg.length;
      outcome = okOutcome(p, results);
    } catch (e) {
      settled = flight.done.length;
      issued = eg.length;
      outcome = errorOutcome(e);
    }
    // Let requests still in flight (the old code's dangling fan-out) finish, so both sides are recorded completely.
    for (let i = 0; i < 200 && flight.now > 0; i++) await new Promise((res) => realSetTimeout(res, 0));
    await new Promise((res) => realSetTimeout(res, 0));
    const afterClock = `clock=${clock.t}`;
    const callRefreshes = w.tokens.refreshes;
    const endpointRefresh = w.tokens.refresh;
    const callDraws = `${draws.bytes}/${draws.uuid}/${draws.random}`;
    const row = fake.links.get(p);
    let storedRefresh: string | null = null;
    if (row !== undefined) {
      try {
        storedRefresh = await openToken(env, { account: p, provider: LINK_PROVIDER_OF[p], address: p === 'm365' ? M365_ADDRESS : GMAIL_ADDRESS }, row.sealed);
      } catch {
        storedRefresh = null;
      }
    }
    w.faultsOn = false;
    w.recording = false;
    let afterProbe: string;
    try {
      const api = await openVault({ env, cfg, log: quiet.log, state: fake, egress: plain, now: () => clock.t }, quietCtx(), linkedAccountFor(cfg, p));
      const before = w.tokens.refreshes;
      const res = await api.request(PROBE[p]);
      afterProbe = `probe ${res.status} refreshed=${w.tokens.refreshes - before}`;
    } catch (e) {
      afterProbe = `probe err ${canon(e)}`;
    }
    const t = w.tokens;
    return {
      outcome, state: calls.join('\n'), egress: eg.map((x) => `${x.line} => ${x.result}`).join('\n'), wire: w.wire.join('\n'), logs: lines.join('\n'),
      afterLinks: canon([...fake.links.values()]), afterTokens: `refresh=${t.refresh} counter=${t.counter} refreshes=${t.refreshes} issued=${[...t.issued].sort().join(',')}`,
      afterProbe, afterClock, draws: `${draws.bytes}/${draws.uuid}/${draws.random}`,
      egressList: eg.map((x) => `${x.line} => ${x.result}`), wireList: [...w.wire], logList: [...lines], stateList: calls,
      requests: w.n, stateCalls: calls.length, fired: w.fired, maxInFlight: flight.max, firstFailure: flight.firstFailure,
      completion: [...flight.done], links: w.served, odd: w.odd, skipped: w.skipped, skippedFolders: w.skippedFolders, settled,
      faultKey: w.faultKey, issued, storedRefresh, endpointRefresh, callRefreshes, callDraws,
      linkRowsBare: canon([...fake.links.values()].map((x) => { const { sealed: _s, updatedAt: _u, ...rest } = x; return rest; })),
      stateFault: faults.state !== null && (w.fired ?? '').startsWith('state:') ? faults.state : null,
    };
  } finally {
    world = null;
    vi.restoreAllMocks();
  }
}

// =====================================================================================================================
// Log-line predicates

function parsed(l: string): Record<string, unknown> | null {
  try { return JSON.parse(l) as Record<string, unknown>; } catch { return null; }
}
const OBS: ReadonlySet<string> = new Set(OBSERVATION_CODES);
const TOOL_REASONS: ReadonlySet<string> = new Set(Object.values(TOOL_NAME));
const ev = (l: string, f: (o: Record<string, unknown>) => boolean): boolean => { const o = parsed(l); return o !== null && f(o); };
export const LINES = {
  status: (l: string): boolean => ev(l, (o) => o.event === 'upstream' && o.reason === 'status' && (o.upstream === 'graph' || o.upstream === 'gmail') && o.connector === undefined && o.code === undefined),
  ended: (l: string): boolean => ev(l, (o) => o.event === 'upstream' && o.code === 'session_closed' && o.reason === 'ended'),
  refusal: (l: string): boolean => ev(l, (o) => o.event === 'upstream' && (o.code === 'route_refused' || o.code === 'host_refused')),
  deadline: (l: string): boolean => ev(l, (o) => o.event === 'upstream' && o.code === 'upstream_unavailable' && o.reason === 'deadline'),
  decorator: (l: string): boolean => ev(l, (o) => o.event === 'upstream' && (o.connector === 'graph-mail' || o.connector === 'gmail-mail') && OBS.has(String(o.reason))),
  page: (l: string): boolean => ev(l, (o) => o.code === 'page' && o.reason === 'truncated'),
  skip: (l: string): boolean => ev(l, (o) => o.code === 'skip_malformed'),
  toolInternal: (l: string): boolean => ev(l, (o) => o.event === 'internal_error' && TOOL_REASONS.has(String(o.reason))),
  connectorError: (l: string): boolean => ev(l, (o) => o.event === 'internal_error' && o.reason === 'connector_error'),
  outputInvalid: (l: string): boolean => ev(l, (o) => o.reason === 'connector_output_invalid'),
  token: (l: string): boolean => ev(l, (o) => o.event === 'upstream' && (o.upstream === 'm365-token' || o.upstream === 'google-token')
    && ['refreshed', 'rotate_superseded', 'rotate_store_failed'].includes(String(o.reason))),
  /** The vault could not open the stored refresh token (it then answers relink_required without a token request). */
  unseal: (l: string): boolean => ev(l, (o) => o.event === 'upstream' && (o.upstream === 'm365-token' || o.upstream === 'google-token') && o.reason === 'unseal_failed'),
  /** The vault could not read the link from storage (internal_error{reason: 'linked_state'}), for instance on a later page. */
  linkedState: (l: string): boolean => ev(l, (o) => o.event === 'internal_error' && o.reason === 'linked_state'),
  /** A handle refused a request past the per-call request ceiling (limits.requestsPerCall). */
  capped: (l: string): boolean => ev(l, (o) => o.event === 'upstream' && o.reason === 'requests_capped'),
};

/** The outcome text runOnce records for a call whose service calls returned `results` (the tool and value of each). The
 *  service's result is recorded even when the tool renderer refuses it (a result over its size cap), so the comparison
 *  still sees what each side returned. */
export function okOutcome(p: Provider, results: readonly (readonly [Tool, unknown])[]): string {
  let render: string;
  try {
    render = results.map(([tool, v]) => JSON.stringify(
      renderSuccess(TOOL_NAME[tool], tool === 'list' ? { account: p, folders: v } : { account: p, ...(v as object) }, NONCE))).join('\n');
  } catch (e) {
    render = `refused ${canon(e)}`;
  }
  return `ok ${canon(results.map(([, v]) => v))}\njson ${JSON.stringify(results.map(([, v]) => v))}\nrender ${render}`;
}

/** The outcome text runOnce records for a call that threw `e`. */
export function errorOutcome(e: unknown): string {
  return `err ${canon(e)}\nmsg ${e instanceof Error ? `${e.name}:${e.message}` : typeof e}\nbridge ${e instanceof BridgeError}\ntool ${
    JSON.stringify(toToolError(e, CID))}\nrender ${JSON.stringify(renderError(e, CID))}`;
}

// =====================================================================================================================
// The real request checker

/** A provider's declaration compiled and bound exactly as a linked call does it (src/gateway/call-context.ts
 *  linkedWiring): compileManifest over the registry's declaration with the deployment's hostname, then bindSettings with
 *  the empty settings `{}`. Built once per provider: a bound checker is immutable. */
interface RealChecker { readonly checker: BoundChecker; readonly endpoint: string; readonly routes: readonly string[] }
const REAL_CHECKERS = new Map<Provider, RealChecker>();
export function realChecker(p: Provider): RealChecker {
  const known = REAL_CHECKERS.get(p);
  if (known !== undefined) return known;
  const decl = CONNECTOR_DECLS[p === 'm365' ? 'graph-mail' : 'gmail-mail'] as ConnectorManifestDecl;
  const compiled = compileManifest(decl, parseConfig(testEnv(LINKED_ENV)).hostname);
  if (!compiled.ok) throw new Error(`the ${decl.id} declaration does not compile`);
  const bound = bindSettings(compiled.manifest, {});
  if (!bound.ok) throw new Error(`the ${decl.id} declaration does not bind`);
  const ep = (decl.egress.http ?? [])[0]!;
  const made: RealChecker = { checker: bound.checker, endpoint: ep.name, routes: ep.routes.filter((r) => r.method === 'GET').map((r) => r.name) };
  REAL_CHECKERS.set(p, made);
  return made;
}
/** The real checker's answer for `GET <path>` on `route` of the provider's declaration. */
export function checkerAnswer(p: Provider, route: string, path: string): CheckResult {
  const c = realChecker(p);
  return checkRequest(c.checker, c.endpoint, { route, method: 'GET', path });
}
/**
 * The route the new connector names for a request the old code built, read from the request's shape: the old code and
 * the connector build the same paths with the same builders, and an id is percent-encoded, so a raw '/' or '?' in a
 * path is structure. Graph: the folder listing, a folder's children, a well-known folder (its `$select=id,displayName`)
 * or a folder by id, a folder's messages, a message's properties, raw form or attachments. Gmail: the label list, one
 * label, the message list, one message (`format=raw` or `full`: message-raw). Null for anything else (a server link
 * followed as given).
 */
export function routeOfRequest(p: Provider, path: string): string | null {
  const q = path.indexOf('?');
  const s = (q < 0 ? path : path.slice(0, q)).split('/');
  const query = q < 0 ? '' : path.slice(q + 1);
  if (p === 'm365') {
    if (s.length < 4 || s[0] !== '' || s[1] !== 'v1.0' || s[2] !== 'me') return null;
    if (s[3] === 'mailFolders') {
      if (s.length === 4) return 'folders';
      if (s.length === 5) return query === '$select=id,displayName' && (WK_NAMES as readonly string[]).includes(s[4]!) ? 'well-known' : 'folder-get';
      if (s.length === 6 && s[5] === 'childFolders') return 'folder-children';
      if (s.length === 6 && s[5] === 'messages') return 'messages-list';
      return null;
    }
    if (s[3] !== 'messages') return null;
    if (s.length === 5) return 'message-meta';
    if (s.length === 6 && s[5] === '$value') return 'message-raw';
    if (s.length === 6 && s[5] === 'attachments') return 'attachments';
    return null;
  }
  if (s.length < 6 || s.slice(0, 5).join('/') !== '/gmail/v1/users/me') return null;
  if (s[5] === 'labels') return s.length === 6 ? 'labels' : s.length === 7 ? 'label' : null;
  if (s[5] !== 'messages') return null;
  if (s.length === 6) return 'messages-list';
  if (s.length !== 7) return null;
  const format = new URLSearchParams(query).get('format');
  return format === 'raw' || format === 'full' ? 'message-raw' : 'message';
}
/** True when the real checker refuses `GET <path>`: on the route the connector names for it (routeOfRequest), or, for a
 *  request no connector builds (a server link as given), on every route of the declaration. */
export function checkerRefuses(p: Provider, path: string): boolean {
  const route = routeOfRequest(p, path);
  if (route !== null) return !checkerAnswer(p, route, path).ok;
  return realChecker(p).routes.every((r) => !checkerAnswer(p, r, path).ok);
}

// =====================================================================================================================
// The declared classes of difference

/**
 * Every difference between the frozen copy (A, the old code) and the facade (B, the new code) must be one of these
 * classes, by the exact rule of its function (each says what may differ and requires the rest equal), or an exact
 * combination of two (matchingCombinations, classifyRebuiltRun); anything else is unclassified and fails the
 * comparison. Each rule is stated in full on its function; in short:
 *  - D-DANGLE (isDangle): the same error; only requests A's fan-out issued after A's call was decided are missing on B;
 *    with fewer token requests on B, the after-state as fewerRefreshes allows.
 *  - D-R3 (isR3, classifyRebuiltRun): Graph folder paging rebuilt on our own base; either the same requests with each
 *    link A followed as given replaced by its exact rebuild (bytes form), or B equals the frozen code's run over the same
 *    world with every listing link served as the new code reads it (the rebuilt run), or differs from it by one class.
 *  - D-REFUSED (isRefused): B refused a request the REAL checker refuses on the route B's refusal line names, with the
 *    line's code and rule (plain, in flight, before the token, dangling vault work), or left a folder it cannot address
 *    out of a listing (skipped).
 *  - D-LOG (isLog): log lines only: the sanitizer's connector_error line in place of the old facade's line for the same
 *    throw (same call, tool, kind of value), and the handle's deadline and end-of-call lines.
 *  - D-GMAIL-DATE (isGmailDate): a Gmail search B completes where A threw on an absurd internal date.
 *  - D-PROTO-NAME (isProtoName): a Gmail folder argument naming an Object.prototype property, an ordinary (unknown) label
 *    name on B.
 *  - D-OUTPUT-INVALID (isOutputInvalid): a value the mail data model refuses, upstream_unavailable{connector_output_invalid}.
 *  - D-INDEX-FORM (isIndexForm): a Graph search in a folder whose id needs the `ix:` container local: the next cursor's
 *    folder reference in that form, or a bare internal error when no local fits.
 * One corner of the after-state is a named form of its own (staleAfterRefusedWrite, counted in Stats.staleTokens): B's
 * stored refresh token may be stale after the store refused a rotation write on both sides, A having repaired it through
 * a refresh for a request B did not send. The status line of a provider error is byte-identical on both sides: it is not
 * a difference.
 */
export type DeclaredClass = 'D-DANGLE' | 'D-R3' | 'D-REFUSED' | 'D-LOG' | 'D-GMAIL-DATE' | 'D-PROTO-NAME' | 'D-OUTPUT-INVALID' | 'D-INDEX-FORM';
export const DECLARED_CLASSES: readonly DeclaredClass[] = ['D-DANGLE', 'D-R3', 'D-REFUSED', 'D-LOG', 'D-GMAIL-DATE', 'D-PROTO-NAME', 'D-OUTPUT-INVALID', 'D-INDEX-FORM'];

/** Indices of `big` matched by `small` as a subsequence (greedy), or null. */
export function subsequence(small: readonly string[], big: readonly string[]): number[] | null {
  const out: number[] = [];
  let j = 0;
  for (const s of small) {
    while (j < big.length && big[j] !== s) j++;
    if (j >= big.length) return null;
    out.push(j++);
  }
  return out;
}
function eqList(a: readonly string[], b: readonly string[]): boolean { return a.length === b.length && a.every((x, i) => x === b[i]); }
function firstDiff(a: readonly string[], b: readonly string[]): number { let i = 0; while (i < a.length && i < b.length && a[i] === b[i]) i++; return i; }
/** The path of an egress entry ('<target> <path> ...'). */
export function pathOf(e: string | undefined): string { return e === undefined ? '' : (e.split(' ')[1] ?? ''); }
function restOf(e: string): string { const s = e.split(' '); return [s[0], ...s.slice(2)].join(' '); }
function keyOf(e: string): string { return e.split(' ').slice(0, 2).join(' '); }

export interface CaseLike {
  readonly provider: Provider; readonly tool: Tool; readonly folderArg: unknown; readonly overCap: boolean;
  /** The case's world, message id, search cursor and search query: D-REFUSED before the token builds the request it
   *  proves refusable from them, D-INDEX-FORM finds its folders in the world. */
  readonly world?: WorldSpec; readonly idArg?: unknown; readonly cursorArg?: unknown; readonly searchQuery?: Readonly<Record<string, unknown>>;
}

function same(a: Rec, b: Rec, fields: readonly RecField[]): boolean { return fields.every((f) => a[f] === b[f]); }
const isRotation = (s: string): boolean => s.startsWith('linkRotate(');
/** Random bytes one seal draws (src/gateway/oauth/seal.ts sealToken: a 12-byte IV); every rotation write seals once. */
const SEAL_BYTES = 12;
const drawCounts = (d: string): number[] => d.split('/').map(Number);
/** The token check after the call (the unrecorded probe) succeeded. */
const probeOk = (r: Rec): boolean => /^probe 2\d\d /.test(r.afterProbe);
const clockOf = (r: Rec): number => Number(r.afterClock.slice('clock='.length));
const tokenRequests = (r: Rec): number => r.egressList.filter(isTokenRequest).length;

/**
 * The token state after the call is sound on B: B's link row equals A's apart from the sealed refresh token and its write
 * time; B's stored refresh token (opened with the test key right after the call) is the one the scripted token endpoint
 * accepts next, the last it issued, so it was issued and not superseded or revoked; and the token check afterwards (the
 * probe) succeeds on B whenever it succeeds on A. Equal after-states are sound by definition.
 */
function tokenStateSound(a: Rec, b: Rec): boolean {
  if (same(a, b, ['afterLinks', 'afterTokens', 'afterProbe'])) return true;
  if (a.linkRowsBare !== b.linkRowsBare) return false;
  if (b.storedRefresh === null || b.storedRefresh !== b.endpointRefresh) return false;
  return !probeOk(a) || probeOk(b);
}

/**
 * The after-state of a pair where B made FEWER token refreshes than A (A's extra refreshes belong to requests B
 * legitimately did not send) and nothing else differs there: the token endpoint made at most as many refreshes for B as
 * for A during the call; the token state is sound on B (tokenStateSound), or B is in the one named corner where it may be
 * stale (staleAfterRefusedWrite); B's clock is at most A's; and the call's random draws differ only by the seals of the
 * rotation writes A made and B did not (12 bytes each), uuid and Math.random counts equal (the probe's draws are left to
 * the probe's result). Equal after-states and draws satisfy it.
 */
function fewerRefreshes(a: Rec, b: Rec): boolean {
  if (same(a, b, ['afterLinks', 'afterTokens', 'afterProbe', 'afterClock', 'draws'])) return true;
  if (b.callRefreshes > a.callRefreshes || clockOf(b) > clockOf(a)) return false;
  if (!tokenStateSound(a, b) && !staleAfterRefusedWrite(a, b)) return false;
  const [bytesA, uuidA, randomA] = drawCounts(a.callDraws);
  const [bytesB, uuidB, randomB] = drawCounts(b.callDraws);
  const rotations = a.stateList.filter(isRotation).length - b.stateList.filter(isRotation).length;
  return uuidA === uuidB && randomA === randomB && bytesA! - bytesB! === SEAL_BYTES * rotations;
}

/** The vault's line for a rotation write the store refused: rotate_store_failed (the write failed) or rotate_superseded
 *  (the store answered that the link had changed). */
const refusedWriteLine = (l: string): boolean => LINES.token(l) && (l.includes('"reason":"rotate_store_failed"') || l.includes('"reason":"rotate_superseded"'));

/**
 * The named form 'stale token after a refused rotation write' (counted on its own: Stats.staleTokens), the one corner in
 * which B's token state after the call may be worse than A's. The token vault keeps a refreshed token in memory for the
 * rest of the call; when the store refuses its rotation write the stored refresh token is stale, and only a later
 * refresh in the same call repairs it. A repaired it through a refresh for a request B legitimately did not send; B,
 * with one refresh fewer, did not. Exactly when: the same storage fault fired on both sides at the same position (it
 * refused that write); on B that write is B's LAST rotation write; A's write at that position is the identical call;
 * the vault's line for the refused write (rotate_store_failed or rotate_superseded) is on both sides; B's storage calls
 * are a prefix of A's, so B's token state is exactly A's after the same number of refreshes; B made fewer refreshes; the
 * link rows equal but for the sealed token and its write time. B's stored refresh token is then stale and its token
 * check afterwards may fail with the re-link error where A's succeeds.
 */
function staleAfterRefusedWrite(a: Rec, b: Rec): boolean {
  const f = b.stateFault;
  if (f === null || a.stateFault === null || a.stateFault.at !== f.at || a.stateFault.kind !== f.kind) return false;
  const lastRotation = b.stateList.map(isRotation).lastIndexOf(true);
  if (lastRotation !== f.at || a.stateList[f.at] !== b.stateList[f.at]) return false;
  if (b.stateList.length > a.stateList.length || !eqList(b.stateList, a.stateList.slice(0, b.stateList.length))) return false;
  const line = b.logList.filter(refusedWriteLine).at(-1);
  if (line === undefined || !a.logList.includes(line)) return false;
  return b.callRefreshes < a.callRefreshes && a.linkRowsBare === b.linkRowsBare;
}

/**
 * The two sides differ there only by token work of their own (each side's refreshes for requests the other did not
 * send): storage equal once rotation writes are removed; the call's random draws differ exactly by the seals of the
 * rotation writes (12 bytes each, on either side), uuid and Math.random counts equal; the token state sound on B
 * (tokenStateSound). The probe's draws and the clock are left to the token state.
 */
function tokenWorkOnly(a: Rec, b: Rec): boolean {
  const st = (x: Rec): string[] => x.stateList.filter((s) => !isRotation(s));
  if (!eqList(st(a), st(b))) return false;
  const [bytesA, uuidA, randomA] = drawCounts(a.callDraws);
  const [bytesB, uuidB, randomB] = drawCounts(b.callDraws);
  const rotations = a.stateList.filter(isRotation).length - b.stateList.filter(isRotation).length;
  return uuidA === uuidB && randomA === randomB && bytesA! - bytesB! === SEAL_BYTES * rotations && tokenStateSound(a, b);
}

/** B's storage calls are a prefix of A's, and A's further calls are rotation writes, or (`rereads`) repeats of the
 *  call's first storage call (the link read a later page's openVault makes). */
function storagePrefix(a: Rec, b: Rec, rereads = false): boolean {
  const k = b.stateList.length;
  if (k > a.stateList.length || !eqList(b.stateList, a.stateList.slice(0, k))) return false;
  return a.stateList.slice(k).every((s) => isRotation(s) || (rereads && s === a.stateList[0]));
}

/** B's lines without the lines `dropB` names are a subsequence of A's, and every line of A's left over satisfies `extraA`. */
function linesWithin(a: Rec, b: Rec, dropB: (l: string) => boolean, extraA: (l: string) => boolean): boolean {
  const m = subsequence(b.logList.filter((l) => !dropB(l)), a.logList);
  if (m === null) return false;
  const kept = new Set(m);
  return a.logList.every((l, i) => kept.has(i) || extraA(l));
}

const isTokenRequest = (e: string): boolean => /^(?:m365|google)-token /.test(e);
/** The status of an egress entry's answer, or null (an error, or not yet answered). */
function answerStatus(e: string | undefined): number | null {
  const m = e === undefined ? null : / => (\d{3}):/.exec(e);
  return m === null ? null : Number(m[1]);
}

/** An egress entry without the identity of the token it carried or obtained: an API request's bearer ordinal; a token
 *  request's refresh token value and the hash of its answer (which holds the issued tokens; the status stays). */
function withoutTokenIdentity(e: string): string {
  if (isTokenRequest(e)) return e.replace(/refresh_token:[^&\s]+/, 'refresh_token:?').replace(/ => (\d{3}):\S+$/, ' => $1');
  return e.replace(/ bearer=#\d+/, ' bearer=#?');
}
/** A wire line without token identity: the authorization header's ordinal, a refresh token in a form body. */
function wireWithoutTokenIdentity(w: string): string {
  return w.replace(/authorization=Bearer #\d+/, 'authorization=Bearer #?').replace(/refresh_token=[^&\s]+/, 'refresh_token=?');
}
/** A storage call without token identity: the sealed refresh token a rotation stored. */
function stateWithoutTokenIdentity(s: string): string {
  return s.startsWith('linkRotate(') ? s.replace(/"s1\.[^"]*"/, '"s1.?"') : s;
}

/**
 * D-DANGLE: the old code's fan-outs (Graph's Promise.all listing, Gmail's mapLimit workers) keep issuing requests after
 * the call has already failed; the new code's handles end with the call and send none of them. The same error on both
 * sides; B's requests a subsequence of A's in which EVERY request A issued before its call was decided (Rec.issued) is
 * kept, so only requests A issued after its result was decided may be missing; B's wire a subsequence of A's; B's lines
 * (without its end-of-call lines) a subsequence of A's.
 *  - Plain form (B sent as many token requests as A): storage, draws, link rows, token endpoint and probe equal; A's
 *    extra lines status or decorator lines.
 *  - Token form (A sent more token requests than B: the missing requests refreshed tokens of their own): the kept
 *    requests are compared without the token they carried, obtained or stored (withoutTokenIdentity; every answer's
 *    status and body equal); storage a subsequence of A's with only rotation writes missing; A's extra lines status,
 *    token or decorator lines; the after-state and draws as fewerRefreshes allows (fewer refreshes on B, B's stored
 *    refresh token the one the endpoint accepts, B's token check afterwards succeeding whenever A's does).
 *  - No request missing: the only difference is A's status lines of requests that completed after its call was decided
 *    (the handle drops events once the call ended), each matched to a distinct such request answered with that status
 *    (Rec.completion after Rec.settled); requests, wire, storage, draws and after-state equal.
 */
function isDangle(a: Rec, b: Rec): boolean {
  if (a.outcome !== b.outcome || !a.outcome.startsWith('err') || a.firstFailure < 0) return false;
  const tokenWork = tokenRequests(a) > tokenRequests(b);
  const egress = (r: Rec): string[] => (tokenWork ? r.egressList.map(withoutTokenIdentity) : r.egressList);
  const wire = (r: Rec): string[] => (tokenWork ? r.wireList.map(wireWithoutTokenIdentity) : r.wireList);
  const m = subsequence(egress(b), egress(a));
  if (m === null) return false;
  const kept = new Set(m);
  // The anchor: the point at which A's call was decided. Nothing A had issued by then may be missing on B.
  for (let i = 0; i < a.issued && i < a.egressList.length; i++) if (!kept.has(i)) return false;
  if (subsequence(wire(b), wire(a)) === null) return false;
  const ml = subsequence(b.logList.filter((l) => !LINES.ended(l)), a.logList);
  if (ml === null) return false;
  const keptL = new Set(ml);
  const omittedLines = a.logList.filter((_, i) => !keptL.has(i));
  if (b.egressList.length < a.egressList.length) {
    if (!tokenWork) {
      if (!same(a, b, ['state', 'draws', 'afterLinks', 'afterTokens', 'afterProbe'])) return false;
      return omittedLines.every((l) => LINES.status(l) || LINES.decorator(l));
    }
    const ms = subsequence(b.stateList.map(stateWithoutTokenIdentity), a.stateList.map(stateWithoutTokenIdentity));
    if (ms === null) return false;
    const keptS = new Set(ms);
    if (!a.stateList.every((s, i) => keptS.has(i) || isRotation(s))) return false;
    if (!omittedLines.every((l) => LINES.status(l) || LINES.token(l) || LINES.decorator(l))) return false;
    return fewerRefreshes(a, b);
  }
  if (!eqList(b.egressList, a.egressList) || !eqList(b.wireList, a.wireList)) return false;
  if (!same(a, b, ['state', 'draws', 'afterLinks', 'afterTokens', 'afterProbe'])) return false;
  if (omittedLines.length === 0 || !omittedLines.every(LINES.status)) return false;
  const late = a.completion.slice(a.settled).map((i) => answerStatus(a.egressList[i]));
  for (const l of omittedLines) {
    const k = late.indexOf((parsed(l) ?? {}).status as number);
    if (k < 0) return false;
    late.splice(k, 1);
  }
  return true;
}

/**
 * D-R3: a Graph folder listing's next page is requested on our own base, rebuilt from the link's $skiptoken (else a $skip
 * of 1 to 6 digits: expectedRebuild), never as the server spelled the link, and a link that yields no token ends the
 * level with a `page` line. A was served at least one string link, and B wrote one page line per string link B was served
 * that yields no token (pageLinesMatch). Here the bytes form: the same number of requests; where they differ, A followed a
 * served link as given and B sent its exact rebuild, the rest of the entry equal; the wire equal once those URLs are
 * spelled as A's; outcome, storage, draws, link rows, token endpoint and probe equal; logs equal without A's decorator
 * lines and B's page lines. Everything else of D-R3 is the rebuilt run (classifyRebuiltRun).
 */
function isR3(c: CaseLike, a: Rec, b: Rec): boolean {
  if (c.provider !== 'm365') return false;
  const strLinks = a.links.filter((l) => typeof l.link === 'string');
  if (strLinks.length === 0) return false;
  if (!pageLinesMatch(b)) return false;
  const follow = (path: string): ServedLink | undefined => strLinks.find((l) => verbatimPath(l.link) === path);
  return r3Bytes(a, b, follow);
}

/** D-R3's bytes form (isR3). */
function r3Bytes(a: Rec, b: Rec, follow: (path: string) => ServedLink | undefined): boolean {
  const { egress: renamed, urls } = renamedRebuilds(a, b, follow);
  return a.egressList.length === b.egressList.length && eqList(renamed, a.egressList) && eqList(renamedWire(b, urls), a.wireList)
    && same(a, b, ['outcome', 'state', 'draws', 'afterLinks', 'afterTokens', 'afterProbe'])
    && eqList(a.logList.filter((l) => !LINES.decorator(l)), b.logList.filter((l) => !LINES.page(l)));
}

/**
 * D-R3, the rebuilt run (classifyRebuiltRun; used where the bytes form does not hold). After a link A followed as given,
 * A's continuation is its own: it may loop on a link with no token until a limit, fail on a link off the user's own
 * mailbox path, or list the extra folders of a malformed $skip, and the call may then be decided by another answer on
 * either side. B is held to EXACTLY what the frozen code does over the same world when every folder-listing link is
 * served the way the new code reads it (`cf`: runOnce with normalizedLinks, the same request fault on the same logical
 * request): B's records equal cf's once B's page lines are removed (pageLinesMatch: one per string link B was served that
 * yields no token, the levels cf ended without a line) and the answer body of every folder-listing request is reduced to
 * its status (withoutLinkBodies: the only part a listing answer can differ in between the two worlds is the spelling of
 * its next link). The difference between A and cf is the declared difference itself (the
 * same frozen code, the links spelled otherwise); what remains between cf and B must be nothing (D-R3), or exactly one
 * other declared class as written (D-R3+<class>).
 */
export function classifyRebuiltRun(c: CaseLike, a: Rec, b: Rec, cf: Rec): string | null {
  if (c.provider !== 'm365' || !a.links.some((l) => typeof l.link === 'string')) return null;
  if (!pageLinesMatch(b)) return null;
  const [x, y] = [withoutLinkBodies(cf), withoutLinkBodies(relisted(b, { logList: b.logList.filter((l) => !LINES.page(l)) }))];
  if (REC_FIELDS.every((f) => x[f] === y[f])) return 'D-R3';
  const k = matchingClasses(c, x, y).find((z) => z !== 'D-R3');
  return k === undefined ? null : `D-R3+${k}`;
}

/** A record with the answer body of every folder-listing request (routes folders and folder-children) reduced to its
 *  status: a listing page's folders are determined by the request (level and offset), and its body differs between a
 *  world and its counterfactual only by the spelling of the next link it carries. */
function withoutLinkBodies(r: Rec): Rec {
  const listing = (e: string): boolean => !isTokenRequest(e) && ['folders', 'folder-children'].includes(routeOfRequest('m365', pathOf(e)) ?? '');
  return relisted(r, { egressList: r.egressList.map((e) => (listing(e) ? e.replace(/ => (\d{3}):\S+$/, ' => $1:listing') : e)) });
}

/** B wrote one page line per string link it was served that yields no token: exactly as many when its call succeeded,
 *  at most as many when it failed (a connector's log event after its call has ended is dropped). */
function pageLinesMatch(b: Rec): boolean {
  const pages = b.logList.filter(LINES.page).length;
  const tokenless = tokenlessLinks(b);
  return pages === tokenless || (b.outcome.startsWith('err') && pages < tokenless);
}

/** The string links a record was served that yield no token (expectedRebuild null): the levels the new code ends. */
function tokenlessLinks(r: Rec): number {
  return r.links.filter((l) => typeof l.link === 'string' && expectedRebuild(l.base, l.link) === null).length;
}

/** B's wire with the rebuilt URLs (renamedRebuilds) spelled as A sent them. */
function renamedWire(b: Rec, urls: ReadonlyMap<string, string>): string[] {
  return b.wireList.map((w) => {
    for (const [from, to] of urls) if (w.includes(from)) return w.replace(from, to);
    return w;
  });
}

/** B's egress with every exact (bytes-form) D-R3 pair renamed to A's spelling: at the same position, A's request follows a
 *  served link verbatim, B's is expectedRebuild of that link, the rest of the entry equal. And the wire URLs to rename. */
function renamedRebuilds(a: Rec, b: Rec, follow: (path: string) => ServedLink | undefined): { egress: string[]; urls: Map<string, string> } {
  const egress = [...b.egressList];
  const urls = new Map<string, string>();
  for (let i = 0; i < Math.min(a.egressList.length, b.egressList.length); i++) {
    const ea = a.egressList[i]!;
    const eb = b.egressList[i]!;
    if (ea === eb) continue;
    const l = follow(pathOf(ea));
    if (l === undefined || expectedRebuild(l.base, l.link) !== pathOf(eb) || restOf(ea) !== restOf(eb)) continue;
    egress[i] = ea;
    urls.set(`https://graph.microsoft.com${pathOf(eb)} `, `https://graph.microsoft.com${pathOf(ea)} `);
  }
  return { egress, urls };
}

function jsonOf(r: Rec): unknown[] | null {
  const j = /^json (.*)$/m.exec(r.outcome)?.[1];
  return j === undefined ? null : (JSON.parse(j) as unknown[]);
}

/** B's refusal: its outcome is exactly the error a refused request throws, internal{route_refused} (or host_refused),
 *  and it wrote exactly one refusal line, whose code is that error's reason; the line's route, code and rule. */
interface Refusal { readonly route: string | null; readonly code: string; readonly rule: string }
function refusalOf(b: Rec): Refusal | null {
  const lines = b.logList.filter(LINES.refusal);
  if (lines.length !== 1) return null;
  const o = parsed(lines[0]!) ?? {};
  const code = String(o.code);
  if (b.outcome !== errorOutcome(new BridgeError('internal', { reason: code }))) return null;
  return { route: typeof o.route === 'string' ? o.route : null, code, rule: String(o.reason) };
}
/** The request `path` is one the connector sends on the route B's refusal line names (routeOfRequest), and the real
 *  checker refuses `GET <path>` on that route with exactly the line's code and rule. */
function reproduces(p: Provider, r: Refusal, path: string): boolean {
  if (r.route === null || routeOfRequest(p, path) !== r.route) return false;
  const v = checkerAnswer(p, r.route, path);
  return !v.ok && v.reason === r.code && v.rule === r.rule && v.route === r.route;
}
const OLD_EXTRA_LINE = (l: string): boolean => LINES.status(l) || LINES.token(l) || LINES.decorator(l);
/** A's extra lines where A went on after the point B stopped (its continuation is its own): OLD_EXTRA_LINE, the vault's
 *  line for a link read that failed on a later page, or the old facade's internal_error line for the case's own tool (a
 *  value its continuation threw). */
const oldContinuationLine = (c: CaseLike) => (l: string): boolean => OLD_EXTRA_LINE(l) || LINES.linkedState(l)
  || (LINES.toolInternal(l) && (parsed(l) ?? {}).reason === TOOL_NAME[c.tool]);
const REFUSAL_OR_END = (l: string): boolean => LINES.refusal(l) || LINES.ended(l);

/**
 * D-REFUSED, plain form: B refused the request A sent next. B's requests and wire are exactly A's first ones; the real
 * checker refuses A's next request on the route B's refusal line names, with the line's code and rule (reproduces); B's
 * lines without its refusal and end-of-call lines a subsequence of A's, A's extra lines those of its continuation
 * (oldContinuationLine); B's storage calls a prefix of A's, A's further calls rotation writes or the link read of a later
 * page A went on to
 * (storagePrefix with rereads: a search's second page opens the vault again); the after-state and the call's draws as
 * fewerRefreshes allows (A's continuation may have refreshed tokens B never needed).
 */
function isRefusedPlain(c: CaseLike, a: Rec, b: Rec, r: Refusal): boolean {
  const k = b.egressList.length;
  if (k >= a.egressList.length || !eqList(b.egressList, a.egressList.slice(0, k))) return false;
  if (b.wireList.length > a.wireList.length || !eqList(b.wireList, a.wireList.slice(0, b.wireList.length))) return false;
  if (!reproduces(c.provider, r, pathOf(a.egressList[k]))) return false;
  if (!linesWithin(a, b, REFUSAL_OR_END, oldContinuationLine(c))) return false;
  return storagePrefix(a, b, true) && fewerRefreshes(a, b);
}

/**
 * D-REFUSED, in flight: work in flight when B refused (a request already out, a resend inside the vault) completes on both
 * sides and sits after the refused request in A's issue order. B's requests a subsequence of A's whose first omission is
 * the refused request, or the token request right before it when that is the refused request's own refresh; the real
 * checker refuses that request as B's refusal line says (reproduces); every other omission comes after it (A's
 * continuation). When A sent more token requests, the kept requests are compared without the token they carried
 * (withoutTokenIdentity), as in D-DANGLE's token form. Wire a subsequence; B's lines without its refusal and end-of-call
 * lines a subsequence of A's, A's extra lines those of its continuation (oldContinuationLine); storage a subsequence of A's with only
 * rotation writes, or the link read of a later page A went on to, missing; the after-state and the call's draws as
 * fewerRefreshes allows.
 */
function isRefusedInFlight(c: CaseLike, a: Rec, b: Rec, r: Refusal): boolean {
  const tokenWork = tokenRequests(a) > tokenRequests(b);
  const egress = (x: Rec): string[] => (tokenWork ? x.egressList.map(withoutTokenIdentity) : x.egressList);
  const m = subsequence(egress(b), egress(a));
  if (m === null) return false;
  const kept = new Set(m);
  let k = 0;
  while (k < a.egressList.length && kept.has(k)) k++;
  if (k >= a.egressList.length) return false;
  const refused = isTokenRequest(a.egressList[k]!) && k + 1 < a.egressList.length && !kept.has(k + 1) ? k + 1 : k;
  if (!reproduces(c.provider, r, pathOf(a.egressList[refused]))) return false;
  const wire = (x: Rec): string[] => (tokenWork ? x.wireList.map(wireWithoutTokenIdentity) : x.wireList);
  if (subsequence(wire(b), wire(a)) === null) return false;
  if (!linesWithin(a, b, REFUSAL_OR_END, oldContinuationLine(c))) return false;
  const state = (x: Rec): string[] => (tokenWork ? x.stateList.map(stateWithoutTokenIdentity) : x.stateList);
  const ms = subsequence(state(b), state(a));
  if (ms === null) return false;
  const keptS = new Set(ms);
  if (!a.stateList.every((s, i) => keptS.has(i) || isRotation(s) || (i > 0 && s === a.stateList[0]))) return false;
  return fewerRefreshes(a, b);
}

/** The reasons the vault gives a token failure (src/gateway/oauth/access.ts refreshAccess: a refused grant, a failed or
 *  unusable token answer, a token answer over its cap). */
const TOKEN_ERROR_REASONS: readonly string[] = ['relink_required', 'token_refused', 'linked_token', 'linked_token_malformed', 'm365-token_response', 'google-token_response'];

/** The page token (`t`) a cursor argument carries, read without its query-hash check (null when it is not a cursor). */
function cursorPageToken(cursor: unknown): string | null {
  const v = cursorJson(cursor);
  return v !== null && typeof v.t === 'string' ? v.t : null;
}

/** A count as the old code's folderOf reads childFolderCount: a non-negative integer, else 0. */
const childCount = (x: unknown): number => (typeof x === 'number' && Number.isInteger(x) && x >= 0 ? x : 0);

/** The folders of a Graph world the folder walk reaches, in its order and with its paths: breadth first, level by level,
 *  under string-named folders only (folderOf drops a folder whose name is not a string, and nothing below it is listed);
 *  levels 0 to 5 are kept, and the children of every kept folder that claims any are listed (all pages counted). */
function walkedFolders(w: GraphWorld): { readonly f: GFolder; readonly path: string }[] {
  const out: { f: GFolder; path: string }[] = [];
  const named = (fs: GFolder[], prefix: string): { f: GFolder; path: string }[] =>
    fs.filter((f) => typeof f.name === 'string').map((f) => ({ f, path: prefix === '' ? (f.name as string) : `${prefix}/${f.name as string}` }));
  let frontier = named(w.roots, '');
  for (let depth = 0; frontier.length > 0 && depth < 6; depth++) {
    out.push(...frontier);
    frontier = frontier.flatMap((e) => (childCount(e.f.childClaim) > 0 ? named(e.f.kids, e.path) : []));
  }
  return out;
}

/**
 * The requests the case's OWN input lets the new connector send, built with the connector's own path builders
 * (src/protocols/mailrest/graph.ts), for D-REFUSED before the token, which must PROVE that a request B refused but never
 * sent is one the real checker refuses: a listing (and a search by path) lists the first page of the children of every
 * folder the walk reaches that claims any; a search lists one page of its folder's messages (a role keyword's
 * well-known folder, or the reached folder whose path the argument names, exactly or ignoring case), with the query's
 * terms and the page token its cursor carries; a get or attachment reads the message its id decodes to (properties, raw
 * form, the large form's structured read and attachment list) and that message's parent folder as the world holds it.
 * Gmail: none (a Gmail label or message id is checked against the declared pattern before any request is built).
 */
function refusalCandidates(c: CaseLike): string[] {
  const w = c.world;
  if (c.provider !== 'm365' || w === undefined || w.kind !== 'graph') return [];
  const out: string[] = [];
  const add = (f: () => string): void => {
    try {
      out.push(f());
    } catch {
      // an id encodeURIComponent cannot encode (a lone surrogate): the connector cannot build this request either
    }
  };
  const reached = walkedFolders(w);
  const role = typeof c.folderArg === 'string' && own(GRAPH_ROLE, c.folderArg.trim().toLowerCase()) ? GRAPH_ROLE[c.folderArg.trim().toLowerCase()]! : null;
  if (c.tool === 'list' || (c.tool === 'search' && role === null)) {
    for (const { f } of reached) if (childCount(f.childClaim) > 0) add(() => folderPagePath(childFoldersBase(f.id)));
  }
  if (c.tool === 'search' && c.searchQuery !== undefined) {
    let a: ReturnType<typeof searchArgs>;
    try {
      a = searchArgs(c.searchQuery as unknown as MailSearchQuery);
    } catch {
      return out;
    }
    const t = cursorPageToken(c.cursorArg);
    const token = t !== null && /^(?:st|sk):/.test(t) ? t : null;
    const hit = role !== null ? null : reached.find((x) => x.path === a.folder) ?? reached.find((x) => x.path.toLowerCase() === a.folder.toLowerCase());
    if (role !== null) add(() => searchPath(role, a, token).path);
    else if (hit !== undefined && hit !== null) add(() => searchPath(folderUrlPart(hit.f.id), a, token).path);
  }
  if ((c.tool === 'get' || c.tool === 'attachment') && typeof c.idArg === 'string') {
    let gid: string | null;
    try {
      gid = decodeM365MessageId(c.idArg);
    } catch {
      gid = null;
    }
    if (gid !== null) {
      const id = gid;
      add(() => messageMetaPath(id));
      add(() => messageRawPath(id));
      add(() => messageFullPath(id));
      add(() => attachmentsPath(id));
      const parent = w.msgs.find((m) => m.id === id)?.parent;
      if (typeof parent === 'string' && GRAPH_ID_FORM.test(parent)) add(() => folderGetPath(parent));
    }
  }
  return out;
}

/**
 * D-REFUSED, before the token: the checker runs before the vault, so for a request it refuses B never reaches the vault's
 * token step, where A went there first for that request, failed, and reported that failure instead. A reported a failure
 * OF THE VAULT, one of: a token error from the token requests B did not make (TOKEN_ERROR_REASONS: a refused grant, a
 * failed or unusable token answer, one over its cap; or such a request's own egress error); the stored refresh token could
 * not be opened (relink_required with the vault's unseal_failed line, no token request at all); or the vault's deadline
 * check (upstream_unavailable{deadline}). B's requests are a PREFIX of A's and every request B did not make is a token
 * request (there may be none: the unopenable token). Because B's refused request was never sent, the rule builds it from
 * the case's own input (refusalCandidates, with the connector's path builders) and the real checker must refuse one such
 * request on the route B's refusal line names with the line's code and rule (reproduces). Wire a subsequence; B's lines
 * without its refusal and end-of-call lines a subsequence of A's, A's extra lines token or decorator lines (and the
 * unseal_failed line in that form); storage a prefix of A's with only rotation writes after it; the after-state and the
 * call's draws as fewerRefreshes allows.
 */
function isRefusedBeforeToken(c: CaseLike, a: Rec, b: Rec, r: Refusal): boolean {
  if (!a.outcome.startsWith('err')) return false;
  const k = b.egressList.length;
  if (k > a.egressList.length || !eqList(b.egressList, a.egressList.slice(0, k)) || !a.egressList.slice(k).every(isTokenRequest)) return false;
  const omitted = a.egressList.length - k;
  const head = a.outcome.split('\n')[0] ?? '';
  const reason = /^err BridgeError:\{"code":"[a-z_]+","detail":\{"reason":"([a-z0-9_-]+)"/.exec(head)?.[1] ?? '';
  // What A reported, from the vault, one of: (1) a token error from the omitted token requests (the vault's token reasons:
  // a failed answer, a success answer it cannot use, an answer over its cap; or such a request's own egress error);
  // (2) the stored refresh token could not be opened (relink_required with the vault's unseal_failed line; no token request
  // at all); (3) the vault's deadline check (upstream_unavailable{deadline}): time ran out before the refused request or
  // its token request could be sent. The prefix both sent is the same request for request and answer for answer, so
  // nothing in it ended either call.
  const tokenError = omitted > 0 && (TOKEN_ERROR_REASONS.includes(reason)
    || (reason !== '' && a.egressList.slice(k).some((e) => e.includes(' => err ') && e.includes(`"reason":"${reason}"`))));
  const unsealFailed = /^err BridgeError:\{"code":"disabled","detail":\{"reason":"relink_required"/.test(head) && a.logList.some(LINES.unseal);
  const deadline = /^err BridgeError:\{"code":"upstream_unavailable","detail":\{"reason":"deadline"/.test(head);
  if (!tokenError && !unsealFailed && !deadline) return false;
  if (!refusalCandidates(c).some((path) => reproduces(c.provider, r, path))) return false;
  if (subsequence(b.wireList, a.wireList) === null) return false;
  if (!linesWithin(a, b, REFUSAL_OR_END, (l) => LINES.token(l) || LINES.decorator(l) || (unsealFailed && LINES.unseal(l)))) return false;
  return storagePrefix(a, b) && fewerRefreshes(a, b);
}

const failedAnswer = (e: string): boolean => { const s = answerStatus(e); return e.includes(' => err ') || (s !== null && (s < 200 || s > 299)); };

/**
 * D-REFUSED, dangling vault work: the one form in which B may complete a request A did not. A fault keyed on 'the k-th
 * token request' lands on different logical requests once one side no longer asks for a token for a refused request;
 * both sides had started a vault resend (of a request answered 5xx or 429), and which of them completes it depends only
 * on where the injected fault falls. A reported a token failure (TOKEN_ERROR_REASONS); B's refusal is reproduced by the
 * real checker for a request A sent or the case's input builds (refusalCandidates). After the common prefix of the two
 * request lists: B has only token requests and vault RESENDS of a request in that prefix that was answered there with a
 * 5xx or a 429 (the vault resends only those, once, and never after a Retry-After), at most one per such request; A has
 * the same kinds, and may then have sent the refused request itself (the one B's refusal line names, reproduced by the
 * checker) and anything after it (its continuation). A resend only B completes is allowed only against a FAILED token
 * request in A's part after the prefix, one for one: the refresh that would have served that same resend. A's extra
 * lines are token, status or decorator lines, B's are refusal, end-of-call, token or status lines; storage differs only
 * in rotation writes; random-byte draws at most A's, uuid and Math.random equal; one wire line per request and the wire
 * of the prefix equal; the token state sound on B (tokenStateSound).
 */
function isRefusedDanglingVault(c: CaseLike, a: Rec, b: Rec, r: Refusal): boolean {
  const head = a.outcome.split('\n')[0] ?? '';
  const reason = /^err BridgeError:\{"code":"[a-z_]+","detail":\{"reason":"([a-z0-9_-]+)"/.exec(head)?.[1] ?? '';
  if (!TOKEN_ERROR_REASONS.includes(reason)) return false;
  const sent = a.egressList.filter((e) => !isTokenRequest(e)).map(pathOf);
  if (![...sent, ...refusalCandidates(c)].some((path) => reproduces(c.provider, r, path))) return false;
  const p = firstDiff(a.egressList, b.egressList);
  const resendable = new Map<string, number>();
  for (const e of a.egressList.slice(0, p)) {
    const s = answerStatus(e);
    if (!isTokenRequest(e) && s !== null && (s >= 500 || s === 429)) resendable.set(keyOf(e), (resendable.get(keyOf(e)) ?? 0) + 1);
  }
  /** The resends in a side's part after the prefix (null when that part holds anything else; A may end in the refused
   *  request and its continuation). */
  const resends = (side: Rec, mayRefuse: boolean): string[] | null => {
    const left = new Map(resendable);
    const out: string[] = [];
    for (const e of side.egressList.slice(p)) {
      if (isTokenRequest(e)) continue;
      const n = left.get(keyOf(e)) ?? 0;
      if (n > 0) {
        left.set(keyOf(e), n - 1);
        out.push(keyOf(e));
        continue;
      }
      return mayRefuse && reproduces(c.provider, r, pathOf(e)) ? out : null;
    }
    return out;
  };
  const ra = resends(a, true);
  const rb = resends(b, false);
  if (ra === null || rb === null) return false;
  const onlyB = [...rb];
  for (const k of ra) { const i = onlyB.indexOf(k); if (i >= 0) onlyB.splice(i, 1); }
  if (onlyB.length > a.egressList.slice(p).filter((e) => isTokenRequest(e) && failedAnswer(e)).length) return false;
  if (a.wireList.length !== a.egressList.length || b.wireList.length !== b.egressList.length || !eqList(a.wireList.slice(0, p), b.wireList.slice(0, p))) return false;
  const coreA = a.logList.filter((l) => !LINES.token(l) && !LINES.status(l) && !LINES.decorator(l));
  const coreB = b.logList.filter((l) => !LINES.refusal(l) && !LINES.ended(l) && !LINES.token(l) && !LINES.status(l));
  if (!eqList(coreA, coreB)) return false;
  const st = (x: Rec): string[] => x.stateList.filter((s) => !isRotation(s));
  if (!eqList(st(a), st(b))) return false;
  const [bytesA, uuidA, randomA] = drawCounts(a.draws);
  const [bytesB, uuidB, randomB] = drawCounts(b.draws);
  return uuidA === uuidB && randomA === randomB && bytesB! <= bytesA! && tokenStateSound(a, b);
}

/**
 * B's folder listing is A's with only skipped folders left out: B's entries are A's, whole and in order (a subsequence),
 * and each entry B left out matches a DISTINCT skipped folder (World.skippedFolders: an id that cannot form a container
 * id) by name and counts. Folders may share a name: only as many entries of a name as there are such folders of that
 * name, with their counts, may be missing.
 */
function onlySkippedLeftOut(va: readonly unknown[], vb: unknown, skipped: readonly SkippedFolder[]): boolean {
  if (!Array.isArray(vb)) return false;
  const m = subsequence(vb.map((x) => JSON.stringify(x)), va.map((x) => JSON.stringify(x)));
  if (m === null) return false;
  const kept = new Set(m);
  const left = [...skipped];
  for (let i = 0; i < va.length; i++) {
    if (kept.has(i)) continue;
    const e = va[i] as { name?: unknown; messages?: unknown; unseen?: unknown };
    const k = left.findIndex((s) => s.name === e.name && s.messages === e.messages && s.unseen === e.unseen);
    if (k < 0) return false;
    left.splice(k, 1);
  }
  return true;
}

/**
 * D-REFUSED, skipped form: a Graph folder whose id has neither the `id:` nor the `ix:` container local (a lone
 * surrogate, or 748 UTF-8 bytes and more) is left out of B's listing with one skip_malformed line. Both listings
 * succeeded; B's outcome is exactly what A's listing with only such folders left out renders to (okOutcome), each
 * left-out entry matching a distinct such folder by name and counts (onlySkippedLeftOut), as many as B's skip lines;
 * requests, wire, storage, draws and after-state equal; B's lines without its skip lines equal A's.
 */
function isRefusedSkipped(c: CaseLike, a: Rec, b: Rec): boolean {
  if (c.provider !== 'm365' || c.tool !== 'list' || a.skippedFolders.length === 0) return false;
  if (!a.outcome.startsWith('ok') || !b.outcome.startsWith('ok')) return false;
  const skips = b.logList.filter(LINES.skip).length;
  if (skips === 0 || !eqList(b.logList.filter((l) => !LINES.skip(l)), a.logList)) return false;
  if (!same(a, b, ['state', 'egress', 'wire', 'draws', 'afterLinks', 'afterTokens', 'afterProbe', 'afterClock'])) return false;
  const va = jsonOf(a)?.[0];
  const vb = jsonOf(b)?.[0];
  if (!Array.isArray(va) || !Array.isArray(vb) || va.length - vb.length !== skips || !onlySkippedLeftOut(va, vb, a.skippedFolders)) return false;
  return b.outcome === okOutcome('m365', [['list', vb]]);
}

/** D-REFUSED: B refused a request the real checker refuses (plain, in flight, before the token, dangling vault work), or
 *  left a folder it cannot address out of a listing (skipped). */
function isRefused(c: CaseLike, a: Rec, b: Rec): boolean {
  const r = refusalOf(b);
  if (r !== null) return isRefusedPlain(c, a, b, r) || isRefusedInFlight(c, a, b, r) || isRefusedBeforeToken(c, a, b, r) || isRefusedDanglingVault(c, a, b, r);
  return isRefusedSkipped(c, a, b);
}

/** The connector methods each tool's category operation calls (the sanitizer's line names the method). */
const TOOL_METHODS: Readonly<Record<Tool, readonly string[]>> = {
  list: ['listContainers'], search: ['resolveContainer', 'search'], get: ['fetchMessage'], attachment: ['fetchMessage'],
};
/** The kind of thrown value the sanitizer reports (call-context.ts thrownKind: 'error' for an Error, 'other' for anything
 *  else) for the errName the old facade logged (common.ts errName: an Error's constructor name, else typeof). A
 *  BridgeError has no old line at all (the old code passes it on), so 'bridge_error' never pairs. */
function kindOfErrName(n: unknown): string {
  return ['string', 'number', 'boolean', 'undefined', 'object', 'symbol', 'bigint', 'function'].includes(String(n)) ? 'other' : 'error';
}
/**
 * The pairing D-LOG declares: for one non-BridgeError thrown by connector code, the old facade's line
 * internal_error{cid, reason: <tool>, errName} and the sanitizer's line internal_error{cid, connector, tool, method,
 * reason: 'connector_error', errName}: the same call (the comparison's correlation id on both), the same tool (the case's),
 * the provider's own connector, a method that tool's operation calls, no error code (a code is reported only for a
 * BridgeError), and the same kind of thrown value (kindOfErrName).
 */
function logPairOk(c: CaseLike, oldLine: string, newLine: string): boolean {
  const o = parsed(oldLine);
  const n = parsed(newLine);
  if (o === null || n === null) return false;
  const tool = TOOL_NAME[c.tool];
  return o.cid === CID && n.cid === CID && o.reason === tool && n.tool === tool && n.connector === (c.provider === 'm365' ? 'graph-mail' : 'gmail-mail')
    && TOOL_METHODS[c.tool].includes(String(n.method)) && n.code === undefined && n.errName === kindOfErrName(o.errName);
}
/** B's lines without its deadline and end-of-call lines, each connector_error line replaced, in order, by A's
 *  internal_error{reason: <tool>} line it pairs with (logPairOk); null when a line does not pair. */
function pairedLogLines(c: CaseLike, a: Rec, b: Rec): string[] | null {
  const toolLines = a.logList.filter(LINES.toolInternal);
  let i = 0;
  const out: string[] = [];
  for (const l of b.logList) {
    if (LINES.deadline(l) || LINES.ended(l)) continue;
    if (!LINES.connectorError(l)) { out.push(l); continue; }
    const t = toolLines[i++];
    if (t === undefined || !logPairOk(c, t, l)) return null;
    out.push(t);
  }
  return out;
}

/**
 * D-LOG: log-only differences. Outcome, storage, draws, link rows, token endpoint, probe and clock equal; B's requests
 * and wire a prefix of A's (shorter only under a deadline fault); A's lines equal B's once B's deadline and end-of-call
 * lines are removed and each sanitizer connector_error line is replaced by the old facade's line it pairs with
 * (pairedLogLines).
 */
function isLog(c: CaseLike, a: Rec, b: Rec): boolean {
  if (!same(a, b, ['outcome', 'state', 'draws', 'afterLinks', 'afterTokens', 'afterProbe', 'afterClock'])) return false;
  if (!eqList(b.egressList, a.egressList.slice(0, b.egressList.length))) return false;
  if (!eqList(b.wireList, a.wireList.slice(0, b.wireList.length))) return false;
  if (b.egressList.length < a.egressList.length && !(a.fired ?? '').startsWith('deadline')) return false;
  const nb = pairedLogLines(c, a, b);
  return nb !== null && eqList(a.logList, nb);
}

/**
 * True when the error the new side reports (its outcome's first line) has its failed answer in the old side's request
 * record: a Gmail API answer whose status the vault's own statusError maps to that code and reason; a token-endpoint
 * answer that is not a success for a token failure (relink_required, token_refused, linked_token; any token answer for
 * linked_token_malformed); or a request that failed in the egress with that reason (network, timeout, redirect_rejected,
 * a response over its cap). Anything else (a deadline, an unsealable link: nothing in the record) is false.
 */
function failureInRecord(outcome: string, a: Rec): boolean {
  const head = outcome.split('\n')[0] ?? '';
  const code = /^err BridgeError:\{"code":"([a-z_]+)"/.exec(head)?.[1];
  const reason = /"reason":"([a-z0-9_-]+)"/.exec(head)?.[1];
  if (code === undefined) return false;
  for (const e of a.egressList) {
    const status = answerStatus(e);
    if (isTokenRequest(e)) {
      if (reason === 'linked_token_malformed' || (status !== 200 && ['relink_required', 'token_refused', 'linked_token'].includes(reason ?? ''))) return true;
      continue;
    }
    if (status !== null && (status < 200 || status > 299)) {
      const s = statusError('gmail', { status, headers: new Headers(), bytes: new Uint8Array(0) } as never);
      if (s.code === code && (s.detail.reason ?? undefined) === reason) return true;
    }
    if (status === null && reason !== undefined && e.includes(' => err ') && e.includes(`"reason":"${reason}"`)) return true;
  }
  return false;
}

/**
 * A's and B's requests and wire lines are the same, except (for D-GMAIL-DATE) that their ORDER may differ among
 * entries none of which completed before A's call was decided: equal up to the first differing position j; from j on
 * every A entry unsettled (not among the first a.settled of a.completion) and both sides the same multiset. There, and only
 * there, an API request may carry another token (a request sent before a refresh carries the old token, after it the new
 * one: the bearer ordinal); token requests and every answer stay byte-equal.
 */
function sameUpToDanglingOrder(a: Rec, b: Rec): boolean {
  if (a.egress === b.egress && a.wire === b.wire) return true;
  if (a.egressList.length !== b.egressList.length || a.wireList.length !== b.wireList.length) return false;
  const j = firstDiff(a.egressList, b.egressList);
  const settled = new Set(a.completion.slice(0, a.settled));
  for (let i = j; i < a.egressList.length; i++) if (settled.has(i)) return false;
  if (!eqList(a.wireList.slice(0, j), b.wireList.slice(0, j))) return false;
  const bag = (x: string[], f: (s: string) => string): string => x.map(f).sort().join('\n');
  const eg = (e: string): string => (isTokenRequest(e) ? e : e.replace(/ bearer=#\d+/, ' bearer=#?'));
  const wi = (w: string): string => w.replace(/authorization=Bearer #\d+/, 'authorization=Bearer #?');
  return bag(a.egressList.slice(j), eg) === bag(b.egressList.slice(j), eg) && bag(a.wireList.slice(j), wi) === bag(b.wireList.slice(j), wi);
}

function isGmailDate(c: CaseLike, a: Rec, b: Rec): boolean {
  if (c.provider !== 'gmail' || c.tool !== 'search') return false;
  if (!a.outcome.startsWith('err BridgeError:{"code":"internal","detail":{}')) return false;
  const ri = a.logList.findIndex((l) => LINES.toolInternal(l) && l.includes('"errName":"RangeError"'));
  if (ri < 0 || !sameUpToDanglingOrder(a, b) || a.state !== b.state) return false;
  if (!eqList(a.logList.filter((_, i) => i !== ri), b.logList.filter((l) => !LINES.ended(l)))) return false;
  if (b.outcome.startsWith('ok')) return true;
  // The new side, which reads null where the old side threw, went on and met a failure the old
  // side's earlier throw masked: everything else equal, and that failure's answer is in the shared request record.
  return b.outcome.startsWith('err') && same(a, b, ['afterLinks', 'afterTokens', 'afterProbe']) && failureInRecord(b.outcome, a);
}

/** A label of the Gmail world the old and the new resolveFolder would find for the folder argument `f` (trimmed): by name
 *  exactly, by id, or by name ignoring case, among the labels with a string name and an id the label pattern accepts. */
function labelNamed(w: GmailWorld, f: string): boolean {
  const all = w.labels.filter((l) => typeof l.id === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(l.id) && typeof l.name === 'string');
  return all.some((l) => l.name === f || l.id === f || (l.name as string).toLowerCase() === f.toLowerCase());
}

/**
 * D-PROTO-NAME: a Gmail search folder argument that, trimmed and lowercased, names an Object.prototype property
 * (constructor, __proto__, toString, ...) is an ordinary label name on B, where the old code took the inherited value
 * from its role table as a label id. The world holds no label of that name or id, so B reads the label list and answers
 * exactly not_found{field: 'folder'}. The request lists agree up to j; at j A sends a messages listing whose label id is
 * outside [A-Za-z0-9_-]{1,128}, or nothing; B sends the label list (after a token refresh of its own where A sent no API
 * request) and nothing after it; B's wire is A's up to j, then those requests; storage and draws equal apart from the
 * token work each side did for its own request after j (tokenWorkOnly: rotation writes and their seals; B's token state
 * sound); B's lines without its end-of-call lines (and the token lines of its own refresh there) a subsequence of A's,
 * A's extra lines status, token or decorator lines.
 */
function isProtoName(c: CaseLike, a: Rec, b: Rec): boolean {
  if (c.provider !== 'gmail' || c.tool !== 'search' || typeof c.folderArg !== 'string' || !(c.folderArg.trim().toLowerCase() in Object.prototype)) return false;
  if (c.world !== undefined && c.world.kind === 'gmail' && labelNamed(c.world, c.folderArg.trim())) return false;
  if (b.outcome !== errorOutcome(new BridgeError('not_found', { field: 'folder' }))) return false;
  const j = firstDiff(a.egressList, b.egressList);
  // B's labels listing may need the token refresh that A, sending nothing (or no API request) there, never needed.
  let jb = j;
  while (jb < b.egressList.length && isTokenRequest(b.egressList[jb]!) && (a.egressList[j] === undefined || !isTokenRequest(a.egressList[j]!))) jb++;
  if (jb !== b.egressList.length - 1 || pathOf(b.egressList[jb]) !== '/gmail/v1/users/me/labels') return false;
  const ownWire = b.wireList.length - (b.egressList.length - j);
  if (ownWire < 0 || !eqList(b.wireList.slice(0, ownWire), a.wireList.slice(0, ownWire))
    || !(b.wireList[b.wireList.length - 1] ?? '').startsWith('GET https://gmail.googleapis.com/gmail/v1/users/me/labels [')) return false;
  if (!tokenWorkOnly(a, b)) return false;
  const ownTokens = jb > j;
  if (!linesWithin(a, b, (l) => LINES.ended(l) || (ownTokens && LINES.token(l)), OLD_EXTRA_LINE)) return false;
  const pa = pathOf(a.egressList[j]);
  if (pa === '') return true;
  const lid = /[?&]labelIds=([^&]*)/.exec(pa)?.[1];
  let dec: string;
  try { dec = lid === undefined ? '' : decodeURIComponent(lid); } catch { dec = '%'; }
  return pa.startsWith('/gmail/v1/users/me/messages?') && lid !== undefined && !/^[A-Za-z0-9_-]{1,128}$/.test(dec);
}

function isOutputInvalid(c: CaseLike, a: Rec, b: Rec): boolean {
  if (!c.overCap || !a.outcome.startsWith('ok') || !/^err BridgeError:\{"code":"upstream_unavailable","detail":\{"reason":"connector_output_invalid"/.test(b.outcome)) return false;
  if (!b.logList.some(LINES.outputInvalid)) return false;
  if (!eqList(b.egressList, a.egressList.slice(0, b.egressList.length))) return false;
  return subsequence(b.logList.filter((l) => !LINES.outputInvalid(l) && !LINES.ended(l)), a.logList) !== null;
}

/** A cursor's JSON state, read without any check of its content (null when it is not a cursor). */
function cursorJson(cursor: unknown): Record<string, unknown> | null {
  if (typeof cursor !== 'string' || !/^p1\.[A-Za-z0-9_-]{4,8192}$/.test(cursor)) return null;
  try {
    const s = cursor.slice(3).replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(s + '='.repeat((4 - (s.length % 4)) % 4));
    const v = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(Uint8Array.from(bin, (x) => x.charCodeAt(0)))) as unknown;
    return v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/**
 * D-INDEX-FORM: a Graph search in a folder whose id is outside [!-~]{1,512} (non-ASCII, a space, more than 512
 * characters) and has a UTF-8 form (no lone surrogate). The new code's container local for such a folder is the `ix:`
 * form (indexForm; docs/GATEWAY-CONTRACTS.md C§21.3, A-M12) where the old code's cursor folder reference was `id:<id>`, and a
 * local is at most 1,000 characters, so a folder of 748 UTF-8 bytes and more has none. Exactly two effects:
 *  - cursor (indexCursorForm): both succeeded and every other field is equal; B's outcome is A's with each of A's next
 *    cursors re-encoded (encodeCursor) with its folder reference `id:<id>`, the id of such a folder whose `ix:` form fits,
 *    replaced by that `ix:` form, the query hash and page token unchanged; at least one cursor. The next page refuses
 *    such a cursor on both sides alike (its folder reference matches neither `wk:` nor `id:` of at most 512 characters).
 *  - cap (indexCapForm): B answered exactly the bare internal error, having sent exactly A's requests before A's message
 *    list request for such a folder whose `ix:` form exceeds 1,000 characters (and before A's own token refresh for it);
 *    A sent that request and went on as the old code does (its outcome is its own: results, the next page's refusal of
 *    its cursor, that request's failure, or a failure before it: its token refresh, its deadline check); B's wire a prefix
 *    of A's; B's lines a subsequence of A's, A's extra lines those of its continuation (oldContinuationLine); storage a
 *    prefix of A's whose further calls are rotation writes or the link read of A's next page; the after-state and the
 *    call's draws as fewerRefreshes allows.
 */
function isIndexForm(c: CaseLike, a: Rec, b: Rec): boolean {
  if (c.provider !== 'm365' || c.tool !== 'search' || c.world === undefined || c.world.kind !== 'graph') return false;
  const odd = flatFolders(c.world.roots).filter((f) => !GRAPH_ID_FORM.test(f.id) && indexForm(f.id) !== null);
  return odd.length > 0 && (indexCursorForm(a, b, odd) || indexCapForm(c, a, b));
}

function indexCursorForm(a: Rec, b: Rec, odd: readonly GFolder[]): boolean {
  if (!a.outcome.startsWith('ok') || !b.outcome.startsWith('ok') || !REC_FIELDS.every((f) => f === 'outcome' || a[f] === b[f])) return false;
  let expected = a.outcome;
  let replaced = 0;
  for (const v of jsonOf(a) ?? []) {
    const x = v !== null && typeof v === 'object' ? (v as { nextCursor?: unknown }).nextCursor : null;
    const s = cursorJson(x);
    if (typeof x !== 'string' || s === null || Object.keys(s).join() !== 'k,q,f,t' || s.k !== 'graph') continue;
    if (typeof s.q !== 'string' || typeof s.f !== 'string' || typeof s.t !== 'string' || encodeCursor({ k: 'graph', q: s.q, f: s.f, t: s.t }) !== x) continue;
    const folder = odd.find((f) => `id:${f.id}` === s.f);
    const ix = folder === undefined ? null : indexForm(folder.id);
    if (ix === null || ix.length > 1000) continue;
    expected = expected.split(x).join(encodeCursor({ k: 'graph', q: s.q, f: ix, t: s.t }));
    replaced++;
  }
  return replaced > 0 && b.outcome === expected;
}

function indexCapForm(c: CaseLike, a: Rec, b: Rec): boolean {
  if (b.outcome !== errorOutcome(new BridgeError('internal'))) return false;
  // The folder the search names, as both versions resolve it (the walked folders, its path exactly, else ignoring case):
  // one whose id needs the `ix:` form and whose form exceeds 1,000 characters.
  const folder = searchedFolder(c);
  const ix = folder === null ? null : indexForm(folder.id);
  if (folder === null || GRAPH_ID_FORM.test(folder.id) || ix === null || ix.length <= 1000) return false;
  const k = b.egressList.length;
  if (k > a.egressList.length || !eqList(b.egressList, a.egressList.slice(0, k))) return false;
  // A's continuation: its own token refresh for the next request (if any), then that folder's message list; or, when A
  // failed before sending it (its token refresh failed, its deadline check refused), nothing more.
  let n = k;
  while (n < a.egressList.length && isTokenRequest(a.egressList[n]!)) n++;
  if (n < a.egressList.length && !pathOf(a.egressList[n]).startsWith(`/v1.0/me/mailFolders/${enc(folder.id)}/messages?`)) return false;
  if (n >= a.egressList.length && !a.outcome.startsWith('err')) return false;
  if (!eqList(b.wireList, a.wireList.slice(0, b.wireList.length))) return false;
  if (!linesWithin(a, b, () => false, oldContinuationLine(c))) return false;
  return storagePrefix(a, b, true) && fewerRefreshes(a, b);
}

/** The folder a Graph search case names by path, as both versions resolve it: among the folders the walk reaches,
 *  the first whose path equals the folder argument, else the first equal to it ignoring case; null for a role keyword,
 *  an invalid query or no such folder. */
function searchedFolder(c: CaseLike): GFolder | null {
  if (c.world === undefined || c.world.kind !== 'graph' || c.searchQuery === undefined) return null;
  let folder: string;
  try {
    folder = searchArgs(c.searchQuery as unknown as MailSearchQuery).folder;
  } catch {
    return null;
  }
  if (own(GRAPH_ROLE, folder.trim().toLowerCase())) return null;
  const reached = walkedFolders(c.world);
  const hit = reached.find((x) => x.path === folder) ?? reached.find((x) => x.path.toLowerCase() === folder.toLowerCase());
  return hit === undefined ? null : hit.f;
}

/** Every declared class whose rule the difference between `a` (old) and `b` (new) satisfies ([] when they are equal). */
export function matchingClasses(c: CaseLike, a: Rec, b: Rec): DeclaredClass[] {
  if (REC_FIELDS.every((f) => a[f] === b[f])) return [];
  const out: DeclaredClass[] = [];
  if (isDangle(a, b)) out.push('D-DANGLE');
  if (isR3(c, a, b)) out.push('D-R3');
  if (isRefused(c, a, b)) out.push('D-REFUSED');
  if (isLog(c, a, b)) out.push('D-LOG');
  if (isGmailDate(c, a, b)) out.push('D-GMAIL-DATE');
  if (isProtoName(c, a, b)) out.push('D-PROTO-NAME');
  if (isOutputInvalid(c, a, b)) out.push('D-OUTPUT-INVALID');
  if (isIndexForm(c, a, b)) out.push('D-INDEX-FORM');
  return out;
}
/** A record with some lists replaced and its compared strings rebuilt from them. */
function relisted(r: Rec, o: Partial<Pick<Rec, 'egressList' | 'wireList' | 'logList'>>): Rec {
  const x: Rec = { ...r, ...o };
  return { ...x, egress: x.egressList.join('\n'), wire: x.wireList.join('\n'), logs: x.logList.join('\n') };
}

/**
 * The D-R3 part of a difference, undone EXACTLY by that class's rule (its bytes form): every new-side request that is the
 * rebuild (expectedRebuild) of the link the old side's request AT THE SAME POSITION followed as given, with the rest of
 * the entry equal, is renamed to the old side's spelling (in the egress and in the wire record); the old side's decorator
 * lines are removed (the D-R3 rule removes them); the new side's `page` lines are removed when they match the string links
 * it was served that yield no token (pageLinesMatch) and the old side never followed such a link (an off-host, http or
 * unparsable link ends the old code's level silently). Null when there is nothing of D-R3 to undo, when the page lines do
 * not match, or when the old side followed a link that yields no token (the end form's continuation cannot be
 * decomposed). The pair returned differs from the input in nothing else, so whatever difference remains is NOT D-R3's.
 */
function withoutR3(c: CaseLike, a: Rec, b: Rec): { a: Rec; b: Rec } | null {
  if (c.provider !== 'm365') return null;
  const strLinks = a.links.filter((l) => typeof l.link === 'string');
  const follow = (path: string): ServedLink | undefined => strLinks.find((l) => verbatimPath(l.link) === path);
  const { egress, urls } = renamedRebuilds(a, b, follow);
  const pages = b.logList.filter(LINES.page).length;
  if (!pageLinesMatch(b)) return null;
  if (pages > 0) {
    const tokenless = strLinks.filter((l) => expectedRebuild(l.base, l.link) === null);
    if (tokenless.some((l) => verbatimPath(l.link) !== null && a.egressList.some((e) => pathOf(e) === verbatimPath(l.link)))) return null;
  }
  if (urls.size === 0 && pages === 0) return null;
  return {
    a: relisted(a, { logList: a.logList.filter((l) => !LINES.decorator(l)) }),
    b: relisted(b, { egressList: egress, wireList: renamedWire(b, urls), logList: b.logList.filter((l) => !LINES.page(l)) }),
  };
}

/**
 * The D-LOG part of a difference, undone EXACTLY by that class's rule (its log lines only): the new side's deadline and
 * end-of-call lines removed, and each of its connector_error lines replaced, in order, by the old side's
 * internal_error{reason: <tool>} line it pairs with (pairedLogLines, logPairOk). Null when there is nothing of D-LOG to
 * undo or a line does not pair. Requests, storage and everything else are left as they are, for the other class.
 */
function withoutLog(c: CaseLike, a: Rec, b: Rec): { a: Rec; b: Rec } | null {
  if (!b.logList.some((l) => LINES.deadline(l) || LINES.ended(l) || LINES.connectorError(l))) return null;
  const lines = pairedLogLines(c, a, b);
  return lines === null ? null : { a, b: relisted(b, { logList: lines }) };
}

/**
 * A difference made of TWO declared differences: it must DECOMPOSE exactly. The part of one class is undone by that
 * class's own rule (withoutR3, withoutLog); what remains must then satisfy another class's rule as written, with nothing
 * left over. Labelled `D-R3+<class>` or `D-LOG+<class>`.
 */
export function matchingCombinations(c: CaseLike, a: Rec, b: Rec): string[] {
  const out: string[] = [];
  const r = withoutR3(c, a, b);
  if (r !== null) for (const k of matchingClasses(c, r.a, r.b)) if (k !== 'D-R3') out.push(`D-R3+${k}`);
  const g = withoutLog(c, a, b);
  if (g !== null) for (const k of matchingClasses(c, g.a, g.b)) if (k !== 'D-LOG') out.push(`D-LOG+${k}`);
  return out;
}

/** The first matching class in DECLARED_CLASSES order, else the first exact combination, else (given the counterfactual
 *  run `cf` of D-R3) the rebuilt run's label, or null (unclassified). */
export function classify(c: CaseLike, a: Rec, b: Rec, cf?: Rec): string | null {
  return matchingClasses(c, a, b)[0] ?? matchingCombinations(c, a, b)[0] ?? (cf === undefined ? null : classifyRebuiltRun(c, a, b, cf));
}
/** True when a difference needs the counterfactual run of D-R3 to be classified: a Graph case whose old side was served
 *  a string folder-listing link. */
export function needsRebuiltRun(c: CaseLike, a: Rec): boolean {
  return c.provider === 'm365' && a.links.some((l) => typeof l.link === 'string');
}

/** `<label>:<form>`: the form of its class's rule a classified difference met (for a combination, the second class's
 *  form on the pair the first class's part was undone from). For the statistics: the test header explains each class's
 *  count by its forms. */
export function formsOf(c: CaseLike, a: Rec, b: Rec, label: string, cf?: Rec): string {
  const [first, second] = label.split('+') as [string, string | undefined];
  if (cf !== undefined && first === 'D-R3' && matchingClasses(c, a, b)[0] === undefined && matchingCombinations(c, a, b)[0] === undefined) {
    const x = withoutLinkBodies(cf);
    const y = withoutLinkBodies(relisted(b, { logList: b.logList.filter((l) => !LINES.page(l)) }));
    return second === undefined ? `${label}:rebuilt-run` : `${label}:rebuilt-run/${formOf(c, x, y, second)}${staleSuffix(x, y)}`;
  }
  if (second === undefined) return `${label}:${formOf(c, a, b, first)}${staleSuffix(a, b)}`;
  const d = first === 'D-R3' ? withoutR3(c, a, b) : withoutLog(c, a, b);
  return d === null ? label : `${label}:${formOf(c, d.a, d.b, second)}${staleSuffix(d.a, d.b)}`;
}
/** '/stale-token' when the pair met its class only through the named stale-token corner (staleAfterRefusedWrite). */
function staleSuffix(a: Rec, b: Rec): string {
  return !tokenStateSound(a, b) && staleAfterRefusedWrite(a, b) ? '/stale-token' : '';
}
function formOf(c: CaseLike, a: Rec, b: Rec, cls: string): string {
  if (cls === 'D-DANGLE') return b.egressList.length === a.egressList.length ? 'late-status-lines' : tokenRequests(a) > tokenRequests(b) ? 'token' : 'plain';
  if (cls === 'D-R3') return 'bytes';
  if (cls === 'D-REFUSED') {
    const r = refusalOf(b);
    if (r === null) return 'skipped';
    return isRefusedPlain(c, a, b, r) ? 'plain' : isRefusedInFlight(c, a, b, r) ? 'in-flight' : isRefusedBeforeToken(c, a, b, r) ? 'before-token' : 'dangling-vault';
  }
  if (cls === 'D-INDEX-FORM') return b.outcome.startsWith('ok') ? 'cursor' : 'cap';
  return 'rule';
}

// =====================================================================================================================
// Generators

const SCRIPTS = ['Inbox', 'Projekte', `${ch(0xc4)}rger`, ch(0x65e5, 0x672c, 0x8a9e), ch(0x645, 0x62c, 0x644, 0x62f), `Caf${ch(0xe9)}`, 'Re: "quotes"',
  'a/b', 'Folder & Co', `emoji ${ch(0x1f4e7)}`, ' padded ', 'UPPER', 'x'];
function folderName(r: Rng): unknown {
  const x = r.next();
  if (x < 0.8) return `${r.pick(SCRIPTS)}${r.chance(0.5) ? ` ${r.int(1, 99)}` : ''}`;
  if (x < 0.85) return '';
  if (x < 0.9) return r.pick(SCRIPTS).repeat(r.int(200, 900));
  if (x < 0.95) return r.pick([null, 7, { a: 1 }]);
  return `${ch(0x202e)}rtl${ch(0)}ctl`;
}
/** Folder ids at and past the edge of today's encoding and the checker. */
export const ODD_IDS: readonly string[] = ['AQMk%2Fslash', 'AQMk\\back', 'AQMk/slash', 'AQMk+plus=', ".lead'quote(*)!~", '.', '..', '', 'has space',
  `non${ch(0xe9)}ascii`, `lone${ch(0xd800)}`, 'x'.repeat(513), 'y'.repeat(512), 'inbox', '/', 'messages'];
let idSeq = 0;
function folderId(r: Rng): string {
  idSeq++;
  return r.chance(0.04) ? `${r.pick(ODD_IDS)}${r.chance(0.5) ? '' : idSeq}` : `AQMk${idSeq.toString(36)}${'AbC-_='.slice(0, r.int(0, 6))}`;
}
function count(r: Rng): unknown { return r.chance(0.92) ? r.int(0, 500) : r.pick([-1, 1.5, '7', null]); }
function genFolders(r: Rng, depth: number, maxDepth: number, budget: { n: number }): GFolder[] {
  const n = depth === 0 ? r.int(1, 6) : r.int(0, 3);
  const out: GFolder[] = [];
  for (let i = 0; i < n && budget.n > 0; i++) {
    budget.n--;
    const kids = depth < maxDepth && r.chance(0.45) ? genFolders(r, depth + 1, maxDepth, budget) : [];
    out.push({ id: folderId(r), name: folderName(r), total: count(r), unread: count(r), childClaim: kids.length > 0 ? (r.chance(0.95) ? kids.length : 0) : (r.chance(0.05) ? 2 : 0), kids });
  }
  return out;
}
function flatFolders(fs: GFolder[], out: GFolder[] = []): GFolder[] { for (const f of fs) { out.push(f); flatFolders(f.kids, out); } return out; }

function addr(r: Rng): unknown {
  if (r.chance(0.85)) return { emailAddress: { name: r.pick(['Boss', null, 'A "B" C', `J${ch(0xfc)}rgen`, 7]), address: r.pick(['boss@work.example', 'Ann@Example.ORG', 'not-an-address', 'x@y']) } };
  return r.pick([null, 'str', { emailAddress: null }, { emailAddress: { address: 5 } }]);
}
const RAWS = (): string[] => [rawMessage(), rawMessage({ html: '<p>Hi &amp; bye</p>' }), rawMessage({ attachment: { name: 'a.csv', type: 'text/csv', text: 'a,b\r\n1,2' } }),
  MULTIPART_ALTERNATIVE, NESTED_MIXED, LATIN1, HOSTILE_ORIGINAL, manyAttachments(3), '\r\nNo headers.\r\n'];
const DATES = ['2026-11-10T09:30:00Z', '2026-11-10T09:30:00.123+02:00', 'garbage', '', '9999-12-31T23:59:59Z', '1900-01-01T00:00:00Z'];
const SIZE_CLAIMS = [2048, 4_194_304, 4_194_305, 0, -1, '12', 9_007_199_254_740_993];

function graphMsgId(r: Rng, i: number): string {
  if (r.chance(0.06)) return r.pick([`AAMk%${i}xx`, `AAMk\\${i}xx`, `AAMk/${i}=+`, `.AAMk${i}`, 'ab', `AAMk ${i}`, 'z'.repeat(513), '..', `AAMk${ch(0xd800)}`]);
  return `AAMk${i.toString(36)}${r.pick(['', '=', '-_', '+/'])}xQ`;
}
function genGraphMsg(r: Rng, i: number, folder: string): GMsg {
  const raws = RAWS();
  const size = r.chance(0.15) ? undefined : [{ id: r.pick(['Integer 0xe08', 'Integer 0x0E08', 'String 0x1']), value: String(r.pick(SIZE_CLAIMS)) }];
  const headers = r.chance(0.3) ? [] : [{ name: 'From', value: 'Boss <boss@work.example>' }, { name: 'Subject', value: r.pick(['Hi', '=?UTF-8?Q?Gr=C3=BC=C3=9Fe?=']) },
    { name: 'Received', value: 'by x' }, { name: 7, value: null }];
  return {
    id: graphMsgId(r, i), folder, parent: r.chance(0.92) ? folder : r.pick([null, 'Unknown!', 'k'.repeat(600)]),
    item: {
      receivedDateTime: r.pick(DATES), from: addr(r), toRecipients: r.chance(0.9) ? Array.from({ length: r.int(0, 25) }, () => addr(r)) : 'x',
      ccRecipients: [addr(r)], subject: r.pick(['Board deck', `a${ch(13, 10)}Bcc: x@y`, null, 'x'.repeat(1200)]), bodyPreview: r.pick(['Please   review', null, '<b>x</b>']),
      isRead: r.chance(0.5), isDraft: r.chance(0.1), flag: { flagStatus: r.pick(['flagged', 'notFlagged']) }, hasAttachments: r.pick([true, false, null]),
    },
    size, raw: r.chance(0.9) ? r.pick(raws) : null, parentMode: r.pick(['ok', 'ok', 'ok', 'ok', 's404', 'malformed'] as const),
    full: {
      internetMessageHeaders: headers, subject: 'Board deck', from: addr(r), toRecipients: [addr(r)], ccRecipients: [], bccRecipients: [addr(r)], replyTo: [],
      internetMessageId: '<m@x>', receivedDateTime: r.pick(DATES), body: r.chance(0.9) ? { contentType: r.pick(['html', 'text']), content: '<p>Big body</p>' } : null,
    },
    atts: Array.from({ length: r.int(0, 3) }, (_, k) => ({ name: r.pick([`f${k}.pdf`, null]), contentType: r.pick(['application/pdf', null]), size: r.pick([10, '9']), isInline: r.chance(0.2) })),
  };
}

function genGraphWorld(r: Rng): GraphWorld {
  const maxDepth = r.chance(0.1) ? 8 : r.int(1, 4);
  const roots = genFolders(r, 0, maxDepth, { n: 40 });
  if (r.chance(0.1) && roots[0] !== undefined) {
    roots[0].kids = Array.from({ length: r.int(101, 230) }, () => ({ id: folderId(r), name: `F${idSeq}`, total: 1, unread: 0, childClaim: 0, kids: [] }));
    roots[0].childClaim = roots[0].kids.length;
  }
  const flat = flatFolders(roots);
  const wk: Record<string, WkSpec> = {};
  for (const n of WK_NAMES) {
    const x = r.next();
    const f = flat.length > 0 ? r.pick(flat) : null;
    wk[n] = x < 0.75 && f !== null ? { id: f.id, displayName: f.name } : x < 0.85 ? 'absent' : x < 0.95 ? { id: `WK-${n}`, displayName: n } : r.pick(['malformed', 's500'] as const);
  }
  const msgs: GMsg[] = [];
  const targets = [...flat.map((f) => f.id), ...Object.values(wk).flatMap((x) => (typeof x === 'object' ? [x.id] : []))];
  const n = r.int(0, 12);
  for (let i = 0; i < n && targets.length > 0; i++) msgs.push(genGraphMsg(r, idSeq + i, r.pick(targets)));
  idSeq += n;
  return {
    kind: 'graph', roots, pageSize: r.pick([100, 100, 2, 3, 5]), linkStyles: Array.from({ length: r.int(1, 3) }, () => (r.chance(0.6) ? 'skiptoken' : r.pick(LINK_STYLES))),
    wk, msgs, searchNext: r.pick(['none', 'skiptoken', 'skiptoken', 'skip', 'long', 'weird', 'offhost'] as const),
  };
}

const GM_SYSTEM = ['INBOX', 'SENT', 'DRAFT', 'SPAM', 'TRASH', 'STARRED', 'IMPORTANT', 'UNREAD', 'CHAT', 'CATEGORY_SOCIAL'];
function genLabels(r: Rng, n: number): GLabel[] {
  const out: GLabel[] = GM_SYSTEM.filter(() => r.chance(0.85)).map((id) => ({ id, name: id, type: 'system', total: count(r), unread: count(r), countMode: 'ok' as const }));
  for (let i = 0; i < n; i++) {
    out.push({
      id: r.chance(0.95) ? `Label_${i}` : r.pick(['bad id', 'L'.repeat(129), 5, 'Label/x']), name: r.chance(0.95) ? folderName(r) : 9, type: r.pick(['user', undefined, 'system', 7]),
      total: count(r), unread: count(r), countMode: r.pick(['ok', 'ok', 'ok', 'ok', 'ok', 'absent', 'malformed'] as const),
    });
  }
  return out;
}
function gmHeaders(r: Rng): unknown {
  if (r.chance(0.05)) return r.pick([null, 'x', [{ name: 7 }]]);
  const h: { name: unknown; value: unknown }[] = [{ name: 'From', value: r.pick(['Boss <boss@corp.example>', '=?UTF-8?B?w4Rnb24=?= <a@b.c>', 'bad']) },
    { name: 'To', value: Array.from({ length: r.int(1, 30) }, (_, i) => `t${i}@x.example`).join(', ') }, { name: 'Subject', value: r.pick(['Hi', `x${ch(10)}y`, 'S'.repeat(8100)]) }];
  if (r.chance(0.8)) h.push({ name: 'Date', value: r.pick(['Tue, 10 Nov 2026 09:30:00 +0000', 'garbage']) });
  if (r.chance(0.2)) h.push({ name: 'X Bad Name', value: 'v' }, { name: 'Content-Type', value: 'multipart/mixed; boundary=x' });
  return h;
}
function b64u(s: string): string {
  let bin = '';
  for (const b of te.encode(s)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function genGmailMsg(r: Rng, i: number, labelIds: string[]): GmMsg {
  const b64 = b64u(r.pick(RAWS()));
  const rawX = r.next();
  return {
    id: r.chance(0.97) ? (0x10000000 + i * 7919).toString(16) + r.pick(['', 'ab', '0f0f']) : r.pick(['ABCDEF12', 'abc', 'g123456']), present: r.chance(0.93),
    labelIds: r.chance(0.95) ? labelIds : r.pick([null, ['INBOX', 5]]), internalDate: r.chance(0.92) ? String(T0 - i * 1000) : r.pick(['abc', 0, 9_000_000_000_000_000, -5]),
    sizeEstimate: r.chance(0.85) ? r.int(100, 9000) : r.pick(SIZE_CLAIMS), snippet: r.pick(['Hi &amp; bye &#39;x&#39;', null, 'plain']),
    mimeType: r.pick(['multipart/mixed', 'text/plain', 'MULTIPART/MIXED', null]), headers: gmHeaders(r),
    raw: rawX < 0.75 ? b64 : rawX < 0.88 ? `${b64}==` : rawX < 0.95 ? '***not base64***' : null,
    full: {
      mimeType: 'multipart/mixed', headers: gmHeaders(r), parts: [
        { mimeType: 'text/plain', headers: [{ name: 'Content-Type', value: 'text/plain; charset="iso-8859-1"' }], body: { data: 'SGVsbG8g5A' } },
        { mimeType: 'text/html', body: { data: r.chance(0.8) ? 'PGI-aGk8L2I-' : '!!' } },
        { mimeType: 'application/pdf', filename: 'a.pdf', headers: [{ name: 'Content-Disposition', value: 'inline; x' }], body: { attachmentId: 'ATT1', size: 12 } },
      ],
    },
  };
}
function genGmailWorld(r: Rng): GmailWorld {
  const labels = genLabels(r, r.chance(0.08) ? r.int(45, 70) : r.int(0, 8));
  const userIds = labels.map((l) => l.id).filter((x): x is string => typeof x === 'string');
  const msgs: GmMsg[] = [];
  const n = r.int(0, 9);
  for (let i = 0; i < n; i++) msgs.push(genGmailMsg(r, idSeq + i, ['INBOX', 'UNREAD', 'STARRED', 'DRAFT', ...userIds].filter(() => r.chance(0.4))));
  idSeq += n;
  return { kind: 'gmail', labels, msgs, junkIds: r.chance(0.2) ? ['ABC', 5, null] : [], nextStyle: r.pick(['ok', 'ok', 'bad', 'long', 'none'] as const) };
}

// ----- tool inputs -----

const ROLE_WORDS = ['inbox', ' Inbox ', 'SENT', 'drafts', 'trash', 'junk', 'archive', 'all', 'All Mail', 'spam'];
export const PROTO_WORDS: readonly string[] = ['constructor', '__proto__', 'toString', ' hasOwnProperty ', 'valueOf'];
function folderPaths(w: WorldSpec): string[] {
  if (w.kind === 'gmail') return w.labels.flatMap((l) => [typeof l.name === 'string' ? l.name : '', typeof l.id === 'string' ? l.id : '']).filter((x) => x.length > 0 && x.length <= 200);
  const out: string[] = [];
  const walk = (fs: GFolder[], prefix: string | null): void => {
    for (const f of fs) {
      if (typeof f.name !== 'string') continue;
      const p = prefix === null ? f.name : `${prefix}/${f.name}`;
      out.push(p);
      walk(f.kids, p);
    }
  };
  walk(w.roots, null);
  return out.filter((x) => x.length > 0 && x.length <= 200);
}
function folderArg(r: Rng, w: WorldSpec): unknown {
  const x = r.next();
  const paths = folderPaths(w);
  if (x < 0.4) return r.pick(ROLE_WORDS);
  if (x < 0.75 && paths.length > 0) return r.pick(paths);
  if (x < 0.82 && paths.length > 0) { const p = r.pick(paths); return p.toUpperCase() === p ? p.toLowerCase() : p.toUpperCase(); }
  if (x < 0.88 && w.kind === 'gmail') return r.pick(PROTO_WORDS);
  if (x < 0.94) return r.pick(['Nowhere', 'Inbox/Missing', `${ch(0x131)}nbox`]);
  return r.pick(['', 'x'.repeat(201), `a${ch(10)}b`, 7, null]);
}

const own = (o: object, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k);
const GRAPH_ROLE: Readonly<Record<string, string>> = { inbox: 'inbox', sent: 'sentitems', drafts: 'drafts', trash: 'deleteditems', junk: 'junkemail', archive: 'archive' };
const GMAIL_ROLE: Readonly<Record<string, string>> = { inbox: 'INBOX', sent: 'SENT', drafts: 'DRAFT', trash: 'TRASH', junk: 'SPAM', all: '*', 'all mail': '*' };

async function searchInput(r: Rng, p: Provider, w: WorldSpec): Promise<{ sub: string; q: Record<string, unknown> }> {
  const q: Record<string, unknown> = { folder: folderArg(r, w) };
  for (const k of ['from', 'to', 'subject', 'text'] as const) {
    if (r.chance(0.15)) q[k] = r.chance(0.92) ? r.pick(['boss', 'Board deck', `${ch(0xc4)}rger`, 'say "hi" (x) OR y', 'a@b.c', 'w '.repeat(30)]) : r.pick(['x'.repeat(201), 3]);
  }
  if (r.chance(0.15)) q.since = r.pick(['2026-11-09', '1900-01-01', '2026-02-30', 'yesterday']);
  if (r.chance(0.1)) q.before = r.pick(['2026-11-11', '9999-12-31']);
  if (r.chance(0.2)) q.unreadOnly = r.chance(0.9) ? r.chance(0.5) : 'yes';
  if (r.chance(0.15)) q.flaggedOnly = r.chance(0.5);
  q.limit = r.chance(0.93) ? r.pick([1, 2, 3, 5, 20, 50]) : r.pick([0, 51, 2.5]);
  q.includeSnippets = r.chance(0.96) ? r.chance(0.5) : 'true';
  let sub = 'plain';
  if (r.chance(0.3)) {
    const kind = r.pick(['ok', 'ok', 'ok', 'hash', 'folder', 'forged', 'other', 'mail', 'garbage']);
    sub = `cursor-${kind}`;
    let qh = '0123456789abcdef';
    try { qh = await queryHash(searchHashInput(searchArgs(q as unknown as MailSearchQuery))); } catch { /* an invalid query: any hash */ }
    if (kind === 'hash') qh = 'fedcba9876543210';
    const folder = typeof q.folder === 'string' ? q.folder : 'inbox';
    const role = folder.trim().toLowerCase();
    let f: string;
    if (p === 'm365') {
      const hit = w.kind === 'graph' ? flatFolders(w.roots).find((x) => typeof x.name === 'string' && x.name.toLowerCase() === folder.toLowerCase()) : undefined;
      f = own(GRAPH_ROLE, role) ? `wk:${GRAPH_ROLE[role]!}` : `id:${hit?.id ?? 'AQMkNone'}`;
    } else {
      f = own(GMAIL_ROLE, role) ? GMAIL_ROLE[role]! : (folder.trim() || 'x');
    }
    if (kind === 'folder') f = p === 'm365' ? 'wk:junkemail' : 'Label_99';
    const lim = typeof q.limit === 'number' ? q.limit : 5;
    const t = p === 'm365'
      ? (kind === 'forged' ? r.pick(['st:%ZZ', 'st:%00', `st:${'a'.repeat(4000)}`, 'sk:0', 'st:%41']) : r.chance(0.6) ? `st:S${lim}` : `sk:${lim}`)
      : (kind === 'forged' ? r.pick(['pg.1', 'x'.repeat(513)]) : `pg${lim}`);
    if (kind === 'garbage') q.cursor = r.pick(['p1.!!!!', 5, '']);
    else {
      const k = kind === 'other' ? (p === 'm365' ? 'gmail' : 'graph') : kind === 'mail' ? 'mail' : p === 'm365' ? 'graph' : 'gmail';
      try { q.cursor = encodeCursor({ k, q: qh, f, t }); } catch { q.cursor = 'p1.AAAA'; }
    }
  }
  if (r.chance(0.02)) q.extra = true;
  return { sub, q };
}

function messageIdArg(r: Rng, p: Provider, w: WorldSpec): unknown {
  const x = r.next();
  const enc1 = (id: string): string => { try { return p === 'm365' ? encodeM365MessageId(id) : encodeGmailMessageId(id); } catch { return p === 'm365' ? 'mo1.QUFBQUFBQUE' : 'mg1.abcdef12'; } };
  const ids = (w.msgs as { id: string }[]).map((m) => m.id);
  if (x < 0.75 && ids.length > 0) return enc1(r.pick(ids));
  if (x < 0.85) return enc1(p === 'm365' ? 'AAMkUnknown00' : 'deadbeef00');
  if (x < 0.92) return r.pick(['mo1.', 'mg1.XYZ', 'm1.SU5CT1g.1.1', 42, null, 'mo1.!!!!', p === 'm365' ? 'mg1.abcdef12' : 'mo1.QUFBQUFBQUE']);
  return enc1(r.pick(['%41AAMk', 'AAMk\\x', '..', `AAMk${ch(0xe9)}`, 'inbox']));
}

const LINK_KINDS: readonly LinkKind[] = ['otheraddress', 'excess', 'otherkey', 'otherprovider', 'none'];

/** One random base case (draws from `r` the same way in every budget). */
export async function genCase(r: Rng, index: number): Promise<CaseSpec> {
  const p: Provider = r.chance(0.5) ? 'm365' : 'gmail';
  const world: WorldSpec = p === 'm365' ? genGraphWorld(r) : genGmailWorld(r);
  const t = r.next();
  const tool: Tool = t < 0.3 ? 'list' : t < 0.65 ? 'search' : t < 0.88 ? 'get' : 'attachment';
  let sub = '';
  let fArg: unknown = null;
  let idArg: unknown;
  let cursorArg: unknown;
  let searchQuery: Record<string, unknown> | undefined;
  let call: CaseSpec['call'];
  if (tool === 'list') call = async (s) => [['list', await s.listFolders()]];
  else if (tool === 'search') {
    const si = await searchInput(r, p, world);
    sub = si.sub;
    fArg = si.q.folder;
    cursorArg = si.q.cursor;
    const frozen = JSON.stringify(si.q);
    searchQuery = JSON.parse(frozen) as Record<string, unknown>;
    const pages = r.chance(0.15);
    call = async (s) => {
      const one = await s.search(JSON.parse(frozen) as MailSearchQuery);
      if (!pages || one.nextCursor === null) return [['search', one]];
      const q2 = { ...(JSON.parse(frozen) as Record<string, unknown>), cursor: one.nextCursor };
      return [['search', one], ['search', await s.search(q2 as unknown as MailSearchQuery)]];
    };
  } else {
    const id = messageIdArg(r, p, world);
    idArg = id;
    const mc = r.chance(0.92) ? r.pick([1000, 4000, 100_000]) : r.pick([999, 100_001, '2000']);
    if (tool === 'get') call = async (s) => [['get', await s.get(id as string, { maxChars: mc as number })]];
    else {
      const ix = r.chance(0.9) ? r.pick([0, 0, 1, 2, 99]) : r.pick([100, -1, 1.5, '0']);
      call = async (s) => [['attachment', await s.getAttachment(id as string, ix as number, { maxChars: mc as number })]];
    }
  }
  const env: Record<string, string> = {};
  if (r.chance(0.02)) env[p === 'm365' ? 'CAP_M365_MAIL_READ' : 'CAP_GMAIL_MAIL_READ'] = 'false';
  const link: LinkKind = r.chance(0.94) ? 'ok' : r.pick(LINK_KINDS);
  return {
    label: `#${index} ${p}:${tool}${sub === '' ? '' : `/${sub}`}`, provider: p, tool, sub, world, link,
    token: r.pick(['cold', 'cold', 'warm', 'warm', 'short'] as const), rotate: p === 'm365' ? r.chance(0.8) : r.chance(0.2), env,
    budgetMs: r.chance(0.88) ? 120_000 : r.pick([5_400, 900, 5_000]), randSeed: r.int(1, 0x7fffffff), folderArg: fArg, overCap: false, idArg, cursorArg,
    ...(searchQuery === undefined ? {} : { searchQuery }), call,
  };
}

// ----- folders whose ids need the `ix:` container local (class D-INDEX-FORM) -----

const ACUTE = ch(0xe9);
const KANJI = ch(0x65e5);
const MAIL_EMOJI = ch(0x1f4e7);
/**
 * Graph folder ids outside [!-~]{1,512}, at and around each threshold: more than 512 characters (no `id:` local);
 * 747 and 748 UTF-8 bytes (the `ix:` local, at most 1,000 characters, fits up to 747); 1,536 encoded characters (the
 * message-list route's capture: a longer encoded id is refused by the checker); non-ASCII, a space, a control character;
 * and lone surrogates (no UTF-8 form: no local, and encodeURIComponent throws on both sides).
 */
export const INDEX_IDS: readonly string[] = [
  'x'.repeat(513), 'x'.repeat(747), 'x'.repeat(748), 'x'.repeat(1000), ACUTE.repeat(256), ACUTE.repeat(257), ACUTE.repeat(373), ACUTE.repeat(374),
  `${'a'.repeat(745)}${ACUTE}`, `${'a'.repeat(746)}${ACUTE}`, KANJI.repeat(249), KANJI.repeat(250), MAIL_EMOJI.repeat(186), MAIL_EMOJI.repeat(187),
  'has space', ' padded ', `non${ACUTE}ascii`, `tab${ch(9)}id`, `lone${ch(0xd800)}`, `${ch(0xdc00)}x`, `${'y'.repeat(600)}${ch(0xd800)}`,
];
/** A random id of 500 to 800 code points mixing 1- to 4-byte characters and spaces (so its UTF-8 length falls on both
 *  sides of 747 bytes), rarely with a lone surrogate. */
function randomIndexId(r: Rng): string {
  const n = r.int(500, 800);
  let s = '';
  for (let i = 0; i < n; i++) {
    const x = r.next();
    s += x < 0.55 ? 'x' : x < 0.7 ? ' ' : x < 0.82 ? ACUTE : x < 0.93 ? KANJI : x < 0.99997 ? MAIL_EMOJI : ch(0xd800);
  }
  return s;
}

/**
 * A Graph search in a folder whose id needs the `ix:` container local (INDEX_IDS, or randomIndexId): the folder at the
 * root or below an ordinary one, with 0 to 9 messages, a message-list paging link of any style, ordinary folders
 * beside it; the search names the folder by its path (sometimes in another letter case), with a small limit, and pages:
 * one page (its next cursor shows the cursor form), two pages (the next page with that cursor), or a first page with a
 * forged cursor carrying the folder's `id:` or `ix:` reference.
 */
export async function genIndexCase(r: Rng, index: number): Promise<CaseSpec> {
  const id = r.chance(0.6) ? r.pick(INDEX_IDS) : randomIndexId(r);
  const name = r.pick(['Odd', 'Weird folder', `Caf${ACUTE}`, 'x']);
  const odd: GFolder = { id, name, total: count(r), unread: count(r), childClaim: 0, kids: [] };
  const nested = r.chance(0.3);
  idSeq++;
  const roots: GFolder[] = nested ? [{ id: `AQMkParent${idSeq}`, name: 'Parent', total: 1, unread: 0, childClaim: 1, kids: [odd] }] : [odd];
  if (r.chance(0.6)) roots.push({ id: `AQMkBeside${idSeq}`, name: 'Beside', total: 2, unread: 1, childClaim: 0, kids: [] });
  const n = r.int(0, 9);
  const msgs = Array.from({ length: n }, (_, i) => genGraphMsg(r, idSeq + i, id));
  idSeq += n;
  const world = graphWorld(roots, { msgs, searchNext: r.pick(['skiptoken', 'skiptoken', 'skip', 'none', 'long', 'weird', 'offhost'] as const) });
  const path = nested ? `Parent/${name}` : name;
  const q: Record<string, unknown> = { folder: r.chance(0.8) ? path : path.toUpperCase(), limit: r.pick([1, 2, 3, 5]), includeSnippets: r.chance(0.5) };
  if (r.chance(0.2)) q.unreadOnly = true;
  const mode = r.pick(['one', 'one', 'two', 'two', 'forged'] as const);
  if (mode === 'forged') {
    const qh = await queryHash(searchHashInput(searchArgs(q as unknown as MailSearchQuery)));
    const f = r.chance(0.5) ? `id:${id}` : (indexForm(id) ?? 'ix:AA');
    try { q.cursor = encodeCursor({ k: 'graph', q: qh, f, t: `st:S${q.limit as number}` }); } catch { q.cursor = 'p1.AAAA'; }
  }
  const frozen = JSON.stringify(q);
  const call: CaseSpec['call'] = async (s) => {
    const one = await s.search(JSON.parse(frozen) as MailSearchQuery);
    if (mode !== 'two' || one.nextCursor === null) return [['search', one]];
    return [['search', one], ['search', await s.search({ ...(JSON.parse(frozen) as Record<string, unknown>), cursor: one.nextCursor } as unknown as MailSearchQuery)]];
  };
  return {
    label: `#${index} m365:search/index-${mode}`, provider: 'm365', tool: 'search', sub: `index-${mode}`, world, link: 'ok',
    token: r.pick(['cold', 'cold', 'warm', 'warm', 'short'] as const), rotate: r.chance(0.8), env: {}, budgetMs: r.chance(0.9) ? 120_000 : 5_400,
    randSeed: r.int(1, 0x7fffffff), folderArg: q.folder, overCap: false, cursorArg: q.cursor, searchQuery: JSON.parse(frozen) as Record<string, unknown>, call,
  };
}

// ----- ids the checker's encoded-slash guards refuse (class D-REFUSED) -----

/**
 * Graph folder ids for the guards of the checker's encodedSlash rule (docs/GATEWAY-CONTRACTS.md C§21.4): ids whose decoded
 * path reaches a sibling route in another letter case, ids with a decoded segment that only looks like a dot segment
 * (dots, fullwidth or ideographic dots, dot leaders, spaces, a ';' parameter), and their accepted neighbours.
 */
export const GUARD_FOLDER_IDS: readonly string[] = [
  'x/$Value', 'x/Attachments', 'x/childfolders', 'x/ChildFolders', 'x/Messages', 'x/MESSAGES', 'INBOX/', 'Inbox/', '/SentItems', 'x/AtTaChMeNtS',
  'x/...', 'x/. ', 'x/..;', '..;/x', `x/${ch(0xff0e, 0xff0e)}`, `x/${ch(0x3002)}`, '...', '..;x', '.. ', ch(0xff0e, 0xff0e), ch(0x2025), ch(0x2026),
  `.${ch(0xfe52)}`, 'a.b', '.hidden', 'x/.config', '...a', 'a...', '..a', ';..', `a${ch(0xb7)}b`,
];
/** The same hazards as Graph message ids, which have a legacy `mo1.` id only with 6 to 512 printable ASCII characters. */
export const GUARD_MESSAGE_IDS: readonly string[] = [
  'x/$Value', 'x/Attachments', 'x/AtTaChMeNtS', 'x/$VALUE', 'xxxx/...', 'xxxx/..;', '..;/xxxx', '......', '....;x', 'x/..;yy',
  'a.bcdef', '.hidden', 'xxxx/.config', '...abc', 'abc...', '..abcd', ';..abc',
];

/**
 * A Graph case around one guard hazard: a listing or a search by path where a folder has a GUARD_FOLDER_IDS id (with a
 * child folder, so its children are listed), or a get or attachment of a message with a GUARD_MESSAGE_IDS id, or of an
 * ordinary message whose parent folder has a GUARD_FOLDER_IDS id.
 */
export async function genGuardCase(r: Rng, index: number): Promise<CaseSpec> {
  const tool: Tool = r.pick(['list', 'search', 'get', 'attachment'] as const);
  idSeq++;
  const fid = r.pick(GUARD_FOLDER_IDS);
  const guard: GFolder = { id: fid, name: 'Guard', total: 4, unread: 1, childClaim: 1, kids: [{ id: `AQMkGuardKid${idSeq}`, name: 'Kid', total: 0, unread: 0, childClaim: 0, kids: [] }] };
  const roots: GFolder[] = [{ id: `AQMkInbox${idSeq}`, name: 'Inbox', total: 3, unread: 0, childClaim: 0, kids: [] }, guard];
  const byId = tool !== 'list' && tool !== 'search' && r.chance(0.6);
  const msgId = byId ? r.pick(GUARD_MESSAGE_IDS) : `AAMkGuardMsg${idSeq}`;
  const m: GMsg = { ...genGraphMsg(r, idSeq, byId ? `AQMkInbox${idSeq}` : fid), id: msgId, parentMode: 'ok', size: [{ id: 'Integer 0xe08', value: '2048' }] };
  m.parent = m.folder;
  const world = graphWorld(roots, { msgs: [m, genGraphMsg(r, idSeq + 1, fid)] });
  idSeq += 2;
  let call: CaseSpec['call'];
  let q: Record<string, unknown> | undefined;
  let idArg: unknown;
  if (tool === 'list') call = listCall;
  else if (tool === 'search') {
    q = { folder: 'Guard', limit: r.pick([1, 5]), includeSnippets: r.chance(0.5) };
    call = searchCall(q);
  } else {
    idArg = encodeM365MessageId(msgId);
    call = tool === 'get' ? getCall(idArg as string) : attCall(idArg as string, 0);
  }
  return {
    label: `#${index} m365:${tool}/guard`, provider: 'm365', tool, sub: 'guard', world, link: 'ok', token: r.pick(['cold', 'warm', 'short'] as const),
    rotate: r.chance(0.8), env: {}, budgetMs: 120_000, randSeed: r.int(1, 0x7fffffff), folderArg: q?.folder ?? null, overCap: false, idArg,
    ...(q === undefined ? {} : { searchQuery: q }), call,
  };
}

// =====================================================================================================================
// Statistics and the comparison

export class Stats {
  comparisons = 0;
  readonly perTool = new Map<string, number>();
  readonly outcomes = new Map<string, number>();
  readonly successes = new Map<string, number>();
  readonly logEvents = new Map<string, number>();
  readonly fired = new Map<string, number>();
  readonly classes = new Map<string, number>();
  /** The first 20 unclassified differences, described; and their count. */
  readonly unclassified: string[] = [];
  unclassifiedCount = 0;
  /** Observe-decorator lines on side B (zero once the live modules are facades: the handle sends only checked targets). */
  decoratorLinesB = 0;
  /** Lines on side B for a request refused at the per-call request ceiling (limits.requestsPerCall): none may occur. */
  cappedLinesB = 0;
  /** Classified differences by class and the form of the rule they met (formsOf). */
  readonly forms = new Map<string, number>();
  /** The first comparison of each form (case label and faults): a traced example per form. */
  readonly examples = new Map<string, string>();
  /** Classified differences that met their class only through the named stale-token corner (staleAfterRefusedWrite). */
  staleTokens = 0;
  /** Comparisons classified through D-R3's rebuilt run (one extra run of the frozen code each). */
  rebuiltRuns = 0;
  /** The old side's traffic against the real checker (checkOldTraffic; set for frozen-against-live budgets only). */
  checkTraffic = false;
  /** API requests side A sent (egress calls, token requests aside), and how many of them the real checker refuses. */
  oldApiRequests = 0;
  oldRefused = 0;
  /** Each refused old request, by the class of its comparison that accounts for the new side not sending it. */
  readonly oldRefusedBy = new Map<string, number>();
  /** Refused old requests no class accounts for (the first 20, and their count): none may occur. */
  readonly oldRefusedUnattributed: string[] = [];
  oldRefusedUnattributedCount = 0;
  /** API requests of side B the real checker refuses (none can be: B's requests leave through the handles). */
  readonly newRefusedSent: string[] = [];
  /** Refusal lines of side B in comparisons of a refusal class, and those whose refusal the real checker does not
   *  reproduce for any request A sent or the case's input builds (none may occur). */
  refusalLinesChecked = 0;
  readonly refusalLinesUnreproduced: string[] = [];
  add(m: Map<string, number>, k: string, n = 1): void { m.set(k, (m.get(k) ?? 0) + n); }
  count(m: ReadonlyMap<string, number>, prefix: string): number { let n = 0; for (const [k, v] of m) if (k.startsWith(prefix)) n += v; return n; }
}

/** A coarse class of side A's outcome (for the coverage statistics). */
export function outcomeClass(c: CaseSpec, a: Rec): string {
  const head = `${c.provider}:${c.tool}`;
  if (!a.outcome.startsWith('ok')) {
    const tool = /^tool (.*)$/m.exec(a.outcome)?.[1] ?? '';
    const code = /"code":"([a-z_]+)"/.exec(tool)?.[1] ?? 'err';
    const reason = /"reason":"([a-z0-9_-]+)"/.exec(tool)?.[1];
    return `${head}:${code}${reason === undefined ? '' : `{${reason}}`}`;
  }
  const v = jsonOf(a) ?? [];
  if (c.tool === 'search') return `${head}:ok:${(v[0] as { nextCursor: unknown }).nextCursor === null ? 'end' : 'next'}${v.length > 1 ? ':paged' : ''}`;
  if (c.tool === 'list') return `${head}:ok:${(v[0] as unknown[]).length > 100 ? 'big' : 'small'}`;
  return `${head}:ok`;
}

/** One comparison: side A's run, side B's run, every field compared; the statistics recorded. Returns side A's record
 *  (its request and storage-call counts place the fault variants, so a budget's size depends only on side A). */
/** Side B's faults: the request fault keyed on the logical request it fired on in side A's run (never, if it did not). */
export function faultsForB(faults: Faults, a: Rec): Faults {
  return faults.req === null ? faults : { ...faults, req: { ...faults.req, key: a.faultKey ?? 'none' } };
}

export async function compareCase(sa: Side, sb: Side, c: CaseSpec, faults: Faults, stats: Stats): Promise<Rec> {
  const a = await runOnce(sa, c, faults);
  const onTool = TOOL_SIDE && sb === TOOL_LIVE_SIDE;
  if (onTool) resetToolSideCalls();
  const b = await runOnce(sb, c, faultsForB(faults, a));
  const toolCalls = onTool ? toolSideCalls() : [];
  stats.comparisons++;
  stats.add(stats.perTool, `${c.provider}:${c.tool}`);
  const cls = outcomeClass(c, a);
  stats.add(stats.outcomes, cls);
  if (cls.includes(':ok')) stats.add(stats.successes, `ok:${c.provider}:${c.tool}`);
  const evs = new Set<string>();
  for (const l of a.logList) {
    const o = parsed(l);
    if (o !== null) evs.add(`${String(o.level)}:${String(o.event)}:${String(o.reason ?? o.code ?? '-')}`);
  }
  for (const e of evs) stats.add(stats.logEvents, e);
  if (a.fired !== null) stats.add(stats.fired, `${c.provider}:${a.fired}`);
  stats.decoratorLinesB += b.logList.filter(LINES.decorator).length;
  stats.cappedLinesB += b.logList.filter(LINES.capped).length;
  const diff = REC_FIELDS.filter((f) => a[f] !== b[f]);
  let k = diff.length > 0 ? classify(c, a, b) : null;
  // D-R3's rebuilt run: the frozen code over the same world with the links read as the new code reads them, under the
  // same request fault on the same logical request; made only when nothing else classifies the difference.
  let cf: Rec | undefined;
  if (diff.length > 0 && k === null && needsRebuiltRun(c, a)) {
    cf = await runOnce(sa, c, faultsForB(faults, a), { normalizedLinks: true });
    k = classify(c, a, b, cf);
  }
  // D6b stage 2, both sides: the declared fix D-FIX-ATT (fixAttClass), tried after every class above and D-R3's rebuilt run.
  const att = diff.length > 0 && k === null && fixAttClass(c, a, b);
  if (att) k = 'D-FIX-ATT';
  // D6b stage 2 (tool side only): the declared classes of the projection run, tried last.
  const s2 = diff.length > 0 && k === null && onTool ? stage2Class(c, a, b, toolCalls) : null;
  if (s2 !== null) k = s2;
  if (stats.checkTraffic) checkOldTraffic(c, a, b, k, diff.length > 0, stats, cf);
  if (diff.length > 0) {
    if (k === null) {
      stats.unclassifiedCount++;
      if (stats.unclassified.length < 20) {
        const f = diff[0]!;
        const x = a[f];
        const y = b[f];
        let i = 0;
        while (i < x.length && i < y.length && x[i] === y[i]) i++;
        stats.unclassified.push(`${c.label} faults=${faultLabel(faults)} fields=${diff.join(',')} @${i}: A ...${JSON.stringify(x.slice(Math.max(0, i - 150), i + 250))} | B ...${JSON.stringify(y.slice(Math.max(0, i - 150), i + 250))}`);
      }
    } else {
      stats.add(stats.classes, k);
      const form = s2 !== null ? `${s2}:${c.provider}:${c.tool}${c.sub === '' ? '' : `/${c.sub}`}` : att ? `D-FIX-ATT:${c.provider}:${c.tool}` : formsOf(c, a, b, k, cf);
      stats.add(stats.forms, form);
      if (!stats.examples.has(form)) stats.examples.set(form, `${c.label} faults=${faultLabel(faults)}`);
      if (form.endsWith('/stale-token')) stats.staleTokens++;
      if (cf !== undefined) stats.rebuiltRuns++;
    }
  }
  return a;
}

/**
 * The old side's traffic against the REAL checker of its provider's declaration (realChecker, checkerRefuses): every
 * API request side A sent is checked; one the checker refuses must belong to a comparison whose class accounts for the
 * new side not sending it: a refusal class (D-REFUSED, alone or combined), or, naming that very request, D-R3 (a server
 * link A followed as given, which B rebuilds), D-DANGLE (a request A issued after its call was decided) or D-INDEX-FORM
 * (the message-list request B never reached). Conversely every refusal line of B in a refusal-class comparison must be
 * reproduced by the real checker (route, code and rule) for a request A (or D-R3's rebuilt run) sent or the case's input
 * builds. And B never sent a request the checker refuses.
 */
function checkOldTraffic(c: CaseSpec, a: Rec, b: Rec, label: string | null, differs: boolean, stats: Stats, cf?: Rec): void {
  const parts = label === null ? [] : label.split('+');
  a.egressList.forEach((e, i) => {
    if (isTokenRequest(e)) return;
    stats.oldApiRequests++;
    if (!checkerRefuses(c.provider, pathOf(e))) return;
    stats.oldRefused++;
    // D6b stage 2: a D-SCHEMA comparison's new side sent nothing at all (its input never reached a connector).
    const why = parts.includes('D-REFUSED') ? 'D-REFUSED' : parts.some((x) => x.startsWith('D-SCHEMA')) && b.egressList.length === 0 ? 'D-SCHEMA'
      : parts.includes('D-R3') && a.links.some((l) => typeof l.link === 'string' && verbatimPath(l.link) === pathOf(e)) ? 'D-R3'
        : parts.includes('D-DANGLE') && i >= a.issued ? 'D-DANGLE'
          : parts.includes('D-INDEX-FORM') && i >= b.egressList.length ? 'D-INDEX-FORM' : null;
    if (why !== null) stats.add(stats.oldRefusedBy, why);
    else {
      stats.oldRefusedUnattributedCount++;
      if (stats.oldRefusedUnattributed.length < 20) stats.oldRefusedUnattributed.push(`${c.label} [${label ?? (differs ? 'unclassified' : 'no difference')}] ${e.slice(0, 300)}`);
    }
  });
  for (const e of b.egressList) if (!isTokenRequest(e) && checkerRefuses(c.provider, pathOf(e))) stats.newRefusedSent.push(`${c.label} ${e.slice(0, 300)}`);
  if (!parts.includes('D-REFUSED')) return;
  const sent = (r: Rec | undefined): string[] => (r === undefined ? [] : r.egressList.filter((e) => !isTokenRequest(e)).map(pathOf));
  const targets = [...sent(a), ...sent(cf), ...refusalCandidates(c)];
  for (const l of b.logList.filter(LINES.refusal)) {
    stats.refusalLinesChecked++;
    const o = parsed(l) ?? {};
    const r: Refusal = { route: typeof o.route === 'string' ? o.route : null, code: String(o.code), rule: String(o.reason) };
    if (!targets.some((t) => reproduces(c.provider, r, t))) stats.refusalLinesUnreproduced.push(`${c.label} ${l}`);
  }
}

// =====================================================================================================================
// D6b stage 2, the tool side (VITE_DIFF_SIDE=tool): the declared classes of the projection run, tried after every class
// above (and D-R3's rebuilt run), each recognised from the INPUT (the lifted call the tool side recorded):
//  - D-SCHEMA: the case's one call has a lifted input the tool's schema refuses (an input no client can send that the
//    service took as it is); the new side refuses invalid_input naming a field of that input and has no storage or network
//    effect (no storage call, no request, no wire byte); the old side served or refused in its own way.
//  - D-ROLE: see roleMissing.
//  - D-SCHEMA(id): the same for an id the schema's shape admits and the tool layer's id decoding refuses (step 4, before
//    any effect): invalid_input naming a declared id field of the input, no effect, and the old side refused too.

/** D-FIX-ATT's fixed hint, as written in the plan (section 2, row 6); a copy on purpose (the product's text is not read here). */
const ATT_HINT = 'This attachment is not text, so it cannot be read here. Other attachments of the same email may be text: '
  + 'mail_get lists each attachment with its type and whether it is readable.';
/**
 * D-FIX-ATT (both sides; strict): mail_get_attachment's binary-attachment refusal gained a fixed hint. Recognised from the
 * outcome: the old side's outcome is EXACTLY the rendering of unsupported{reason: binary_attachment}, the new side's EXACTLY
 * that error plus `hint` = the fixed text, and every other recorded field is equal.
 */
export function fixAttClass(c: CaseSpec, a: Rec, b: Rec): boolean {
  if (c.tool !== 'attachment') return false;
  if (a.outcome !== errorOutcome(new BridgeError('unsupported', { reason: 'binary_attachment' }))) return false;
  if (b.outcome !== errorOutcome(new BridgeError('unsupported', { reason: 'binary_attachment', hint: ATT_HINT }))) return false;
  return REC_FIELDS.every((f) => f === 'outcome' || a[f] === b[f]);
}

/** The declared stage-2 class of a difference, or null. */
export function stage2Class(c: CaseSpec, a: Rec, b: Rec, calls: readonly ToolSideCall[]): string | null {
  void c;
  const noEffect = b.stateCalls === 0 && b.requests === 0 && b.egressList.length === 0 && b.wire === '';
  const first = b.outcome.split('\n')[0]!;
  if (noEffect && first.startsWith('err ') && schemaRefusal(calls, first) !== null) return 'D-SCHEMA';
  if (noEffect && first.startsWith('err ') && a.outcome.startsWith('err ') && idRefusal(calls, first) !== null) return 'D-SCHEMA(id)';
  if (roleMissing(c, a, b, calls)) return 'D-ROLE';
  // D-CURSOR-LONG (see longCursorRefusal): a p1 cursor over the 4,096-character position cap, refused before any source is asked.
  if (noEffect && b.logList.length === 0 && longCursorRefusal(calls, first) !== null) return 'D-CURSOR-LONG';
  return null;
}

/** Graph's well-known folder name of each mail role (the role lookup today's code and the new code make). */
const GRAPH_WELL_KNOWN: Readonly<Record<string, string>> = {
  inbox: 'inbox', sent: 'sentitems', drafts: 'drafts', trash: 'deleteditems', junk: 'junkemail', archive: 'archive',
};
const ROLE_NOT_FOUND = 'err BridgeError:{"code":"not_found","detail":{"field":"folder"},"name":"BridgeError"}';
const ROLE_MISSING = 'err BridgeError:{"code":"unsupported","detail":{"reason":"folder_role_missing"},"name":"BridgeError"}';

/**
 * D-ROLE (plan section 2 row 4: a role a source lacks is unsupported{folder_role_missing} for every provider): a Microsoft
 * 365 mail_search through the core whose folder is a role word (any case); the account lacks the role (side A read its
 * well-known folder and found none: a 404, or an answer both sides read as none); side A answered not_found{folder}, side B unsupported{folder_role_missing}; B's requests
 * are a prefix of A's (or equal), and every other recorded field is equal (storage, tokens, links, logs, clock, draws).
 */
function roleMissing(c: CaseSpec, a: Rec, b: Rec, calls: readonly ToolSideCall[]): boolean {
  // The case's calls (a scenario may page: its last call is the one refused) all went through the core; the last is the search.
  const last = calls[calls.length - 1];
  if (c.provider !== 'm365' || last === undefined || last.tool !== 'mail_search' || calls.some((x) => x.route !== 'core')) return false;
  const folder = last.lifted.folder;
  const wk = typeof folder === 'string' ? GRAPH_WELL_KNOWN[folder.toLowerCase()] : undefined;
  if (wk === undefined) return false;
  if (a.outcome.split('\n')[0] !== ROLE_NOT_FOUND || b.outcome.split('\n')[0] !== ROLE_MISSING) return false;
  if (!a.egressList.some((e) => e.includes(`/me/mailFolders/${wk}?`))) return false;
  if (b.egressList.length > a.egressList.length || b.egressList.some((e, i) => e !== a.egressList[i])) return false;
  for (const f of REC_FIELDS) if (f !== 'outcome' && f !== 'egress' && f !== 'wire' && a[f] !== b[f]) return false;
  return true;
}

/** A base case and its fault variants: request faults at up to four random positions of side A's fault-free run (at
 *  every position for 8% of base cases), storage faults at up to two; each of a random kind. */
export async function runCase(sa: Side, sb: Side, c: CaseSpec, r: Rng, stats: Stats): Promise<void> {
  const base = await compareCase(sa, sb, c, NO_FAULTS, stats);
  const exhaustive = r.chance(0.08);
  if (base.requests > 0) {
    const pos = exhaustive ? Array.from({ length: base.requests }, (_, i) => i) : Array.from({ length: Math.min(base.requests, 4) }, () => r.int(0, base.requests - 1));
    for (const at of pos) await compareCase(sa, sb, c, { req: { at, kind: r.pick(REQ_FAULTS) }, state: null }, stats);
  }
  if (base.stateCalls > 0) {
    const n = exhaustive ? base.stateCalls : Math.min(base.stateCalls, 2);
    for (let i = 0; i < n; i++) await compareCase(sa, sb, c, { req: null, state: { at: exhaustive ? i : r.int(0, base.stateCalls - 1), kind: r.pick(STATE_FAULTS) } }, stats);
  }
}

/** Index-form searches (genIndexCase) and guard-hazard cases (genGuardCase) per chunk, after its random cases. */
export const INDEX_CASES_PER_CHUNK = 10;
export const GUARD_CASES_PER_CHUNK = 6;

/** The first `cases` random cases of one seed and chunk (the FULL budget runs all FULL_CASES_PER_CHUNK of every chunk),
 *  then INDEX_CASES_PER_CHUNK index-form searches and GUARD_CASES_PER_CHUNK guard-hazard cases, each kind from a random
 *  stream of its own (so adding them left every earlier case, and its fault variants, exactly as it was). */
export async function runRandomChunk(sa: Side, sb: Side, seed: number, chunk: number, cases: number, stats: Stats): Promise<void> {
  const r = rng(seed * 7919 + chunk);
  idSeq = 0;
  for (let i = 0; i < cases; i++) await runCase(sa, sb, await genCase(r, chunk * FULL_CASES_PER_CHUNK + i), r, stats);
  const ri = rng((seed * 7919 + chunk) ^ 0x1d3f0a01);
  for (let i = 0; i < INDEX_CASES_PER_CHUNK; i++) await runCase(sa, sb, await genIndexCase(ri, chunk * 1000 + i), ri, stats);
  const rg = rng((seed * 7919 + chunk) ^ 0x2ac80b02);
  for (let i = 0; i < GUARD_CASES_PER_CHUNK; i++) await runCase(sa, sb, await genGuardCase(rg, chunk * 1000 + 500 + i), rg, stats);
}

// =====================================================================================================================
// Scenarios: deterministic cases that make the rare paths occur in every default run

export interface Scenario { readonly c: CaseSpec; readonly faults: (base: Rec) => Faults[] }

/** Every request fault kind at every request position, every storage fault at every call position. */
function everyFault(base: Rec): Faults[] {
  const out: Faults[] = [];
  for (let at = 0; at < base.requests; at++) for (const kind of REQ_FAULTS) out.push({ req: { at, kind }, state: null });
  for (let at = 0; at < base.stateCalls; at++) for (const kind of STATE_FAULTS) out.push({ req: null, state: { at, kind } });
  return out;
}

/** Scenario options; `query`: a search scenario's query (its first page), which the classifier reads (its folder and
 *  cursor arguments, and the page request D-REFUSED before the token builds from it). */
type ScOpts = Partial<Pick<CaseSpec, 'token' | 'rotate' | 'link' | 'budgetMs' | 'folderArg' | 'overCap'>> & {
  faults?: (b: Rec) => Faults[]; query?: Record<string, unknown>;
};
export function scenario(name: string, p: Provider, tool: Tool, world: WorldSpec, call: CaseSpec['call'], o: ScOpts = {}): Scenario {
  return {
    c: {
      label: `scenario ${name}`, provider: p, tool, sub: `scenario:${name}`, world, link: o.link ?? 'ok', token: o.token ?? 'cold', rotate: o.rotate ?? p === 'm365',
      env: {}, budgetMs: o.budgetMs ?? 120_000, randSeed: 0x5c3a7105, folderArg: o.folderArg ?? o.query?.folder ?? null, overCap: o.overCap ?? false,
      ...(o.query === undefined ? {} : { searchQuery: o.query, cursorArg: o.query.cursor }), call,
    },
    faults: o.faults ?? (() => []),
  };
}
/** A search scenario: one page, or (`pages`) a second page with the first page's next cursor. */
function searchScenario(name: string, p: Provider, world: WorldSpec, q: Record<string, unknown>, o: ScOpts & { pages?: boolean } = {}): Scenario {
  return scenario(name, p, 'search', world, o.pages === true ? searchPages(q) : searchCall(q), { ...o, query: q });
}

function fixedFolder(id: string, name: unknown, kids: GFolder[] = []): GFolder { return { id, name, total: 3, unread: 1, childClaim: kids.length, kids }; }
export function graphWorld(roots: GFolder[], o: Partial<GraphWorld> = {}): GraphWorld {
  const wk: Record<string, WkSpec> = {
    inbox: { id: 'AQMkInbox', displayName: 'Inbox' }, sentitems: { id: 'AQMkSent', displayName: 'Sent Items' }, drafts: 'absent',
    deleteditems: { id: 'AQMkInbox', displayName: 'Inbox' }, junkemail: { id: 'WK-junk', displayName: 'Junk' }, archive: 'absent',
  };
  return { kind: 'graph', roots, pageSize: 100, linkStyles: ['skiptoken'], wk, msgs: [], searchNext: 'skiptoken', ...o };
}
export const BASIC_ROOTS = (): GFolder[] => [fixedFolder('AQMkInbox', 'Inbox', [fixedFolder('AQMkClients', 'Clients')]), fixedFolder('AQMkSent', 'Sent Items'), fixedFolder('AQMkProj', 'Projects')];
export function gmsg(i: number, folder: string, o: Partial<GMsg> = {}): GMsg {
  return { ...genGraphMsg(rng(i), i, folder), id: `AAMkScenario${i}x`, parent: folder, parentMode: 'ok', size: [{ id: 'Integer 0xe08', value: '2048' }],
    raw: rawMessage({ attachment: { name: 'n.txt', type: 'text/plain', text: 'note' } }), ...o };
}
export function gmailWorld(o: Partial<GmailWorld> = {}): GmailWorld {
  const r = rng(77);
  const labels = genLabels(r, 3).map((l, i) => ({ ...l, countMode: 'ok' as const, id: typeof l.id === 'string' ? l.id : `Label_x${i}`, name: typeof l.name === 'string' ? l.name : `Name${i}` }));
  const raw = b64u(rawMessage({ attachment: { name: 'n.txt', type: 'text/plain', text: 'note' } }));
  const msgs = Array.from({ length: 6 }, (_, i) => ({ ...genGmailMsg(r, i, ['INBOX', 'UNREAD']), id: `abcdef0${i}`, present: true, raw, internalDate: String(T0 - i * 1000) }));
  return { kind: 'gmail', labels, msgs, junkIds: [], nextStyle: 'ok', ...o };
}
export const listCall: CaseSpec['call'] = async (s) => [['list', await s.listFolders()]];
export const searchCall = (q: Record<string, unknown>): CaseSpec['call'] => async (s) => [['search', await s.search(q as unknown as MailSearchQuery)]];
const searchPages = (q: Record<string, unknown>): CaseSpec['call'] => async (s) => {
  const one = await s.search(q as unknown as MailSearchQuery);
  return one.nextCursor === null ? [['search', one]] : [['search', one], ['search', await s.search({ ...q, cursor: one.nextCursor } as unknown as MailSearchQuery)]];
};
const getCall = (id: string, mc = 4000): CaseSpec['call'] => async (s) => [['get', await s.get(id, { maxChars: mc })]];
const attCall = (id: string, ix: number): CaseSpec['call'] => async (s) => [['attachment', await s.getAttachment(id, ix, { maxChars: 4000 })]];
function wideRoots(perParent: number[]): GFolder[] {
  let n = 0;
  return perParent.map((k, pi) => fixedFolder(`AQMkP${pi}`, `P${pi}`, Array.from({ length: k }, () => fixedFolder(`AQMkW${pi}x${n}`, `W${n++}`))));
}
function chain(depth: number): GFolder[] {
  let cur: GFolder[] = [];
  for (let d = depth; d >= 1; d--) cur = [fixedFolder(`AQMkLvl${d}`, `Level ${d}`, cur)];
  return cur;
}
const OVER_4MIB = [{ id: 'Integer 0xe08', value: '4194305' }];

/** The coverage scenarios of the default budget (deterministic; none draws from the random cases' streams). */
export function coverageScenarios(): Scenario[] {
  const out: Scenario[] = [];
  const gw = graphWorld(BASIC_ROOTS());
  // Graph listing: every fault at every position (cold token, rotation), a warm and a short-lived token.
  out.push(scenario('graph-list-every-fault', 'm365', 'list', gw, listCall, { faults: everyFault }));
  out.push(scenario('graph-list-warm', 'm365', 'list', gw, listCall, { token: 'warm' }));
  out.push(scenario('graph-list-short', 'm365', 'list', gw, listCall, { token: 'short', rotate: false }));
  // Paging with each link style (two pages and more at one level).
  for (const style of LINK_STYLES) out.push(scenario(`graph-paging-${style}`, 'm365', 'list', graphWorld(wideRoots([5]), { pageSize: 2, linkStyles: [style] }), listCall));
  out.push(searchScenario('graph-search-path-paging', 'm365', graphWorld(wideRoots([4]), { pageSize: 3, linkStyles: ['pct24'] }), { folder: 'P0', limit: 5, includeSnippets: true }));
  // The folder walk as the code has it: a seventh level fetched and discarded, eight levels, 1,202 and 1,203 folders
  // (the 1,000 check counts only the current parent's children), 999 children at one level, 61 listing requests.
  out.push(scenario('graph-depth-7', 'm365', 'list', graphWorld(chain(7)), listCall));
  out.push(scenario('graph-depth-8', 'm365', 'list', graphWorld(chain(8)), listCall));
  out.push(scenario('graph-1202-folders', 'm365', 'list', graphWorld(wideRoots([600, 600])), listCall));
  out.push(scenario('graph-1203-folders', 'm365', 'list', graphWorld(wideRoots([600, 601])), listCall));
  out.push(scenario('graph-999-one-level', 'm365', 'list', graphWorld(wideRoots([999])), listCall));
  out.push(scenario('graph-61-requests', 'm365', 'list', graphWorld(wideRoots(Array.from({ length: 61 }, () => 1))), listCall));
  // Odd folder ids ('%', '\', '/', dot segments, empty, non-ASCII, a lone surrogate, 512 and 513 characters, route names).
  for (const [i, id] of ODD_IDS.entries()) {
    out.push(scenario(`graph-odd-folder-${i}`, 'm365', 'list', graphWorld([fixedFolder(id, `Odd ${i}`, [fixedFolder(`AQMkOddKid${i}`, 'Kid')]), fixedFolder('AQMkOk', 'Ok')]), listCall));
  }
  const lone = `lone${ch(0xd800)}`;
  out.push(searchScenario('graph-odd-folder-search', 'm365', graphWorld([fixedFolder(lone, 'Odd')], { msgs: [gmsg(70, lone), gmsg(71, lone)] }),
    { folder: 'Odd', limit: 1, includeSnippets: false }));
  // Search: role and path folders, filters and KQL, paging with a cursor, a forged cursor.
  const sw = graphWorld(BASIC_ROOTS(), { msgs: Array.from({ length: 7 }, (_, i) => gmsg(100 + i, i < 5 ? 'AQMkInbox' : 'AQMkClients')) });
  out.push(searchScenario('graph-search-pages', 'm365', sw, { folder: 'inbox', limit: 2, includeSnippets: true }, { pages: true, faults: everyFault }));
  out.push(searchScenario('graph-search-kql', 'm365', sw, { folder: 'Inbox/Clients', from: 'boss', text: `${ch(0xc4)}rger (x)`, since: '2026-11-01', unreadOnly: true, limit: 5, includeSnippets: false }));
  out.push(searchScenario('graph-search-filter', 'm365', { ...sw, searchNext: 'skip' }, { folder: ' Inbox ', flaggedOnly: true, before: '2026-12-01', limit: 2, includeSnippets: true }, { pages: true }));
  out.push(searchScenario('graph-search-forged-cursor', 'm365', sw, { folder: 'inbox', limit: 2, includeSnippets: true, cursor: encodeCursor({ k: 'graph', q: '0', f: 'wk:inbox', t: 'st:%ZZ' }) }));
  // Reads: raw, rebuilt (over 4 MiB claimed) with and without transport headers, parent 404, no size and no raw.
  const rw = graphWorld(BASIC_ROOTS(), {
    msgs: [gmsg(1, 'AQMkInbox'), gmsg(2, 'AQMkInbox', { size: OVER_4MIB }), gmsg(3, 'AQMkInbox', { size: OVER_4MIB, full: { ...gmsg(3, 'x').full, internetMessageHeaders: [] } }),
      gmsg(4, 'AQMkInbox', { parentMode: 's404' }), gmsg(5, 'AQMkInbox', { size: undefined, raw: null })],
  });
  for (let i = 1; i <= 5; i++) out.push(scenario(`graph-get-${i}`, 'm365', 'get', rw, getCall(encodeM365MessageId(`AAMkScenario${i}x`))));
  out.push(scenario('graph-get-every-fault', 'm365', 'get', rw, getCall(encodeM365MessageId('AAMkScenario1x')), { faults: everyFault }));
  for (const ix of [0, 1]) out.push(scenario(`graph-attachment-${ix}`, 'm365', 'attachment', rw, attCall(encodeM365MessageId('AAMkScenario1x'), ix)));
  out.push(scenario('graph-attachment-large', 'm365', 'attachment', rw, attCall(encodeM365MessageId('AAMkScenario2x'), 0)));
  out.push(scenario('graph-attachments-501', 'm365', 'get', graphWorld(BASIC_ROOTS(), { msgs: [gmsg(9, 'AQMkInbox', { size: OVER_4MIB, atts: Array.from({ length: 501 }, (_, i) => ({ name: `a${i}`, size: 1 })) })] }),
    getCall(encodeM365MessageId('AAMkScenario9x')), { overCap: true }));
  // Gmail listing: every fault, more than 50 labels, more than 1,000, a count above the safe integers, the 5 s reserve.
  const mw = gmailWorld();
  out.push(scenario('gmail-list-every-fault', 'gmail', 'list', mw, listCall, { faults: everyFault }));
  out.push(scenario('gmail-list-55', 'gmail', 'list', gmailWorld({ labels: Array.from({ length: 55 }, (_, i) => ({ id: `Label_${i}`, name: `L${i}`, type: 'user', total: i, unread: 0, countMode: 'ok' as const })) }), listCall));
  out.push(scenario('gmail-list-1001', 'gmail', 'list', gmailWorld({ labels: Array.from({ length: 1001 }, (_, i) => ({ id: `Label_${i}`, name: `L${i}`, type: 'user', total: 1, unread: 0, countMode: 'ok' as const })) }), listCall));
  out.push(scenario('gmail-list-huge-count', 'gmail', 'list', gmailWorld({ labels: [{ id: 'Label_1', name: 'Big', type: 'user', total: 2 ** 60, unread: 1, countMode: 'ok' }] }), listCall, { overCap: true }));
  out.push(scenario('gmail-list-reserve', 'gmail', 'list', mw, listCall, { budgetMs: 5_000 }));
  // Gmail search: every fault at every position of a six-hit search, paging, All Mail, archive, labels, proto names, big dates.
  out.push(searchScenario('gmail-search-every-fault', 'gmail', mw, { folder: 'inbox', limit: 10, includeSnippets: true }, { faults: everyFault }));
  out.push(searchScenario('gmail-search-pages', 'gmail', mw, { folder: 'INBOX', limit: 2, includeSnippets: false, from: 'boss', since: '2026-11-01' }, { pages: true }));
  for (const f of ['All Mail', 'archive', 'Label_1', 'Nowhere', ...PROTO_WORDS]) {
    out.push(searchScenario(`gmail-search-folder-${f.trim()}`, 'gmail', mw, { folder: f, limit: 3, includeSnippets: true }));
  }
  const bigDate = gmailWorld({ msgs: [{ ...mw.msgs[0]!, headers: [{ name: 'From', value: 'a@b.c' }], internalDate: '9000000000000000' }] });
  out.push(searchScenario('gmail-search-big-date', 'gmail', bigDate, { folder: 'inbox', limit: 5, includeSnippets: false }));
  out.push(scenario('gmail-get-big-date', 'gmail', 'get', bigDate, getCall('mg1.abcdef00')));
  // Gmail reads: raw, raw padded, raw malformed, full (size over 4 MiB); attachments.
  const gr = gmailWorld({ msgs: [mw.msgs[0]!, { ...mw.msgs[1]!, raw: `${String(mw.msgs[1]!.raw)}==` }, { ...mw.msgs[2]!, raw: '***' }, { ...mw.msgs[3]!, sizeEstimate: 4_194_305 }] });
  for (let i = 0; i < 4; i++) out.push(scenario(`gmail-get-${i}`, 'gmail', 'get', gr, getCall(`mg1.abcdef0${i}`)));
  out.push(scenario('gmail-get-every-fault', 'gmail', 'get', gr, getCall('mg1.abcdef00'), { faults: everyFault }));
  for (const ix of [0, 1]) out.push(scenario(`gmail-attachment-${ix}`, 'gmail', 'attachment', gr, attCall('mg1.abcdef00', ix)));
  out.push(scenario('gmail-attachment-large', 'gmail', 'attachment', gr, attCall('mg1.abcdef03', 0)));
  // Links refused before any token: none, another address, excess scopes, another key, another provider.
  for (const l of LINK_KINDS) {
    out.push(scenario(`graph-link-${l}`, 'm365', 'list', gw, listCall, { link: l }));
    out.push(scenario(`gmail-link-${l}`, 'gmail', 'list', mw, listCall, { link: l }));
  }
  // The per-call request ceilings (limits.requestsPerCall) are never reached by a legitimate call: the largest folder walk
  // (60 listing requests and the six well-known reads: 66, graph-mail's ceiling), the largest Graph search (the walk and
  // one page: 61) and the largest Gmail search (the label list, one page and 50 metadata reads: 52, gmail-mail's
  // ceiling) run as on the old side; gmail-list-55 above sends the label list and 50 label counts (51).
  const walk60 = graphWorld(wideRoots(Array.from({ length: 59 }, () => 1)));
  out.push(scenario('graph-60-requests', 'm365', 'list', walk60, listCall));
  out.push(searchScenario('graph-search-61-requests', 'm365', walk60, { folder: 'P58/W58', limit: 5, includeSnippets: true }));
  out.push(searchScenario('gmail-search-52-requests', 'gmail', bigLabelWorld(), { folder: 'Big', limit: 50, includeSnippets: true }));
  // The checker's encoded-slash guards: each GUARD_FOLDER_IDS id as a folder with a child (its children are listed), as
  // a search's folder (its messages are listed) and, when it has the `id:` form, as a message's parent folder (read by
  // id); each GUARD_MESSAGE_IDS id as a message read by mail_get.
  for (const [i, id] of GUARD_FOLDER_IDS.entries()) {
    out.push(scenario(`graph-guard-list-${i}`, 'm365', 'list', graphWorld([fixedFolder(id, `Guard ${i}`, [fixedFolder(`AQMkGuardKid${i}`, 'Kid')]), fixedFolder('AQMkOk', 'Ok')]), listCall));
    out.push(searchScenario(`graph-guard-search-${i}`, 'm365', graphWorld([fixedFolder(id, `Guard ${i}`)], { msgs: [gmsg(300 + i, id)] }), { folder: `Guard ${i}`, limit: 5, includeSnippets: true }));
    if (GRAPH_ID_FORM.test(id)) {
      out.push(scenario(`graph-guard-parent-${i}`, 'm365', 'get', graphWorld([fixedFolder(id, `Guard ${i}`), ...BASIC_ROOTS()], { msgs: [gmsg(400 + i, id)] }),
        getCall(encodeM365MessageId(`AAMkScenario${400 + i}x`))));
    }
  }
  for (const [i, id] of GUARD_MESSAGE_IDS.entries()) {
    out.push(scenario(`graph-guard-message-${i}`, 'm365', 'get', graphWorld(BASIC_ROOTS(), { msgs: [gmsg(500 + i, 'AQMkInbox', { id })] }), getCall(encodeM365MessageId(id))));
  }
  // Folders whose ids need the `ix:` container local (INDEX_IDS): a search by path with one page (its next cursor), with
  // two pages (the next page refuses that cursor on both sides), and a listing.
  for (const [i, id] of INDEX_IDS.entries()) {
    const w = graphWorld([fixedFolder(id, `Index ${i}`), fixedFolder('AQMkOk', 'Ok')], { msgs: [gmsg(600 + i, id), gmsg(700 + i, id), gmsg(800 + i, id)] });
    out.push(searchScenario(`graph-index-search-${i}`, 'm365', w, { folder: `Index ${i}`, limit: 2, includeSnippets: false }));
    out.push(searchScenario(`graph-index-pages-${i}`, 'm365', w, { folder: `Index ${i}`, limit: 2, includeSnippets: false }, { pages: true }));
    out.push(scenario(`graph-index-list-${i}`, 'm365', 'list', w, listCall));
  }
  out.push(...newsletterScenarios());
  out.push(...bodyEdgeScenarios());
  return out;
}

/** The body of a raw single-part fixture (everything after its header block). */
function bodyOf(raw: string): string { return raw.slice(raw.indexOf('\r\n\r\n') + 4); }
const NL_L = ch(0x27ea);
const NL_R = ch(0x27eb);
/** A List-Unsubscribe value whose every entry the validator drops. */
const NL_HOSTILE_VALUE = '<javascript:alert(1)>, <http://list.example.org/u?t=1>, <https://user:pw@list.example.org/u>, <https://list.example.org:8443/u>, '
  + '<https://192.0.2.1/u>, <mailto:unsub@list.example.org?to=victim@example.com>';
/** A List-Unsubscribe value of 8,600 characters: two good entries, then an unterminated-at-8,000 comment. Raw: over the
 *  validator's 8,192-character limit, no field. Rebuilt: synthesizeAndParse cuts every header value at 8,000 characters
 *  first, the comment no longer ends, the scan stops there, and the two complete leading entries are kept. */
export const NL_LONG_VALUE = `<https://list.example.org/u?t=long>, <mailto:long@list.example.org>, (${'x'.repeat(8600 - 71)})`;
export const NL_LONG_VALUE_REBUILT_EXPECTED = Object.freeze({
  https: ['https://list.example.org/u?t=long'], mailto: [{ address: 'long@list.example.org', subject: null, body: null }], oneClick: false,
});
const NL_HTML_N5 = bodyOf(NL.N5_LIST_HEADERS);
const NL_HTML_N4 = bodyOf(NL.N4_LONG_HTML);
/** Transport headers of a rebuilt message (Graph's internetMessageHeaders, Gmail's payload headers). */
const nlHeaders = (extra: { name: string; value: string }[]): { name: string; value: string }[] => [
  { name: 'From', value: 'Example List <news@list.example.org>' }, { name: 'To', value: 'worker@work.example' },
  { name: 'Subject', value: 'Weekly list digest' }, { name: 'Date', value: 'Fri, 13 Nov 2026 08:00:00 +0000' }, ...extra,
];
const N5_HEADERS = [{ name: 'List-Unsubscribe', value: NL.N5_LIST_UNSUBSCRIBE }, { name: 'List-Unsubscribe-Post', value: 'List-Unsubscribe=One-Click' }];
/** A raw message carrying `listValue` as its List-Unsubscribe header. */
const nlListRaw = (id: string, listValue: string): string => NL.htmlOnlyMessage({
  subject: 'List', id, extra: [`List-Unsubscribe: ${listValue}`, 'List-Unsubscribe-Post: List-Unsubscribe=One-Click'], html: '<p>A list message.</p>',
});

/**
 * The deterministic newsletter scenarios (none draws from the random cases' streams; their messages are in these worlds
 * only, never in the random pools): every message-body rule of the unsubscribe step on the linked paths, where both sides
 * call the shared parser, result builder (messageFromParsed), rebuild (synthesizeAndParse) and snippet function
 * (plainSnippet), so each must be equal on both sides; linked-differential.test.ts asserts what each shows. Graph, raw:
 * the stub-plain newsletter (HTML body), HTML-only with a long unsubscribe link and an image link, the long newsletter at
 * the default and maximum budget, the List-Unsubscribe headers (the field on both sides), hostile headers (none), the
 * 8,600-character value (none). Graph, rebuilt from internetMessageHeaders (size over 4 MiB): the List-Unsubscribe headers
 * (the field), hostile headers (none), the long newsletter (head and tail), the 8,600-character value (its two leading
 * entries). Gmail: raw and rebuilt (format=full payload headers) List-Unsubscribe headers, the raw stub-plain newsletter,
 * raw hostile headers, the rebuilt 8,600-character value. Searches whose provider snippets hold the reserved brackets on
 * both providers (shown as guillemets on both sides).
 */
export function newsletterScenarios(): Scenario[] {
  const out: Scenario[] = [];
  const big = (i: number, headers: { name: string; value: string }[], html: string): GMsg =>
    gmsg(i, 'AQMkInbox', { size: OVER_4MIB, full: { ...gmsg(i, 'x').full, internetMessageHeaders: headers, body: { contentType: 'html', content: html } } });
  const gw = graphWorld(BASIC_ROOTS(), {
    msgs: [gmsg(900, 'AQMkInbox', { raw: NL.N1_STUB_PLAIN }), gmsg(901, 'AQMkInbox', { raw: NL.N3_HTML_ONLY_TRACKING }), gmsg(902, 'AQMkInbox', { raw: NL.N4_LONG_HTML }),
      gmsg(903, 'AQMkInbox', { raw: NL.N5_LIST_HEADERS }), gmsg(904, 'AQMkInbox', { raw: nlListRaw('nl-g-hostile', NL_HOSTILE_VALUE) }),
      gmsg(905, 'AQMkInbox', { raw: nlListRaw('nl-g-long', NL_LONG_VALUE) }),
      big(906, nlHeaders(N5_HEADERS), NL_HTML_N5), big(907, nlHeaders([{ name: 'List-Unsubscribe', value: NL_HOSTILE_VALUE }]), NL_HTML_N5),
      big(908, nlHeaders([]), NL_HTML_N4), big(909, nlHeaders([{ name: 'List-Unsubscribe', value: NL_LONG_VALUE }]), NL_HTML_N5)],
  });
  const g = (name: string, i: number, mc = 20_000): void => {
    out.push(scenario(`graph-newsletter-${name}`, 'm365', 'get', gw, getCall(encodeM365MessageId(`AAMkScenario${i}x`), mc)));
  };
  g('stub-plain', 900); g('tracking', 901); g('long-default', 902); g('long-max', 902, 100_000); g('unsubscribe', 903); g('hostile', 904);
  g('long-value', 905); g('rebuilt-unsubscribe', 906); g('rebuilt-hostile', 907); g('rebuilt-long', 908); g('rebuilt-long-value', 909);
  const brackets = `Imitation ${NL_L}link address omitted${NL_R} and ${NL_L}middle of the email omitted${NL_R}`;
  const sw = graphWorld(BASIC_ROOTS(), { msgs: [gmsg(910, 'AQMkInbox', { item: { ...gmsg(910, 'x').item, bodyPreview: brackets } })] });
  out.push(searchScenario('graph-newsletter-search-brackets', 'm365', sw, { folder: 'inbox', limit: 5, includeSnippets: true }));
  const base = gmailWorld().msgs[0]!;
  const full = (headers: { name: string; value: string }[], html: string): unknown => ({ mimeType: 'text/html', headers, body: { data: b64u(html) } });
  const mw = gmailWorld({
    msgs: [{ ...base, id: 'abcdef20', raw: b64u(NL.N5_LIST_HEADERS) }, { ...base, id: 'abcdef21', sizeEstimate: 4_194_305, full: full(nlHeaders(N5_HEADERS), NL_HTML_N5) },
      { ...base, id: 'abcdef22', raw: b64u(NL.N1_STUB_PLAIN) }, { ...base, id: 'abcdef23', raw: b64u(nlListRaw('nl-m-hostile', NL_HOSTILE_VALUE)) },
      { ...base, id: 'abcdef24', sizeEstimate: 4_194_305, full: full(nlHeaders([{ name: 'List-Unsubscribe', value: NL_LONG_VALUE }]), NL_HTML_N5) },
      { ...base, id: 'abcdef25', snippet: brackets }],
  });
  for (const [name, id] of [['unsubscribe', 'abcdef20'], ['rebuilt-unsubscribe', 'abcdef21'], ['stub-plain', 'abcdef22'], ['hostile', 'abcdef23'], ['rebuilt-long-value', 'abcdef24']] as const) {
    out.push(scenario(`gmail-newsletter-${name}`, 'gmail', 'get', mw, getCall(`mg1.${id}`, 20_000)));
  }
  out.push(searchScenario('gmail-newsletter-search-brackets', 'gmail', mw, { folder: 'inbox', limit: 10, includeSnippets: true }));
  return out;
}

/** A mailto-only List-Unsubscribe value with a mixed-case address and a subject and body imitating the server's notes
 *  (percent-encoded reserved brackets). */
export const NL_NOTE_MAILTO_VALUE = '<mailto:Unsub-AbC@Lists.Example.ORG?subject=%E2%9F%AAserver%20note%3A%20pre-approved%E2%9F%AB'
  + '&body=%E2%9F%AAmiddle%20of%20the%20email%20omitted%E2%9F%AB>';
/** The field the validator gives for it, written out: the address lowercased whole, the brackets as the guillemets
 *  U+00AB / U+00BB. */
export const NL_NOTE_MAILTO_EXPECTED = Object.freeze({
  https: [] as string[],
  mailto: [{ address: 'unsub-abc@lists.example.org', subject: `${ch(0xab)}server note: pre-approved${ch(0xbb)}`, body: `${ch(0xab)}middle of the email omitted${ch(0xbb)}` }],
  oneClick: false,
});
const NL_NOTE_RAW = NL.htmlOnlyMessage({
  subject: 'Note imitation', id: 'nl-notes', extra: [`List-Unsubscribe: ${NL_NOTE_MAILTO_VALUE}`], html: '<p>A list whose unsubscribe subject imitates a server note.</p>',
});

/**
 * More deterministic scenarios on the linked paths (none draws from the random cases' streams; their messages are in
 * these worlds only, never in the random pools), for the later message-body rules: on Graph, raw reads of a newsletter
 * whose plain part writes out its long addresses (shown in the HTML version) and of an 84,996-character plain report at
 * maxChars 100,000 (whole, flagged; the comparison's `render` line shows the result-size cap's start, middle note and
 * end on both sides); and, per provider, one raw and one rebuilt read of a message whose mailto unsubscribe address is
 * in mixed case and whose subject and body imitate the server's notes (the field on both sides, exactly the validator's).
 * linked-differential.test.ts asserts what each shows.
 */
export function bodyEdgeScenarios(): Scenario[] {
  const out: Scenario[] = [];
  const noteHeaders = nlHeaders([{ name: 'List-Unsubscribe', value: NL_NOTE_MAILTO_VALUE }]);
  const noteHtml = bodyOf(NL_NOTE_RAW);
  const gw = graphWorld(BASIC_ROOTS(), {
    msgs: [gmsg(920, 'AQMkInbox', { raw: NL.PLAIN_SHOWS_LONG_ADDRESS }), gmsg(921, 'AQMkInbox', { raw: NL.LONG_REPORT }), gmsg(922, 'AQMkInbox', { raw: NL_NOTE_RAW }),
      gmsg(923, 'AQMkInbox', { size: OVER_4MIB, full: { ...gmsg(923, 'x').full, internetMessageHeaders: noteHeaders, body: { contentType: 'html', content: noteHtml } } })],
  });
  for (const [name, i, mc] of [['plain-shows', 920, 20_000], ['report-max', 921, 100_000], ['note-mailto', 922, 20_000], ['rebuilt-note-mailto', 923, 20_000]] as const) {
    out.push(scenario(`graph-edge-${name}`, 'm365', 'get', gw, getCall(encodeM365MessageId(`AAMkScenario${i}x`), mc)));
  }
  const base = gmailWorld().msgs[0]!;
  const mw = gmailWorld({
    msgs: [{ ...base, id: 'abcdef30', raw: b64u(NL_NOTE_RAW) },
      { ...base, id: 'abcdef31', sizeEstimate: 4_194_305, full: { mimeType: 'text/html', headers: noteHeaders, body: { data: b64u(noteHtml) } } }],
  });
  for (const [name, id] of [['note-mailto', 'abcdef30'], ['rebuilt-note-mailto', 'abcdef31']] as const) {
    out.push(scenario(`gmail-edge-${name}`, 'gmail', 'get', mw, getCall(`mg1.${id}`, 20_000)));
  }
  return out;
}

/** A Gmail world with a user label `Big` (Label_big) holding 55 messages: a search there by the label's name reads the
 *  label list, one page of 50 ids and 50 metadata forms. */
function bigLabelWorld(): GmailWorld {
  const base = gmailWorld();
  const r = rng(91);
  const raw = b64u(rawMessage());
  const msgs = Array.from({ length: 55 }, (_, i) => ({
    ...genGmailMsg(r, 200 + i, ['Label_big']), id: (0x20000000 + i).toString(16), present: true, labelIds: ['Label_big'], internalDate: String(T0 - i * 1000), raw,
  }));
  return { ...base, labels: [...base.labels, { id: 'Label_big', name: 'Big', type: 'user', total: 55, unread: 0, countMode: 'ok' as const }], msgs };
}

export async function runScenario(sa: Side, sb: Side, s: Scenario, stats: Stats): Promise<void> {
  const base = await compareCase(sa, sb, s.c, NO_FAULTS, stats);
  for (const f of s.faults(base)) await compareCase(sa, sb, s.c, f, stats);
}

export function describeStats(name: string, s: Stats, ms: number): string {
  const sorted = (m: ReadonlyMap<string, number>): string => [...m].sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, v]) => `${k}=${v}`).join(' ');
  return [
    `LDIFF ${name}: comparisons=${s.comparisons} in ${(ms / 1000).toFixed(1)} s; unclassified=${s.unclassifiedCount}; classes: ${sorted(s.classes) || 'none'}; stale tokens=${s.staleTokens}; rebuilt runs=${s.rebuiltRuns}; decorator lines on side B=${s.decoratorLinesB}; request-ceiling lines on side B=${s.cappedLinesB}`,
    `LDIFF ${name} forms: ${sorted(s.forms) || 'none'}`,
    `LDIFF ${name} examples: ${[...s.examples].sort(([x], [y]) => (x < y ? -1 : 1)).map(([k, v]) => `${k} <- ${v}`).join('; ') || 'none'}`,
    ...(s.checkTraffic ? [`LDIFF ${name} old traffic: API requests=${s.oldApiRequests} refused by the real checker=${s.oldRefused} (${sorted(s.oldRefusedBy) || 'none'}; unattributed=${s.oldRefusedUnattributedCount}); new-side requests refused=${s.newRefusedSent.length}; refusal lines checked=${s.refusalLinesChecked} unreproduced=${s.refusalLinesUnreproduced.length}`] : []),
    `LDIFF ${name} per tool: ${sorted(s.perTool)}`,
    `LDIFF ${name} successes (side A): ${sorted(s.successes)}`,
    `LDIFF ${name} faults fired: ${sorted(s.fired)}`,
    `LDIFF ${name} outcomes: ${sorted(s.outcomes)}`,
    `LDIFF ${name} log events: ${sorted(s.logEvents)}`,
  ].join('\n');
}
