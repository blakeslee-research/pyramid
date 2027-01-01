// Microsoft Graph v1.0 mail: the PURE helpers of the graph-mail connector (src/connectors/graph-mail/index.ts), MOVED from
// src/linked/graph.ts (D4c-mail-3 "linked mail, enforcing"; GATEWAY-CONTRACTS C§21.1). The connector source rules forbid
// what these need at a connector's module scope (regular-expression literals, frozen tables, arrays) and the bracket access
// a table lookup takes, so they live here, behind functions. Behaviour is today's, statement by statement: the path builders
// and their encoding, the role-folder table and the folder limits, the JSON shape readers (folderOf, sizeOf, flagsOf,
// isoOrNull), the KQL word rule, the message-list path, the page-token reader, and the vault's parseJsonObject (non-fatal
// UTF-8). Two things are new: rebuiltPagePath (R3: a folder listing's next page is rebuilt on OUR base from the link's
// $skiptoken or $skip, never sent as the server spelled it) and the container local forms (`id:`, `ix:`; C§21.3, A-M12).
// S2 adds the write side (the section at the end): the paths and canonical bodies of the move, flags and draft routes,
// the well-known destinations a move may name, and the role of each well-known folder (role hints).
//
// Connector-safe by construction: it value-imports only src/core/crypto (b64urlEncode, for the `ix:` local); its type imports
// are erased. Every export is a function, a primitive or deep-frozen plain data (no RegExp, Map or Set export:
// test/security/connector-exports.test.ts). The regular expressions below are module-private and are never handed out.
// No I/O, no state, no clock.
import type { MailboxRole } from '../../core/config';
import { b64urlEncode } from '../../core/crypto';
import type { MailFlags } from '../../core/services';

// ---------------------------------------------------------------------------------------------------------------------
// Constants (today's values; the facade keeps its own frozen copies of the two it exports, tied by a unit test)

/** Graph's well-known folder names for the bridge's roles. */
export const GRAPH_ROLE_FOLDERS: Readonly<Record<MailboxRole, string>> = Object.freeze({
  inbox: 'inbox', sent: 'sentitems', drafts: 'drafts', trash: 'deleteditems', junk: 'junkemail', archive: 'archive',
});
/** The roles in today's order (Object.keys(GRAPH_ROLE_FOLDERS)): the order of the six well-known reads of a listing, and
 *  the order of the role map, where a later role on the same folder id overwrites an earlier one. */
export const GRAPH_ROLES: readonly MailboxRole[] = Object.freeze(['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive'] as const);
/** Most folders listed, and most folder-listing requests per call. */
export const GRAPH_FOLDERS_MAX = 1_000;
export const GRAPH_FOLDER_REQUESTS_MAX = 60;
/** Levels listed (a seventh is fetched and discarded, as today). */
export const FOLDER_DEPTH_MAX = 6;
/** PidTagMessageSize: the message size in bytes (Graph has no size property of its own). */
const SIZE_PROP = "Integer 0x0E08";
export const SIZE_EXPAND = `$expand=singleValueExtendedProperties(${encodeURIComponent(`$filter=id eq '${SIZE_PROP}'`)})`;
export const LIST_SELECT = '$select=id,receivedDateTime,from,toRecipients,ccRecipients,subject,bodyPreview,isRead,isDraft,flag,hasAttachments';
/** The describe read's select (followed by SIZE_EXPAND): the message list's fields and the parent folder. */
export const DESCRIBE_SELECT = `${LIST_SELECT},parentFolderId`;
export const FOLDER_SELECT = '$select=id,displayName,totalItemCount,unreadItemCount,childFolderCount';
/** The well-known read's query. */
export const WELL_KNOWN_SELECT = '$select=id,displayName';
/** The parent-folder read's query. */
export const FOLDER_GET_SELECT = '$select=displayName';
/** The message metadata read's select (followed by SIZE_EXPAND). */
export const META_SELECT = '$select=id,parentFolderId,receivedDateTime,isRead,isDraft,flag';
/** The structured form of a large message. */
export const FULL_SELECT = '$select=internetMessageHeaders,subject,from,toRecipients,ccRecipients,bccRecipients,replyTo,internetMessageId,receivedDateTime,body';
/** A large message's attachment list. */
export const ATTACHMENTS_QUERY = '$select=name,contentType,size,isInline&$top=100';
/** The base of the top-level folder listing (route `folders`). */
export const FOLDERS_BASE = '/v1.0/me/mailFolders';

const SKIPTOKEN_RE = /^st:[A-Za-z0-9._~%+/=!*'(),-]{1,4000}$/;
const SKIP_RE = /^sk:[1-9]\d{0,5}$/;
/** A folder reference in a cursor: a well-known name or a folder id. */
const FOLDER_REF_RE = /^(?:wk:[a-z]{4,12}|id:[!-~]{1,512})$/;
/** A Graph id as today's code accepts one (message ids, parent folder ids, the `id:` local). */
const GRAPH_ID_RE = /^[!-~]{1,512}$/;
/** The size property, compared by value (Graph echoes it normalized, 'Integer 0xe08'). */
const SIZE_ID_RE = /^integer\s+0x0*e08$/i;
const KQL_DROP_RE = /[^\p{L}\p{N}@._+-]+/gu;
/** What a searchable word holds: a letter or a digit. */
const KQL_WORD_RE = /[\p{L}\p{N}]/u;
/** The longest LocalId (the kit's isLocalId: 1 to 1,000 printable ASCII characters). */
const LOCAL_ID_MAX = 1_000;

const enc = encodeURIComponent;

// ---------------------------------------------------------------------------------------------------------------------
// Predicates

/** A JSON object (not null, not an array). */
export function isJsonObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}
/** A string, else null. */
export function strOrNull(v: unknown): string | null {
  return typeof v === 'string' ? v : null;
}
/** A Graph id as today's code accepts one: 1 to 512 printable ASCII characters without space. */
export function isGraphId(v: unknown): v is string {
  return typeof v === 'string' && GRAPH_ID_RE.test(v);
}
/** A cursor's folder reference (`wk:<name>` or `id:<id>`), today's FOLDER_REF_RE. */
export function isFolderRef(v: unknown): v is string {
  return typeof v === 'string' && FOLDER_REF_RE.test(v);
}
/** A cursor's page token in the `st:` form, today's SKIPTOKEN_RE. */
export function isSkipToken(v: unknown): v is string {
  return typeof v === 'string' && SKIPTOKEN_RE.test(v);
}
/** A cursor's page token in the `sk:` form, today's SKIP_RE. */
export function isSkip(v: unknown): v is string {
  return typeof v === 'string' && SKIP_RE.test(v);
}
/** The well-known folder name of a role keyword (exactly one of the six, as given), else null. */
export function wellKnownName(role: unknown): string | null {
  switch (role) {
    case 'inbox': return GRAPH_ROLE_FOLDERS.inbox;
    case 'sent': return GRAPH_ROLE_FOLDERS.sent;
    case 'drafts': return GRAPH_ROLE_FOLDERS.drafts;
    case 'trash': return GRAPH_ROLE_FOLDERS.trash;
    case 'junk': return GRAPH_ROLE_FOLDERS.junk;
    case 'archive': return GRAPH_ROLE_FOLDERS.archive;
    default: return null;
  }
}
/** The role keyword a folder argument names (today's resolveFolder: `folder.trim().toLowerCase()` among the six), else null. */
export function roleKeyword(folder: string): MailboxRole | null {
  const role = folder.trim().toLowerCase();
  for (const r of GRAPH_ROLES) if (r === role) return r;
  return null;
}

// ---------------------------------------------------------------------------------------------------------------------
// Paths (today's spelling and encoding: ids through encodeURIComponent, raw; nothing validates a folder id)

/** The first page of a folder level: `<base>?<FOLDER_SELECT>&$top=100`. */
export function folderPagePath(base: string): string {
  return `${base}?${FOLDER_SELECT}&$top=100`;
}
/** The base of one folder's child listing (route `folder-children`). */
export function childFoldersBase(folderId: string): string {
  return `/v1.0/me/mailFolders/${enc(folderId)}/childFolders`;
}
/** One well-known folder (route `well-known`). */
export function wellKnownPath(name: string): string {
  return `/v1.0/me/mailFolders/${name}?${WELL_KNOWN_SELECT}`;
}
/** One folder by id, its display name only (route `folder-get`). */
export function folderGetPath(folderId: string): string {
  return `/v1.0/me/mailFolders/${enc(folderId)}?${FOLDER_GET_SELECT}`;
}
/** One message's metadata (route `message-meta`). */
export function messageMetaPath(gid: string): string {
  return `/v1.0/me/messages/${enc(gid)}?${META_SELECT}&${SIZE_EXPAND}`;
}
/** One message as the message list shows it, with its parent folder (route `message-meta`). */
export function messageDescribePath(gid: string): string {
  return `/v1.0/me/messages/${enc(gid)}?${DESCRIBE_SELECT}&${SIZE_EXPAND}`;
}
/** One message's raw MIME (route `message-raw`). */
export function messageRawPath(gid: string): string {
  return `/v1.0/me/messages/${enc(gid)}/$value`;
}
/** A large message's structured form (route `message-meta`). */
export function messageFullPath(gid: string): string {
  return `/v1.0/me/messages/${enc(gid)}?${FULL_SELECT}`;
}
/** A large message's attachment list (route `attachments`). */
export function attachmentsPath(gid: string): string {
  return `/v1.0/me/messages/${enc(gid)}/attachments?${ATTACHMENTS_QUERY}`;
}
/** The URL part of a folder id in a message-list path (today's `enc(id)`). */
export function folderUrlPart(folderId: string): string {
  return enc(folderId);
}

// ---------------------------------------------------------------------------------------------------------------------
// JSON shapes

/** The vault's parseJsonObject (src/gateway/oauth/access.ts), restated: NON-fatal UTF-8 (invalid bytes become U+FFFD, a BOM
 *  is stripped), then JSON.parse; anything that is not a non-array object, or a parse failure, is null. */
export function parseJsonObject(bytes: Uint8Array): Record<string, unknown> | null {
  try {
    const v: unknown = JSON.parse(new TextDecoder('utf-8').decode(bytes));
    return v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

export interface GraphFolder { readonly id: string; readonly displayName: string; readonly total: number | null; readonly unread: number | null; readonly children: number;
  /** Only on a search folder. */
  readonly searchFolder?: true }

/** The type Graph writes on a folder that is a saved search over other folders (its messages live elsewhere). It comes with
 *  the listing's default metadata, unasked. */
const SEARCH_FOLDER_TYPE = '#microsoft.graph.mailSearchFolder';

/** A listed folder: a string id and a string displayName (any content, any length, '' allowed); counts a non-negative
 *  integer else null; childFolderCount the same, else 0; marked when it is a search folder. Anything else is null. */
export function folderOf(v: unknown): GraphFolder | null {
  if (!isJsonObject(v) || typeof v.id !== 'string' || typeof v.displayName !== 'string') return null;
  const n = (x: unknown): number | null => (typeof x === 'number' && Number.isInteger(x) && x >= 0 ? x : null);
  return Object.freeze({ id: v.id, displayName: v.displayName, total: n(v.totalItemCount), unread: n(v.unreadItemCount), children: n(v.childFolderCount) ?? 0,
    ...(v['@odata.type'] === SEARCH_FOLDER_TYPE ? { searchFolder: true as const } : {}) });
}

/** The size property of a message: the FIRST extended property whose id names it decides (a non-negative safe integer
 *  value, else null); none → null. */
export function sizeOf(m: Record<string, unknown>): number | null {
  const props = m.singleValueExtendedProperties;
  if (!Array.isArray(props)) return null;
  for (const p of props) {
    if (isJsonObject(p) && typeof p.id === 'string' && SIZE_ID_RE.test(p.id.trim())) {
      const n = Number(p.value);
      return Number.isSafeInteger(n) && n >= 0 ? n : null;
    }
  }
  return null;
}

/** Today's flag mapping (answered is never reported by Graph). */
export function flagsOf(m: Record<string, unknown>): MailFlags {
  const flag = isJsonObject(m.flag) ? m.flag.flagStatus : null;
  return Object.freeze({ seen: m.isRead === true, flagged: flag === 'flagged', answered: false, draft: m.isDraft === true });
}

/** A string Date.parse accepts, as toISOString; else null. */
export function isoOrNull(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const t = Date.parse(v);
  return Number.isFinite(t) ? new Date(t).toISOString() : null;
}

/** A provider address as raw data: `{name, address}` when `v` and `v.emailAddress` are objects and the address is a string
 *  (the name: the string, or null for anything else); else null. The presenter runs structuredAddress on it. */
export function rawAddressOf(v: unknown): { readonly name: string | null; readonly address: string } | null {
  const e = isJsonObject(v) && isJsonObject(v.emailAddress) ? v.emailAddress : null;
  if (e === null || typeof e.address !== 'string') return null;
  return Object.freeze({ name: typeof e.name === 'string' ? e.name : null, address: e.address });
}

/** Every element of a recipient array as raw data (rawAddressOf), in order, the others dropped; not an array → []. */
export function rawAddressesOf(v: unknown): { readonly name: string | null; readonly address: string }[] {
  if (!Array.isArray(v)) return [];
  const out: { readonly name: string | null; readonly address: string }[] = [];
  for (const x of v) {
    const a = rawAddressOf(x);
    if (a !== null) out.push(a);
  }
  return out;
}

/** The provider header list of a large message (internetMessageHeaders): objects only, `{name: str ?? '', value: str ?? ''}`,
 *  in order; not an array → []. */
export function headerListOf(v: unknown): { readonly name: string; readonly value: string }[] {
  if (!Array.isArray(v)) return [];
  const out: { readonly name: string; readonly value: string }[] = [];
  for (const h of v) if (isJsonObject(h)) out.push(Object.freeze({ name: strOrNull(h.name) ?? '', value: strOrNull(h.value) ?? '' }));
  return out;
}

/** The header names synthesizeAndParse keeps (src/protocols/mailrest/common.ts SYNTH_HEADERS, which is private), lowercase. */
export const SYNTH_HEADER_NAMES: readonly string[] = Object.freeze([
  'from', 'to', 'cc', 'bcc', 'reply-to', 'subject', 'date', 'message-id', 'in-reply-to', 'references',
  'list-unsubscribe', 'list-unsubscribe-post',
]);
/** The most headers synthesizeAndParse keeps. */
export const SYNTH_HEADERS_MAX = 200;

/** synthesizeAndParse's own header selection, applied early: the headers whose lower-cased name it keeps, the first 200 of
 *  those, in order, names as given. synthesizeAndParse over the result builds the same message as over the full list. */
export function keptHeaders(list: readonly { readonly name: string; readonly value: string }[]): { readonly name: string; readonly value: string }[] {
  const out: { readonly name: string; readonly value: string }[] = [];
  for (const h of list) {
    if (out.length >= SYNTH_HEADERS_MAX) break;
    if (typeof h.name !== 'string' || typeof h.value !== 'string') continue;
    if (SYNTH_HEADER_NAMES.includes(h.name.toLowerCase())) out.push(h);
  }
  return out;
}

// ---------------------------------------------------------------------------------------------------------------------
// Search

/** Search terms as KQL words, one property prefix per word (no quoting needed; characters KQL treats specially dropped). */
export function kqlWords(prefix: string, v: string): string[] {
  return v.replace(KQL_DROP_RE, ' ').trim().split(' ').filter((w) => w.length > 0).slice(0, 20).map((w) => `${prefix}${w}`);
}

/** The first given term with no letter or digit (nothing KQL can search), else null. Left out of the query, such a term
 *  would widen the search, to the whole folder when it is the only one. */
export function unsearchableTerm(a: Pick<GraphSearchTerms, 'from' | 'to' | 'subject' | 'text'>): 'from' | 'to' | 'subject' | 'text' | null {
  for (const k of ['from', 'to', 'subject', 'text'] as const) {
    const v = a[k];
    if (v !== undefined && v.trim().length > 0 && !kqlWords('', v).some((w) => KQL_WORD_RE.test(w))) return k;
  }
  return null;
}

/** What searchPath reads of a search (src/protocols/mailrest/common.ts SearchArgs fits it). */
export interface GraphSearchTerms {
  readonly from?: string | undefined; readonly to?: string | undefined; readonly subject?: string | undefined; readonly text?: string | undefined;
  readonly since?: string | undefined; readonly before?: string | undefined;
  readonly unreadOnly: boolean; readonly flaggedOnly: boolean; readonly limit: number;
}

/** The listing URL of one page, by filter (no text terms) or by KQL search (text terms; no server-side order). The page
 *  token (`st:` or `sk:`, already checked) goes last, exactly as stored. */
export function searchPath(urlPart: string, a: GraphSearchTerms, pageToken: string | null): { path: string; clientFilter: boolean } {
  const base = `/v1.0/me/mailFolders/${urlPart}/messages?${LIST_SELECT}&${SIZE_EXPAND}&$top=${a.limit}`;
  const page = pageToken === null ? '' : pageToken.startsWith('st:') ? `&$skiptoken=${pageToken.slice(3)}` : `&$skip=${pageToken.slice(3)}`;
  const words = [
    ...kqlWords('from:', a.from ?? ''), ...kqlWords('to:', a.to ?? ''), ...kqlWords('subject:', a.subject ?? ''), ...kqlWords('', a.text ?? ''),
  ];
  if (words.length > 0) {
    if (a.since !== undefined) words.push(`received>=${a.since}`);
    if (a.before !== undefined) words.push(`received<${a.before}`);
    return { path: `${base}&$search=${enc(`"${words.join(' ')}"`)}${page}`, clientFilter: a.unreadOnly || a.flaggedOnly };
  }
  // Graph requires the $orderby property to lead the $filter.
  const f = [`receivedDateTime ge ${a.since !== undefined ? `${a.since}T00:00:00Z` : '1900-01-01T00:00:00Z'}`];
  if (a.before !== undefined) f.push(`receivedDateTime lt ${a.before}T00:00:00Z`);
  if (a.unreadOnly) f.push('isRead eq false');
  if (a.flaggedOnly) f.push("flag/flagStatus eq 'flagged'");
  return { path: `${base}&$filter=${enc(f.join(' and '))}&$orderby=${enc('receivedDateTime desc')}${page}`, clientFilter: false };
}

// ---------------------------------------------------------------------------------------------------------------------
// Links and page tokens

/** The path (with query) of an @odata.nextLink, if it stays on Graph; null otherwise. Today's acceptance test, kept for
 *  pageTokenOf; the folder walk no longer sends it (rebuiltPagePath). */
export function nextPath(link: unknown): string | null {
  if (typeof link !== 'string') return null;
  try {
    const u = new URL(link);
    return u.protocol === 'https:' && u.hostname === 'graph.microsoft.com' ? u.pathname + u.search : null;
  } catch {
    return null;
  }
}

/** The page token of an @odata.nextLink: 'st:<$skiptoken>' or 'sk:<$skip>' (message search; the cursor carries it). */
export function pageTokenOf(link: unknown): string | null {
  const p = nextPath(link);
  if (p === null) return null;
  const q = new URL(`https://x${p}`).searchParams;
  const st = q.get('$skiptoken');
  if (st !== null) {
    const t = `st:${enc(st)}`;
    return SKIPTOKEN_RE.test(t) ? t : null;
  }
  const sk = q.get('$skip');
  return sk !== null && SKIP_RE.test(`sk:${sk}`) ? `sk:${sk}` : null;
}

/**
 * R3: the next page of a folder level, REBUILT on `base` (ours: FOLDERS_BASE, or childFoldersBase of the parent) from the
 * link's page token, or null when the link yields none. The link must pass today's acceptance test (a string that parses
 * as a URL, https, hostname graph.microsoft.com; port, userinfo and host case are ignored by the URL parser, as today).
 * From its query (URLSearchParams: `%24`-encoded keys decoded, `+` read as a space): the first `$skiptoken` → `<base>?
 * <FOLDER_SELECT>&$top=100&$skiptoken=<encodeURIComponent(value)>` (an empty value is rebuilt as is); else a `$skip` of 1
 * to 6 digits without a leading zero → `…&$skip=<digits>`. The link's path, its other keys and its spelling are never used.
 * Never throws.
 */
export function rebuiltPagePath(base: string, link: unknown): string | null {
  if (typeof link !== 'string') return null;
  let q: URLSearchParams;
  try {
    const u = new URL(link);
    if (u.protocol !== 'https:' || u.hostname !== 'graph.microsoft.com') return null;
    q = u.searchParams;
  } catch {
    return null;
  }
  const st = q.get('$skiptoken');
  if (st !== null) {
    try {
      return `${folderPagePath(base)}&$skiptoken=${enc(st)}`;
    } catch {
      return null;
    }
  }
  const sk = q.get('$skip');
  return sk !== null && SKIP_RE.test(`sk:${sk}`) ? `${folderPagePath(base)}&$skip=${sk}` : null;
}

// ---------------------------------------------------------------------------------------------------------------------
// Container locals (GATEWAY-CONTRACTS C§21.3, A-M12)

/** `ix:` + b64url(UTF-8 id) when the whole is a LocalId (at most 1,000 characters) and the id is well-formed text; else null. */
export function indexLocal(folderId: string): string | null {
  try {
    enc(folderId);   // a lone surrogate: no faithful UTF-8 form
  } catch {
    return null;
  }
  const local = `ix:${b64urlEncode(folderId)}`;
  return local.length <= LOCAL_ID_MAX ? local : null;
}

/** The local of a listed (or path-resolved) folder: `id:<id>` for an id in /^[!-~]{1,512}$/, else the `ix:` form when it
 *  fits, else null (the folder is left out of listings). */
export function listedLocal(folderId: string): string | null {
  return isGraphId(folderId) ? `id:${folderId}` : indexLocal(folderId);
}

// ---------------------------------------------------------------------------------------------------------------------
// S2 writes: the paths and bodies of the connector's three write routes (draft-create, message-move, message-flags), the
// well-known destinations and the role of each well-known folder. Pure; the bodies are exactly the CANONICAL JSON the
// write inspectors require (src/gateway/inspectors/rest-mail.ts: the text equals JSON.stringify of its own parse), and
// the draft body is standard base64 with padding (Graph's MIME form). The inspectors keep their own copy of the closed
// lists (a unit test ties them), so a mistake here cannot widen what is sent.

/** The well-known folders a move may name: Inbox, the One-Click Archive folder, Deleted Items (trash) and Junk Email. */
export const GRAPH_MOVE_WELL_KNOWN: readonly string[] = Object.freeze(['inbox', 'archive', 'deleteditems', 'junkemail']);
/** The well-known folders a move may never name (protected destinations; every other well-known name is refused too). */
export const GRAPH_PROTECTED_WELL_KNOWN: readonly string[] = Object.freeze(['drafts', 'sentitems', 'outbox']);
/** S2 (review finding C-3): Outbox's well-known name. A write's fresh listing and a move destination typed by path read it
 *  (route well-known) so the Outbox folder carries the protected role `outbox` by id, not only by its name. */
export const GRAPH_OUTBOX_WELL_KNOWN = 'outbox';
/** The draft-create path (route `draft-create`): Graph saves the draft in Drafts. */
export const GRAPH_DRAFT_CREATE_PATH = '/v1.0/me/messages';
/** A destination of letters only is a well-known name, compared by the inspector exactly. */
const LETTERS_ONLY_RE = /^[A-Za-z]+$/;
/** Standard base64 alphabet (Graph's MIME body). */
const B64_STD = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/** One message's move (route `message-move`). */
export function messageMovePath(gid: string): string {
  return `/v1.0/me/messages/${enc(gid)}/move`;
}
/** One message's read and flag state (route `message-flags`, PATCH). */
export function messageFlagsPath(gid: string): string {
  return `/v1.0/me/messages/${enc(gid)}`;
}

/**
 * The role a well-known folder name stands for (inbox → inbox, sentitems → sent, drafts → drafts, deleteditems → trash,
 * junkemail → junk, archive → archive), else null: the role hints of a container resolved by a well-known read.
 */
export function roleOfWellKnown(name: string): MailboxRole | null {
  for (const r of GRAPH_ROLES) if (GRAPH_ROLE_FOLDERS[r] === name) return r;
  return null;
}

/**
 * The `destinationId` of a move to the container `local` (a graph-mail container local), or null when the container may
 * not be moved into from here: `wk:<name>` for a name of GRAPH_MOVE_WELL_KNOWN; `id:<folder id>` for an opaque id (a
 * Graph id that is not letters only, so it cannot be taken for a well-known name). `wk:drafts`, `wk:sentitems`, any
 * other well-known name and the `ix:` form (Graph produces no such folder id) are null.
 */
export function moveDestinationOf(local: string): string | null {
  if (local.startsWith('wk:')) {
    const name = local.slice(3);
    return GRAPH_MOVE_WELL_KNOWN.includes(name) ? name : null;
  }
  if (local.startsWith('id:')) {
    const id = local.slice(3);
    return isGraphId(id) && !LETTERS_ONLY_RE.test(id) ? id : null;
  }
  return null;
}

/** The move body: `{"destinationId":"<id>"}`. */
export function moveBody(destinationId: string): string {
  return JSON.stringify({ destinationId });
}

/**
 * The PATCH body for a change of read and flag state: `isRead` when `markRead` is given, and the NESTED
 * `{"flag":{"flagStatus":"flagged"|"notFlagged"}}` when `flagged` is given (Graph's followupFlag; never a due date or
 * any other key). Null when neither is given (no PATCH is sent).
 */
export function flagsBody(change: { readonly markRead?: boolean; readonly flagged?: boolean }): string | null {
  const out: { isRead?: boolean; flag?: { flagStatus: 'flagged' | 'notFlagged' } } = {};
  if (typeof change.markRead === 'boolean') out.isRead = change.markRead;
  if (typeof change.flagged === 'boolean') out.flag = { flagStatus: change.flagged ? 'flagged' : 'notFlagged' };
  return out.isRead === undefined && out.flag === undefined ? null : JSON.stringify(out);
}

/** Graph's MIME body: the message bytes in standard base64 with padding (no line breaks). */
export function draftMimeBody(bytes: Uint8Array): string {
  let out = '';
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = ((bytes[i] ?? 0) << 16) | ((bytes[i + 1] ?? 0) << 8) | (bytes[i + 2] ?? 0);
    out += B64_STD[(n >> 18) & 63]! + B64_STD[(n >> 12) & 63]! + B64_STD[(n >> 6) & 63]! + B64_STD[n & 63]!;
  }
  const rem = bytes.length - i;
  if (rem === 1) {
    const n = (bytes[i] ?? 0) << 16;
    out += `${B64_STD[(n >> 18) & 63]!}${B64_STD[(n >> 12) & 63]!}==`;
  } else if (rem === 2) {
    const n = ((bytes[i] ?? 0) << 16) | ((bytes[i + 1] ?? 0) << 8);
    out += `${B64_STD[(n >> 18) & 63]!}${B64_STD[(n >> 12) & 63]!}${B64_STD[(n >> 6) & 63]!}=`;
  }
  return out;
}

/** The `id` of a created or moved message (the 201 answer of draft-create and move) when it is a Graph id, else null. */
export function createdIdOf(body: Record<string, unknown> | null): string | null {
  if (body === null) return null;
  const id = body.id;
  return isGraphId(id) ? id : null;
}
